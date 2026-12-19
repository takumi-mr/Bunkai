# Bunkai の解析と復元の流れ

Bunkai はファイルを実行せず、バイト列とファイルに残っている情報からプログラムの動きを読み解きます。
まず命令と分岐を見つけ、次に命令が行う計算を式へ、分岐を `if` やループへ組み直します。
復元できるのは観測できた処理と構造です。コンパイルで失われたコメントや元の変数名、ソースの書き方には、同じ命令列から区別できないものがあります。

## ファイルから表示まで

```mermaid
flowchart TD
    FILE["実行ファイル・Raw バイナリ・class / JAR・WebAssembly"]
    LOAD["形式を読み込み、バイト列をアドレスに対応づける"]
    SCAN["命令を読み、関数・基本ブロック・参照先を見つける"]
    PROGRAM["Program（命令・CFG・文字列・相互参照）"]
    LIST["逆アセンブル・関数一覧・グラフ"]
    NATIVE["ネイティブ命令を LLVM IR に変換して簡約"]
    JVM["JVM のスタックと例外テーブルから式・文を作る"]
    WASM["WebAssembly の型付きスタックから式・文を作る"]
    AST["処理の順序と分岐を AST に組み立てる"]
    C["C 風のコード"]
    JAVA["Java 風のコード"]
    FILE --> LOAD --> SCAN --> PROGRAM
    PROGRAM --> LIST
    PROGRAM --> NATIVE --> AST
    PROGRAM --> JVM --> AST
    PROGRAM --> WASM --> AST
    AST -->|ネイティブ・WebAssembly| C
    AST -->|JVM| JAVA
```

1. **読み込み**では、ヘッダやメタデータからコード・データ・シンボルの位置を得ます。Raw ではアーキテクチャやベースアドレスを指定します。
2. **静的解析**では、入口などを手がかりに命令を読み、分岐先と分岐しない場合の次の命令をたどります。途中に分岐の入口や出口を持たない連続した命令のまとまりが基本ブロックです。ブロックを辺でつないだ制御フローグラフ（CFG）が、関数内の経路を表します。
3. **デコンパイル**では、ネイティブ命令のレジスタやメモリの操作を LLVM IR（中間表現）へ変換し、LLVM で簡約します。JVM では、オペランドスタック上の値と例外テーブルを直接追います。WebAssembly では、検証器の型とスタック位置から命令の式と分岐での値の受け渡しを組み立てます。各経路とも CFG から `if` やループを組み立て、AST（式と文の木構造）を作ります。
4. **出力**では、AST を C 風または Java 風のコードとして表示します。シンボル・既知の関数宣言・型の手がかりがあれば表示に反映します。ネイティブ経路では、表示直前に `bunkai-rewrite` が `goto` の連鎖を短絡し、単純な条件付きジャンプを前方なら `if`、後方なら `do ... while` にまとめます。Java（JVM）と WebAssembly でも、最も内側のループや `switch` の出口へのジャンプを `break` に、単純な後方ジャンプを `do ... while` にまとめます（[ADR-0067](adr/0067-share-local-control-flow-rewrites-with-jvm-and-wasm.md)）。いずれも解析用の AST を残し、表示用の AST から本文と命令アドレスの行対応を同時に生成します。構造化できない辺は `goto` とラベルで、未対応の命令は `__bunkai_unlifted` で示します。

## 1 関数で追う例

[samples/hello_x64.elf](../samples/hello_x64.elf) の `fib` には、値をそのまま返す経路と、
再帰呼び出しを2回行って結果を加える経路があります。逆アセンブルで見える3ブロックは、次のようにつながります。

```mermaid
flowchart TD
    ENTRY["0x1189：入口<br/>cmp edi, 1 → jg 0x11a3"]
    RECURSE["0x11a3<br/>fib(n - 1) と fib(n - 2) を呼び、結果を加算"]
    RET["0x119a<br/>eax に結果を置いて ret"]
    ENTRY -->|n が 1 より大きい| RECURSE
    ENTRY -->|n が 1 以下| RET
    RECURSE --> RET
```

条件分岐の直前では、バイト列 `83 ff 01` が `cmp edi, 1`、`7f 09` が `jg 0x11a3` と読めます。リフト後の LLVM IR では、比較結果を作る `icmp sgt` と、その結果で行き先を選ぶ `br i1` に対応します。
この条件と分岐先を手がかりに、デコンパイラは `if` と合流を表現できます。
動作の要約は `n <= 1 なら n、そうでなければ fib(n - 1) + fib(n - 2) を返す` です。
実際の表示には一時変数やキャストが含まれることがあります。

リポジトリのルートで、ビルド済みの `bunkai` を使って各段階を見比べられます。

```sh
bunkai funcs samples/hello_x64.elf
bunkai disasm samples/hello_x64.elf fib
bunkai lift samples/hello_x64.elf fib --raw-ir
bunkai lift samples/hello_x64.elf fib
bunkai decompile samples/hello_x64.elf fib --addrs
```

最適化後の IR とネイティブのデコンパイルには LLVM の `opt`、または `llvm` feature 付きのビルドが必要です。
JVM 経路は `bunkai decompile samples/java/Hello.class Hello.parse` で確認できます。
`parse` は例外テーブルからの `try` / `catch` / `finally` の復元を追える例です。導入方法は [README](../README.md) を参照してください。

## 画面や CLI から解析結果を取得する経路

```mermaid
flowchart LR
    UI["React UI"]
    BROWSER["bunkai serve（TCP）"]
    DESKTOP["bunkai-app（プロセス内）"]
    API["bunkai-api（共通ルータ）"]
    CLI["bunkai（CLI）"]
    MCP["bunkai-mcp（stdio）"]
    SERVICE["bunkai-service"]
    ANALYSIS["読み込み・静的解析・デコンパイル"]
    UI --> BROWSER --> API
    UI --> DESKTOP --> API
    API --> SERVICE
    CLI --> SERVICE
    CLI --> MCP --> SERVICE
    SERVICE --> ANALYSIS
```

矢印は解析結果を要求するときの主な呼び出し方向です。結果は同じ経路を戻ります。
AI の名前候補と実行中の対象へのデバッグ接続は、必要に応じて使用する機能です。

## クレート別の実装ガイド

| クレート | 担当 |
| --- | --- |
| [bunkai-core](../crates/bunkai-core/README.md) | 読み込み、逆アセンブル、関数の発見、CFG、相互参照 |
| [bunkai-llvm](../crates/bunkai-llvm/README.md) | ネイティブ命令のリフトと LLVM IR の最適化 |
| [bunkai-decomp](../crates/bunkai-decomp/README.md) | CFG の構造化、AST、型復元、C 出力 |
| [bunkai-rewrite](../crates/bunkai-rewrite/README.md) | AST を使った表示直前の書き換え |
| [bunkai-flow](../crates/bunkai-flow/README.md) | 言語に依存しない解析 IR、CFG、データフロー（脆弱性解析の土台） |
| [bunkai-py](../crates/bunkai-py/README.md) | Python のソースの構文解析と、解析 IR への変換 |
| [bunkai-lang](../crates/bunkai-lang/README.md) | ネイティブの言語検出、ABI、名前と AST の調整 |
| [bunkai-java](../crates/bunkai-java/README.md) | JVM のスタック・例外と DEX のレジスタの解析、Java 風の出力 |
| [bunkai-vuln](../crates/bunkai-vuln/README.md) | リフトした IR からの脆弱性の検出（CWE・根拠・確信度）と SARIF 出力 |
| [bunkai-emu](../crates/bunkai-emu/README.md) | サンドボックスでの 1 命令ずつの実行（WebAssembly でも動く）、ブレークポイント |
| [bunkai-service](../crates/bunkai-service/README.md) | 解析の呼び出し、セッション、注釈、プロジェクト |
| [bunkai-api](../crates/bunkai-api/README.md) | 共通 HTTP ルータと OpenAPI |
| [bunkai](../crates/bunkai/README.md) | CLI とブラウザ版の起動 |
| [bunkai-app](../app/src-tauri/README.md) | Tauri デスクトップ版の起動と API の橋渡し |
| [bunkai-mcp](../crates/bunkai-mcp/README.md) | MCP クライアント向けの解析・注釈操作、エミュレータとデバッガの操作、操作の許可ポリシー |
| [bunkai-ai](../crates/bunkai-ai/README.md) | AI による名前候補の推測 |
| [bunkai-debug](../crates/bunkai-debug/README.md) | GDB RSP と UART によるデバッグ接続 |

画面の構成は [React フロントエンド](../app/README.md) にあります。

## 設計上の決定

なぜこの構成にしたのか（退けた案を含む）は、[Architecture Decision Records](adr/README.md) に記録しています。
