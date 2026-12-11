# アーキテクチャと設計

Bunkai の内部設計・モジュール構成・拡張時の設計制約をまとめています。機能概要や CLI / GUI の使い方は [README.md](../README.md) を参照してください。

## 解析エンジン（`crates/bunkai-core`）

UI・HTTP や、LLVM などの巨大な外部依存を持たない純粋な解析ライブラリです。

- **主なモジュール**
  - `plugin.rs`：`LoaderPlugin` / `ArchPlugin` / `CodeDecoder` / `AnalysisPass` トレイトと `PluginRegistry`
  - `loader.rs` / `loaders/`：形式非依存の `Binary` モデルと、各形式（`elf` / `pe` / `macho` / `java`）および Raw バイナリの読み込み
  - `disasm.rs` / `arch/`：命令モデル（`Insn`、制御フロー `Flow`）。`capstone.rs`（`CsEngine` / `CsDecoder`）を共通デコーダとし、各アーキテクチャは命令の意味づけ（`Semantics`：call / ret / jump / halt 判定、`mem_ref`）を実装
  - `passes/`：解析パス実装（`labels` → `functions`（rayon 並列）→ `thunks` → `xrefs`）
  - `analysis.rs` / `strings.rs`：解析結果 `Program`（関数、xref、ラベル、成果物）と文字列抽出
- **Java（class / JAR）**
  - アドレス空間が無いので、`loaders/java.rs` がイメージを組み立てます：全メソッドのバイトコード（`.text`）、文字列定数（`.strings`）、参照されるフィールド（`.fields`）・クラス（`.classes`）・外部のメンバ（`.imports`）の 4 バイトのスロット。`Binary::data` はファイルそのものではなくこのイメージです（ローダが `data` を設定した場合、レジストリは上書きしません）。
  - 参照先はネイティブと同じくイメージ上のアドレスで表すので、xref・名前変更・GUI の移動はそのまま動きます。定数プールの解決とメソッドの範囲は `Binary::jvm`（`arch/jvm.rs` の `JvmImage`）がデコーダに渡します。デコンパイラが使う定数の中身、メソッドの型、`LocalVariableTable`、`BootstrapMethods` もここに持ちます。
  - メソッド名は `パッケージ.クラス.メソッド` で、オーバーロードがあるときだけ引数の型を付けます。
  - `CAFEBABE` は Mach-O の Fat バイナリと同じなので、続く 4 バイト（スライス数かクラスのバージョンか）で区別します。
  - 解析対象は信頼できない入力です。壊れたファイルで panic させず、JAR の展開量には上限を設けます。
- **分岐先が複数ある命令と例外**
  - `switch` の分岐先は `Insn::targets`、例外ハンドラは形式に依存しない `Binary::handlers` に持ちます。例外の辺は通常の後続（`BasicBlock::succs`）と分けて `BasicBlock::handlers` に入れます。
- **WASM プラグインを見据えた境界設計**
  - 各プラグイン trait は将来 WIT に写して WASM コンポーネント化する前提です。参照や `Arc` ではなく、バイト列・命令配列・アドレスの組など単純なデータで受け渡しし、1 命令ごとではなくブロック単位などでまとめて呼び出します。
- **宣言的パイプライン**
  - パスの実行順はハードコードせず、各パスが `requires()` / `provides()` で成果物名（組み込みは `labels` `functions` `cfg` `thunks` `xrefs`）を宣言し、`PluginRegistry::pipeline` がトポロジカルソートで決定します。
  - プラグイン固有の成果物は `Program::artifacts` に名前付きで格納します（例：`ir.llvm`）。
- **アーキテクチャ実装の注意点**
  - Capstone のオペランド表記はアーキテクチャごとに異なります（RISC-V の分岐先は PC 相対値、ARM の即値は `#` 付きなど）。必ず実バイナリで検証します。
  - 複数命令によるアドレス構築（ARM64 の `adrp+add`、RISC-V の `auipc+addi` など）は `ArchPlugin::block_refs` に実装します。
  - ARM / Thumb の切り替え判定は ELF マッピングシンボル（`$a` / `$t`）に基づく `Binary::is_thumb_at` を使います。

## デコンパイラ（`bunkai-llvm` / `bunkai-decomp` / `bunkai-lang` / `bunkai-java`）

### リフトと最適化（`crates/bunkai-llvm`）

- **構成**：`operand.rs`（Intel 構文オペランド解析）、`lift.rs`（機械語 → テキストの LLVM IR）、`clobber.rs`（呼び出しが実際に壊すレジスタの解析）、`opt.rs`（LLVM による最適化）。
- **LLVM 非依存のビルド**：リフト自体はテキスト生成のみで LLVM に依存しません。LLVM を使うのは `opt.rs` のみ（feature `llvm` 有効時は inkwell + LLVM 18、`LLVM_SYS_181_PREFIX` を使用。無効時は PATH 上の `opt` コマンドを実行）。feature `llvm` なしでもワークスペース全体のビルドとテストが通る状態を維持します（LLVM 不在環境のテストは最適化検証のみスキップ）。
- **呼び出し後のレジスタ**
  - 呼び出し規約が「壊れうる」とするレジスタは、呼び出し後は `undef` にします。構造化の引数の絞り込みは、この `undef` を前提にしています。
  - 例外：呼び出し先が一度も書かず、呼び出し元がその後に読む（後続の呼び出しの引数としての利用を含む）レジスタは値を残します。GCC の `-fipa-ra`（`-O2` で有効）や MSVC のリンク時最適化が、この形のコードを作ります。戻り値のレジスタも同じです。
  - 呼び出し先が書くレジスタと引数として読むレジスタは、バイナリ全体を一度だけ解析して `Program::artifacts` に共有します。インポート、ポインタ経由の呼び出し、解析できない命令を含む関数は、規約どおりすべて壊すとみなします。
  - 書くレジスタは多めに見積もります（漏れると誤った値が残るため）。x86-64 はニーモニックから判定するので、暗黙のレジスタを書く命令を扱うときは `x86_step` に追加します。
  - Go の ABI は対象外です。
- **部分的な未対応命令の扱い**：変換できない命令は `@__bunkai_unlifted(アドレス)` の呼び出しとして残し、関数全体を失敗させません。

### 構造化と疑似 C 出力（`crates/bunkai-decomp`）

- **構成**：`ir.rs`（IR パーサ）、`cfg.rs`（支配木・後支配木・ループ検出）、`structurize.rs`（制御構造の復元。フロントエンドは `Source` トレイトでブロックを渡す）、`reach.rs`（LLVM を通さないフロントエンド向けの、到達しない分岐の判定）、`structure.rs`（LLVM IR から式と文の復元）、`structs.rs`（構造体の復元）、`legalize.rs`（型の整合）、`unit.rs`（単体でコンパイルできる書き出し）、`ast.rs`（AST と出力）、`datamodel.rs`（データモデルと型表記）、`proto.rs`（ライブラリ関数と Windows API のプロトタイプ表）。
- **独立性**：入力は IR テキストのみで、LLVM にも `bunkai-core` にも依存しません（テスト用の `dev-dependencies` のみ）。
- **全域性と評価順**
  - どのような CFG でも失敗させずに出力し、構造化できない辺は `goto` とラベルに落とします。
  - 式の畳み込みでは `load` と `call` の評価順を保ち、`store` や `call` をまたいで移動させません（`tests/structure.rs` の `store_order_kept` で検証）。
- **逆アセンブルとの行対応**
  - リフタが付与する `!dbg` 位置（行番号 ＝ 関数の最小アドレスからのオフセット + 1）を IR パーサが読み、AST の `Stmt::Loc` マーカーとして文の直前に運びます。
  - `opt` の先頭にある `clean_locs` がブロック末尾などの不要マーカーを整理します。新しい文を生成する処理では `self.mark(&mut out)` を呼びます。
- **スタック変数と名前解決の分離**
  - リフタはスタックスロットへの書き込みごとに `llvm.dbg.value(値, 変数 = スロット名 "rbp-0x14")` を出力します（`dbg.declare` は GEP 経由で最適化により消えるため不使用）。
  - `structure.rs` の `slot_classes` が phi やキャストでつながる値を同一変数に束ね、`Function.slots`（C 変数名 → スロット）を返します。ユーザー定義名や AI の仮ラベル（`Annotations.var_names` / `suggested_vars`）の適用は `bunkai-service` 側で行い、`bunkai-decomp` は名前を持ちません。
- **データモデルと型表記**
  - AST はビット幅（`Ty::Int(32)` など）のみを保持し、`int` / `long` / `int32_t` などの表記は出力時に `DataModel` / `TypeStyle`（`to_c_styled` / `with_style`）が決定します。
  - `--standalone` の出力は、読み取った対象と違う環境でコンパイルされうるので、数値の 1 バイト型を `signed char` / `unsigned char` と明示します（画面の表示は対象の ABI に合わせて `char` を使います）。ライブラリ関数の型にある `char *` はそのままです。
  - 幅から型名文字列への変換は `Ty::c` に一元化し、他の場所で型名を直接文字列として書きません。バイナリからのデータモデル判定（`model_for`）は `bunkai-service::decompile` が担います。
- **型の推定**
  - プロトタイプ：`proto.rs` の表は 1 行 1 宣言の C です。IAT / GOT のスロットを読んで呼ぶ命令は、リフタがインポート名の直接呼び出しにするので表が適用されます。UCRT の `_o_` 接頭辞は外して引きます。
  - 符号（`signedness`）：符号なしの比較・除算・論理右シフトだけがあり、符号付きの根拠がない変数を `Ty::UInt` にします。メモリ読み出しの符号は、`sext` / `zext`（8・16 ビットのみ。32 ビットの `mov` は常にゼロ拡張するため）と比較から決めます。
  - 構造体（`structs.rs`）：言語プロファイルの書き換え（固定オフセットの形を読む）の後に適用します。添字アクセス、同じオフセットへの幅違いの書き込み、重なり、文字列らしい並びがあるポインタは変えません。同じオフセットの狭い読み出しは、広いフィールドの下位部分とみなします（対応アーキテクチャはすべてリトルエンディアン）。
- **コンパイルできる出力**
  - `legalize.rs` は、C が受け付けない型の混在（ポインタと整数の代入・引数・演算など）にキャストを入れます。C の言語プロファイルの出力すべてに適用します（Rust / Go の出力は疑似コードのままです）。
  - ポインタ演算は、`retype` が要素単位に直した形（大きさの分かる型を指す変数の加減）以外をバイト単位とみなします。
  - `unit.rs` が、型定義・構造体・プロトタイプ・グローバル変数の宣言と、`smin_i32` のような LLVM の演算の定義を加えて、1つの C ファイルにします。
  - 呼び出し元が戻り値を使う `void` の関数は、全関数を見た段階で値を返す関数に改めます。
  - 意味が変わっていないかは `crates/bunkai/tests/equiv.rs`（gcc でビルド → デコンパイル → clang で再ビルドして、同じ入力の結果を比較。x86-64 Linux のみ）で確認します。
- **構造体の共有と編集**
  - 3段階です。`facts`（1関数のポインタの使い方）、`solve`（全関数の `facts` から、同じ構造体を指すものをまとめる）、`Table::apply`（AST の書き換え）。
  - 型は、呼び出し先がそのポインタのフィールドを実際に読み書きする場合にだけ呼び出しを越えます。`free` のラッパーのような素通しの関数で、無関係な型がまとまらないようにするためです。レイアウトが矛盾する場合もまとめません。
  - `Table` は `bunkai-service::decompile` が言語ごとに一度だけ作り、`Program.artifacts` に置きます。LLVM の最適化は並列、`facts` はアドレス順に逐次で行います（引数の数の推定が呼び出し順に依存するため、出力を毎回同じにする）。`SHARE_LIMIT` を超えるバイナリは関数ごとに解きます。
  - ユーザーの編集（`structs::Edit`、`Annotations.structs`）は、`s1` のような番号ではなく「関数のアドレスと変数名」の組（`sites`）に紐付けます。解析が変わって番号がずれても、同じ構造体に適用されます。

### Java（`crates/bunkai-java`）

JVM バイトコードは LLVM を通しません。Java ではゼロ除算や `null` 参照が例外になるので、LLVM IR にすると意味が変わるうえ、型の情報も失われるためです。

- **構成**：`simulate.rs`（ブロックごとにオペランドスタックを記号実行して式と文にする）、`exceptions.rs`（例外テーブルから `try` を求める）、`cleanup.rs`（構造化前後の CFG・`goto` の整理）、`print.rs`（Java の出力）、`types.rs`（ディスクリプタ）。制御構造は `bunkai-decomp` の `structurize.rs`、AST は同じ `ast.rs` を使います。
- **評価順と例外**：スタック上の値は式のまま持ち、文を出力する前に、変化しうる値や例外を投げうる値を一時変数に退避します。結果が使われない呼び出しやフィールド参照も削除しません。
- **ブロックをまたぐ値**は、スタックの深さごとの変数（`s0`）に入れます。
- **例外**：同じ範囲を持つハンドラは1つの `try` の `catch` 節にします。範囲が入れ子にならないメソッドは対象外です。
  - `structurize.rs` には、各 `try` の入口に置くノード（`Exit::Region`）として渡します。`Source::region` が中に含むブロックを、`Source::wrap` が文の組み立てを担当します。
  - `finally` はクラスファイルにありません。「全ての例外を受けて、コードを実行して投げ直す」ハンドラと同じ命令列が、`try` の全ての出口にある場合だけ、複製を除いて `finally` にします。コードが `monitorexit` なら `synchronized` です。そうでなければ `catch (Throwable ..)` のままにします（意味は同じです）。
  - 出力後に、例外を投げうる全ブロックが、例外テーブルのとおりの `try` に入っていることを検証します。一致しなければ、`try` を作らない出力に戻します。
- **到達しない分岐**：`bunkai-decomp` の `reach.rs` が、共有 AST 上で整数変数の範囲と偶奇をブロックをまたいで追い、結果が確定する分岐を返します。LLVM を通すネイティブでは、同じ役割を LLVM のパス（`sccp` / `constraint-elimination`）が担います。
  - 言語ごとの意味（変数の型、定数、型変換）は `Semantics` トレイトで与えます（Java は `bunkai-java` の `reach.rs`）。前提は「変数はブロック内の代入でしか変わらない」「整数は桁あふれで折り返す」の2つです。TypeScript のように満たさない言語では、そのまま使えません。
  - 条件の評価に呼び出しや例外の可能性がある分岐は残します。例外ハンドラには、ブロックのどの文の間からも入りうるとみなします。
  - 解析は、`finally` の複製が残っているバイトコードそのままのグラフで行います。まとめた `finally` の中の分岐は、全ての複製を代表するので取り除きません。
- **浮動小数点の比較**は NaN で結果が変わるので、`BinOp::FLt` などの反転できない演算子にします。
- 入力は信頼できないので、不正なバイトコードは panic ではなくエラーにします。

### 言語プロファイル（`crates/bunkai-lang`）

- `Lang` トレイトに言語（C / Rust / Go）ごとの自動検出、呼び出し規約（ABI）、シンボルデマングル（Rust legacy / v0 など）、Go の `.gopclntab` シンボル復元、AST のイディオム書き換えを実装します。

## サービス・API・フロントエンド（`bunkai-service` / `bunkai` / `app`）

単一の React フロントエンドが、Tauri デスクトップ版とブラウザ版の両方で、同じ HTTP API（`bunkai-api`）を呼びます。

- **経路**
  - ブラウザ版：`bunkai serve` が `bunkai-api` のルータを TCP で公開します。
  - デスクトップ版：独自の URL スキーム `bunkai:` で受けたリクエストを、プロセス内で同じルータに渡します（`bunkai_api::respond`）。ネットワークのポートは開きません。画面とスキームのオリジンが違うので、CORS ヘッダを付けます。
  - パスを指定してファイルを読み書きする API（`open_path` など）は、デスクトップ版のルータにだけ登録します。ネットワークから届くサーバに加えてはいけません。
- **OpenAPI**：定義は Rust のコードから生成します（utoipa）。`app/openapi.json` と、そこから作るフロントエンドの型 `app/src/schema.d.ts` はコミットします。定義が古ければ `task test`、型が古ければ `task lint` が失敗します。
- **API 追加・変更の手順**
  1. `crates/bunkai-service`：`Service` のメソッドを実装し、`types.rs` の型を返す
  2. `crates/bunkai-api/src/lib.rs`：`#[utoipa::path]` を付けたハンドラを書き、`routes` に登録する（重い処理は `blocking`）
  3. `task api` で定義と型を作り直し、`app/src/api.ts` に呼び出しを足す
- **型の注意点**：常に出力されるが `null` になりうるフィールドには `#[schema(required)]` を付けます（付けないと省略可能な型になります）。エラーは `{"error": "..."}` で、メッセージは英語です。型の生成ツールは TypeScript 5 の API が必要なため、`app/` とは別の `tools/openapi/` に置いています。
- **表示言語（i18n）**
  - 翻訳はフロントエンドだけで行います（i18next）。API の応答とエラーメッセージは英語のままです。
  - 文言は `app/src/i18n/en.ts` に追加し、同じキーを `ja.ts` に書きます。`ja` は `en` の型を持つので、抜けや余分なキー、`t()` のキーの打ち間違いは型チェックで失敗します。
  - コンポーネントでは `useTranslation()` の `t` を使います（言語を変えると再描画されます）。ストアなどコンポーネントの外では `i18n.t` を使います。
  - 言語を足すときは、ファイルを追加して `i18n/index.ts` の `LANGUAGES` と `resources` に登録します。
- **アドレス表現**
  - JSON API ではアドレスを常に `"0x..."` 形式の 16 進文字列で返します（JavaScript の `number` が `2^53` を超える 64 ビットアドレスを正確に扱えないため）。
  - フロントエンドでのアドレス比較・計算には `BigInt`（`app/src/util.ts` の `big` / `hex`）を使います。
- **フロントエンド構成（`app/`）**
  - 環境差分（ファイルダイアログ、プロジェクト保存など）は `isTauri` で分岐します。
  - 行数の多い一覧（関数一覧、リスティング）は全行を DOM に出さず、`@tanstack/react-virtual` で可視範囲のみ描画します。
  - グローバル状態は `src/store.ts`（zustand）に集約し、アノテーション変更時は `refresh()` で `rev` を進めて関連ビューを再取得させます。
  - `crates/bunkai` は `app/dist` を `rust-embed` でコンパイル時に埋め込み、`app/src-tauri` もビルド時に `app/dist` を必要とします。

## プロジェクト（`bunkai-service::project`）

- プロジェクトはディレクトリで、`bunkai-project.json`（ファイル一覧と `version`）、`files/<id>/annotations.json`、`cache/<id>.json` を持ちます。
- ファイルのパスは、プロジェクトの中や隣にあるものは相対パス、それ以外は絶対パスで保存します。
- `id` はディレクトリ名に使うため、読み込み時に区切り文字や `..` を拒否します（他人が作った一覧を開くことがあるため）。
- キャッシュは内容の SHA-256・読み込みオプション・解析器のバージョンがすべて一致するときだけ使います。解析器のバージョンはリリースでしか変わらないので、キャッシュする内容を増やすときは開発中の古い結果に注意します。
- `Service::open_path` がプロジェクトを受け付けるので、`serve`・MCP の `open`・デスクトップアプリは同じ経路で開けます。

## MCP サーバと AI 名前推測（`bunkai-mcp` / `bunkai-ai`）

### MCP ツール（`crates/bunkai-mcp`）

- `lib.rs` が JSON-RPC を処理し、`tools.rs` の `TOOLS` 表でツールを定義します。解析ロジックはツール内に重複実装せず `bunkai-service` を呼び出します。
- 応答は JSON の生ダンプではなく LLM が読みやすい短いテキストにし、件数の多い一覧には `filter` / `limit` を設けます。
- 実機・プロセスを操作するツールは `hw: true`（`--allow-hw` 指定時のみ公開）、書き込み・リセット・消去を伴うツールは `destructive: true` とし、説明文にも人間への確認を求める旨を明記します。
- アドレス空間：静的解析ツールはファイル上のアドレス、デバッグツールは実行時アドレスを扱います。シンボル名からの解決時はロードバイアスを加算します。

### AI による仮の名前（`crates/bunkai-ai` / `bunkai-service::naming`）

- **優先順位と保存先**：推測結果は `Annotations.suggested`（関数・データ）および `suggested_vars`（関数ごとのスタックスロット・引数レジスタ）に確信度・根拠・出どころ付きで保存します。`rename` とは分離されており、`Session::name_ex` は「人が付けた名前 ＞ 仮の名前（自動名のときのみ適用） ＞ 解析・シンボルの名前」の優先順で解決します。
- **推測コンテキストと評価**：推測材料の生成は `bunkai-service/src/naming.rs` の `naming_context` に共通化されており、CLI の `bunkai label` と MCP の `naming_context` が同じ関数を使います。評価モード（`hide` / `--eval`）ではシンボル由来の名前を `sub_` / `data_` に伏せ、インポートと文字列のみを残します。
- **API クライアント**：Claude API への HTTP 通信は `bunkai-ai/src/claude.rs` のみに集約し、テストは `tests/mock.rs` のモックサーバを使用します。

## デバッグ接続（`crates/bunkai-debug`）

- **構成**：`transport.rs`（TCP / シリアル通信路）、`gdb.rs`（GDB RSP クライアント `GdbRemote`）、`uart.rs`（UART コンソール）、`target.rs`（`DebugTarget` トレイト）。
- GDB RSP 対応ターゲット（gdbserver、QEMU、OpenOCD、J-Link、Black Magic Probe）は `GdbRemote` で扱い、別方式（probe-rs など）を追加する場合は `DebugTarget` を実装します。
- レジスタ定義は接続先の `target.xml` から動的に取得し、アーキテクチャ固定のレジスタ表は持ちません。
- テストは `gdbserver` が無い環境では自動スキップされ、UART テストは擬似端末（pty）を使うため Unix 環境のみで実行されます。
