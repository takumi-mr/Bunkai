# AGENTS.md

AI エージェント（および人間の開発者）向けの作業ガイドです。概要とユーザー向けの使い方は README.md を参照してください。

## プロジェクト概要

Bunkai は Ghidra / IDA 風のバイナリ解析プラットフォームです。

- 解析エンジン：Rust（goblin でファイル形式を読み、capstone で逆アセンブル）
- GUI：React + TypeScript（bun + Vite）
- 動作形態：Tauri 2 のデスクトップアプリと、`bunkai serve` によるブラウザ版の 2 つ
- 対象：ELF / PE / Mach-O / Raw、x86 / x86-64 / ARM / Thumb / AArch64 / MIPS / PowerPC / RISC-V

## リポジトリ構成

```
crates/bunkai-core/      解析エンジン（UI に依存しない）
  src/plugin.rs          プラグインの trait（LoaderPlugin / ArchPlugin / CodeDecoder / AnalysisPass）と PluginRegistry
  src/loader.rs          形式に依存しないモデル Binary（セクション、シンボル、インポート、エクスポート）
  src/loaders/           LoaderPlugin の実装（elf / pe / macho）と Raw の読み込み
  src/disasm.rs          命令のモデル（Insn、制御フローの分類 Flow）
  src/arch/              ArchPlugin の実装。capstone.rs が共通のデコーダ、各ファイルが命令の意味づけ（Semantics）
  src/passes/            AnalysisPass の実装：labels → functions（rayon で並列化）→ thunks → xrefs（順番は requires / provides から自動で決まる）
  src/analysis.rs        解析結果 Program（関数、xref、ラベル）と問い合わせ
  src/strings.rs         文字列の抽出
  tests/                 Raw バイト列を使ったテスト（raw.rs）とプラグインのテスト（plugins.rs）
crates/bunkai-service/   UI 向け API。Session、アノテーション、JSON 応答
crates/bunkai-debug/     デバッグ接続。transport.rs（TCP / シリアル）、gdb.rs（GDB RSP クライアント）、uart.rs（コンソール）、target.rs（DebugTarget trait）
crates/bunkai-mcp/       MCP サーバ。lib.rs が JSON-RPC、tools.rs がツールの定義（TOOLS 表）と処理
crates/bunkai-ai/        Claude API のクライアント（claude.rs、生の HTTP）と、仮の名前付け（lib.rs の label）
crates/bunkai-lang/      言語プロファイル（C / Rust / Go）：検出、呼び出し規約（ABI）、シンボルのデマングル（Rust legacy / v0）、AST の書き換え。`Lang` トレイトに足す
crates/bunkai-decomp/    IR テキスト → AST → 疑似 C。ir.rs（IR パーサ）、cfg.rs（支配木・後支配木・ループ）、structure.rs（構造化と式の復元）、ast.rs（AST と出力）
crates/bunkai-llvm/      LLVM IR へのリフト。operand.rs（Intel 構文のオペランド）、lift.rs（x86-64 → テキストの IR）、opt.rs（最適化：feature `llvm` なら inkwell、なければ `opt` コマンド）
crates/bunkai/           CLI（clap）と、ブラウザ版の HTTP サーバ（axum）。app/dist を rust-embed で埋め込む
app/                     フロントエンド（React + TS + zustand + @tanstack/react-virtual）
  src/api.ts             通信層。Tauri では invoke、ブラウザでは fetch('/api/...')
  src/store.ts           アプリの状態、ナビゲーション履歴、名前変更 / コメント
  src/components/        各パネル
  src/graph/             グラフのレイアウトとパン / ズーム
  src-tauri/             Tauri のシェル。コマンドは bunkai-service を呼ぶだけ
samples/                 テスト用バイナリと、それを再生成する build.sh
```

## よく使うコマンド

```sh
# Rust
cargo build                          # ワークスペース全体（app/src-tauri を含む）
cargo test --workspace
cargo clippy --workspace
cargo run -p bunkai -- info samples/hello_x64.elf
cargo run -p bunkai -- disasm samples/hello_arm64.elf main
cargo run -p bunkai -- plugins                         # 登録されているプラグインの一覧
cargo run -p bunkai -- mcp --allow-hw samples/hello_x64.elf   # MCP サーバ（stdin / stdout）
cargo run -p bunkai -- serve samples/hello_x64.elf     # http://127.0.0.1:8765

# フロントエンド（app/ で実行）
bun install
bun run build        # tsc -b による型チェック + vite build → app/dist
bun run dev          # Vite（:5173）。/api は :8765 に転送される
bun run tauri dev    # デスクトップアプリ（開発）
bun run tauri build  # インストーラの作成
```

- `bunkai` クレートは `app/dist` をコンパイル時に埋め込みます。UI を変更したら、`bun run build` を実行してから `cargo build -p bunkai` を実行してください。`app/dist` が無くてもコンパイルは通りますが、UI は表示されません。
- Tauri の Rust 側（`app/src-tauri`）も、ビルド時に `app/dist` が存在している必要があります。
- Linux で Tauri をビルドするには `libwebkit2gtk-4.1-dev` `libsoup-3.0-dev` `libjavascriptcoregtk-4.1-dev` `librsvg2-dev` `libayatana-appindicator3-dev` `libxdo-dev` が必要です。
- capstone は C のソースをビルドするため、C コンパイラが必要です。

## 変更時の決まりごと

### API を追加・変更するとき

UI から呼ぶ機能は、次の 4 か所を必ずそろえて変更します。どこか 1 か所でも抜けると、片方の動作形態でだけ壊れます。

1. `crates/bunkai-service/src/lib.rs`：`Service` のメソッドとして実装し、`Result<serde_json::Value>` を返す
2. `crates/bunkai/src/server.rs`：HTTP のルートを追加
3. `app/src-tauri/src/lib.rs`：`#[tauri::command]` を追加し、`generate_handler!` に登録
4. `app/src/api.ts`：`call(cmd, args, { path, method, body })` を追加。Tauri のコマンド名・引数名と HTTP のパスを一致させる

重い処理（ファイルの解析など）は、Tauri では `spawn_blocking`、axum では `tokio::task::spawn_blocking` で実行します。

### AI エージェント向けのツール（MCP）を追加するとき

- `crates/bunkai-mcp/src/tools.rs` の `TOOLS` 表に追加します。解析の処理は `bunkai-service` を呼び、ツール内に重複して書かないでください。
- 返す内容は LLM が読みやすい短いテキストにします（JSON をそのまま返さない、件数の多い一覧は `filter` / `limit` を付ける）。
- 実機やプロセスに触れるツールは `hw: true` にします（`--allow-hw` のときだけ公開）。書き込み・リセット・消去を伴うものは `destructive: true` にし、説明文にも「人間に確認する」旨を書きます。
- 静的解析のツールはファイル上のアドレス、デバッグのツールは実行時のアドレスを扱います。シンボル名からの変換ではロードバイアスを足します。

### AI による仮の名前（suggestion）

- AI が推測した名前は `Annotations.suggested`（関数・データ）と `suggested_vars`（関数ごとのスタックスロット / 引数レジスタ）に、確信度・根拠・出どころつきで保存します。`rename` とは別物で、シンボルや人が付けた名前を上書きしません（`Session::name_ex` の優先順位：人の名前 > 仮の名前（自動の名前のときだけ）> 解析の名前）。
- 推測の材料は `bunkai-service/src/naming.rs` の `naming_context` にまとめています。CLI の `bunkai label` と MCP の `naming_context` は同じものを使います。材料を変えたら `bunkai label --eval` で精度を比べてください。
- `hide`（評価用）では、シンボル由来の名前を `sub_` / `data_` に置き換え、インポートと文字列だけを残します。
- Claude API の呼び出しは `bunkai-ai/src/claude.rs` だけで行います。テストは実際の API を呼ばず、`tests/mock.rs` のモックサーバを使います。API キーをコードやテストに書かないでください。

### デコンパイラ（bunkai-llvm）

- リフトは LLVM に依存させません（テキストの IR を作るだけ）。LLVM を使うのは `opt.rs` だけで、feature `llvm` がなくても `cargo build --workspace` と `cargo test --workspace` が通る状態を保ちます。LLVM が見つからないテストは、最適化の確認だけを飛ばします。
- feature `llvm` でビルドするには LLVM 18 の開発ファイル（Ubuntu では `llvm-18-dev libpolly-18-dev`）と `LLVM_SYS_181_PREFIX=/usr/lib/llvm-18` が必要です。
- 命令を追加したら `bunkai lift --all <大きいバイナリ>` で、IR が LLVM の検証を通ること（failed が 0）と、変換できない命令の割合を確認します。
- 変換できない命令は `@__bunkai_unlifted(アドレス)` の呼び出しとして残し、関数全体を失敗させません。

### 構造化（bunkai-decomp）

- 入力は IR のテキストだけです。LLVM・`bunkai-core` に依存させません（テストのためだけに dev-dependencies で使います）。
- どんな CFG でも必ず出力します。構造にできない辺は `goto` とラベルにします（関数を失敗させない）。
- 式の畳み込みでは、load と call の評価順を保ちます（store・call をまたいで動かさない）。順序の変更は `tests/structure.rs` の `store_order_kept` を通すこと。
- 逆アセンブルとの対応は、リフタが付ける `!dbg` 位置（行番号＝関数の最小アドレスからの差＋1）を IR パーサが読み、AST の `Stmt::Loc` マーカーとして運びます。マーカーは文の直前に置き、`opt` の先頭で `clean_locs` が整理します（ブロックの末尾に残さない）。新しい文を作るときは `self.mark(&mut out)` を忘れないこと。`bunkai decompile --all` は位置情報ありで走るので、マーカーが構造化を壊していないか（goto の数が変わらないか）も見られます。
- 変数名：リフタはスタックスロットへの書き込みごとに `llvm.dbg.value(値, 変数 = スロット名 `rbp-0x14`)` を出します（`dbg.declare` は GEP を通すと最適化で消えるので使わない）。`structure.rs` の `slot_classes` が phi・キャストでつながる値を同じ変数にまとめ、`Function.slots`（C の変数名 → スロット）として返します。名前そのもの（ユーザー名・AI の仮ラベル）はサービスが付けます（`Annotations.var_names` / `suggested_vars`）。デコンパイラは名前を知りません。
- 型の表記：AST は幅（`Ty::Int(32)`）だけを持ち、`int` か `long` かは `datamodel.rs` の `DataModel` / `TypeStyle` が出力時に決めます（`to_c_styled` / `with_style`）。幅から名前を決める処理は `Ty::c` だけに置き、型名を文字列で直接書かないこと（書くと `native` で崩れます）。判定（`model_for`）はサービス側（`bunkai-service::decompile`）にあります。
- 変更したら `bunkai decompile --all <大きいバイナリ>` で、failed と「未定義変数を読む関数」が 0 であることと、goto を使う関数の割合が悪化していないことを確認します。

### デバッグ接続

- 新しいデバッグの方式（probe-rs など）は `bunkai-debug` の `DebugTarget` を実装します。GDB RSP を話す相手（gdbserver、QEMU、OpenOCD、J-Link、Black Magic Probe）は `GdbRemote` で扱えます。
- レジスタの並びは target.xml から取得します。アーキテクチャごとの固定の表は作らないでください。
- `bunkai-debug` のテストは、gdbserver が無い環境では自動的にスキップされます。UART のテストは擬似端末（pty）を使うため Unix のみです。

### アドレスの扱い

- API の JSON では、アドレスを常に `"0x..."` 形式の 16 進文字列で返します。JavaScript の number は 2^53 を超える 64 ビットのアドレスを正確に表せないためです。
- フロントエンドでアドレスを比較・計算するときは `BigInt` を使います（`app/src/util.ts` の `big` と `hex`）。

### 解析エンジン

- 解析エンジンはプラグインの組み合わせです。ファイル形式は `LoaderPlugin`、命令セットは `ArchPlugin`、解析の各段階は `AnalysisPass` として実装し、`PluginRegistry` に登録します（組み込みは `loaders/mod.rs`・`arch/mod.rs`・`passes/mod.rs` の `register`）。`bunkai plugins` で一覧を確認できます。
- プラグインの trait は、将来 WIT に写して WASM プラグインにする前提です。参照や `Arc` ではなくバイト列・命令の配列・アドレスの組といった単純なデータでやり取りし、呼び出しはブロック単位などにまとめてください（1 命令ごとの細かい呼び出しを増やさない）。
- 解析パスの実行順は手で決めません。各パスが `requires()` / `provides()` で成果物の名前（組み込みは `labels` `functions` `cfg` `thunks` `xrefs`）を宣言し、`PluginRegistry::pipeline` が順番を決めます。プラグイン独自の結果は `Program::artifacts` に名前付きで置きます（例：`ir.llvm`）。
- LLVM のような大きな依存は `bunkai-core` に入れず、別クレートの feature として追加します。
- 新しいアーキテクチャは `arch/` にファイルを追加し、Capstone で扱えるものは `Semantics`（call / ret / jump / halt の判定、`mem_ref`）を実装して `CsEngine` / `CsDecoder` を使います。
- Capstone の出力形式はアーキテクチャによって違います。たとえば RISC-V の分岐先は PC からの相対値、ARM の即値には `#` が付きます。追加したら必ず実際のバイナリで確認してください。
- `adrp+add`（ARM64）や `auipc+addi`（RISC-V）のような、複数の命令でアドレスを組み立てる処理は、各 `ArchPlugin` の `block_refs` に実装します。
- ARM と Thumb の判定は、ELF のマッピングシンボル（`$a` / `$t`）を元にした `Binary::is_thumb_at` で行います。
- 解析の挙動を変えたら、`samples/` のすべてのバイナリで `bunkai funcs` / `disasm` / `export` を実行し、関数の数や名前が悪化していないことを確認してください。リファクタリングでは、変更前後の出力が完全に一致することを確かめます。

### フロントエンド

- UI は 1 つのコードで Tauri とブラウザの両方に対応しています。分岐が必要な場合は `isTauri` を使います（例：ファイルダイアログ、プロジェクトの保存）。
- 行数の多い一覧（関数一覧、リスティング）は `@tanstack/react-virtual` で表示している行だけを描画します。全行を DOM に出さないでください。
- グローバルな状態は `store.ts`（zustand）に置きます。アノテーションを変更したら `refresh()` を呼んで `rev` を進め、関連するビューに再取得させます。

### コードスタイル

- Rust：edition 2024、`cargo fmt`、`cargo clippy` の警告をなくす
- TypeScript：strict。`bun run build`（`tsc -b` を含む）が通ること
- コメントとドキュメントは、既存のファイルに合わせる（コード中は英語、README / AGENTS.md は日本語）

## TODO の管理

やることは `TODO.md` で管理しています。作業を始める前に確認し、終わったら `[x]` にしてください。作業中に新しく見つかった課題も `TODO.md` に追加します。

## テスト

- `cargo test --workspace`：コアのテスト（`tests/raw.rs`、`tests/plugins.rs`）、サービスのテスト（`raw_roundtrip`）、デバッグ接続のテスト（`bunkai-debug/tests`：gdbserver と pty）、MCP のテスト（`bunkai-mcp/tests/protocol.rs`）
- UI の変更は、`bunkai serve samples/hello_x64.elf` を起動してブラウザで確認します。Playwright で操作確認してもかまいません。
- テスト用バイナリは `samples/build.sh` で再生成できます。gcc、clang、lld、llvm-dlltool が必要です。

## CI

`.github/workflows/ci.yml` で、Linux（x86_64 / ARM64）、Windows、macOS（ARM64 / x86_64）向けに、テスト、CLI のビルド、Tauri のインストーラ作成を行います。

## してはいけないこと

- `app/dist`、`app/node_modules`、`target/`、`*.bunkai.json`（ユーザーのアノテーション）をコミットしない
- 解析エンジン（`bunkai-core`）に UI や HTTP への依存を入れない
- 確認していない対応状況（OS、アーキテクチャ、ファイル形式）を README に書かない
