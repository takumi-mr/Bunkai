# bunkai-core

ファイルを読み込み、アドレスや命令を共通の型で表して、静的解析の結果を作ります。
入力はファイルのバイト列と読み込みオプションで、出力は
[Binary](src/loader.rs)（セクション、シンボル、インポートなど）と
[Program](src/analysis.rs)（関数、基本ブロック、文字列、相互参照など）です。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

1. [loader.rs](src/loader.rs) と [loaders/](src/loaders/) で形式を判定し、アドレスとファイル内の位置を対応づけます。Raw ではアーキテクチャやベースアドレスを指定します。
2. [disasm.rs](src/disasm.rs) と [arch/](src/arch/) で命令をデコードし、各命令の制御フローや参照先を分類します。ネイティブは共通の Capstone デコーダを使い、JVM と WebAssembly には専用のデコーダを使います。
3. [functions.rs](src/passes/functions.rs) は入口・シンボル・スタブ・ポインタ表・プロローグなどを関数の開始候補にします。候補から分岐先をたどり、命令を基本ブロックにまとめて CFG を作ります。直接呼び出し先は次の関数候補に加えます。
4. [thunks.rs](src/passes/thunks.rs) はインポートへ転送する短い関数を識別し（ELF の共有ライブラリが自分の公開する関数を PLT 経由で呼ぶところは、呼び先をその関数自身にします。IFUNC のリゾルバは除きます）、[xrefs.rs](src/passes/xrefs.rs) は呼び出し・分岐・データへの参照を索引化します。両者は関数発見の結果を使います。
5. [plugin.rs](src/plugin.rs) はローダ・命令デコーダ・解析パスの境界を定義します。[strings.rs](src/strings.rs) は文字列を抽出します。[stage.rs](src/stage.rs) は、`Program` の後の段（IR・AST・ソース・診断）を、型付きの成果物を受け渡すステージとして並べる仕組みです（[ADR-0037](../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md)）。
6. [protections.rs](src/protections.rs) は `checksec` 相当の検出です。ファイルのバイト列だけから、ELF（`PT_GNU_STACK`・`ET_DYN`・`PT_GNU_RELRO` と `BIND_NOW`・`__stack_chk_fail` と `*_chk` のシンボル・`DT_RPATH` / `DT_RUNPATH`・`.note.gnu.property` の CET / BTI）、PE（`DllCharacteristics`、load configuration の SecurityCookie・SEHandlerTable・GuardFlags と CFG・EH continuation の表、デバッグディレクトリの拡張 DLL 特性（`/CETCOMPAT`）、証明書テーブル。`/GS` は、クッキーを読んでフレームと混ぜるプロローグを機械語から数える。load configuration の長さは、データディレクトリの値ではなく構造体自身の `Size` を使う）、Mach-O（`MH_PIE`・`MH_ALLOW_STACK_EXECUTION`・シンボル・`LC_CODE_SIGNATURE` が指す署名の blob の code directory のフラグ（アドホック・linker-signed・Hardened Runtime）と entitlements、`objc_retain` / `objc_release` の呼び出し（ARC）、`cpusubtype`（arm64e）。universal は全スライスを読み、最も弱いものを結果にする）の防御機構を調べます。ローダを通さず、解析も要りません。結果は `Enabled` / `Partial` / `Disabled` / `NotApplicable` / `Unknown` の状態と、読み取った根拠の文字列です。

## 設計上の要点

- **Java（class / JAR / JMOD）**
  - JMOD 1.0 は `classes/` の中だけを読みます。JAR 内の `.jar` は最大 4 階層まで展開し、内側の JAR 自体と展開したクラスなどの合計を 512 MiB に制限します。同名のクラスは外側を優先し、兄弟の JAR は名前順に探索して先に見つけた定義を使います。起動クラスは外側のマニフェストから取得します（[ADR-0036](../../docs/adr/0036-preserve-java-method-declarations-across-archive-boundaries.md)）。
  - アドレス空間が無いので、`loaders/java.rs` がイメージを組み立てます：全メソッドのバイトコード（`.text`）、文字列定数（`.strings`）、参照されるフィールド（`.fields`）・クラス（`.classes`）・外部のメンバ（`.imports`）の 4 バイトのスロット。`Binary::data` はファイルそのものではなくこのイメージです（ローダが `data` を設定した場合、レジストリは上書きしません）。
  - 参照先はネイティブと同じくイメージ上のアドレスで表すので、xref・名前変更・GUI の移動はそのまま動きます。定数プールの解決とメソッドの範囲は `Binary::jvm`（`arch/jvm.rs` の `JvmImage`）がデコーダに渡します。デコンパイラが使う定数の中身、メソッドの型、`LocalVariableTable`、`BootstrapMethods` もここに持ちます。
  - メソッド名は `パッケージ.クラス.メソッド` で、オーバーロードがあるときだけ引数の型を付けます。
  - `CAFEBABE` は Mach-O の Fat バイナリと同じなので、続く 4 バイト（スライス数かクラスのバージョンか）で区別します。
  - 解析対象は信頼できない入力です。壊れたファイルで panic させず、JAR の展開量には上限を設けます。
- **Android（DEX / APK）**
  - Java と同じ作りです。[loaders/dex.rs](src/loaders/dex.rs) が全メソッドの Dalvik バイトコードを `.text`（1 ユニット 2 バイト）に並べ、文字列（`.strings`）と、参照されるフィールド・型・外部のメンバのスロットを置きます。APK は `classes*.dex` をまとめて 1 つのプログラムにします。
  - 命令の添字（文字列・型・フィールド・メソッド）は、DEX ごとの表なので `Binary::dex`（`arch/dalvik.rs` の `DexImage`）が DEX ごとにアドレスへ対応づけます。デコーダは [dex.rs](src/dex.rs) の `decode_one` を使い、分岐先と switch の case（payload から読む。どれにも当たらない場合として次の命令も含む）を命令に載せます。
  - `try/catch` 表は `Binary::handlers` に入れるので、CFG には例外の辺が出ます。
  - DEX が持つ情報のうち、行番号とローカル変数名（debug info）、アノテーション、静的フィールドの初期値、`invoke-custom` の呼び出し先（ラムダの本体）と `invoke-polymorphic` のプロトタイプは [dex/extra.rs](src/dex/extra.rs) が読みます。リスティングでは、行番号（`Demo.java:7`）、ローカル変数（`v3 = count: int`）、メソッドのアノテーション、フィールドの初期値を自動コメントに出し、ラムダの本体は `invoke-custom` からのデータ参照になります。debug info は読んだときに全メソッド分を作らず、表示するときにメソッド単位で読みます。
  - 逆アセンブルと一覧だけなら [android.rs](src/android.rs)（APK の中身とマニフェスト）と `dex.rs` が単独で使えます。LLVM へのリフトとデコンパイルは未対応です。
- **WebAssembly（.wasm）**
  - [loaders/wasm.rs](src/loaders/wasm.rs) がコアモジュールを検証して、型、関数、テーブル、メモリ、グローバル、データの情報を保持します。関数名は `name` カスタムセクション、エクスポート名、`func_N` の順に採用します。
  - コード・データのアドレスはファイル内オフセットです。対応するバイト列のないインポート、テーブル、メモリには、種別ごとの仮想アドレスを割り当てます。
  - [arch/wasm.rs](src/arch/wasm.rs) が構造化分岐の深さを命令アドレスに変換します。固定テーブルの `call_indirect` は、要素と型シグネチャが一致する関数を候補として扱います。メモリの初期値の範囲に入る `i32.const` には、文字列ポインタ等の候補としてデータ参照を付けます。
  - 例外処理は、標準の `try_table` / `throw` / `throw_ref` と、旧形式の `try` / `catch` / `delegate` / `rethrow` の両方を読みます（[ADR-0072](../../docs/adr/0072-accept-both-forms-of-webassembly-exception-handling.md)）。保護する範囲と捕まえるタグは `Binary::handlers` に入れるので、CFG に例外の辺が出ます。`delegate` は、飛び越すハンドラの範囲から自分の本体を除きます。
- **分岐先が複数ある命令と例外**
  - `switch` の分岐先は `Insn::targets`、例外ハンドラは形式に依存しない `Binary::handlers` に持ちます。例外の辺は通常の後続（`BasicBlock::succs`）と分けて `BasicBlock::handlers` に入れます。
  - ネイティブのジャンプテーブルは、関数の探索中に `CodeDecoder::jump_table` が解きます。間接ジャンプを見つけた時点で、同じ関数のそれまでにデコードした命令（アドレス順）から、範囲を絞る `cmp` + 条件ジャンプと、テーブルの読み出しを探します。解けたテーブルは `Function::jump_tables`（インデックスの順の分岐先と、インデックスのレジスタを読む命令）に残し、デコンパイラが `switch` にします。表の各項目が実行可能なアドレスでなければ、何も返しません（誤った辺を作るより、未解決のままにします）。x86 / x86-64 は [x86_switch.rs](src/arch/x86_switch.rs) で、テーブルの項目が表からの相対値（gcc / clang の既定）のものと、アドレスそのもののものに対応します。AArch64 は [arm64_switch.rs](src/arch/arm64_switch.rs)（`adr` / `adrp` + `ldr{b,h,w}` + `add`（拡張・シフト付き）+ `br`、`cmp` + `b.hi` 等で範囲を絞る）、RISC-V は [riscv_switch.rs](src/arch/riscv_switch.rs)（`auipc` + `slli` + `add` + `lw` + `add` + `jr`、圧縮命令を含む、`bltu` / `bgeu` / `sltiu` で範囲を絞る）です。x86・AArch64・RISC-V では、テーブルのアドレスや範囲の定数がループの前で設定されていても、ジャンプに至る経路をさかのぼって探します（[back.rs](src/arch/back.rs)。すべての経路で同じ値のときだけ使う）。`x & 7` のようにマスクした添字は、比較がなくても範囲が決まります。これらは `JumpTable::index_reg` にインデックスのレジスタを持ち、`bunkai-llvm` の `integer.rs` がそれを読んで `switch` を出します。
  - [ARM / Thumb](src/arch/arm_switch.rs) は `tbb` / `tbh` の PC 相対分岐と、`ldr pc` でアドレスを読む形式を解きます。条件付きの `ldrls` などでは次の命令への辺も残します。[MIPS](src/arch/mips_switch.rs) は `sltiu` と `beqz` で範囲を確認し、インデックスのシフトから `lw` / `ld`、`jr` までを追って絶対アドレスの表を解きます。分岐先への参照は `jr` に、制御フローの辺は遅延スロットを含むブロックに記録します。
- **WASM プラグインを見据えた境界設計**
  - 組み込みのアーキテクチャ名に加え、`acme:toy24` のような名前空間付きの識別子を扱えます。`ArchPlugin` を登録した `PluginRegistry` で Raw を読み込む場合、プラグインがアドレス幅を返します。Rust からの登録に加えて、CLI は Wasmtime で外部デコーダを登録します。[ADR-0034](../../docs/adr/0034-use-namespaced-identifiers-for-plugin-architectures.md)
  - CLI の外部デコーダには最大 1 KiB のバイト列を渡し、連続する命令の情報をまとめて受け取ります。解析パスはゲストの異常終了と不正なデコード結果をエラーとして伝えます。[ADR-0035](../../docs/adr/0035-run-architecture-plugins-as-wasm-components.md)
- **宣言的パイプライン**
  - パスの実行順はハードコードせず、各パスが `requires()` / `provides()` で成果物名（組み込みは `labels` `functions` `cfg` `thunks` `xrefs`）を宣言し、`PluginRegistry::pipeline` がトポロジカルソートで決定します。
  - プラグイン固有の成果物は `Program::artifacts` に名前付きで格納します（例：`ir.llvm`）。
- **アーキテクチャ実装の注意点**
  - Capstone のオペランド表記はアーキテクチャごとに異なります（RISC-V の分岐先は PC 相対値、ARM の即値は `#` 付きなど）。必ず実バイナリで検証します。
  - 複数命令によるアドレス構築（ARM64 の `adrp+add`、RISC-V の `auipc+addi` など）は `ArchPlugin::block_refs` に実装します。
  - ARM / Thumb の切り替え判定は ELF マッピングシンボル（`$a` / `$t`）に基づく `Binary::is_thumb_at` を使います。
