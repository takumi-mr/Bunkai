# TODO

まだ終わっていない作業と、後の作業に残す申し送りだけを書きます。

- 終わった項目は `[x]` にせず、削除します。経緯はコミットと PR に、設計の決定とその理由は [docs/adr/](docs/adr/README.md) に残します。
- 作業中に見つけた課題や後続の作業は、ここに追記します。
- 申し送り（試した結果、判断の前提、確認できていないこと）は、関係する項目の下に書きます。項目を消すときに一緒に消します。

優先度：🔴 高 / 🟡 中 / 🟢 低

## プラグイン化

組み込みの trait とパスのパイプラインを実装済みです（[ADR-0004](docs/adr/0004-built-in-plugin-traits-and-a-pass-pipeline.md)）。CLI の Raw 解析は、外部アーキテクチャのデコーダを Wasmtime で実行できます（[ADR-0035](docs/adr/0035-run-architecture-plugins-as-wasm-components.md)）。

### 組み込みプラグインとパイプラインの残り

- [ ] 🟢 GUI でもプラグインの一覧を表示する（CLI は `bunkai plugins`）
- [ ] 🟢 パイプラインの設定の続き（[ADR-0042](docs/adr/0042-choose-the-pipeline-in-bunkai-toml.md)）：GUI から選ぶ、プロセスごとではなくファイルごとの設定、`vuln` / 診断をパイプラインに含める選択、外部プラグインのパスの設定
- [ ] 🟢 関数の編集の続き（[ADR-0040](docs/adr/0040-edit-functions-and-run-only-the-passes-that-depend-on-them.md)）：`xrefs` を関数単位の差分で作り直す（今は全関数から作り直す）。ブロックや命令の範囲の編集、データの定義（`thunks` が付けた名前の扱い）
- [ ] 🟡 型付きステージへの移行の続き（[ADR-0037](docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md)）。ネイティブのデコンパイル（`lift` → `structure` → `print`、`bunkai-service/src/decompile/route.rs`）は移した。残り：
  - Java と WebAssembly の経路は移した（`route(p)` がプログラムの種類で選ぶ）。Java は `bunkai-java` の `decompile` / `print` を 1 つの成果物（メソッド）から AST と文字列に分ける形。残り：WebAssembly の `wasm_decompile.rs` の中（スタックの型付けと構造化）や、`bunkai-java` の中の段（式の復元・`try` の復元）は、まだ 1 つのステージ
  - 診断は、ソース（`lower` / `syntax` / `taint` / `report`）もバイナリ（`ir-scan` / `recovered-scan` / `report`）も `vuln_route.rs` の経路の終点（`report`）にした。残り：`ir-scan` は `Scanner::scan` を丸ごと 1 つのステージにしている（関数ごとのリフト・最適化・検出器は `bunkai-vuln` の中）。IR を成果物（`llvm-ir`）として `bunkai-service` のデコンパイルの経路と共有し、検出器が `Need::One(LLVM_IR)` を宣言する形にすると、デコンパイルと診断で同じ関数を 2 度リフトしなくなる。規則が複数入力（ソースと AST か IR）を宣言する形も未実装（`Needs` は `Syntax` か `AnalysisIr` の 1 つ）。`--cwe` で IR の規則が 1 つも合わないとき、`ir-scan` は走らず `analyzed_functions` は 0 になる（以前は全関数をリフトしてから空の結果を返していた）
  - デコンパイル結果への診断は入れた（`bunkai vuln --decompiled`。`decompile/route.rs` の `detect`：AST と印字した文字列の 2 入力。指摘は文のアドレスと行の両方を持つ）。残り：規則を増やすこと（`system` の引数、`gets` などは IR の検出器にある）。パスワードらしい定数の判定は、`/usr/bin` の 8 本（bash・openssl・curl・perl・python3 など）で誤検出 1 件（`curveSM2`）。本物のパスワードを埋め込んだバイナリでの検出率は、手元の 1 本のサンプル（`samples/vuln_recovered.elf`）でしか確かめていない
  - 種類 `Bytes` / `Program` を成果物にする（今はリクエストの文脈が持っている）。`AnalysisPass`（ADR-0004）との統合
  - 成果物を関数単位にする粒度と、一部の関数が失敗したときの扱い、CLI / API で経路を指定する方法
  - `--profile` の段（`profile::Stage`）をステージ単位の計測に寄せる

### WASM による外部プラグイン

- [ ] 🟡 ローダと解析パスの WIT を定義し、レジストリに登録する
- [ ] 🟡 サービス・GUI・MCP・プロジェクトから外部デコーダを使う。解析キャッシュの無効化にコンポーネントの識別情報を含める
- [ ] 🟢 外部デコーダの遅延スロット、ジャンプテーブル、複数命令にまたがる参照、リフトの境界を定義する
- [ ] 🟡 Rust で書くプラグインのテンプレートとサンプル（例：独自 VM のバイトコード用アーキテクチャ）
- [ ] 🟢 プラグインの性能測定（組み込み実装との比較）

## AI ネイティブ（自律解析・デバッグ）

入口は `bunkai mcp` です（[ADR-0011](docs/adr/0011-mcp-server-for-agents-with-hardware-tools-opt-in.md)）。エージェントは解析と実行を行き来しながら仮説を検証し、結果を名前やコメントとして残します。AI が付けた名前は仮のラベルとして扱います（[ADR-0012](docs/adr/0012-ai-names-as-provisional-labels.md)）。

- [ ] 🔴 実機で確認する
  - OpenOCD + STM32 などの SWD で、リセット後の停止、メモリ読み書き、ブレークポイント、ウォッチポイント停止後の再開を確認する。仮想 JTAG では物理 SWD や実機の停止タイミングは確認できない
  - Black Magic Probe の USB シリアルで、接続、ターゲットのスキャン・アタッチ、停止・再開、切断を確認する。疑似端末では USB 認識とプローブ固有の応答は確認できない
- [ ] 🟡 probe-rs を `DebugTarget` として組み込む（gdb サーバを立てずに SWD / JTAG を直接扱う）
- [ ] 🟡 GUI にデバッグビューを作る（エージェントの操作をリアルタイムに表示し、人間が途中で介入できる）
- [ ] 🟡 HTTP 版の MCP（Streamable HTTP）で、GUI と同じセッションをエージェントと共有する
- [ ] 🟡 ファームウェア向け：メモリマップ / ベースアドレスの推定、SVD（周辺レジスタ定義）の読み込み
- [ ] 🟢 許可ポリシーの続き（`--deny` は済み）：許可リスト方式、設定ファイル（`bunkai.toml`）、MCP の elicitation で人間に確認してから実行する方式
- [ ] 🔴 実際の API で名前付けの精度を測り、材料（命令数の上限、ブロックの省略、文字列の扱い）を調整する。サイズの違うバイナリ（coreutils、ファームウェア）で評価する
- [ ] 🟡 呼び出し元からの再推測（2 周目）：1 周目で付いた呼び出し元の名前を手がかりに、確信度の低い関数をもう一度推測する
- [ ] 🟡 引数の数と型、構造体のフィールド名の推測（デコンパイラの型復元と合わせる）
- [ ] 🟡 依存関係のない関数を並列にリクエストする / Message Batches API で安く大量に処理する
- [ ] 🟡 GUI から `label` を実行するボタン（進捗表示、確信度でのフィルタ、まとめて Accept）
- [ ] 🟢 スタック変数をモデル化して、受け入れた変数名をコメントではなく変数名として表示する
- [ ] 🟢 Bunkai 内蔵のエージェント（Claude API）と、GUI のチャット欄
- [ ] 🟢 実行トレースを記録し、静的解析に反映する（実際に通った分岐、間接呼び出しの行き先）

### 読みやすいコードへの書き換え

コールグラフの末端から、デコンパイル結果を LLM で読みやすくします（`label` の順序と仮の名前を土台にします）。LLM の「同じ意味です」という申告は信用せず、保証の度合いで 3 段階に分けます（[ADR-0012](docs/adr/0012-ai-names-as-provisional-labels.md)）。最初は小さい JAR で試します。名前と型が残っていて、再コンパイルで確認できるからです。

- [ ] 🟡 実験：末端の数十メソッドで段階 1 と段階 3 を出力し、どこで誤るかを確認する
- [ ] 🟡 段階 1（注釈）：名前・型・構造体・定数の意味・要約を LLM が提案し、ツールが機械的に適用する（コードの構造は変えない）
- [ ] 🟢 段階 2（検証つき変形）：`while` → `for`、一時変数の統合など、決めた種類の変形だけを提案させ、ツールが確認する
- [ ] 🟢 段階 3（自由な書き換え）：「説明用の表示」として元のコードと並べる。呼び出しの順序、定数・文字列、メモリへの書き込みが保たれているかを機械的に照合する
- [ ] 🟢 アプリの目的などの前提情報を渡せるようにする（インポートや文字列から仮説を作り、人が直す）。前提は事実ではなくヒントとして扱い、名前には根拠を必須にする
- [ ] 🟢 確信度の管理と呼び出し元からの見直し、再帰は強連結成分を 1 単位にする、ライブラリのコードの除外、結果のキャッシュ
- [ ] 🟢 解析対象の文字列に仕込まれた LLM への指示を無視させ、外部の API にコードを送ることを利用者に明示する

### 表示直前の AST 書き換え

- [ ] 🟡 キャストを減らす（段階 3）
  - 定数オフセット以外のポインタ演算（可変の添字）や複数の型が混在するアクセスは残る。既に型が付いたポインタへの加算は要素数を表しうるので、バイト単位の `PtrAdd` と区別する
  - 申し送り：スタックフレームの部分を変数にして（`stack.rs`、出力時だけ）、bash のキャストは 82,200 → 75,344。関数の外へ渡るアドレス（`fill((char *)frame + 0x10)`）より上の部分は、呼び出し先が読み書きする範囲が分かるとき（`extent.rs`）だけ変数にする。範囲が分からないのは、添字やループで読み書きする引数、ポインタを保存・返却する関数、文字列を受け取るライブラリ関数（長さが定数でない）、関数ポインタ経由の呼び出し。読み書きにしか使われず、いつも同じ型で読み書きされる変数をその型へのポインタとして宣言して（`pointee.rs`、出力時だけ）、75,344 → 69,989。変数の演算・呼び出しへの受け渡し・戻り値に使うものは、整数に戻すキャストが要り、GCC 14 では型の合わない受け渡しがエラーになるので対象外にしている。グローバル変数は、シンボル表で 1・2・4・8 バイトのデータオブジェクトをその幅の整数として宣言して（`bunkai-llvm` の `globals.rs`。PIE はほぼすべてのグローバル変数を `lea` で参照するので、命令からは幅が決まらなかった）、69,991 → 60,343。残りは、ポインタの演算を通した読み書き（`*(int *)(v2 + 8)`）、構造体のグローバル変数（`*(long *)((char *)&bash_input + 0x10)`。bash で約 1,000）、2 つの型で読み書きされるグローバル変数（bash で約 2,000）。tar（strip 済み）に残るグローバル変数のキャスト約 640 は、`lea` ではなく `[rip+g]` で直接読み書きしているもので、アドレスが関数に渡る（`&g` を引数にする）か、整数以外の読み書きがあるために幅を付けていない
- [ ] 🟢 一時変数の展開で、複数の命令アドレスを 1 行に対応付けられるか検討する。現状は別々の行位置マーカーをまたがず、定義のアドレスが無関係な文に移る場合も展開しない
  - 申し送り：`phi` と流れ込む値を 1 つの変数にまとめて（`coalesce.rs`）、bash の行数は 230,132 → 213,669、`vN = vM;` の形の代入は 35,237 → 20,657。同じスタックスロットの値もまとめるようにして、bash の行数は 213,669 → 201,599、コピーは 9,285 まで減った。そのかわり、型推定が違う型を当てていた値が 1 つの変数になり、キャストは +0.4%（`struct` の型が `void *` になる箇所がある）。段階 3 のポインタ型の伝播で見直す。残りは、流れ込む値が後でも読まれるもの（`v4 = v2;` の後で `v2` を読む）や、型の違う値（`hints` やスロットが違う）。引数（`rdi` など）は対象外にしている
- [ ] 🟢 Dalvik にも表示用の制御フロー書き換えを適用できるか検証する。Java とプリンタを共有するが、DEX の例外範囲・命令アドレスとの対応は別に確認する

## LLVM ベースのデコンパイラ

方式は [ADR-0005](docs/adr/0005-decompile-native-code-through-llvm-ir.md)（リフトと最適化）、[ADR-0006](docs/adr/0006-carry-machine-addresses-and-variables-as-llvm-debug-info.md)（アドレスと変数の対応づけ）、[ADR-0007](docs/adr/0007-structure-code-without-llvm-and-share-it-with-java.md)（構造化）、[ADR-0008](docs/adr/0008-language-profiles.md)（言語プロファイル）、[ADR-0009](docs/adr/0009-data-model-for-c-integer-types.md)（データモデル）を参照してください。

### リフト

- [ ] 🟢 x86-64 の未対応命令の残り：AVX-512（zmm、xmm16〜31、マスクレジスタ。glibc の EVEX 版の文字列関数に約 4,900 命令）、`vpgather*`・`vpmaskmov*`・`vtestps`・変数で並べ替える `vpermilps`、`pcmpistri`、`rdrand` / `rdseed`、浮動小数点の例外フラグ（`fnstsw` は比較の結果だけを返す）
  - 申し送り：ymm は xmm と上位の半分の 2 つの `i128` に分けて持つ（[ADR-0076](docs/adr/0076-lift-256-bit-avx-as-two-halves.md)）。`__m256` の引数と戻り値は復元しない
  - 申し送り：`and rsp, -32` のような桁揃えは、フレームの位置を変えないとみなしている
- [ ] 🟢 AArch64 の NEON の残り：SHA-512・SHA-3・SM3 / SM4、行列と bfloat16 の演算（`smmla`・`bfdot` など）、3〜4 本の `tbx`。SVE / SME は対象外（libc に 18 命令）
- [ ] 🟢 x86-64 の `long double _Complex`（st(0) と st(1) で返す。libm の `csqrtl` など）と、スタックの引数を整数でしか読まない関数（`__signbitl`）の `long double` の引数
- [ ] 🟢 AArch64 / RISC-V の 128 ビットの `long double`（libgcc の `__divtf3` などとの間で q / 整数レジスタの組で受け渡す値を渡さない）。差分テストの `ld_trunc` が既知の差分になっている
- [ ] 🟢 RISC-V の V 拡張、暗号の拡張（Zkn / Zks）
- [ ] 🟡 グローバル変数の型を広げる：全関数の読み書きから、スカラー・配列・構造体に分ける（[globals.rs](crates/bunkai-decomp/src/globals.rs)）。全関数を見る前は、x86-64 で 1 つの整数の幅でだけ読み書きされるものに限る（[bunkai-llvm の globals.rs](crates/bunkai-llvm/src/globals.rs)）
  - 変数のアドレスを渡した先の関数が読み書きする形
  - 申し送り：シンボル表にないグローバル変数は、`lea` で取ったアドレスを入れたレジスタを関数の中で追い（後続のブロック・レジスタのコピーを含む。呼び出しの引数・戻り値・保存・演算に使われたら打ち切る）、その読み書きの幅を使う。シンボルを隠して答え合わせすると、1 つの幅に決まるスカラーは bash 0 → 220 / 516、perl 0 → 21 / 54、tar 0 → 4 / 5、python 96 → 96 / 107、誤り 0、配列・構造体に幅を付けたもの 0。配布されている bash・ls・find は `.dynsym` にデータオブジェクトがあるので出力は変わらない
  - アドレスが関数に渡るものにも、直接の読み書きの幅が 1 つなら幅を付けると、bash のスカラーは 220 → 442 / 516 になるが、先頭のフィールドだけを直接読む構造体・配列 147 個のうち 15 個（`current_user`・`trap_list` など。python では `Py*_Type` など 10 個）に誤った幅が付く。渡す先が libc の関数ならプロトタイプから幅や型が分かるので、その分を先に使う
- [ ] 🟢 スレッド局所変数の残り：x86-64 と RISC-V の TLS 記述子（`-mtls-dialect=gnu2` / `desc`）、オブジェクトファイル（`.o`）、Windows の `gs:[0x58]` と macOS の TLV。GOT や命令に入っているオフセット、`__tls_get_addr`、AArch64 の TLS 記述子は名前で表示する
- [ ] 🟡 浮動小数点の引数と戻り値の残り
  - 済んでいること：x86-64 の System V・AArch64・RISC-V（[ADR-0049](docs/adr/0049-give-x86-64-functions-floating-point-parameters-and-results.md)、[ADR-0050](docs/adr/0050-give-aarch64-and-riscv-functions-floating-point-parameters-and-results.md)）、Microsoft x64（[ADR-0051](docs/adr/0051-keep-microsoft-x64-floating-point-arguments-in-their-positions.md)）
  - カタログにないインポート：浮動小数点の引数を渡さず、戻り値も受け取らない（呼び出し後の xmm0 は `undef`）。ポインタ経由の呼び出しの規則（[pointer.rs](crates/bunkai-llvm/src/clobber/pointer.rs)）を使うには、同じインポートの全呼び出しで 1 つの型に決める必要がある
  - ポインタ経由の呼び出しで引数とみなさないもの：呼び出しの前に別の計算でも読まれる値（`fp(a * b, b)` の `b`、`t = g(); y = t * 2; fp(t)` の `t`）と、呼び出し元の引数をそのまま渡すもの（`fp(x)`）。作業用の値や無関係な引数と区別できない。末尾呼び出し（`jmp rax`）は対象外
  - 可変長引数の関数へそのまま渡す浮動小数点の値（`printf("%f", x)` の `x` が呼び出し元の引数のとき）は、呼び出し元の引数にならない（可変長引数の要約が入力を持たないため）。AArch64 では、その後ろの v レジスタを呼び出しの前に書かなければ、引数としても渡さない
  - AArch64 の可変長引数の呼び出しは、呼び出しの前に書いた v レジスタを数えるので、別の目的で書いたものも引数になる。書式の文字列が分かるときは、変換の数で数える
  - RISC-V の `gp` からの相対で読む小さなデータの定数（`.srodata` がリンク後に `.sdata` に入る）は、`*(double *)0x13018` のようなメモリの読み出しのまま。シンボルのない書き込めるデータと区別できない
  - 直接呼ばれない関数（エクスポートだけの関数、ポインタ経由でだけ呼ばれる関数）は、書いた xmm0 をもう一度読んでから戻ると（`errno` を決める比較など）、浮動小数点の戻り値を持たない。ライブラリが公開する関数は、名前がカタログにあればよい
  - libm の FMA 版（`sub_7ac30` など 927 関数中 2 関数）が、xmm0–7 の 8 引数になる。`clobber.rs` がオペランドを解析できない AVX 命令を、すべての xmm を読むとみなしているためと思われる（未確認）
  - 型はビット演算だけの関数（`copysignf` の `andps` / `orps`）では決まらず `double` になる。呼び出し元の渡し方（`movss` など）からも決める
  - Microsoft x64 の 5 個目以降の浮動小数点の引数（スタックで渡す）は、整数の引数のまま。MSVC での確認は手作業（`cl` は CI にない）
  - RISC-V で浮動小数点レジスタが尽きた後（9 個目から）は整数レジスタで渡す。soft-float の ABI（LP64）は fa レジスタを使わないので、浮動小数点の引数を持たない（ELF ヘッダの `EF_RISCV_FLOAT_ABI` を見ていない）
- [ ] 🟢 IR の段階で引数の数を絞る（今は 6 引数のまま。デコンパイラが `arity_in`・`trim_args` で絞っている）。`bunkai lift` の出力と、IR を読む脆弱性の検出器が使う
- [ ] 🟢 大きさが実行時に決まるスタックの確保（`sub rsp, rdx`、MSVC の `_alloca`）の後は `rsp` を `%rsp` の値として追うが、確保した領域は `%frame` の下にあるので、`--standalone` の C を再コンパイルすると呼び出しが領域を壊す。別の領域（`alloca`）にすると、プローブのループが比べる `rsp - size`（確保の前に計算する）と合わなくなる。MSVC のバイナリでは未確認
- [ ] 🟢 システムコールの続き（[ADR-0066](docs/adr/0066-lift-bsd-and-darwin-system-calls-from-one-linux-shaped-call.md)）：OpenBSD / NetBSD の AArch64・RISC-V の規約と番号表、Mach トラップの名前、32 ビットの Arm / x86（リフタが未対応）
  - 申し送り：FreeBSD は 15.0 の `libsys.so.7`（amd64 / arm64）で確かめた。Darwin・NetBSD・OpenBSD は単体テストだけ。FreeBSD の失敗時の `__error()` は、libsys 内の関数（引数の数が分からない）なので `/*undef*/0` の引数が付く（下の「引数の数が分からない呼び出し」と同じ問題）
- [ ] 🟢 引数の数が分からない呼び出し（ポインタ経由、カタログにないインポート）の引数を絞る
  - 申し送り：入口の値のままのレジスタも引数として渡すので、`fp(a, 1)` が `fp(rdi, 1, rdx, rcx, r8, r9)` になり、呼び出し元の引数も 6 つになる（変更前からの問題）
  - 申し送り：同じレジスタのまま渡すだけの引数は、呼び出し元のどれかがそのレジスタを未設定にしていれば外す（`along.rs`、`Options::passed_along`。Go では常に外す）。証拠なしで外すと、`my_fn(a, b) { return lib(a, b); }` の本物の引数が消える。libc の公開関数の引数の数がヘッダと一致するものは、AArch64 で 519 → 552 / 879、RISC-V で 496 → 525 / 882。残る過剰（約 310）の多くは、可変長引数の関数に全レジスタを渡しているように見えるため
  - 直接の呼び出し元がない関数は、カタログを広げるか、関数ポインタの格納先から行き先の候補を求めて、引数の数を決める
- [ ] 🟢 可変長引数の関数（[varargs.rs](crates/bunkai-decomp/src/varargs.rs)）の残り
  - [ ] `va_arg` の展開（保存したレジスタとスタックのどちらから読むかの分岐）を `va_arg(args, int)` にまとめる：いまは `args[0].reg_save_area` などを読む式のまま
  - [ ] 名前のある浮動小数点の引数（`f(double x, ...)`）：`fp_offset` が 48 でない関数は、対象外にしている
  - [ ] Windows・Darwin・32 ビットの `va_list`、`va_list` を受け取る自前の関数の引数の型
  - 申し送り：`va_arg` の展開は対象の `va_list` の構造に依存するので、出力は同じアーキテクチャでしかコンパイルできない（差分テストの `va_total` / `va_mean` は x86-64 だけ）
- [ ] 🟢 GOT 経由の呼び出しの解決を広げる（読み出しはどの形でも解決するので、デコンパイラの表示は済み。呼び出し先の要約 `clobber.rs` には、レジスタに読み込んでから呼ぶ形と AArch64 / RISC-V が伝わらない）：逆アセンブル・xref・コールグラフへの反映、GOT からしか参照されない関数の発見（strip 済み）

### 構造化と出力

- [ ] 🟡 goto を減らす：複数出口のループ、大きい共有ブロック、3 つ以上の入口や循環を持つ条件付き共有ブロック
  - 申し送り：小さい共有ブロックの複製（`split.rs`）で、goto のある関数は 1〜2 割減った。それでも大きなバイナリでは、3 割前後の関数に goto が残る
  - 申し送り：`decompile --all` の `readability:` 行で goto の数を比べる。戻らない呼び出しを後支配から外し、ループの脇の出口を取り込んで、bash の goto は 10,627 → 9,851、tar は 3,531 → 2,986、find は 1,341 → 1,104（Ubuntu 24.04 のバイナリ）。残りは、出力済みのラベルへ戻る goto が 6 割（合流位置が求まらない共有ブロック）。次は、その形を分類して減らす
  - 申し送り：短絡評価の復元（`shortcircuit.rs`）と、入口 2 つの小さい領域の複製（`split_regions`）で、bash の goto は 9,851 → 9,492、goto を含む関数は 800 → 698。領域の複製を入口 3 つ以上にも広げると 8,761・650 まで減るが、行数が 5% 増える（入口 2 つなら +0.6%）ので見送った
  - 申し送り：後支配が求まらない `if` / `switch` に、分岐が支配し 2 つ以上の腕が到達するブロックを合流先として使うようにして、bash の goto は 9,492 → 8,304、tomcat-embed-core（Java、1.3 万メソッド）は 1,038 → 213
  - 申し送り：短絡条件の間で、単純なコピー以外の演算を挟む代入や、個別の命令アドレスが付く代入は残る。途中の変数を条件で再度読む場合は、代入と読み出しの順序が変わりうるのでまとめない
  - 申し送り：1 つの goto だけが届き、上から流れ込まない末尾のコードを goto の位置へ移すようにして（`tail.rs`）、bash の goto は 8,086 → 7,397。goto が減るぶん `split.rs` の複製が採用されやすくなり、キャストは 80,896 → 81,612（+0.9%）、`/*undef*/0` の代入は 398 → 445 に増えた
  - 申し送り：goto が残る関数で、返すだけのブロック（`phi` と `ret`）を前のブロックごとに複製する候補（`split_returns`）を加えて、bash の goto は 7,397 → 7,000、goto を含む関数は 634 → 564、`return` は 3,255 → 4,173 に増えた
  - 申し送り：2 つ以上の goto が届く、上から流れ込まない末尾のコードを AST で複製する案は、ほとんど 12 行以上で効果がなかった（小さいものは `split.rs` が先に複製している）
  - 申し送り：ループの出口の処理を `break` の前へ移し、続きへ飛ぶだけの goto を `break` / `continue` にし、6 行以下で終わる飛び先を複製して（`exits.rs`）、bash の goto は 5,961 → 5,609、goto を含む関数は 527 → 497（行数 +0.3%）。残りの 7 割は、別の分岐の内側にある 8 行以上の共有コードへ飛ぶ。4 分の 1 は 10 個の巨大な関数にある
  - 残り：複数のループや switch を抜ける goto、分岐の片側の末尾以外から反対側へ飛ぶ goto。内側の break では外側の出口に届かず、共通部分を分岐の後ろへ動かすだけでは途中の処理を飛ばせない
- [ ] 🟢 `reach.rs` の対象を広げる：`static final` の値。TypeScript の入口を追加するときは、その数値の意味に合わせる
- [ ] 🟢 変数名の精度：最適化で `dbg.value` が落ちた値、スロットを共有する別の変数、構造体のフィールド（`rbp-0x20+8`）には名前が付かない。レジスタ変数（`-O2` のコード）にも名前を付けられるようにする
- [ ] 🟢 対応づけの精度：定数に畳まれた命令（`lea rdi, [rip+…]`）にもアドレスを付ける。複数アドレスの範囲を持たせる
- [ ] 🟢 AST を `naming_context` に渡し、AI の仮ラベルの精度を上げる
- [ ] 🟢 `memcpy` にまとまらない構造体のコピーを減らす（[bulk.rs](crates/bunkai-decomp/src/bulk.rs)）
  - 申し送り：16 バイト単位のコピーとゼロ埋めをまとめて、`__int128` の読み書きは bash で 792 → 258 行、find で 240 → 108 行。残りの多くは、コピーの途中に別のポインタへの書き込みが挟まり、重ならないと確かめられない（`xmalloc` の結果と `return_catch` など）。確保したばかりのメモリを区別できれば減らせる
- [ ] 🟡 再コンパイルした出力をリンクできるようにする（バイナリ内のデータを定義として書き出す。今はグローバル変数が宣言だけ）
- [ ] 🟢 `--standalone` の C に残るコンパイルエラーをなくす
  - 申し送り：`clang -fsyntax-only` で、bash・find・ls・tar・perl・python3.12・libstdc++・libm・libc（x86-64 / AArch64 / RISC-V）は 0 件
  - 残り：C にない幅の整数（`i24`・`i80` など）は次に大きい型に直す（`odd.rs`）。`switch` の値、関数の引数、`llvm.bswap.i48` のような組み込みに使われる関数は直していない（今のところ実例はない）
- [ ] 🟢 型の整合で増えたキャストを減らす（変数の型を使われ方から決め直す）
  - [ ] ポインタのキャストの残り（bash で約 4.2 万のうち）
    - 申し送り：変数・引数・戻り値の型は、残るキャストの数で選ぶ（`pointers.rs`、ADR-0073）。bash で 59,376 → 54,172。スタックフレームを指す変数は、出力時の分割（`stack.rs`）がバイト単位の加算を読むので、大きさ 1 の型までにしている。スタックフレームに残る部分は、出力時に構造体として書く（`frame.rs`）。bash で 54,172 → 45,081。アドレスを入れているスタックの変数とフィールドは、出力時にポインタとして宣言する（`held.rs`）。bash で 29,202 → 27,700。残りは、1 つのスロットを数値とポインタの両方に使う関数と、足し算の結果を入れるもの。グローバル変数の型（`globals.rs`）で 45,081 → 42,222。フィールドの型は、カタログの構造体（`struct stat`）のほかは、読み書きの幅と渡す先の引数の型から決める。渡した先の関数が読み書きする幅は見ていない。引数の型には呼び出し側の事情を入れていない
  - [ ] 整数の符号のキャスト（`(unsigned int)v`、`(int)v`）。C が暗黙に行う変換のキャストは省き（`implicit.rs`）、下位 32 ビットしか使わない変数・引数・戻り値は `int` にした（`narrow.rs`。bash で 39,410 → 31,506。文字列を渡される引数を `char *` にして 30,224）：変数の符号は残るキャストの数で選ぶ（`signs.rs`。bash で 29,441 → 29,202）。引数・戻り値・構造体のフィールドの符号は選んでいない
    - x86-64 / AArch64 では、`unsigned int` を `long` に広げて返す関数と `int` を返す関数は、命令が同じで区別できない。呼び出し元が上位を使わなければ `int` とみなす
    - 4,000 関数を超えるプログラムでは、関数をまたぐ判断をしない（全関数の IR が要る）。戻り値は `long` のままになる

### 型と構造体

- [ ] 🟢 構造体の共有の続き：関数ポインタ経由の呼び出し、埋め込まれた構造体（`p + 8` を引数にする形）
  - 申し送り：埋め込まれた構造体（`(struct sN *)&v->field` や、引数の `&v->field`）は bash で約 40 箇所、libc で約 100 箇所だけ。入れ子の配置を `structs.rs` に持たせる必要があり、効果に対して変更が大きいので保留にした
- [ ] 🟢 構造体の編集を広げる：変数の型を別の構造体に付け替える、CLI の `decompile` と MCP からの利用
- [ ] 🟢 ポインタを持つフィールドの型（`votes.rs`）の続き：ポインタを指すポインタ（`char **`）、バイト単位の加算（`(char *)v->field + 8`）を要素単位にする、配列や大きさの分かっているグローバル変数の要素が持つポインタの型
  - 申し送り：1 つのフィールドが複数の構造体を指すと読めて、まとめられないときは、どれも選ばずにキャストを残す（bash の `COMMAND` の共用体など）
- [ ] 🟢 構造体の中の配列の続き：先頭（オフセット 0）の配列、構造体の配列（`p + 8 + i * 24`）、ポインタの配列の要素の型
  - 申し送り：先頭の配列（`p + i * 4` と `p + 0x18`）は、ただの配列に定数の添字を使う形と区別できない。長さは次のフィールドまでとするので、後ろに読み書きされないフィールドがあると長く見積もる
  - 申し送り：構造体の配列は、回帰確認のバイナリ（bash / find / libc / libm）の出力に `*(T *)((char *)p + i * 24 + 8)` の形が見つからず、効果を測れていない。型の付かない読み書き（`*(T *)(v + 定数)`）は bash で 339・libc（AArch64）で 2,166 箇所残っているが、`memmove`・`strtod`・bison の `yyparse` など、生のバッファを扱う関数に多い。グローバル変数の途中の読み書き（`*(long *)((char *)&js + 0x10)`）は bash で 156・libc で 395 箇所
- [ ] 🟢 カタログの拡充：プロトタイプの残り（C++ 標準ライブラリ、Windows API の残り、macOS の `$INODE64` 付きの名前、Objective-C / Swift のランタイムの精査）、対象 OS による絞り込み、カタログ一覧の CLI / API / GUI 表示
  - 申し送り：`va_list` を取る関数は `void *` で書き、可変長にしない（引数は呼び出し側のレジスタではなく `va_list` の指す先にある）。同じ名前を 2 つのファイルに書くと後の方が黙って勝つので、`names_are_declared_once` が重複を弾く
- [ ] 🟡 型ライブラリの続き：Windows の構造体、`FILE` の中身、macOS の `struct stat` 以外の構造体、タグのない型（`stack_t`・`glob_t`・`Dl_info`・`siginfo_t`）
  - 申し送り：glibc と musl の構造体（x86-64 / AArch64 / RISC-V、`catalog/types/`）は、`clang -Xclang -fdump-record-layouts --target=…` にそれぞれのヘッダーを読ませた結果を、typedef を外して書いたもの。glibc は 2.31・2.35・2.39 のヘッダーで配置が同じことを確かめた。x86-64 の 2.28、AArch64 の 2.27 は `struct stat` だけ実測した
  - 申し送り：シンボルの版は「その版以降でリンクした」という下限で、実際にリンクした版ではない。`GLIBC_2.2.5` だけを要求するバイナリは `@since 2.28` に届かず、名前が付かない。静的リンクのバイナリは版を判定できない（`.rodata` の `glibc 2.xx` のような文字列は読んでいない）。musl には版がないので、常に 1.2.5 を使う
  - 申し送り：スタックに置いた構造体（`frame_structs`）は、大きさを決められない引数を対象外にしている。配列かもしれないもの（`poll`・`readv`・`epoll_wait`・`utimensat` など）と、長さが定数でない `struct sockaddr *`。フィールドの途中への読み書きがあるときも変えない
  - 申し送り：自作の関数に渡す構造体（`Table::place`）は、渡した先が読み書きする範囲が分かるときだけ変数にする。libc で残るものの多くは、構造体の末尾に可変長で使うバッファを持つもの（`scratch_buffer`）で、大きさを小さく見積もるおそれがあるので対象外。構造体の配列をスタックに置く形も対象外
  - 残り：Darwin の arm64 の `struct stat` は macOS SDK 15.5 の Clang のレコード配置と Mach-O の import で確認した。Apple Silicon での実行は未確認。Intel の旧 inode 形式は対象外

### 言語ごとの復元

- [ ] 🟢 Go：長さ・先頭バイトのインライン比較（`a == "magic"`）の復元。現状は `if (rbx == 5) { if (rax->field_0 == 0x6967616d) { ... (rax->field_4 == 0x63) ...` のように、リトルエンディアンの定数との比較として残る。定数をバイト列に戻して文字列比較にする（`go_strings` 付近）
- [ ] 🟢 Go：旧スタック呼び出し規約を他のアーキテクチャに広げる。間接呼び出しのシグネチャや、アドレス経由で扱う集約値も復元する
- [ ] 🟢 Rust：集約値の戻り値（sret）の復元を広げる（今は x86-64 で DWARF の戻り値型が 16 バイトを超える構造体）
  - 申し送り：呼び出し側は型だけで `v = f(..)` にするが、呼ばれる側は「すべての `return` が第 1 引数を返す」と読めたときだけ書き換える。DWARF 付きの Bunkai 自身（release）で、対象の約 1 万関数のうち 6,673 を書き換え、3,572 は引数 `sret` のまま残った
  - 残り：残る原因の内訳は未集計。確認できた形は、戻り値なし（`void`）と読まれる関数（未対応の命令を含む）と、最適化なしのビルドで戻り値ポインタをスタックに退避する関数（スタックを経由した別名を追っていない）
  - 残り：AArch64（`x8` で渡すので引数に現れない）、配列の戻り値（DWARF の配列型に大きさがない）、16 バイト以下で間接に返る型、PDB（戻り値型を読んでいない）、PE の実バイナリでの確認
  - 残り：`enum`（`Option<T>` など）はバリアントを読んでいないので、フィールドのない型として扱う。DWARF 由来の構造体は GUI で編集できない

## 解析エンジン

- [ ] 🟡 プロファイリング：読み込み・各解析パス・リフト・最適化・構造化の所要時間とメモリを測り、遅い関数を一覧にする。その結果をもとに高速化する（計測は `lift --all` / `decompile --all` の `--profile`）
  - [ ] 検討：ピークメモリ（1.8 万関数の `decompile --all` で 3.3 GiB、`lift --all` で 2.0 GiB）。モジュールのキャッシュ（`Analysis::modules`）を全関数ぶん持つのが主因と思われる。解放のタイミングや上限を検討する
  - 申し送り：1.8 万関数の内訳（スレッド合計）は optimize 122 秒、options 74 秒、lift 45 秒。関数が 4,000 を超えると共有解析をしないので、options も並列に走り、直列の待ちはない（全体 14 秒）。ここから先の高速化は今は要らないと判断した
- [ ] 🟡 長い解析の中断の続き（[ADR-0041](docs/adr/0041-stop-a-long-scan-and-keep-what-it-found.md)）。脆弱性スキャンは進捗・GUI のキャンセル・CLI の Ctrl+C を入れた。残り：`lift --all` / `decompile --all`（`bunkai/src/batch.rs`）の Ctrl+C と途中までの結果、関数ごとの時間の上限（超えた関数は飛ばして記録する。LLVM の `opt` を外から止める必要がある）、1 つのパスの途中での中断
- [ ] 🟡 switch テーブルの解決と、間接ジャンプの解析
  - [ ] MIPS の位置独立コードで `$gp` と GOT を介して参照する相対オフセットのテーブル。Clang の MIPS64 では `ld` で読んだ値に `$gp` を加えて `jr` する
  - [ ] 範囲の絞り込みが合流点より前にある場合（x86-64 は、ジャンプまでの経路が 1 本である間だけ 24 命令まで遡る）、`cmp` が無い形（テーブルの終端を表の内容から決める。バイトの索引。python3.12 の `_sre` の 3 関数の computed goto、libc の vfprintf のように添字を別の表から読むもの。項目の数を、実行可能でない値が出るまで、または次に参照されるアドレスまでと推測するしかなく、誤ると隣のテーブルの項目を取り込む）、32 ビット PIC（GOT 基準）の形
    - 申し送り：x86-64 のテーブルの解決（`x86_switch.rs`）は、ジャンプまでの経路（先行命令が 1 つである間）を遡る。AArch64 と RISC-V も同じ経路を先に見て（`arch/back.rs`）、見つからないときだけアドレス順の直前 24 命令を見る。添字が `and idx, 7` でマスクされていれば、その幅を件数にし、同じ値の比較が見つかれば小さい方を採る。比較が窓の外にあると、使われない項目（隣のテーブルの先頭など）も `case` になる（Zig の `unwindFrameDwarf` で 1 件）。テーブルの先頭の `lea` は、すべての経路が同じ `lea` に行き着き、間で書き換えられないことを条件に、2,048 命令まで遡って探す。件数は、比較の幅・条件・分岐の向きから比較値の範囲を求め、添字を作る命令（`lea idx, [x + K]`、`movzx`、`add` / `sub`、同じメモリからの読み直し）で添字の範囲に移して決める。添字が比較値から作られたと追えないときは、0 から始まる範囲（`cmp idx, N; ja out`）に限って比較値を添字とみなす
    - 申し送り：2026-12-18 に、調整に使っていないコードで評価した。合成した密な `switch`（範囲 6 種 × 型 6 種 × 文脈 4 種 × 件数 3 種を gcc 13 / clang 18 の -O1〜-Os、PIE の有無でビルドした 6,144 関数のうち、テーブルになった 4,592 関数）は、変更前の誤り 135 件・未解決 370 件に対して、誤り 0・未解決 0（clang が 0 をまたぐ範囲を 2 つのテーブルに分ける 32 件は正しく、採点の対象外とした）。初見の実バイナリ 10 本（python3.12、perl、openssl、binutils、gdbserver、gcc ドライバ）では解決数が減ったものはなく、消えた 6 件は 1 件ずつ見て、すべて変更前の答えが誤り（件数の読み違い 4 件、範囲の判定がない場所 1 件、テーブルでないもの 1 件）だった。残る未解決は python3.12 19 件・ld.gold 8 件・perl 7 件など
    - 申し送り：観測した行き先（ADR-0062）の効果を 2026-12-18 に測った。上の 4 件のテーブルでは、441 通りの引数で 3 件に到達し、行き先はテーブルの一部（5 件中 2 件、7 件中 3 件、27 件中 1 件）しか取れなかった。止まった主な理由はモデルのないライブラリ関数（`qsort`・`fileno`・`strerror`・`error`）。自作の平坦化した関数と VM のディスパッチでは行き先は取れたが、静的解析がアドレス表から行き先を別の関数として切り出すため、#252 の実装ではほとんど case にならない（他の関数への行き先の扱いが要る）
  - [ ] 出力の見た目：`switch (rdi & 7)` のように、範囲の判定と合わさった式の `switch` を元の変数に戻す
  - [ ] レジスタ経由の間接ジャンプ・間接呼び出し（関数ポインタ、vtable）の候補を、データ参照から求める
  - 申し送り：密でない `switch`（条件の連なり、二分探索）は、ここでは扱わない。「読みやすいコードへの書き換え」の項目で対応する
- [ ] 🟡 シグネチャの拡充（[ADR-0015](docs/adr/0015-identify-library-code-by-masked-hashes-and-a-text-catalog.md)）：主要な libc（glibc / musl / MSVC CRT / MinGW）の版ごとのシグネチャを `catalog/sigs/` に入れる、x86-64 以外のアーキテクチャでの確認、部分一致（関数の一部だけが違う版の違い）、外部のシグネチャファイルの読み込み（`--sigs`）、`bunkai sigs` の入力にライブラリ（`.a` / `.lib`）を直接取る
- [ ] 🟡 デバッグ情報の活用を拡張する
  - [ ] DWARF の位置リスト、スコープごとに再利用されるスタックスロット、AMD64 以外のローカル変数名
  - [ ] 読み込んだ DWARF 型を疑似コードの型推論に反映し、ソース位置を UI に表示する
  - [ ] PDB の型とローカル変数の位置
- [ ] 🟢 依存ライブラリのつなぎ込みの続き（連鎖・転送・`RPATH` / `@rpath` は対応済み）
  - [ ] `RPATH` と `RUNPATH` を区別していない（`RUNPATH` は依存先に引き継がれないが、どちらも引き継ぐ）。`LD_LIBRARY_PATH`・`ld.so.cache`・Mach-O の絶対パスのインストール名は見ない
  - [ ] つないだ先のライブラリを GUI で開く（ファイル一覧の切り替えと合わせる）
- [ ] 🟢 型・構造体の定義、呼び出し規約、スタック変数
- [ ] 🟢 バイナリ差分（BinDiff 風）

- [ ] 🟡 パックされたバイナリの展開を、読み込みの前段に入れる（[ADR-0060](docs/adr/0060-unpack-packed-binaries-before-analysis.md)、Proposed）：パック判定を `info` に出す、UPX などの形式展開、エミュレータによる展開（OEP の推定とダンプ）、派生ファイルとして保存
- [ ] 🟡 スクリプトのソースの難読化解除を、解析の前段に入れる（[ADR-0061](docs/adr/0061-deobfuscate-script-sources-before-analysis.md)、Proposed）：許可リストの純粋な関数だけで定数を畳み、`exec` / `eval` の中身を層として解析する。結果の層と親の範囲を表示に出す

## Java（JVM バイトコード）

- [ ] 🟢 `try` を復元できない形（大きい JAR で、例外ハンドラを持つメソッドの 0.1〜2.3%）への対応と、try-with-resources（今は `addSuppressed` を含む `catch (Throwable)`）
- [ ] 🟢 `javac` が `finally` の複製の中の分岐先を書き換える形（Guava の `Monitor.enterWhen` など）。今は `catch (Throwable ..)` になり、通常の経路のコードが別に出る
- [ ] 🟢 `catch` の変数と同じスロットを使う値を分ける（デバッグ情報がないと型が `Object` になる）
- [ ] 🟢 `LineNumberTable`（元の行番号の表示）、`Signature`（ジェネリクスの型）
- [ ] 🟢 クラス単位の一覧（継承、フィールド、メソッドのシグネチャ）と、GUI のクラスツリー。仮想呼び出しの実装候補の表示
- [ ] 🟢 読みやすさ：`for` 文、拡張 `for`、文字列と enum の `switch`、`StringBuilder` の連結、`switch` 式
- [ ] 🟢 クラス単位の出力（フィールド宣言、継承、全メソッド）と、`import` にする完全修飾名（今は単純名なので、同じ名前のクラスを区別できない）
- [ ] 🟢 古いクラスファイルの `jsr` / `ret`（`gradle-api` で、29 万メソッド中 24 件がデコンパイルできない）
- [ ] 🟢 AI の仮の名前（`naming_context`）に、Java のデコンパイル結果を渡す

## WebAssembly（Wasm バイトコード）

解析対象としての `.wasm` への対応です。外部プラグインを WASM で動かす「プラグイン化」とは別の作業です。

- [ ] 🟢 Wasm のデコンパイル出力に残るスタック一時変数の続き（`wasm_flow.rs`）。pyodide の `pyodide.asm.wasm` では約 16,950 関数のうち約 3,700 関数に残る。多いのは、呼び出しを含む `if` の両側から来る値と、あとで上書きされるローカル変数の元の値（`s0_i32 = local_1`）。後者は、上書き後の値を別のローカル変数に分ければ消せる。`call_indirect` の型とテーブルの番号は、まだ `"5, 0"` の文字列で出る
- [ ] 🟢 Wasm の `goto` を減らす作業の続き。ネイティブと同じ後処理（`exits::settle`）を掛けたあと、Bunkai 自身のエミュレータ（`app/src/emu/bunkai_emu.wasm`、400 関数）に 1,542 個、pyodide の `pyodide.asm.wasm`（約 16,950 関数）に 30,705 個残る。大半は、別の `if` や `case` の中に書かれた共有の処理（後始末をして `return` する部分など）へのジャンプ。`structurize.rs` の合流点の選び方を変えても減らなかった（エミュレータの後処理前の 1,946 個が、外側の合流点を内側に書かないと 1,931 個、1 つの分岐に合流点を複数置くと 2,400 個、最後の合流点を選ぶと 2,544 個。pyodide ではどれも増えた）。試していないのは、ネイティブの `split.rs` のように、行き先の小さいブロックを複製してから構造化し直すこと。`try` のある関数には、保護範囲が変わらないように後処理を掛けていない（掛けた場合、pyodide で約 190 個減る）
- [ ] 🟢 Wasm の `try` を含むループの構造化。pyodide の `pyodide.asm.wasm` では、例外処理を使う 476 関数のうち 6 関数が ``the code that a `try` protects does not fit the recovered structure`` のエラーになる（`std::istream::getline` など）。`try` の本体からループの外へ抜ける道があるとき、`structurize.rs` が、保護される処理を `try` の外に置くため。ネイティブと Java も使う処理なので、直すときは 3 つとも回帰を確認する
- [ ] 🟢 検討：`reach.rs` を共有する（Wasm の整数型は符号を持たないことと、トラップしうる条件を消さないことを確認する）
- [ ] 🟢 検討：`bunkai-java` の `cleanup.rs` にある CFG 上のジャンプの短絡や `&&` / `||` への結合を `bunkai-decomp` で共有する
- [ ] 🟢 実行時に更新されるテーブルの `call_indirect` も解析する。現在はモジュール内で定義され、公開も書き換えもされないテーブルから候補を絞る
- [ ] 🟢 シャドウスタックの復元の続き（`wasm_frame.rs`、[ADR-0074](docs/adr/0074-recover-the-wasm-shadow-stack-as-one-frame.md)）。pyodide では約 350 関数にスタックポインタの計算が残る（可変長の確保、例外処理の途中で値が分からなくなるものなど）。また、共有の `stack::split` が大きいフレームで遅く、`func_3628` では約 2 秒かかる
- [ ] 🟢 提案段階を経て標準化された拡張（relaxed SIMD、GC、型付き関数参照の `call_ref` / `return_call_ref`）と、コンポーネントモデルのバイナリ
- [ ] 🟢 SIMD のロード・ストアがスタックを指す関数でもフレームを復元する（`wasm_frame.rs` が 16 バイトのアクセスを扱う）
- [ ] 🟢 DWARF の続き：構造体のフィールド名、最適化で場所が途中で変わる変数、インライン展開された関数の変数、行番号の表示、別ファイルのデバッグ情報（`external_debug_info`）、`--standalone` への名前の反映（`wasm_names.rs`）
- [ ] 🟢 ソースマップの読み込み

## エミュレータ（サンドボックス内の実行）

方式は [ADR-0013](docs/adr/0013-emulator-in-webassembly-inside-the-ui.md) を参照してください。RISC-V RV32IMAC / RV64IMAC と ARM64・x86-64 の命令の一部（整数・浮動小数点・SIMD）を実行できます。命令ごとの対応は[命令セット対応表](docs/emulator-instructions.md)を参照してください。

- [ ] 🟡 x86-64 の未対応命令（x87 の 80 ビット実数の読み書きと超越関数・例外、AVX2 のギャザー、AVX-512、AES、CPUID・RDTSC、MXCSR の算術丸めと例外処理など）。`task emu:coverage` で多い順に確認できる
- [ ] 🟡 ARM64 の未対応命令（排他・アトミック命令、NEON の DUP・INS・MOVI・整数の乗算とシフト・LD1 / ST1 など、FPCR の丸め・FPSR 例外の完全な再現など）
- [ ] 🟢 Linux のユーザーランド向けの初期状態（`argv` / 環境変数 / auxv をスタックに積む）と、静的リンクの ELF を動かすためのシステムコール（`brk` / `mmap` / `writev` など）
- [ ] 🟢 動的リンクされたプログラムの実行（読み込んだライブラリをメモリに置き、PLT / GOT を解決する）。ライブラリ関数のモデルは [ADR-0057](docs/adr/0057-run-models-of-library-functions-at-the-import-slots.md) で済み
- [ ] 🟢 メモリの保護（実行・書き込み禁止の違反を例外にする）と、ウォッチポイントの長さ・読み取りの GUI からの指定
- [ ] 🟢 入力（標準入力）、実行の記録（実行した命令の列）、実行済みの命令のリスティング上での強調
- [ ] 🟢 デコンパイル表示への反映（実行時のレジスタ値を変数の横に出す）
- [ ] 🟡 関数単位の動的解析（[ADR-0052](docs/adr/0052-explore-hybrid-static-and-dynamic-analysis-of-functions.md)）の続き。`Machine::call` と MCP の `emu_call` で 1 関数を呼び、間接分岐の行き先を観測できる
  - [ ] 外部呼び出しの続き（[ADR-0057](docs/adr/0057-run-models-of-library-functions-at-the-import-slots.md)）：浮動小数点のモデル（`sqrt`、`printf` の `%f`）、`qsort` などの関数、ファイルの隣のライブラリ（`libgreet.so` など）を読み込んで実コードを動かすこと。ヒープの境界検査（`malloc` の隣のブロックへのはみ出し）。GUI のエミュレータへの import の束縛（API の `Image` に import を足す）
  - [ ] 観測した分岐先（[ADR-0058](docs/adr/0058-keep-observed-jump-targets-as-hints-in-the-project.md)）の続き：GUI と CLI からの記録、行き先ごとの回数、間接呼び出しの行き先と他の関数への行き先のデコンパイル結果への反映（間接ジャンプの行き先は [ADR-0062](docs/adr/0062-decompile-unresolved-indirect-jumps-with-their-observed-targets.md) で `switch` にした。CLI の `decompile` はプロジェクトのヒントを読まない）
  - [ ] リフト済みの IR のインタプリタ（CPU モデルのないアーキテクチャと、リフトの不具合の切り分け）
  - [ ] エミュレータをリフタの検証の正解側に使う前に、実機との差分テストを用意する
  - 申し送り：`emu_call` の引数は整数とポインタだけ（浮動小数点と構造体の値渡しはない）。ARM64 の TLS（`tpidr_el0`）と PAC / BTI の命令は未対応

## 対応言語の追加（Zig / Objective-C / Swift / C++）

いずれもネイティブコードなので、読み込み・逆アセンブル・デコンパイルは今の仕組みを使います。足りないのは言語ごとの復元で、言語プロファイル（[ADR-0008](docs/adr/0008-language-profiles.md)）として追加します。易しいものから、Zig → Objective-C → Swift の順に進めます。

- [ ] 🟡 Mach-O の chained fixups：圧縮シンボルプールの入力例を探す。Apple のヘッダには zlib 形式が定義されているが、dyld の `validLinkedit` は非圧縮形式のみ受理する
- [ ] 🟢 Zig：DWARF の型と機械語の値を対応づけ、疑似コードでスライスとエラー共用体の生成・参照を復元する
  - 申し送り：Zig 0.15.2 の x86-64 では、Debug の自前バックエンドは `byteAt` のスライスを rax・rdx に渡し、`digit` のエラー共用体を eax で返す。LLVM の ReleaseSafe では別のレジスタや呼び出し側の結果領域を使い、当該引数・戻り値の型も DWARF に残らなかった
- [ ] 🟡 Objective-C：動的セレクタ、可変引数メッセージ、処理をまたぐ ARC 操作の対応づけ
- [ ] 🟢 Swift：間接呼び出し・非同期処理の ABI、型のフィールド情報、実行時に組み立てる witness table の解析、処理をまたぐ ARC 操作の対応づけ
- [ ] 🟢 C++：ネイティブの名前のデマングル。`cpp` プロファイル（[ADR-0075](docs/adr/0075-show-cpp-names-in-webassembly-with-a-cpp-profile.md)）は WebAssembly でだけ自動で選ぶ。C の型を書く処理が `c` プロファイルでしか動かないので、ネイティブで自動にするには先にそれを `cpp` でも動かす

## Android（APK）

- [ ] 🟢 APK の `.so` のプロジェクト対応の続き（[ADR-0048](docs/adr/0048-keep-apk-native-libraries-as-project-files.md)）
  - [ ] APK の差し替えで、増減したライブラリのエントリを同期する。同じ APK の `.so` どうしのつなぎ込み（今は `library` の役割のファイルだけを探す）
  - [ ] GUI の実機確認（ファイル一覧に `.so` が並ぶ表示、パッケージの切り替え）。型検査と API の確認のみ
- [ ] 🟢 DEX の読み込みの続き：引数のアノテーション（`annotation_set_ref_list`）、`invoke-custom` が `StringConcatFactory` のとき（レシピ文字列）の表示、ローカル変数名を逆アセンブルのオペランドに当てはめること。debug info・アノテーション・静的フィールドの初期値・`invoke-custom` / `invoke-polymorphic` の呼び出し先は、`Program` と CLI（`bunkai dex`）まで済み
  - [ ] 実物の DEX での確認：サンプル（`samples/android/classes.dex`）はローカル変数名・アノテーション・`invoke-custom` を持たないため、これらは合成したバイト列の単体テストだけ。`d8 --debug` 付きの DEX と、ラムダを含む DEX を用意して確認する。大きい APK で、読み込みの時間とメモリが悪化していないことも確認する（アノテーションは全クラス分を読み込み時に文字列にしている）
  - [ ] GUI の Listing での見え方を目で確認する（自動コメントに出る）
- [ ] 🟢 APK の GUI の仕上げ：目で確認できていない（型検査と API の確認のみ）。コンポーネントからクラスへの移動は `funcs` の名前の前方一致で、Java の `native` メソッドと `.so` の関数の相互参照はない
- [ ] 🟡 DEX のデコンパイルの続き（メソッド単位の Java 風出力と `try/catch` までは済み。`bunkai-java` の `dalvik/`）
  - [ ] `finally` / `synchronized` の復元は、ループや分岐を含まない本体の `finally`（コピーが同じ命令列で、レジスタだけ違うもの）に限る。本体が分岐する `finally` と、`try` の範囲が d8 の最適化で大きく崩れたものは、今まで通り `catch` だけの出力になる
  - [ ] ラムダは `lambda$` 本体を持つものだけ `(x) -> …` にする（`invoke-custom` と `$$ExternalSyntheticLambda` クラスの両方）。メソッド参照を包んだだけの合成クラス（`String::length` 相当）は `new Dec$.ExternalSyntheticLambda2()` のまま。本体が複数行になるラムダは 1 行に詰めて出す。`StringConcatFactory` は未展開。クラス単位の出力（フィールド・メソッドをまとめた Java ファイル）、`vuln` の DEX 対応（今は `Dalvik` の脆弱性スキャンは通らない）
  - [ ] ブロックをまたぐ一時変数のインライン（`try` の直前の定数など）。大きい APK（実機の `classes.dex`）での `decompile --all` の失敗数・`goto` の割合の確認
- [ ] 🟢 `resources.arsc` の復号（文字列・リソース参照の解決）。マニフェストは済み。`@0x7f...` の参照（ラベル、`networkSecurityConfig` など）は未解決のまま出る
- [ ] 🟢 JNI：`Java_<パッケージ>_<クラス>_<メソッド>` と `RegisterNatives` から、Java の `native` メソッドと `.so` の関数を相互に参照する
- [ ] 🟢 R8 / ProGuard の `mapping.txt` を読み込んで名前を戻す

## 脆弱性解析

方式は [ADR-0014](docs/adr/0014-detect-vulnerabilities-on-lifted-ir.md) を参照してください。検出器を変えたら、`task vuln:eval -- samples/vuln_eval`（Python は `samples/vuln_eval_py`）で、CWE ごとの検出率が下がらず、誤検出が増えていないことを確認します。

### 共通の解析基盤と Python のソース

方針は [ADR-0028](docs/adr/0028-analyze-vulnerabilities-on-a-shared-analysis-ir.md)（解析 IR・CFG・コールグラフ・関数要約・汚染解析を `bunkai-flow` に置く）、[ADR-0029](docs/adr/0029-scan-script-sources-for-vulnerabilities.md)（Python のソースと依存のマニフェストを対象にする。インストール済みのライブラリのコードは解析せず、カタログの要約で表す）、[ADR-0030](docs/adr/0030-parse-script-sources-with-tree-sitter.md)（tree-sitter で構文解析する）を参照してください。ネイティブより先に Python で解析 IR の設計を固めます。

- [ ] 🟡 Python の汚染解析の精度（`bunkai-py` / `bunkai-flow` の `taint.rs`）。カタログと解析は入っている（コマンド注入・コード注入・デシリアライズ・SQL・パス・SSRF など。標準ライブラリ全体でスキャン 2 秒、148 件）。残り：
  - ルートの引数の残り（Flask・Bottle・Sanic の URL の部分と、FastAPI の引数は入力元にした。`bunkai-py` の `routes.rs`）：Django の `urls.py` が渡す引数、`add_url_rule`、Flask-RESTful などのクラスのビュー。パスが変数のときは見ない。FastAPI の型は、別のファイルの `Enum` と、pydantic のモデルの `int` のフィールドを見分けられない（誤検出になる）
  - 無害化を CWE ごとに分ける（今は、どの無害化でもすべての注入のラベルが消える。`html.escape` を通した値を `os.system` に渡しても報告しない）
  - 値の経路（どの文を通ったか）を結果に付ける（今は入力元・シンク・通った関数の最初の 1 つだけ）
  - `self.x = ...` のようなインスタンス属性、モジュール変数を介した流れ（オブジェクトは入れた値をすべて抱え込む近似）
  - `@staticmethod` / `@classmethod`、`getattr` / `eval` による呼び出しの確信度
  - 構文として読めない部分や、入れ子が 2,000 段を超えて飛ばしたファイルを、診断の結果に出していない（調べていないのに問題がないように見える）
  - 誤検出の確認：`open` や `.execute` は受け手の型を見ていないので、確信度を 0.5〜0.7 にしている
- [ ] 🟢 バージョン条件（カタログの `pkg=`）の拡充。入れたもの：PyYAML・NumPy・PyTorch・lxml・PyJWT
  - Jinja2 / Werkzeug の古い版：サンドボックスの抜け穴（`SandboxedEnvironment` の `from_string`）などは、受け手の型が分からないと呼び出しに結び付けられない
  - マニフェストはツリー全体で 1 つとして扱う。複数のプロジェクトが入ったツリーで固定版が食い違うと、確信度を下げて報告する。フォルダごとに分けることは未対応。`uv.lock`・`constraints.txt`・`setup.py` / `setup.cfg` は読まない
- [ ] 🟢 構文木の規則（`bunkai-py/src/syntax.rs`）の精度。規則は 5 つ（CWE-798・338・703・208・1327）
  - 申し送り：CPython 3.12 の標準ライブラリと pip などの `site-packages`（計 2,665 ファイル）で、CWE-703・208・1327 の指摘は 0 件。Web アプリのコードでの検出率と誤検出は未確認
  - `signature` や `digest` という名前の `==` 比較は、ファイルの照合や型の比較と区別できないので対象外
- [ ] 🟢 ソースのツリーの扱いの残り（[ADR-0068](docs/adr/0068-open-source-trees-as-a-second-kind-of-target.md)）
  - フォルダのアップロード（zip）
  - ソースへのコメントと誤検出の印（行がずれるので、位置の持ち方を先に決める）
  - ソース表示の構文の色分け
- [ ] 🟡 Python の評価スイート（`samples/vuln_eval_py`、54 ケース）で分かった見逃しと誤検出を直す。今は欠陥 54 件のうち 45 件を検出し、安全な関数 83 個のうち 4 個を誤って報告する。一覧は `crates/bunkai-service/tests/vuln.rs` の `MISSED`・`FALSE_ALARMS`
  - 受け手の型が要るもの：`pathlib` の `read_text`、`requests.Session().get`、Jinja2 の `env.from_string`、`ssl` のコンテキストの `check_hostname`・`verify_mode`、`lxml` の `XMLParser(resolve_entities=False)`
  - 入力元：`BaseHTTPRequestHandler` の `self.path`（どのクラスにもある名前なので、基底クラスを見る必要がある）
  - 値の検査の残り（`if x in ALLOWED`・`re.fullmatch`・`isalnum` などは `checks.rs` が見る）：検査した値から作った別の値（`urlparse(url).hostname in ...`）、`commonpath`・`startswith` による確認、検査をまとめた関数
  - 申し送り：許可リストかどうかは名前でも判断する（大文字の定数、`allowed_*`・`valid*` など）。利用者の入力を集めたリストがこの名前だと見逃す。見逃しの数は、実際のアプリでは測っていない
  - 申し送り：公開アプリ 13 個（Flask・FastAPI・教材）をスキャンし、多かった誤検出を直した（932 → 175 件）。残っている誤検出：プログラムの中の検査や無害化の関数（`is_safe_url(...)`・`sanitize_next_url(...)`）を通した転送先、`request.state` / `request.app` を通る流れ、`shutil.rmtree` などへの関数をまたぐ長い流れ、`cls.api_key == api_key`（SQLAlchemy の条件。CWE-208）、サンプルデータを作るスクリプトのパスワード
  - ほかの見逃し：秘密を作る関数の名前が秘密を指さないとき（CWE-338）、Flask のビューが返す HTML（CWE-79）、用途の違う無害化とインスタンス属性（上の項目）
  - 申し送り：辞書のキーは追わない（`d[key] = v` のあとに `for k in d` で取り出した値）。`.get` / `.pop` の最初の引数は、受け手の型を見ずに結果へ流さないので、`session.get(url)` の応答は URL の汚染を引き継がない
  - 申し送り：ケースは採点の前に書き、結果に合わせて選んではいないが、カタログを知ったうえで書いた小さなスイートなので、数字は実際のアプリでの精度を表さない
- [ ] 🟢 既知の脆弱性との照合（SCA）：マニフェストのパッケージとバージョンを、OSV などのデータベースと照らし合わせる。データを同梱するか、ネットワークで問い合わせるか（パッケージ名を外部に送る。オプトインにするか）を ADR で決める
- [ ] 🟢 インストール済みの依存（`--with-deps <venv>` など）も解析する。要約をパッケージとバージョンごとにキャッシュする
  - 申し送り：ADR-0029 では既定で解析しないと決めた（大きなフレームワークで遅くなり、精度も下がるため）。カタログの要約で足りない場面が出てから検討する
- [ ] 🟢 ほかのスクリプト言語（JavaScript・シェル・PHP）のフロントエンド
- [ ] 🟢 Java のバイトコードを解析 IR に下ろし、汚染系のルールを共通にする（Python とネイティブは済み）

### ネイティブ（LLVM IR）

- [ ] 🟢 脆弱性の GUI の拡充：デコンパイル表示の該当行の印、関数を対象にしたスキャン（`target`）、改名後の一覧の更新、SARIF の書き出し、結果の保存（`*.bunkai.json`）
- [ ] 🟡 評価：NIST Juliet C/C++ 本体で実行して、CWE ごとの数字を `docs/` か README に載せる
  - 申し送り：今はリポジトリの小さなスイート（`samples/vuln_eval`、38 ケース）でしか測っていない。本体は入っていないので、取得して `bunkai vuln-eval <dir>` を実行する。複数ファイルのケース（`a` `b` のような接尾辞）のビルドと、実行時間の確認が要る
- [ ] 🟢 評価：検出率の下限を CI で守る（`bunkai vuln-eval` の結果と、保存した基準値の比較）
- [ ] 🟢 危険な API の検出：`strncpy` / `memcpy` の長さが定数でないもの、`strlcpy` や `strcpy_s` など別の名前の関数、`snprintf` の戻り値を長さに使う誤り、関数をまたぐ出どころ（汚染解析の要約と合わせる）
- [ ] 🟡 CWE-121 の拡充：長さが定数でない書き込みと、添字（ループ）による書き込み（`reach.rs` の値の範囲の解析を IR 向けに使えるか検討する）、DWARF があるときの変数の大きさ、スロットに分かれている変数（フレームポインタなしのコードで、大きさを命令のアクセス幅から見積もる）
  - 申し送り：スイートの `strncpy_04` は、今の検出器では見つからない（既知の見逃し）
- [ ] 🟡 汚染解析の続き（[ADR-0069](docs/adr/0069-follow-native-values-through-memory-objects.md)・[ADR-0070](docs/adr/0070-keep-the-contents-of-native-memory-by-byte-offset.md)）。コマンド・書式・長さ無制限のコピーは、バッファと関数をまたいで入力元まで追う。残り：
  - メモリ：ほかの関数がメモリに入れたポインタの先（リストなど）。スイートの `stored_pointer_12` の安全な側は、確信度 0.5 の誤検出として残っている
  - メモリ：`python3.12`（8,409 関数）で、全体のピークに 1.6 GB かかる。全関数の解析 IR と、再帰グループの途中の解が大半
  - 長さ：外から来た数を `memcpy` / `recv` / `malloc` の大きさに使う誤り（CWE-120・190・789）。範囲の確認（`if (n > 64) return;`）を見て除く。数値への変換は、コマンドには安全でも長さには安全でないので、無害化を CWE ごとに分ける（Python の項目と共通）
  - 新しい検出：パス（`open` / `fopen` に渡る入力）、SQL（`sqlite3_exec` / `mysql_query`）
  - 申し送り：確信度を付け直すだけで、指摘は増やしていない。`strcmp` で許可した値と比べた後の流れも「届く」になる
  - 申し送り：`/bin/bash` では、確信度 0.5 以上の 69 件のうち 3 件が「外から届く」に上がった（`shell_execve` と、ファイル名の `strcpy` 2 件）。シェルなので正しい流れだが、欠陥ではない。Windows の API（`ReadFile`・`GetEnvironmentVariable` など）はカタログに入れていない
  - 申し送り：AArch64 と RISC-V のスイートでは、CWE-78・120・134 のケースを 1 件ずつ、検出器の段階で見逃し、CWE-78 のもう 1 件は 0.7 に届かない（x86-64 では見つかる。原因は未調査）。Windows（PE）・Mach-O・32 ビットでは測っていない
- [ ] 🟡 ライフタイムの検出の拡充：関数をまたぐ解放（引数を `free` する関数の要約）、構造体のフィールド経由の解放後の使用、`realloc` で移された後の使用
- [ ] 🟡 プログラム自身の関数に解放済みのポインタを渡す場合（今は確信度 0.4）に、シグネチャの推定で引数の数を確かめて確信度を上げる
- [ ] 🟡 確保の大きさが定数でないヒープへの書き込み（CWE-122）、加算などほかの整数オーバーフロー（CWE-190）
- [ ] 🟢 Java / Android（解析 IR に下ろしてから）：SQL・コマンドの注入、安全でないデシリアライズ、埋め込まれた鍵、証明書検証の無効化、公開されたコンポーネント
- [ ] 🟡 防御機構の確認（`checksec`）の続き。`bunkai_core::protections::scan` と `bunkai checksec`・`GET /api/protections`・MCP の `protections` は入った。残り：
  - [ ] PE：`/GS` は、クッキーを読んでフレームと混ぜるプロローグの数で判定している。静的にリンクした CRT の関数も数えるので、ユーザーのコードだけが `/GS` かどうかは分からない（`/GS-` でも CRT 分で「あり」になる）。シンボルや PDB を読めば分けられる。Authenticode は証明書テーブルの有無だけで、チェーンも改ざんも検証していない。MSVC 2019 と ARM64 のビルド、`/guard:xfg`・`/guard:cf` の抑制付きエクスポートは未確認（確認したのは VS 2022 の x64 / x86）
  - [ ] Mach-O：確認したのは Intel Mac（macOS 15、Xcode の clang 17）で作った arm64 / arm64e / universal の ad hoc 署名のファイルだけ。開発者 ID の証明書で署名したファイル（CMS 署名の blob を持つもの）は手元に証明書がなく、実物で確認していない（blob が 8 バイトより長いかで判定している）。公証（notarization）、App Sandbox の entitlements、`__RESTRICT` セグメント、dylib の `LC_LOAD_DYLIB` の弱いリンクは読んでいない。arm64e の `Disabled` は、Apple 以外が arm64e を出せない現状では常に付くので、見せ方を考える
  - [ ] ELF：静的リンクでシンボルを剥がしたバイナリの FORTIFY は `Unknown`（`__*_chk` の名前が無く、呼び出し先を調べていない）。カナリアは機械語の `%fs:0x28` の読み出しで「あり」までは言えるが、静的な libc 自身のコードも数えるので、ユーザーコードのカナリアとは区別できない。`-ftrivial-auto-var-init` は機械語から確実に判別できる形がなく読んでいない。AArch64 のスタッククラッシュ保護は GCC が 64 KiB を超えるフレームでしかプローブを出さず、サンプルで確認できていない
  - 申し送り：x86-64 の ELF は `readelf` の出力（`GNU_RELRO`・`BIND_NOW`・`FLAGS_1`・`x86 feature`）と全項目が一致し、`-fcf-protection` の 3 通り（none / branch / full）と `-z execstack`・`-no-pie`・`-z norelro` でも期待どおりだった。PE は `DllCharacteristics` を Python で直接読んだ値と一致
- [ ] 🟢 LLM による検出結果の絞り込み（根拠を渡して誤検出の候補を示す。検出結果は消さない）

## アプリ / UI

- [ ] 🟢 型の生成（`tools/openapi/`）を `app/` に統合する（[ADR-0003](docs/adr/0003-one-http-api-described-by-openapi.md)）
  - 申し送り：TypeScript 7.1 の安定版だけでは足りず、TS 7 で動く生成ツールへの乗り換えが要る。`openapi-typescript` は 2026-09 にメンテナンスモードになり、更新されない（[告知](https://github.com/openapi-ts/openapi-typescript/issues/2874)）。2026-12 時点では `@hey-api/openapi-ts` 0.99 も TS 7.0 で起動に失敗する。7.1 の安定版が出たら候補を調べ直す。同じリポジトリの `openapi-fetch` の扱いも合わせて確認する。乗り換えるときは ADR にする
- [ ] 🟡 プロジェクト DB の続き（[ADR-0010](docs/adr/0010-annotations-in-a-sidecar-file-and-projects-as-directories.md) / [ADR-0023](docs/adr/0023-cache-project-analysis-snapshots.md)）
  - [ ] ブラウザ版のワークスペース（今はアップロードのみ）。設定の保存（`settings.json`）はデスクトップ版のみで、ブラウザ版に持ち込むにはサーバー側でどこに置くかを決める
  - [ ] MCP のツールからワークスペースのファイルを扱う
  - [ ] インポートをプロジェクト内のライブラリのエクスポートにつなげる。依存ライブラリを自動で追加する
  - [ ] ファイルの差し替えで、注釈をアドレスでなく内容で引き継ぐ（今は同じアドレスのまま残る）。ファイルの削除・差し替えを MCP とブラウザ版にも出す
- [ ] 🟢 デバッガとの連携（gdb-remote）

## CI / リリース

- [ ] 🟡 CI の必須チェックを `check` から `ci`（[ADR-0059](docs/adr/0059-run-ci-on-the-crates-a-change-can-affect.md)）に切り替える：ブランチ保護の設定で、PR からは変えられない。`main` の全実行を数週間見て、取りこぼしたパスを「常に全部実行」の一覧に足す。licenses ジョブは `cargo-about` のインストールが大半なのでキャッシュする
- [ ] 🟡 ADR Guard / ADR Immutability（`.github/workflows/adr.yml`）を、ブランチ保護の必須チェックにする。`adr-amend` ラベルをリポジトリに作る（[ADR-0001](docs/adr/0001-record-architecture-decisions.md)。どちらも GitHub の設定）
- [ ] 🟡 タグを付けたら GitHub Releases にインストーラを添付する
- [ ] 🟡 リリース成果物の LLVM 静的リンクと第三者ライセンスを CI で確かめる（[ADR-0046](docs/adr/0046-link-llvm-statically-into-the-release-binaries.md)、[ADR-0047](docs/adr/0047-ship-third-party-licenses-with-the-binaries.md)）
  - [ ] `release.yml` を `workflow_dispatch` で一度動かす：Windows の LLVM キャッシュ、`ubuntu-22.04` と arm ランナーでの apt.llvm.org の LLVM 18、PATH を空にした逆コンパイルの確認、アーティファクトの `THIRD_PARTY_LICENSES.md`
  - [ ] macOS のジョブを戻すときは Homebrew の `llvm@18` を使う。第三者ライセンスの macOS 向けも確かめる
  - [ ] サイズの削減：静的リンクで Linux は 44.6 → 104.1 MB、Windows の CLI は 91 MB。使う部品だけのリンクを試す
  - [ ] 依存の更新の PR は `task licenses` が必要（CI の `licenses:check` が見る）
- [ ] 🟢 macOS の署名と公証、Windows の署名
- [ ] 🟡 lint のルールを厳しくする（続き）。`[workspace.lints]`（ルートの `Cargo.toml`）に、`undocumented_unsafe_blocks` / `uninlined_format_args` / `explicit_iter_loop` / `redundant_clone` / `manual_let_else` / `semicolon_if_nothing_returned` は入れた。残りは 1 ルールごとに PR を分け、指摘が多いものは `allow` を明示して段階的に外す。2026-12 時点の指摘数（テストを含む）：`unreachable_pub` 92、`unused_qualifications` 86、`needless_pass_by_value` 45、`print_stdout` 256（CLI の出力を除く必要がある）、`expect_used` 52、`unwrap_used` 1,460（うちテスト 931。解析エンジンの入力処理から、テストは `allow`）。`cast_*` は命令のデコードを除く。
- [ ] 🟡 フロントの oxlint のルールを厳しくする（続き）。`eqeqeq`（`null` は許可）/ `no-shadow` / `no-implicit-coercion`（`!!` は許可）/ `consistent-type-imports` / `react/only-export-components` / `react/refs` / `react/set-state-in-effect` は `error` で入れ、`oxlint --deny-warnings` で警告も 0 件にした（React Compiler を使わないため `react/incompatible-library` は無効化）。残り（2026-12 時点の指摘数）：`react/exhaustive-effect-dependencies` 11（挙動が変わりうるので 1 件ずつ確かめる）、`typescript/no-non-null-assertion` 40、`react/no-array-index-key` 12。`no-await-in-loop`（エミュレータ Worker の逐次実行・RPC のみ 5 件）と `style` カテゴリ（`id-length` や `no-magic-numbers` など数百件）は入れない。
- [ ] 🟢 Miri の導入を判断する。いまの `unsafe` は、`bunkai-emu` の WebAssembly 向け FFI（`#[unsafe(no_mangle)]` の公開関数）、`bunkai` の `main.rs` の `libc::signal` 1 箇所だけ（`unsafe_code = "deny"` で増えないようにしてあり、[ADR-0022](docs/adr/0022-deny-unsafe-code-in-the-workspace.md)）で、Miri が効く生ポインタ操作はほとんどない。そのため当面は入れない。`unsafe` が増えたとき（例：`bunkai-emu` の独自メモリ管理、外部プラグインの境界）に、該当クレートのユニットテストだけを nightly で定期実行する案で再検討する。申し送り：libc や LLVM を呼ぶテストは Miri で動かない。
