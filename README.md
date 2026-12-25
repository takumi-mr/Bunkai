# Bunkai (分解)

Ghidra / IDA のようなバイナリ解析プラットフォームです。Rust 製の解析エンジンに、React 製の GUI を組み合わせています。GUI は Tauri のデスクトップアプリとしても、ブラウザ版としても使えます。

- **動作環境**: Windows / macOS / Linux（x86_64・ARM64）。ブラウザ以外の依存はありません。
- **読み込める形式**: ELF、PE (EXE/DLL)、Mach-O（Fat/Universal を含む）、Java の class / JAR / JMOD、Android の DEX / APK（逆アセンブルまで）、WebAssembly コアモジュール（.wasm）、ヘッダの無い Raw バイナリ（ファームウェア・シェルコード）
- **対応アーキテクチャ**: x86, x86-64, ARM, Thumb（ARM/Thumb の混在に対応）, AArch64, MIPS32/64（遅延スロットに対応）, PowerPC 32/64, RISC-V 32/64（圧縮命令 C 拡張を含む）, JVM バイトコード、WebAssembly 32 ビット（SIMD を除く Core 2.0）

![listing](docs/screenshot-listing.png)

## 機能

| | |
|---|---|
| ローダ | セクション/セグメント、シンボル、インポート（PLT / IAT / Mach-O stubs）、エクスポート、依存ライブラリ |
| 自動解析 | 再帰下降による関数の発見（エントリ、シンボル、call 先、PLT/stub、init_array、プロローグ探索）、基本ブロックと CFG、末尾呼び出しの検出、noreturn ヒューリスティック、インポートサンクの名前解決 |
| 相互参照 | call / jump / data。rip 相対、ARM64 の `adrp+add/ldr`、RISC-V の `auipc+addi/ld`、ARM のリテラルプールと PIC の `add rX, pc`、ARM PLT のエミュレーションに対応 |
| 脆弱性 | 左の「脆弱性」タブの「スキャン」で、検出結果の一覧（重大度・CWE・確信度）と、根拠・値の経路を表示。行や経路の各段階をクリックすると、その命令へ移動する。リスティングの該当行には印が付く。Python のソース（`.py` かフォルダ）を開くと、左にファイル一覧、中央にソースを表示し、検出結果から該当行へ移動できる |
| 文字列 | ASCII / UTF-16LE。参照元の命令に注釈を表示 |
| GUI | シンボルツリー（関数・Imports・Exports・Strings・Sections・脆弱性）、リスティング、関数グラフ（CFG）、コールグラフ、Hex ビュー、インスペクタ（xref・呼び出し元/先） |
| アノテーション | 名前の変更・コメント・構造体の定義。`<file>.bunkai.json` に自動保存し、エクスポート/インポートも可能 |
| CLI | `info` `funcs` `disasm` `strings` `imports` `checksec` `xrefs` `export` (JSON) `plugins` `mcp` `label` `lift` `vuln` `project` |
| AI による仮ラベル | `bunkai label` が、関数・変数・グローバルの名前を Claude に推測させ、確信度つきの仮の名前（`name?`）として付ける |
| AI エージェント | `bunkai mcp` で MCP サーバとして動作。静的解析・リネーム/コメント・デバッガ・UART をツールとして提供し、すべての操作を記録 |
| エミュレータ | プログラムをブラウザ / アプリの中のサンドボックス（WebAssembly）で 1 命令ずつ実行し、レジスタとメモリを見ながらデバッグする。ブレークポイント・ウォッチポイントに対応し、リスティングと連動する。今は RISC-V RV32IM と C 拡張（OS なしで始まるプログラム）だけ |
| デバッグ | GDB リモートプロトコル（gdbserver / QEMU / OpenOCD / J-Link / Black Magic Probe）と UART コンソール |

## 使い方

ビルドや検証のコマンドは [Task](https://taskfile.dev)（[Taskfile.yml](Taskfile.yml)）にまとめています。Task のほかに Rust と [bun](https://bun.sh) が必要です。`task` を実行すると一覧が出ます。依存パッケージのインストールと UI のビルドは、必要なときに自動で実行されます。`bun install` で `Unknown lockfile version` と出る場合は、`bun upgrade` で bun を更新してください。

### デスクトップアプリ（Tauri）

```sh
task app:dev                      # 開発（ホットリロード）
task app:build                    # インストーラ（.msi / .dmg / .deb / .AppImage）を作成
./target/release/bunkai-app path/to/binary    # ファイルを指定して起動
```

GUI の表示言語は日本語と英語で、ヘッダで切り替えます（初期値はブラウザや OS の言語）。逆アセンブル・疑似 C と、API のエラーメッセージは英語です。

ファイルはネイティブのダイアログから開くか、ウィンドウにドラッグ＆ドロップします。ビルドには C コンパイラ（capstone のビルド用）と、Linux では Tauri 用のシステムライブラリ（webkit2gtk など）が必要です。CI の `.github/workflows/ci.yml` を参照してください。

### ブラウザ版と CLI

```sh
task serve -- path/to/binary --open        # http://127.0.0.1:8765
task serve -- path/to/python-app --open    # Python のソースのフォルダを調べる
task cli -- info samples/hello_x64.elf     # CLI をビルドして実行
task build                                 # target/release/bunkai を作るだけ

./target/release/bunkai info    samples/hello_x64.elf
./target/release/bunkai disasm  samples/hello_x64.elf main
./target/release/bunkai xrefs   samples/hello_x64.elf puts
./target/release/bunkai export  samples/hello.exe > analysis.json
./target/release/bunkai funcs firmware.bin --raw thumb --base 0x08000000
./target/release/bunkai plugins                        # 組み込みのローダ / アーキテクチャ / 解析パスの一覧
./target/release/bunkai pipeline                       # bunkai.toml が選ぶパイプラインと、実行するパスの一覧
./target/release/bunkai checksec samples/hello_x64.elf              # 防御機構（NX・PIE・RELRO・スタックカナリア・FORTIFY・スタッククラッシュ保護・CET / BTI / PAC。PE と Mach-O にも対応。APK は `lib/` の各 `.so` を順に調べる）
./target/release/bunkai vuln-eval samples/vuln_eval                  # 検出器の検出率・誤検出率（Juliet 形式のスイート。gcc が要る）
./target/release/bunkai vuln-eval samples/vuln_eval_py               # 同じ採点を Python のソースで（コンパイラは要らない）
./target/release/bunkai vuln    samples/hello_x64.elf --format sarif   # 脆弱性の候補（gets / strcpy / sprintf / 書式文字列 / スタックのバッファ）
./target/release/bunkai vuln    samples/vuln_recovered.elf --decompiled   # デコンパイル結果への規則（コード中のパスワード・時刻による乱数の種）
./target/release/bunkai vuln    <.py ファイルかディレクトリ>             # Python のソースの脆弱性（コマンド注入・SQL・埋め込まれた秘密など。場所はファイル・行・列。requirements.txt などのバージョンも見る）
# 長いスキャンは Ctrl+C で止められる（見終えた関数までの結果を出す。もう一度で終了）
```

UI だけを開発するときは、`task serve -- <file>` を起動したまま `task ui:dev` を実行します。`/api` は Vite が bunkai に転送します。

関数一覧と逆アセンブルのシンボル名は、言語プロファイルに従ってデマングルされます。GUI ではデコンパイルと同じ言語設定を使います。CLI の `funcs` と `disasm` は既定で言語を自動判定し、`--lang` で上書きできます。関数の指定には元のシンボル名、デマングル後の名前、アドレスを使えます。同じ表示名の関数が複数ある場合は、元のシンボル名かアドレスで指定してください。

WebAssembly コアモジュールは `bunkai funcs module.wasm`、`bunkai disasm module.wasm`、`bunkai decompile module.wasm <関数名>` で調べられます。命令アドレスにはファイル内オフセットを表示します。CFG と呼び出し・グローバル・データの相互参照に対応します。SIMD（`v128`）の命令は `__wasm_i32x4_add` のような組み込み操作で表します。SIMD のロード・ストアがスタックフレームを指す関数では、フレームを復元せず、スタックポインタの計算のまま表示します。例外処理（`try_table` と旧形式の `try`）と末尾呼び出し（`return_call` / `return_call_indirect`）を使うモジュールにも対応します。末尾呼び出しは `return f(x);` と書きます。`try` の中の末尾呼び出しは、呼び出し先の例外をその `try` が捕まえないので、誤ったコードを出さずにエラーにします。デコンパイルはオペランドの受け渡しを疑似 C に変換し、スタックの一時変数は、値が途中で変わらない範囲で、ブロックをまたいで式にまとめます。値を選ぶだけの短い分岐は `条件 ? a : b` で書きます。C / C++ / Rust のコンパイラが線形メモリに置くスタックフレームは、ネイティブと同じ `frame.field_c` の形で書きます（[ADR-0074](docs/adr/0074-recover-the-wasm-shadow-stack-as-one-frame.md)）。C++ と Rust の関数名はデマングルします。C++ の関数は、関数一覧では引数の型とテンプレート引数まで、疑似 C では `std::__2::vector::push_back` のように名前だけを書き、同じ名前の関数が複数あるときはアドレスを付けて区別します（[ADR-0075](docs/adr/0075-show-cpp-names-in-webassembly-with-a-cpp-profile.md)）。`--standalone` は C としてコンパイルできるように、元のシンボル名のまま書きます。`wasm-ld` が `name` セクションに読める形（`ns::f(int)`）で書いた名前も同じように扱います（`--standalone` では `ns__f` のような識別子にします）。`-g` でビルドしたモジュールは、埋め込みの DWARF を読みます。`name` セクションにない関数名は DWARF から取ります。引数、関数全体で 1 つの Wasm ローカルにある変数、スタックフレーム上のスカラ変数には元の名前を付け、関数の先頭に元のシグネチャをコメントで書きます。宣言の型は、式の意味が変わらないように復元したままにします。構造体のフィールド名と、場所が途中で変わる変数には対応していません。最適化したモジュールでは、コンパイラが引数のローカルを別の値に使い回しても、DWARF の名前のまま表示することがあります。`--standalone` と `--ast` には名前を反映しません。ローカル変数の `0` での初期化は、その値が読まれうるときだけ書きます。関数の終わりの短い処理（スタックポインタを戻して `return` する）は、`goto` で飛ぶ代わりに、飛び元ごとに書きます。`try` のない関数では、6 行以下で `return` などに終わる処理も、3 か所以下から飛ぶときは飛び元に書きます。符号付き比較・シフト・拡張・浮動小数点との変換は C の演算子とキャストで書き、線形メモリへのアクセスやトラップしうる除算などは `__wasm_*` の組み込み操作で表します。

例外処理は、どちらの形式も `try { .. } catch (タグ名 ex) { .. }` で表示します。`...` はすべての例外を捕まえる節です。例外が運ぶ値は `__wasm_exception_value(ex, 番号)`、`rethrow` は `throw ex;` になります。旧形式の `delegate` は、外側のハンドラを飛び越すときだけ `catch (...)` の節で表します。`__wasm_delegate(1)` は、その外側の `try` を 1 つ飛ばして渡すこと、`__wasm_delegate_to_caller()` は呼び出し元まで渡すことを示します。`try` の範囲を正しく表せない関数は、誤ったコードを出さずにエラーにします。

ロード・ストアの組み込み操作は、アドレス（ストアでは続けて値）、バイトオフセットの順で表示します。命令のアラインメント指定がアクセス幅と異なる場合は、最後にアラインメントもバイト単位で表示します。たとえば `__wasm_i32_load8_s(addr, 4)` はオフセット 4 の符号付き 8 ビット読み取りです。

### アプリの設定とワークスペースのファイル

デスクトップ版のヘッダーの「設定」から、表示言語、最近使ったワークスペース（保存する数と、一覧から外す操作）、開いているワークスペースのファイルの差し替えと削除ができます。設定は利用者の設定フォルダの `bunkai/settings.json` に保存します（`BUNKAI_CONFIG_DIR` で場所を変えられます）。削除はワークスペースが持つコピーと、付けた名前・コメントを消すので、確認を出します。ワークスペースが参照しているだけの外のファイルは、削除も上書きもしません。

### パイプラインの設定

開くときに走らせる解析を、`bunkai.toml`（カレントディレクトリ、または `--config <ファイル>`）で選べます。`bunkai pipeline` で結果を確認できます。

```toml
[pipeline]
profile = "fast"      # fast（パスだけ）| standard（既定）| full（デコンパイラの準備まで）
passes = ["labels", "functions", "xrefs"]   # 省略すると全パス。指定したパスと、それが必要とするパスだけ走る
signatures = false    # 既知のライブラリ関数に名前を付ける
decompile = "off"     # off | lazy | background | eager
```

`passes` を指定すると、プロジェクトの解析キャッシュは使いません。GUI からの切り替えは未対応です。

### 外部アーキテクチャプラグイン

CLI の `bunkai plugins` と、名前空間付き ID を `--raw` に指定する解析コマンドは、`~/.bunkai/plugins/` の `.wasm` コンポーネントを読み込みます。`BUNKAI_PLUGIN_DIR` を設定すると読み込み先を切り替えられます。

```sh
bunkai plugins
bunkai --raw example:vm disasm program.bin
bunkai --raw example:vm export program.bin
```

プラグインは [WIT](wit/bunkai-plugin.wit) の `architecture-plugin` world を実装します。ビルドツールが WIT メタデータ付きのコア Wasm を生成する場合は、`wasm-tools component new decoder.core.wasm -o decoder.wasm` で配布用コンポーネントに変換できます。アーキテクチャ情報と、最大 1 KiB 分の連続した命令・分岐先を返すデコーダをエクスポートしてください。Wasmtime はホストインポートを与えずに実行し、メモリと実行量を制限します。ゲストの実行エラーや不正な応答は CLI の解析エラーとして表示します。

### プロジェクト（複数のファイルをまとめる）

実行ファイルと、それが使うライブラリやデバッグファイルを 1 つのディレクトリにまとめます。

```sh
bunkai project new work.bunkai
bunkai project add work.bunkai app                    # 実行ファイル
bunkai project add work.bunkai libfoo.so --library
bunkai project add work.bunkai app.debug --debug-for app
bunkai project add work.bunkai path/to/python-app     # Python のソース（元の場所を参照するだけで、コピーしない）
bunkai project analyze work.bunkai                    # 解析結果と要約をキャッシュ
bunkai project info work.bunkai
bunkai serve work.bunkai                              # 最初の実行ファイルを開く
```

プロジェクト経由で開いたファイルの名前とコメントは、プロジェクトの中に保存します（追加時点の `<file>.bunkai.json` は引き継ぎます）。`--debug-for` で登録した ELF のデバッグファイル、Mach-O の `.dSYM` バンドルまたはその中の DWARF ファイル、PE の PDB は、対象バイナリの識別情報を照合してから解析に使います。登録済みデバッグファイルの内容が変わると解析キャッシュを更新します。GUI はプロジェクトの最初の実行ファイルを開きます（なければ最初のソース）。

Python のソース（スクリプトかフォルダ）は元の場所を参照するだけなので、元のフォルダを移動すると開けなくなります。プロジェクトから外しても、ソースは削除しません。

### AI エージェントから使う（MCP）

`bunkai mcp` は、標準入出力で [Model Context Protocol](https://modelcontextprotocol.io) を話すサーバです。Claude Code などのエージェントが、Bunkai の解析機能をツールとして呼び出し、自律的に解析を進められます。エージェントが付けた名前やコメントは `<file>.bunkai.json` に保存され、GUI でそのまま確認できます。

```sh
# Claude Code に登録（静的解析のみ）
claude mcp add bunkai -- /path/to/bunkai mcp

# デバッガと UART も使う場合
claude mcp add bunkai -- /path/to/bunkai mcp --allow-hw --journal bunkai-journal.jsonl

# デバッガは使うが、メモリの書き込み・フラッシュ・リセットは禁止する
claude mcp add bunkai -- /path/to/bunkai mcp --allow-hw --deny debug_write_memory,debug_monitor:flash*,debug_monitor:reset*
```

| ツール | 内容 |
|---|---|
| `open` `info` `functions` `disasm` `xrefs` `strings` `symbols` `callgraph` `hex` | 静的解析。名前でもアドレスでも指定できる |
| `protections` | 防御機構（`checksec` 相当）。ELF は NX・PIE・RELRO・スタックカナリア・FORTIFY・RPATH・CET / BTI、PE は ASLR・DEP・CFG・/GS・SafeSEH・/guard:ehcont・/CETCOMPAT・Authenticode 署名の有無、Mach-O は PIE・NX・カナリア・FORTIFY・コード署名（アドホックか証明書か）・Hardened Runtime・危険な entitlements・ARC・arm64e（universal は全スライス）。`text` `json` で返す |
| `vulns` | 脆弱性の候補（CWE・場所・根拠・確信度）。`text` `json` `sarif` で返す。`open` に `.py` のファイルかディレクトリを渡すと、Python のソースを調べる（呼ぶたびにファイルを読み直す） |
| `source` | 開いているソースの本文を行番号つきで読む。読めるのは、開いたツリーの `.py` と依存のマニフェストだけ。本文はエージェントの AI に送られるので、コードに書かれた秘密も渡る |
| `rename` `comment` | 解析結果の記録（GUI と共有） |
| `naming_queue` `naming_context` `suggest_name` `suggestions` | 仮の名前付け。名前のない関数を呼ばれる側から順に並べ、推測に使う材料を渡し、確信度つきの仮の名前として記録する |
| `debug_launch` `debug_connect` | gdbserver でローカル実行 / GDB スタブに接続（PIE のロードバイアスは自動検出） |
| `emu_call` `observed_targets` `emu_start` `emu_status` `emu_run` `emu_step` `emu_back` `emu_breakpoint` `emu_watchpoint` `emu_read_memory` `emu_write` `emu_close` | 開いているプログラムを、サンドボックスのエミュレータ（今は RISC-V RV32IMAC / RV64IMAC、ARM64・x86-64 の整数・SIMD・浮動小数点命令の一部）で実行する。ファイル上のアドレスのまま、ブレークポイント・ウォッチポイント・ステップオーバー / アウト・逆方向の実行で仮説を確かめられる。`emu_call` は関数を 1 つ呼んで、戻り値と間接分岐の行き先を返す。`strlen`・`memcpy`・`malloc`・`printf` などライブラリ関数の呼び出しはモデルで実行し、一覧に出す。`record` を付けると、間接ジャンプ・呼び出しの行き先をヒントとしてプロジェクトに残し、リスティングとグラフに「実行で観測」として出す（解析結果の後続ブロックは変えない。`observed_targets` で一覧と削除）。解析で行き先が分からなかった間接ジャンプは、デコンパイル結果で観測した行き先を `case` にした `switch (__bunkai_observed(v))` になり、観測していない行き先は `default` の `__bunkai_indirect_jump(v)` に残る |
| `debug_status` `debug_registers` `debug_read_memory` `debug_breakpoint` `debug_watchpoint` `debug_threads` `debug_continue` `debug_step` | 停止位置をシンボルと逆アセンブルに対応づけて表示。`continue` はタイムアウトで割り込み。ハードウェアブレークポイント（フラッシュ上のコード）、ウォッチポイント（書き込み・読み取り・アクセス）、スレッドの一覧と切り替え |
| `debug_write_memory` `debug_monitor` | 書き込みやリセットを伴う操作（破壊的な操作として MCP の注釈を付けている） |
| `serial_ports` `uart_open` `uart_read` `uart_expect` `uart_write` | UART コンソール（ブートログ、U-Boot、シェル）。`uart_expect` で正規表現のプロンプトを待つ |
| `journal` | このセッションで行った操作の一覧 |

デバッガと UART のツールは、実機やプロセスを操作するため、`--allow-hw` を付けたときだけ有効になります。エミュレータのツールは、ファイル・プロセス・デバイス・ネットワークに触れないので、`--allow-hw` なしで使えます。

`--deny` で、エージェントに許さない操作を決められます（繰り返し指定するか、カンマで区切る）。ツール名（`debug_write_memory`）、グロブ（`uart_*`）、グループ（`@hw`・`@destructive`・`@write`）、送るコマンドのグロブつきのツール（`debug_monitor:flash*`、`uart_write:*erase*`）を書けます。ツール全体を禁止したものは一覧から消え、拒否した呼び出しは理由とともに失敗し、ジャーナルに残ります。コマンドの指定は文字列の照合なので、別名のコマンドでは回避できます。すべて禁止するには、ツール全体を指定します。

接続先の例：

| 対象 | エンドポイント |
|---|---|
| ローカルの Linux プロセス | `debug_launch`（gdbserver が必要） |
| QEMU（`qemu-system-* -s -S`） | `localhost:1234` |
| OpenOCD（JTAG / SWD） | `localhost:3333` |
| SEGGER J-Link GDB Server | `localhost:2331` |
| Black Magic Probe | `/dev/ttyACM0`（Windows では `COM3` など） |
| UART | `uart_open` に `/dev/ttyUSB0@115200` |

[Docker でベアメタルのデバッグ環境を起動する](docker/debug/README.md)（QEMU の ARM・RISC-V と OpenOCD + Spike の仮想 JTAG）

### キー操作（Ghidra / IDA 風）

| キー | 動作 |
|---|---|
| `G` | アドレス/シンボルへ移動 |
| `N` | 名前の変更（命令が参照している先、なければ現在の関数） |
| `;` | コメント |
| `Space` | リスティング ⇄ 関数グラフ |
| `Enter` / ダブルクリック | 参照先へ移動 |
| `Esc` / `Alt+←` / `Alt+→` | 戻る / 進む |
| `↑` `↓` | 行の移動 |
| `F7` / `F8` / `F9` | エミュレータのステップ / 一時停止 / 実行 |

### Python スクリプト

GUI の中央にある **Python** タブでコードを編集して「実行」または Ctrl / ⌘ + Enter を押します。初回に同梱の Pyodide を読み込みます。Python のインストールや外部サーバーへの接続は不要です。

```python
for f in db.functions()[:10]:
    print(f["addr"], f["name"])
```

実行のたびに解析結果を読み取り専用のスナップショットとして渡します。`db.info()`、`db.functions()`、`db.symbols()`、`db.strings()` に加え、`db.here` は選択アドレス、`db.current()` は選択中の関数です。選択がなければ `None` です。最後の式の値は `_` で参照できます。出力の消去では変数は残り、停止・リセットやファイルの切り替えで消えます。スクリプトはブラウザの通信機能を使えるため、信頼できるものだけを実行してください。

手元の CPython からは `python -m pip install ./crates/bunkai-python` で [PyO3 拡張](crates/bunkai-python/README.md)を導入できます。`from bunkai import Analysis` で読み込み、`db = Analysis("samples/hello_x64.elf")` とすると上の例を実行できます。こちらでは関数単位の取得、相互参照、デコンパイル、名前・コメントの保存もできます。

### エミュレータ

ヘッダの `エミュレータ`（`Emulator`）で、リスティングの下にパネルを開きます。プログラムを読み込んで開始位置から実行し、ステップ（`F7`）・実行（`F9`）・一時停止（`F8`）で進めます。

- 次に実行する命令の行に ▶ が付き、ステップのたびにリスティングが追従します。リスティングの左端をクリックすると、その命令にブレークポイントを設定します（再度クリックで解除）。
- レジスタは、直前の実行で変わったものが黄色になります。値をクリックすると書き換えられます。
- メモリの表示位置はアドレスの入力で変えられます。`監視`（`Watch`）は、表示の先頭の 4 バイトに書き込まれたら止めます。
- 標準出力への `write` と `exit` のシステムコール（Linux の番号）だけを実装しています。出力はパネルに出ます。
- 実行は WebAssembly のメモリの中だけで行います。命令数の上限があるので、無限ループでも一時停止できます。

[samples/emu_rv32.elf](samples/emu_rv32.c)（OS なしで始まる RV32IM のプログラム）で動作を確認しています。ほかの形式やアーキテクチャのプログラムは、`Cpu` の実装がないものは起動時に「エミュレートできません」と表示します。実装の説明は [crates/bunkai-emu](crates/bunkai-emu/README.md) です。

### デコンパイラ（LLVM IR へのリフト）

x86-64、AArch64、RISC-V（RV32 / RV64）の関数を LLVM IR に変換し、LLVM の最適化で式にまとめます（制御構造の復元と疑似 C は `bunkai decompile`）。AArch64 と RISC-V は、整数・スカラーの浮動小数点・アトミックの命令、システムレジスタの読み書きに対応します（AArch64 は NEON、RISC-V は圧縮命令と Zba / Zbb / Zbs / Zicond を含む）。未対応の命令は、元のアドレスを引数に取る `__bunkai_unlifted` の呼び出しとして残ります。x86-64 の System V（Linux など）、AArch64、RISC-V では、関数の `double` / `float` の引数と戻り値も復元し、整数の引数の後に並べます。

```sh
bunkai lift samples/hello_x64.elf main            # 最適化した IR
bunkai lift samples/hello_x64.elf main --raw-ir   # 変換しただけの IR
bunkai lift --all /usr/bin/python3                # 全関数を変換し、変換できなかった命令を集計
```

`bunkai lift` と `bunkai lift --all` は、既定でバイナリから言語を判定し、そのプロファイルの呼び出し規約（ABI）を使います。`--lang` には `c`、`cpp`、`rust`、`go`、`zig`、`objc`、`swift` を指定できます。言語ごとの復元範囲は [bunkai-lang](crates/bunkai-lang/README.md) を参照してください。

### デコンパイル

Rust プロファイルでは疑似 C のシンボル名に `::` を残し、既知のパニックや破棄への直接呼び出しを短く表示します。x86-64 で DWARF の型情報があり、16 バイトを超える構造体を返す関数は、隠れた戻り値ポインタ（sret）を戻り値に戻して表示します（呼び出し側は `v = f(..)`）。型情報がなく、先頭引数への連続した書き込みとそのポインタの返却が確認できる関数には、sret の候補を注記します。

GUI では中央の `Decompile` タブで見られます。関数名をクリックするとその関数へ移動し、行をクリックすると逆アセンブルの該当アドレスが選ばれます（逆に、逆アセンブルで選んだ命令に対応する行がハイライトされます）。整数型の表記（`int` / `long` ...）はバイナリから判定したデータモデル（LP64 / LLP64 / ILP32）に従い、`Decompile` タブのセレクタで切り替えられます。関数名・データ名の変更や AI の仮ラベル（`name?`）、スタック変数の名前も反映されます。変数名はダブルクリックで付けられます。

`bunkai decompile --standalone <file> [関数]` は、型・構造体・参照する関数やグローバル変数の宣言をそろえた、単体でコンパイルできる C を出力します（x86-64 の ELF / PE で確認）。グローバル変数は宣言だけなので、それを読むコードはリンクできません。リフトできなかった命令と解けていないジャンプテーブルは `__bunkai_*` の呼び出しとして残ります。

ポインタの使われ方から構造体を復元し、呼び出し先の引数・戻り値を通じて関数の間で同じ構造体を共有します。構造体名・フィールド名・フィールドの型（同じ幅の C の数値型かポインタ）はダブルクリックで編集でき、その構造体を使う全ての関数に反映されます。共有のために、最初のデコンパイルでは全関数を解析します（1,800 関数の Go バイナリで約 20 秒。4,000 関数を超えるバイナリでは共有せず、関数ごとに復元します）。LLVM の `opt` が PATH にあるか、feature `llvm` が必要です。

LLVM IR の最適化中に、定数伝播と整数比較の制約解析で結果が確定する分岐を簡約し、到達不能コードを除去します。たとえば、先行する分岐で `a < b` と `b < c` が成立していれば、その経路では同じ符号規則の `a < c` が成立します。最適化した IR から if / while / switch を復元し、疑似 C を出力します。構造にできない箇所は `goto` とラベルで残します。

```sh
bunkai decompile samples/hello_x64.elf fib          # 疑似 C
bunkai decompile samples/hello_x64.elf main --ast   # AST（デバッグ用）
bunkai decompile samples/hello_x64.elf fib --addrs  # 各行の元になった機械語のアドレスを左に表示
bunkai decompile samples/hello_x64.elf fib --types fixed   # int32_t 形式（既定は auto：int / long など）
bunkai decompile --all /bin/ls                      # 全関数：失敗数・未定義変数・goto の数
```

```c
int64_t fib(int64_t rdi) {
    int64_t v1, v2;

    if ((int32_t)rdi > 1) {
        v2 = fib((uint32_t)(rdi - 1));
        v1 = v2 + fib((uint32_t)(rdi - 2));
    } else {
        v1 = rdi;
    }
    return (uint32_t)v1;
}
```

最適化には LLVM 18 を使います。リリースの実行ファイルとインストーラには LLVM が静的リンクされていて、別に入れる必要はありません（[ADR-0046](docs/adr/0046-link-llvm-statically-into-the-release-binaries.md)）。

自分でビルドするときは、次のどれかを選びます。変換だけなら LLVM は要りません。

- `task build:llvm` / `task app:build:llvm`：LLVM を静的リンクした CLI / インストーラを作ります（feature `llvm-static`）。`LLVM_SYS_181_PREFIX` に静的ライブラリ付きの LLVM 18（Linux は `llvm-18-dev`）があればそれを使い、なければ `task llvm:build` が LLVM をソースから `.llvm/` にビルドします（Windows 向け。CMake・Ninja・MSVC のビルドツールが要り、初回は 1 時間ほどかかります）。
- `cargo build --features llvm`：`libLLVM` を動的にリンクしてプロセス内に組み込みます（`llvm-18-dev` が必要。開発・テスト用）。
- feature なし：PATH に `opt`（LLVM 18）があればそれを呼びます。

### Java のデコンパイル

class / JAR / JMOD の `decompile` は、Java 風のコードを出力します（LLVM は不要です）。
JMOD 1.0 の `classes/` と、fat JAR に含まれる最大 4 階層の JAR を読み込めます。展開量は内側の JAR を含めて合計 512 MiB までです。
`javac -parameters` で保存した引数名はデバッグ情報がなくても復元し、宣言された例外は `throws` に表示します。

APK は `bunkai apk <file>`（`--format json` も可）で、`classes*.dex`・`lib/<abi>/*.so` の一覧と、バイナリ XML の `AndroidManifest.xml` を復号した内容（パッケージ、SDK、権限、コンポーネントと公開状態、起点の Activity）を表示します。中の `.so` は `bunkai funcs app.apk!/lib/arm64-v8a/libx.so` のように `!/` でエントリを指定すると、他のコマンドでもそのまま解析できます（`bunkai apk app.apk --extract <entry> --out <file>` で取り出すこともできます）。

`bunkai dex <file>` は DEX（または APK 内のすべての `classes*.dex`）のクラス・フィールド・メソッドを一覧し、`--disasm` で Dalvik のバイトコードを逆アセンブルします（定数文字列・型・フィールド・呼び出し先を解決して表示。クラス・フィールド・メソッドのアノテーションと静的フィールドの初期値も出し、`--disasm` には行番号が付く。`--class` / `--method` で絞り込み、`--format json` も可）。`funcs` / `disasm` / `xrefs` / `strings` など他のコマンドでも、`.dex` と `.apk` をそのまま開けます（APK は全 `classes*.dex` を 1 つのプログラムとして扱い、CFG には `try/catch` の辺も出ます）。`decompile` は DEX も Java 風のコードにします（レジスタの型を使い方から推定し、`try/catch/finally` と `synchronized` まで復元。ラムダは `(x) -> …` に戻します）。

APK を GUI（または `/api/package`、MCP の `package` / `package_select`）で開くと、ヘッダーの「パッケージ…」にマニフェスト（権限、コンポーネントと公開状態、`debuggable` などの設定）と中身の一覧が出ます。解析の対象は、すべての DEX、1 つの DEX、`lib/<abi>/*.so` から切り替えられます。

```sh
bunkai decompile samples/java/hello.jar Hello.fib
```

- `if` / ループ / `switch`、`&&` / `||`、三項演算子、文字列の連結、ラムダ（`Hello::lambda$main$0`）を復元します。
- 例外テーブルから `try` / `catch` / `finally` と `synchronized` を復元します。
- ローカル変数の値の範囲と偶奇から、必ず同じ方向に進むと証明できる分岐（難読化で挿入される条件など）を取り除き、元の条件をコメントに残します。
- `javac -g` などのデバッグ情報があれば、変数名を使います。
- 復元した `try` の範囲が例外テーブルと一致しない場合は、ハンドラのコードを本体の後に、対象の範囲を示すコメントを付けて出力します。
- そのまま再コンパイルできるコードではありません（構造化できない箇所は `goto` になります）。

### AI に名前を推測させる（`bunkai label`）

ストリップされたバイナリの `sub_1189` のような関数に、AI（Claude）が推測した仮の名前を付けます。

```sh
ant auth login        # または ANTHROPIC_API_KEY を設定
bunkai label firmware.elf                    # 最大 50 関数。結果は firmware.elf.bunkai.json に保存
bunkai label firmware.elf --limit 200 --min-confidence 0.5 --effort high
bunkai label --eval samples/hello_x64.elf    # シンボルを隠して推測させ、本物の名前と比べる（保存しない）
```

- 推測の材料は関数ごとに、基本ブロック単位のコード（呼び出し先・文字列・グローバルを名前に置き換えたもの）、分岐とループの構造、呼び出し元と呼び出し先、スタック変数、参照しているグローバルです。
- コールグラフを呼ばれる側から順にたどるので、呼び出し先に付けた仮の名前が、呼び出し元を推測する手がかりになります。
- 結果は確信度（0〜1）と根拠つきの「仮の名前」として保存され、GUI では斜体の `name?` で表示されます。インスペクタの Accept で確定（通常の名前になる）、Reject で破棄します。シンボルや人が付けた名前は上書きしません。
- モデルは `claude-opus-5-5`（`--model` で変更可）。混雑時にはサーバ側で別モデルにフォールバックします（`--no-fallbacks` で無効）。`ANTHROPIC_BASE_URL` で互換ゲートウェイも使えます。
- MCP の `naming_context` / `suggest_name` を使えば、Claude Code などのエージェントが同じ仕組みで名前を付けることもできます。

## 構成

```
crates/
  bunkai-core/         解析エンジン（ローダ、逆アセンブラ、関数/CFG/xref 解析）
  bunkai-service/      UI 向けの処理（セッション、アノテーション、型付きの応答）
  bunkai-api/          UI が使う HTTP API とその OpenAPI 定義
  bunkai-debug/        デバッグ接続（GDB リモートプロトコル、UART、TCP / シリアルの通信路）
  bunkai-mcp/          MCP サーバ（AI エージェント向けのツール）
  bunkai-ai/           Claude API のクライアントと、仮の名前付け（bunkai label）
  bunkai-llvm/         LLVM IR へのリフト（x86-64 / AArch64 / RISC-V）と、LLVM による最適化
  bunkai-lang/         言語プロファイル：検出・呼び出し規約・デマングル・イディオム書き換え
  bunkai-emu/          サンドボックス内で 1 命令ずつ実行するエミュレータ（RV32IMAC / RV64IMAC、ARM64・x86-64 の整数・SIMD・浮動小数点命令の一部）。GUI へは WebAssembly で組み込む
  bunkai-vuln/         脆弱性解析（検出結果の型、SARIF 出力、リフトした IR の検出器、Python のソースの規則）
  bunkai-decomp/       最適化後の IR から AST（構造化）と疑似 C を作る（LLVM にも解析エンジンにも依存しない）
  bunkai-rewrite/      表示直前の AST を、命令アドレスとの対応を保ちながら読みやすくする
  bunkai-flow/         言語に依存しない解析の土台：解析 IR、CFG（支配木・ループ）、データフローの枠組み
  bunkai-python/       Python スクリプト用の PyO3 拡張
  bunkai-py/           Python のソースを解析 IR に変換する（tree-sitter で構文解析）
  bunkai/              CLI + ブラウザ版のサーバ。app/dist を埋め込む
app/                   フロントエンド（bun + Vite + React + TypeScript + zustand）
  openapi.json         API の定義（`task api` で生成）
  src/api.ts           通信層：定義から作った型を使う HTTP クライアント
  src/components/      シンボル一覧、リスティング、関数グラフ、コールグラフ、Hex、インスペクタ
  src/graph/           グラフのレイアウト（Sugiyama 方式の簡易版）とパン/ズーム
  src-tauri/           デスクトップアプリ（Tauri 2）。API を `bunkai:` スキームで提供する
tools/openapi/         API の定義から TypeScript の型を作る
samples/               テスト用バイナリ（build.sh で再生成：gcc / clang / lld / llvm-dlltool と JDK が必要）
```

React の UI は 1 つのコードで、デスクトップ版とブラウザ版の両方に対応しています。どちらも同じ HTTP API（`bunkai-api`）を呼びます（デスクトップ版はポートを開かず、プロセス内で処理します）。バイナリの読み込みからコードを復元するまでの流れと、各クレートの実装ガイドは [アーキテクチャ概要](docs/architecture.md) を参照してください。

## 性能の目安

31 MB の ELF（CPython、関数 46,000 個）を 4 コアで約 4 秒で解析します。

## ロードマップ

今後やることは [TODO.md](TODO.md) で管理しています。設計上の決定とその理由は [docs/adr/](docs/adr/README.md) にあります。

## ライセンス

[MIT License](LICENSE-MIT) と [Apache License 2.0](LICENSE-APACHE) のデュアルライセンスです。どちらか好きな方を選べます（[ADR-0064](docs/adr/0064-dual-license-under-mit-or-apache-2.md)）。同梱する依存ライブラリのライセンスは [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) にあり、デスクトップ版 / ブラウザ版の「情報」画面からも読めます。
