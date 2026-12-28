# bunkai-vuln

リフトした LLVM IR と、Python のソースファイルを調べて、脆弱性の候補を CWE・場所・根拠・確信度つきで報告します。ネイティブのバイナリでは、逆アセンブルや疑似 C の文字列ではなく、`bunkai-llvm` が作った IR（最適化できれば最適化後）を `bunkai-decomp` の IR パーサで読んで解析します。

組み込みの検出器は [detectors.rs](src/detectors.rs) と [memory.rs](src/memory.rs) にあります。ほかの検出は [TODO.md](../../TODO.md) の「脆弱性解析」にあります。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

1. [lib.rs](src/lib.rs) の `Finding` が検出結果です。CWE の番号、重大度（`Severity`）、確信度（0.0〜1.0）、場所（`Location`）、根拠（`Evidence`）を持ちます。根拠は、該当の IR と機械語の命令、要約、値がたどった経路（`TraceStep`：源・伝播・分岐・呼び出し・戻り・到達点）です。
2. `Detector` トレイトが検出器です。関数ごとに `check_ir`（`IrContext` から IR と、IR の命令に対応する機械語のアドレスを引ける）、プログラム全体で 1 回 `check_program` が呼ばれます。
3. `Scanner` が対象の関数を並列にリフトし、`detect-ir` ステージが関数ごとの `llvm-ir` を最適化して検出器に渡します。結果は、確信度と CWE で絞り、アドレスの順に並べ、関数名を付けます。JVM など IR のないものは対象外です。
4. `VulnPass` は同じ処理を解析パス（`AnalysisPass`）として提供します。結果は `Program::artifacts` の `vuln.findings` に入ります。
5. [sarif.rs](src/sarif.rs) が結果を SARIF 2.1.0 に変えます。根拠の経路は `codeFlows` になります。

## 組み込みの検出器

| ルール | CWE | 内容 |
|---|---|---|
| `banned-function` | 242 | `gets`。確信度 0.95 |
| `unbounded-copy` | 120 | `strcpy` `stpcpy` `strcat` `wcscpy` `wcscat` `sprintf` `vsprintf`。コピー元が定数の文字列（長さが分かる）や数値だけの書式なら確信度を下げる（0.2〜0.3）。そうでなければ、値の出どころ（引数・入力関数の戻り値など）で 0.55〜0.85 |
| `format-string` | 134 | `printf` 系（`vprintf` `fprintf` `snprintf` `syslog` `asprintf` と `_chk` 版など）の書式が定数でない。定数は、データ領域（書き込めない）の文字列を指すものと、`gettext` で翻訳した定数 |
| `stack-overflow` | 121 | スタックのバッファへの書き込みで、長さが定数のもの（`strcpy` `stpcpy` `sprintf`（変換のない書式） `memcpy` `memmove` `memset` `strncpy` `fgets` `read` `recv` `fread`）。コピー先が `%frame` の中のどこかと、フレームの終わり（呼び出し元のスタックの始まり）までの距離を求め、長さがそれを超えれば確信度 0.9。超えないときは、フレームの中で次に番地を取られている物までの距離（8 バイト以上）を見て、超えれば 0.5 |
| `heap-overflow` | 122 | `malloc` / `calloc` の戻り値（定数の大きさ）に、それより長い書き込み（`stack-overflow` と同じ関数）。確信度 0.85 |
| `command-injection` | 78 | `system` `popen` `exec*` の命令が定数でない。確信度は値の出どころ（`format-string` と同じ） |
| `unbounded-scan` | 120 | `scanf` 系の `%s` `%[` に幅がない（`*` の読み捨ては除く）。`scanf` / `fscanf` は 0.8、`sscanf` は 0.45 |
| `insecure-temp` | 377 | `mktemp`（0.9）、`tmpnam`（0.85）、`tempnam`（0.8） |
| `use-after-free` | 416 | `free` の後に（CFG で行ける道で）同じポインタを読み書きする、ライブラリ関数（`strlen` `memcpy` `puts` など）に渡す（0.7〜0.75）。プログラム自身の関数に渡す場合は、引数の数が分からず使わないレジスタの古い値と区別できないので 0.4 |
| `double-free` | 415 | `free` の後に同じポインタをもう一度 `free` する。0.85 |
| `allocation-overflow` | 190 | `malloc` / `realloc` などの大きさが `mul` / `shl` の結果で、変数の因数が値の出どころを持つもの。32 ビットの積（`and 0xFFFFFFFF` で切られるもの）は 0.45 + 0.4×出どころ、64 ビットは 0.15 + 0.35×出どころ。因数を比較する `icmp` があれば半分、コンパイラの `*.with.overflow` があれば報告しない |

引数の値は、コピー・キャスト・`phi`・`select`・オフセットの加算をたどって出どころまで戻ります（`Evidence::path`）。出どころごとの確信度は、入力を返す関数（`getenv` `fgets` `read` など）が 0.9、関数の引数が 0.7、そのほかの呼び出しが 0.6、メモリからの読み出しが 0.5、不明が 0.4 です。

## 汚染解析

検出器は 1 つの関数の中だけを見るので、値の出どころが関数の引数やメモリで止まります。そこで、`command-injection`・`format-string`・`unbounded-copy` の指摘は、プログラム全体の流れを見て確信度を付け直します（[taint/mod.rs](src/taint/mod.rs)、[ADR-0069](../../docs/adr/0069-follow-native-values-through-memory-objects.md)、[ADR-0070](../../docs/adr/0070-keep-the-contents-of-native-memory-by-byte-offset.md)）。

1. [taint/lower.rs](src/taint/lower.rs) が、各関数の IR を `bunkai-flow` の解析 IR に下ろします。メモリは、フレームの一部・グローバル変数・引数の先・番地の分からないポインタの先に分け、それぞれの中身を 1 つの変数にします。中身はバイト位置ごとに分けるので、構造体のフィールドは区別されます。関数が自分で変数に入れたポインタは、その先もたどります。
2. カタログ [native.txt](catalog/native.txt) が、C のライブラリ関数の働き（`read` は 2 番目の引数の先に入力を書く、など）を持ちます。書式が定数なら、文字列の変換（`%s` など）に対応する引数だけを追います。
3. 指摘のある関数と、その呼び出し元・呼び出し先、同じグローバル変数を使う関数だけを `bunkai-flow` で解き、指摘ごとに次のどれかにします。

| 分かったこと | 確信度 |
|---|---|
| 外からの値が届く（`getenv` `read` `recv` `fgets` `main` の `argv` など） | 0.9 以上。`unbounded-copy` は 0.85 以上で、コピー元の `strlen` を測っていれば変えない。根拠の経路は、入力元・途中の呼び出し・到達点になる |
| 定数と数値だけでできている | 0.2 以下。すべての呼び出し元を見て分かったときは 0.3 以下 |
| 分からない（カタログにない関数、関数ポインタ、番地がデータに入っているグローバル変数などを通る） | 変えない |

関数がエクスポートされているか、番地がデータやコードに現れるときは、見えていない呼び出し元があるとみなし、「定数だけ」とは判断しません。グローバル変数は、呼び出しの順序を見ずに、プログラムのどこかで入力が書かれていれば入力とみなします。最適化した IR が要るので、LLVM がないときと `--raw-ir` では行いません。

確認したこと：`-O0` の x86-64 のスイートで、確信度 0.9 以上の検出は、CWE-78 の 13 件と CWE-134 の 6 件のすべて、誤検出は 0 件。所要時間は、グローバル変数を追う前の版と比べて、`/bin/bash`（2,529 関数）で約 23 秒が 25〜28 秒、`python3.12`（8,409 関数）で 13〜33 秒増（元は 77〜105 秒）、メモリは `python3.12` で 0.9 GB が 1.6 GB になります。その後、データフローのエンジンを並列にし（16 コアの機械で 8 スレッド）、エンジンの時間は `/bin/bash` で約 7 秒が 2.5 秒、`python3.12` で約 36 秒が 9 秒になりました。結果は同じです。

見つけられないもの：メモリから読んだポインタの先（`list->next->name`）、グローバル変数を定数で上書きした後かどうか、外から来た長さ、バッファの本当の大きさ（バイナリには残らないので、フレームの終わりまでと隣の物までの距離で見積もる。隣が下に置かれた小さなあふれ）、長さが定数でない書き込みと添字による書き込み。

## 評価

[eval.rs](src/eval.rs) が、ラベル付きのテストスイートで検出器を採点します。形式は NIST の Juliet テストスイートと同じで、`CWE<n>_<名前>_<番号>.c` が 1 つのテストケース、名前に `bad` を含む関数が欠陥のあるもの、`good` を含む関数が安全に直したものです。

- 欠陥のあるケースは、その `bad` の関数（呼び出し先の `badSink` を含む）のどれかに、そのケースの CWE（か、それを含む CWE。120 は 121・122・124・126・127 を含む）の指摘があれば「検出」とします。
- 安全な関数（`goodG2B` など。呼ぶだけの `..._good` は数えない）に指摘があれば「誤検出」とします。
- 確信度のしきい値ごとに、検出率、誤検出率、適合率（検出 ÷ (検出 + 誤検出)）を CWE ごとに出します。

実行は `bunkai vuln-eval <スイートのディレクトリ>`（`task vuln:eval -- <ディレクトリ>`）です。各ケースを `-DINCLUDEMAIN` で実行ファイルにビルドして（既定は `gcc -O0 -fno-builtin`。`--cc` と `--opt` で変える。`testcasesupport/` のヘッダと `.c` を使う）、スキャンして採点します。ビルドできなかったケースは `skipped` に理由つきで残ります。リポジトリには、このレイアウトで書いた小さなスイート（[samples/vuln_eval](../../samples/vuln_eval)）が入っていて、テストで使っています。

Python のケースは、`CWE<n>_<名前>_<番号>.py` のファイルか、同じ形の名前のフォルダ（複数のファイルと、バージョンが関わるときの `requirements.txt`）です。ビルドせずにそのままスキャンします。リポジトリのスイートは [samples/vuln_eval_py](../../samples/vuln_eval_py) です。ケースを書くときの決まりは次のとおりです。

- 指摘は、それを囲む `bad` / `good` の関数のうち最も内側のものに数えます。クラスも関数と同じに扱うので、`BadHandler` のメソッドの指摘は `BadHandler` のものになります。どれにも囲まれない指摘は数えません。
- 値が関数をまたぐとき、指摘の場所は、外からの値を渡す呼び出し元になることがあります。呼び出し元と呼び出し先の両方に `bad` / `good` を付けます。
- `_good` で終わる名前は「呼ぶだけの関数」として数えないので、`good_quoted` のように書きます。
- 今の見逃しと誤検出は、`bunkai-service` の `tests/vuln.rs` が一覧（`MISSED`・`FALSE_ALARMS`）で持ちます。直したら一覧から消します。

`opt` が `strcpy` を `memcpy` に、`printf("x\n")` を `puts` に書き換えて、探している呼び出しが消えないように、スキャンでは呼び出しに `nobuiltin` を付けてから最適化します。

`bunkai vuln --decompiled` で両方の規則が選ばれた場合、`Scanner::scan_with_ir` が最適化前の IR をデコンパイラにも渡します。診断だけが `nobuiltin` を付け、デコンパイラは通常の最適化を使います。生の IR は関数の処理中だけ保持します。旧パスの `ir.llvm` は行とアドレスを結ぶ位置情報を持たないので、診断だけに使います。集計の `analyzed_functions` は従来どおり各経路で成功した件数の合計です（[ADR-0079](../../docs/adr/0079-share-llvm-ir-before-optimization.md)）。

## 結果の出自

`Finding::provenance`（`Provenance`）が、結果が何から作られたかを持ちます（[ADR-0037](../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md)）。

- `binary`：バイナリの機械語（リフトした IR）。場所はアドレス。
- `original`：渡されたソース。場所はファイルの範囲（`span`）。
- `recovered`：デコンパイラが作ったソース（不完全）。場所は文のアドレスとデコンパイル結果の行。規則の確信度に 0.9 を掛ける（`Provenance::adjust`）。

出自は、API の応答（`provenance`）、SARIF の `properties.provenance`、GUI の詳細（機械語以外のとき）に出ます。ソースのステージ（`vuln_route.rs`）は、`source-files` の成果物が持つ出自を結果に付けます。

## ソースファイル

[source.rs](src/source.rs) が、Python のソースを調べる規則を持ちます（[ADR-0029](../../docs/adr/0029-scan-script-sources-for-vulnerabilities.md)）。結果の場所は、アドレスではなくソースの範囲（`Location::span`：ファイル・行・列）です。SARIF では artifact の `region` になります。

- 規則（`SourceRule`）は対象言語と入力を宣言します。言語と `--cwe` で絞ってから、必要なステージだけを実行します。`Needs::Syntax` はソースと構文木、`Needs::AnalysisIr` はソース・解析 IR・パッケージ情報を使う既存の規則群です。たとえば `--cwe 798` では IR を作りません。
- `Needs::Inputs { required, check }` では、`required` に `&[Need::One(FILES), Need::Any(&[AST, ANALYSIS_IR])]` を指定すると、ソースと、経路が用意できる最初の候補を受け取れます。`check` には宣言順に `Input::Files` と `Input::Ast` または `Input::AnalysisIr` を渡します。両方の候補がある場合も実行は 1 回です。すべての入力を揃えられなければ経路の計画時にエラーを返します。規則の一覧を指定して実行する入口は `bunkai_service::vuln_route::scan_files_with_rules` です（[ADR-0080](../../docs/adr/0080-declare-source-rule-inputs.md)）。
- 構文木の規則（`bunkai-py` の `syntax.rs`）：`hardcoded-credential`（CWE-798。代入・キーワード引数・辞書の項目・`==` での比較に書かれた秘密。`password` `secret` `api_key` など、名前が秘密を指すもの。`PASSWORD_ENV` のような変数名や `https://` を含む値、空文字、説明文は除く。テストのファイルでは、16 文字以上で英字と数字を含む、鍵らしい値だけを報告する）、`weak-random-secret`（CWE-338。秘密を作る代入や関数の戻り値に `random` モジュールを使う。`random.SystemRandom` と `secrets` は対象外）。次の 3 つはテストのファイル（`test_*.py`・`tests/` など）では調べません。
  - `assert-security-check`（CWE-703）：`assert user.is_admin` のように、権限・認証・秘密の確認を `assert` で書いたもの（`python -O` で消える）。型を絞るだけの `assert x is not None` は除く。
  - `timing-unsafe-comparison`（CWE-208）：秘密を `==` / `!=` で変数や呼び出しの結果と比べるもの。確認用の 2 つ目の入力（`password2` など）との比較と、`__eq__` の中は除く。
  - `bind-all-interfaces`（CWE-1327）：`0.0.0.0`・`::`・空文字のアドレスで待ち受けるもの。タプルで渡したポート 0 は除く。
- データフローの規則は `bunkai-py` のカタログ（`catalog/python.txt`）の規則です。依存のマニフェスト（`requirements.txt` など）があれば、`manifests` ステージがパッケージとバージョンを読み、危険なバージョンのときだけ報告する規則に使います（[bunkai-py](../bunkai-py/README.md)）。
- ネイティブ側の検出器は `Detector::languages()`（既定は `native` と `jvm`）で対象の系統を宣言し、`Scanner` はプログラムの系統に合うものだけを走らせます。

## デコンパイル結果

[recovered.rs](src/recovered.rs) が、デコンパイラの AST（不完全なソース）を調べる規則を持ちます（[ADR-0037](../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md)）。リフトした IR の検出器とは別で、`bunkai vuln <binary> --decompiled` のときだけ走ります（全関数をデコンパイルするので時間がかかります。`/usr/bin/python3` で約 1 分半）。

- `hardcoded-credential`（CWE-798）：`mysql_real_connect` / `ssh_userauth_password` / `PQsetdbLogin` のパスワード引数が文字列定数（確信度 0.8）。`strcmp` / `strncmp` / `strcasecmp` / `memcmp` の比較相手が、パスワードらしい定数（確信度 0.4）。パスワードらしい定数は、区切り（`_` `-` `.` `:`）を含まず、英小文字・英大文字・数字・記号（`!@#$%^&*`）の 3 種類以上を含む 6〜32 文字。オプション（`--help`）、キーワード（`secp256r1` `base64`）、メッセージは除く。`admin123` のような弱いものは見逃す。
- `predictable-seed`（CWE-337）：`srand` / `srandom` / `srand48` の引数が `time` / `getpid` / `clock` などの呼び出しを含む（`time` は 0.75、そのほかは 0.6）。
- 結果の場所は、文のアドレス（`Stmt::Loc` から）と、デコンパイルした文字列の行（`span`：`decompiled:<関数名>` の行・列）の両方です。SARIF ではバイナリの artifact のアドレスとして出します（`decompiled:` はファイルではないので `region` にしません）。
- ステージは `bunkai-service` の `decompile/route.rs` の `detect`（AST と印字した文字列の 2 つを入力にする）です。

## バイナリの診断の経路

`bunkai-service` の `vuln_route::scan_program` が、プログラムの系統（ネイティブ・バイトコード）と `--cwe` に合う規則を選び、その規則が必要とするステージ（`ir-scan`、`--decompiled` のとき `recovered-scan`）だけを走らせて、1 つの結果にまとめます（ソースの診断と同じ `report` が終点です）。たとえば `--decompiled --cwe 337` では、IR の検出器のためにプログラム全体をリフトすることはしません。

## 使う側

- CLI：`bunkai vuln <file> [関数] [--min-confidence 0.5] [--cwe 134] [--format text|json|sarif] [--raw-ir] [--decompiled]`。`<file>` が `.py` のファイルかディレクトリのときは、ソースの規則で調べる（関数は指定できない。隠しディレクトリと `site-packages` などは見ない。依存のマニフェストは、ディレクトリならその中、ファイルなら同じディレクトリから読む）
- API：`GET /api/vulns`（`target` `min_confidence` `cwe`）、`GET /api/vulns/sarif`
- API と MCP は、ソースのツリーを開いているときはソースの規則で調べます（[ADR-0068](../../docs/adr/0068-open-source-trees-as-a-second-kind-of-target.md)）
- MCP：`vulns` ツール（`format` は `text` `json` `sarif`）
- 窓口は `bunkai-service` の `Service::vulns` / `Service::vulns_sarif` です。API の応答はすべて英語です。
