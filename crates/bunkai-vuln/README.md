# bunkai-vuln

リフトした LLVM IR を調べて、脆弱性の候補を CWE・場所・根拠・確信度つきで報告します。ネイティブのバイナリでは、逆アセンブルや疑似 C の文字列ではなく、`bunkai-llvm` が作った IR（最適化できれば最適化後）を `bunkai-decomp` の IR パーサで読んで解析します。

組み込みの検出器は [detectors.rs](src/detectors.rs) の 3 つです。ほかの検出は [TODO.md](../../TODO.md) の「脆弱性解析」にあります。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

1. [lib.rs](src/lib.rs) の `Finding` が検出結果です。CWE の番号、重大度（`Severity`）、確信度（0.0〜1.0）、場所（`Location`）、根拠（`Evidence`）を持ちます。根拠は、該当の IR と機械語の命令、要約、値がたどった経路（`TraceStep`：源・伝播・分岐・呼び出し・戻り・到達点）です。
2. `Detector` トレイトが検出器です。関数ごとに `check_ir`（`IrContext` から IR と、IR の命令に対応する機械語のアドレスを引ける）、プログラム全体で 1 回 `check_program` が呼ばれます。
3. `Scanner` が対象の関数を（全コアで並列に）リフトして最適化し、IR を読んで検出器に渡します。結果は、確信度と CWE で絞り、アドレスの順に並べ、関数名を付けます。JVM など IR のないものは対象外です。
4. `VulnPass` は同じ処理を解析パス（`AnalysisPass`）として提供します。結果は `Program::artifacts` の `vuln.findings` に入ります。
5. [sarif.rs](src/sarif.rs) が結果を SARIF 2.1.0 に変えます。根拠の経路は `codeFlows` になります。

## 組み込みの検出器

| ルール | CWE | 内容 |
|---|---|---|
| `banned-function` | 242 | `gets`。確信度 0.95 |
| `unbounded-copy` | 120 | `strcpy` `stpcpy` `strcat` `wcscpy` `wcscat` `sprintf` `vsprintf`。コピー元が定数の文字列（長さが分かる）や数値だけの書式なら確信度を下げる（0.2〜0.3）。そうでなければ、値の出どころ（引数・入力関数の戻り値など）で 0.55〜0.85 |
| `format-string` | 134 | `printf` 系（`vprintf` `fprintf` `snprintf` `syslog` `asprintf` と `_chk` 版など）の書式が定数でない。定数は、データ領域（書き込めない）の文字列を指すものと、`gettext` で翻訳した定数 |

引数の値は、コピー・キャスト・`phi`・`select`・オフセットの加算をたどって出どころまで戻ります（`Evidence::path`）。出どころごとの確信度は、入力を返す関数（`getenv` `fgets` `read` など）が 0.9、関数の引数が 0.7、そのほかの呼び出しが 0.6、メモリからの読み出しが 0.5、不明が 0.4 です。

見つけられないもの：書式やコピー元が複数の関数をまたいで渡されたとき（出どころは関数の引数で止まる）、コピー先の大きさとの比較（CWE-121 の検出器が担当する予定）。

## 使う側

- CLI：`bunkai vuln <file> [関数] [--min-confidence 0.5] [--cwe 134] [--format text|json|sarif] [--raw-ir]`
- API：`GET /api/vulns`（`target` `min_confidence` `cwe`）、`GET /api/vulns/sarif`
- MCP：`vulns` ツール（`format` は `text` `json` `sarif`）
- 窓口は `bunkai-service` の `Service::vulns` / `Service::vulns_sarif` です。API の応答はすべて英語です。
