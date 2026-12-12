# bunkai-vuln

リフトした LLVM IR を調べて、脆弱性の候補を CWE・場所・根拠・確信度つきで報告します。ネイティブのバイナリでは、逆アセンブルや疑似 C の文字列ではなく、`bunkai-llvm` が作った IR（最適化できれば最適化後）を `bunkai-decomp` の IR パーサで読んで解析します。

今は骨組みだけで、組み込みの検出器はありません（`Scanner::builtin()` は空です）。検出器の追加は [TODO.md](../../TODO.md) の「脆弱性解析」にあります。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

1. [lib.rs](src/lib.rs) の `Finding` が検出結果です。CWE の番号、重大度（`Severity`）、確信度（0.0〜1.0）、場所（`Location`）、根拠（`Evidence`）を持ちます。根拠は、該当の IR と機械語の命令、要約、値がたどった経路（`TraceStep`：源・伝播・分岐・呼び出し・戻り・到達点）です。
2. `Detector` トレイトが検出器です。関数ごとに `check_ir`（`IrContext` から IR と、IR の命令に対応する機械語のアドレスを引ける）、プログラム全体で 1 回 `check_program` が呼ばれます。
3. `Scanner` が対象の関数をリフトして最適化し、IR を読んで検出器に渡します。結果は、確信度と CWE で絞り、アドレスの順に並べ、関数名を付けます。JVM など IR のないものは対象外です。
4. `VulnPass` は同じ処理を解析パス（`AnalysisPass`）として提供します。結果は `Program::artifacts` の `vuln.findings` に入ります。
5. [sarif.rs](src/sarif.rs) が結果を SARIF 2.1.0 に変えます。根拠の経路は `codeFlows` になります。

## 使う側

- CLI：`bunkai vuln <file> [関数] [--min-confidence 0.5] [--cwe 134] [--format text|json|sarif] [--raw-ir]`
- API：`GET /api/vulns`（`target` `min_confidence` `cwe`）、`GET /api/vulns/sarif`
- MCP：`vulns` ツール（`format` は `text` `json` `sarif`）
- 窓口は `bunkai-service` の `Service::vulns` / `Service::vulns_sarif` です。API の応答はすべて英語です。
