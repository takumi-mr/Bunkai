# bunkai-py

Python のソースを、`bunkai-flow` の解析 IR に変換するフロントエンドです（方式は [ADR-0028](../../docs/adr/0028-analyze-vulnerabilities-on-a-shared-analysis-ir.md)・[ADR-0029](../../docs/adr/0029-scan-script-sources-for-vulnerabilities.md)、構文解析は [ADR-0030](../../docs/adr/0030-parse-script-sources-with-tree-sitter.md)）。

[全体の処理フロー](../../docs/architecture.md)

## 使い方

`lower(&[Source { path, text }])` が `Lowered` を返します。

- `unit`：解析 IR（`bunkai_flow::Unit`）。ファイルごとに 1 つのモジュールができ、トップレベルのコードは `<module>` という関数に入ります。`def`・クラスの本体・`lambda` は、それぞれ別の関数です。
- `syntax_errors`：構文として読めなかった範囲。この部分は飛ばして、ほかを変換します（tree-sitter は構文エラーのあとも解析を続けます）。
- `unsupported`：変換していない構文の種類と場所。値は不明として扱います。

## 実装をたどる

[lower.rs](src/lower.rs) の `Lowerer` が変換します。

1. 関数ごとに、まずスコープの束縛を集めてシンボルを宣言します（`collect_bindings`）。代入・`for`・`with ... as`・`except ... as`・`import`・`def` / `class`・`:=`・`global` / `nonlocal` が対象で、ネストした関数・クラス・`lambda`・内包表記の中は見ません。読むときの名前解決は `PythonScopes`（`bunkai-flow`）です。どこにも束縛のない名前は組み込みとして扱います。
2. 文を基本ブロックに変換します。`if` / `while` / `for`（`else` つき）/ `break` / `continue` / `try` / `except` / `else` / `finally` / `with` / `match` / `assert` / `raise` / `return` が対象です。`try` の本体のブロックは、`except` の振り分けのブロック（`Switch`）を例外の飛び先に持ちます。どれにも合わない例外は、`finally` か外側へ再送出します。
3. 式を三番地コードにします。呼び出しは `Callee` で表します。
   - `import` した名前と組み込みの名前は、`Callee::Named("os.system")` のように完全修飾名にします（`from m import n as x` の `x` も `m.n`）。
   - ほかの `obj.method(...)` は `Callee::Method`、それ以外は `Callee::Value` です。
   - キーワード引数は `kwargs` に名前つきで入れます（`**mapping` は名前 `**`）。
   - `os.environ` のように `import` した名前の属性を読むときは `Rvalue::Global` です。
   - リスト・タプル・辞書の生成と内包表記は、`<list>` や `<comprehension>` といった組み込みの呼び出しで表し、要素の値がそこへ流れ込むようにします。
   - f 文字列は、各部分を `+` でつなぎます。
4. 変換の近似は、[lower.rs](src/lower.rs) の先頭に書いてあります（`and` / `or` は短絡しない、`finally` を通らずに `return` / `break` / `continue` が飛ぶ、など）。

## これから

クラスの継承、ファイルをまたぐ `import` の解決、コールグラフ、関数要約、汚染解析は [TODO.md](../../TODO.md) の「脆弱性解析」にあります。
