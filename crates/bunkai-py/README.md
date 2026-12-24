# bunkai-py

Python のソースを、`bunkai-flow` の解析 IR に変換するフロントエンドです（方式は [ADR-0028](../../docs/adr/0028-analyze-vulnerabilities-on-a-shared-analysis-ir.md)・[ADR-0029](../../docs/adr/0029-scan-script-sources-for-vulnerabilities.md)、構文解析は [ADR-0030](../../docs/adr/0030-parse-script-sources-with-tree-sitter.md)）。

[全体の処理フロー](../../docs/architecture.md)

## 使い方

`lower(&[Source { path, text }])` が `Lowered` を返します。

- `unit`：解析 IR（`bunkai_flow::Unit`）。ファイルごとに 1 つのモジュールができ、トップレベルのコードは `<module>` という関数に入ります。`def`・クラスの本体・`lambda` は、それぞれ別の関数です。
- `syntax_errors`：構文として読めなかった範囲。この部分は飛ばして、ほかを変換します（tree-sitter は構文エラーのあとも解析を続けます）。構文木の深さが `MAX_DEPTH`（2,000）を超えるファイルは、再帰でスタックを使い切らないように、全体を飛ばします。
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

## 呼び出しの解決とコールグラフ

[resolve.rs](src/resolve.rs) が、変換したユニットの呼び出しを解決します。`call_graph(&lowered)` が `bunkai_flow::CallGraph` を返し、`analyze(&lowered)` がさらに関数要約とデータフロー（`bunkai_flow::analyze`）まで実行します。

- **ファイルをまたぐ `import`**：モジュールはパスの末尾で引きます（`proj/pkg/util.py` は `util`・`pkg.util`・`proj.pkg.util`）。`from util import run as r` や `import util; util.run()` のように、`Symbol::origin` にある完全修飾名から、ツリーの中の関数・クラス・クラスのメソッドを探します。相対 `import`（`.helpers`、`..helpers`、`from . import x`）は、`__init__.py` のあるパッケージを基準に解決します。
- **クラスの階層**：基底クラスは `Function::bases` にあります。メソッドは、自分のクラス、基底クラスの順（左から深さ優先）で探します。受け手の型が分かるのは、`self`、コンストラクタの呼び出しの結果（単純なコピーをたどる）、`super()` の 3 つです。受け手が分かるときは、サブクラスの上書きも 0.6 の確信度で辺にします。
- **クラスの呼び出し**：`__init__`（基底クラスのものを含む）への辺で、`constructor` と `bound` が付きます。`__init__` のないクラスには辺を作りません。
- **受け手が分からない `obj.name()`**：同じ名前のメソッドが 5 つ以下なら、確信度 0.4 の辺にします。それを超える名前は何も言えないので、辺を作りません。
- 解決できなかった呼び出しは、辺を作りません。要約では外の関数の呼び出し（`Callee` の名前、メソッドは `.name`）として扱います。
- `analyze` は、確信度が 0.5 未満の辺を要約の計算から外します（`analyze_with` で変えられます）。名前だけで選んだ辺を入れると、関係のない関数がつながって、再帰のグループと流れが膨らむためです（標準ライブラリで、最大の再帰グループが 472 関数）。戻り値のグラフには、外した辺も残ります。

近似は [resolve.rs](src/resolve.rs) の先頭に書いてあります（`@staticmethod` / `@classmethod` の扱い、C3 でない解決順、同じ末尾のモジュールは先のファイルを選ぶ、など）。

## 脆弱性の検出

`scan(&lowered)` が、データフロー（カタログを `Policy` にして実行）から検出結果（`bunkai_flow::TaintFinding`）を作り、確信度の高い順に返します。カタログは [catalog/python.txt](catalog/python.txt) です（`python_catalog()`）。

- **入力元**：`input`、`sys.argv`、`os.environ`、`flask.request.*`、ソケットの `.recv`、リクエストハンドラの `self.rfile`、`request` という名前の引数（Django などのビュー）など。
- **ルートの引数**（[routes.rs](src/routes.rs)）：`@app.route("/<name>")` のような URL の部分（Flask・Bottle・Sanic。`<int:id>` のように文字列にならない変換は除く）と、FastAPI のビューの引数（型が `int`・`UUID`・`Enum` などのもの、`Depends(...)`、`pattern=` 付きは除く。プログラムのどこかで `fastapi` を import しているときだけ）。
- **無害化**：`int`、`shlex.quote`、`html.escape`、`os.path.basename`、`werkzeug.utils.secure_filename` など。結果にラベルが残りません。SQLAlchemy や Django のクエリを組み立てるメソッド（`select().where(...)`・`.filter(...)`）は値をバインドするので、ここに含めます（`text(...)` は SQL 注入のシンク）。
- **`if` による検査**（[checks.rs](src/checks.rs)）：`if x in ALLOWED`、`if not re.fullmatch(r"[a-z]+", x): abort(400)`、`x.isalnum()`、`x == "a"` などを通ったあとの変数は、安全とみなします。リストは、書き下したもの、大文字の定数、`allowed_*` などの名前のものに限ります。`.*` のように何でも通すパターンは検査とみなしません。
- **シンクの規則**：コマンド注入（78。`subprocess.*` は `shell=True` のとき）、コード注入（94）、テンプレート注入（1336）、安全でないデシリアライズ（502。`yaml.load` は Loader がない古い版か、`yaml.Loader` などを渡すとき）、SQL 注入（89。クエリ文字列の引数だけ）、パスの結合（22）、SSRF（918）、オープンリダイレクト（601）、XSS（79）。
- **それだけで問題になる呼び出し（`check`）**：`verify=False`（295）、`app.run(debug=True)`（489）、弱いハッシュと暗号（327）、`tempfile.mktemp`（377）、JWT の検証なし（347）など。
- **バージョンの条件（`pkg=`）**：`yaml.load`（PyYAML 5.4 より前）、`numpy.load`（1.16.3 より前）、`torch.load`（2.6 より前）、`lxml.etree.fromstring`（5.0 より前）、`jwt.decode(verify=False)`（PyJWT 2.0 より前）などは、危険なバージョンのときだけ報告します。
- 実装は `bunkai-flow` にあります。ここにあるのは、Python の名前のカタログと、変換・呼び出しの解決につなぐ関数だけです。

## 依存のマニフェスト

[manifest.rs](src/manifest.rs) の `read_manifest` が、`requirements*.txt`（と `requirements/` の中の `.txt`）・`pyproject.toml`（PEP 621 / PEP 735 / Poetry）・`Pipfile.lock`・`poetry.lock`・`Dockerfile` の `pip install` から、パッケージとバージョンを `bunkai_flow::Packages` に集めます。`scan_with_packages(&lowered, &packages)` が、それに合わせてカタログを絞ります。

- 宣言されたバージョンがすべて条件に入るなら、そのまま報告します。すべて外れるなら報告しません。
- 範囲の一部だけが入るとき、バージョンが分からないとき、マニフェストがないときは、確信度を 0.7 倍にして報告します。
- 固定されたバージョン（`==`、ロックファイル）があれば、ゆるい範囲より優先します。
- `request` / `req` という名前の引数は、マニフェストがあるのに Web フレームワークが宣言も `import` もされていなければ、入力元にしません。
- 開発用・任意の依存も数え、環境マーカーと `!=` は無視します。

## これから

ソースとシンクのカタログを当てる汚染解析は [TODO.md](../../TODO.md) の「脆弱性解析」にあります。
