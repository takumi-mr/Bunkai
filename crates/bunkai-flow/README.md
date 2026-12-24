# bunkai-flow

言語に依存しないプログラム解析の土台です（方式は [ADR-0028](../../docs/adr/0028-analyze-vulnerabilities-on-a-shared-analysis-ir.md)）。依存クレートはありません。フロントエンド（最初は Python）が解析 IR を作り、このクレートの CFG とデータフローで解析します。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

1. [ir.rs](src/ir.rs) が解析 IR です。
   - `Unit`：ファイル、スコープ、シンボル、関数をまとめたもの。`Unit::declared` は、そのスコープで直接宣言された名前を返します（名前の索引を持つので、シンボルが多くても速い。シンボルは `add_symbol` で足します）。シンボルの `origin` は、`import` した名前が指す完全修飾名です。
   - `Function`：基本ブロックの並び（クラスは、クラスのスコープを持つ関数で、基底クラスを `bases` に持ちます）（先頭がエントリ）。`Block` は `Stmt`（代入・呼び出し・コンテナへの書き込み。ソースの範囲 `Span` を持てる）と `Terminator`（`Goto` / `Branch` / `Switch` / `Return` / `Raise` / `Unreachable`）と、例外の飛び先 `handler`（`try` の `except` / `finally` のブロック）からなります。ブロックのどの文も例外を投げうるので、例外の辺はブロックの途中のどこからでも出ます。フロントエンドは `try` の範囲の境でブロックを分けます。`Raise` は `handler` に飛び、無ければ関数を出ます。
   - ポインタのある言語では、メモリの 1 かたまりごとに、中身を表す変数を作ります。`Call` の `refs`（`MemRef`）が「どの引数がどのメモリを指すか」、`Function::pointees` が「引数の先のメモリ」です。ポインタのない言語では空です（[ADR-0069](../../docs/adr/0069-follow-native-values-through-memory-objects.md)）。読み書き（`Rvalue::Load` / `Place::Memory`）と `MemRef` は、メモリの中のバイト位置の範囲を持ちます。`Function::shared` は、すべての関数が共有するメモリ（グローバル変数。位置は番地）です（[ADR-0070](../../docs/adr/0070-keep-the-contents-of-native-memory-by-byte-offset.md)）。
   - `Stmt::def` / `Stmt::uses` が、文の書き込む変数と読む変数を返します。
2. [scope.rs](src/scope.rs) が、名前の解決の規則です。言語ごとに違うので、`ScopeRules` トレイトで差し替えます。`Unit::resolve(&rules, scope, name)` が規則に従って名前を引きます。
   - `PythonScopes`：自分のスコープ、外側の関数、モジュールの順。クラスのスコープは中のメソッドからは見えない。`global` / `nonlocal` は宣言先へたどる。
   - `LexicalScopes`：自分のスコープから外側へ順にたどるだけ（C・Java・JavaScript の `let` など）。
   - ほかの言語（PHP の `global` / `use` など）は、フロントエンドが `ScopeRules` を実装します。
3. [cfg.rs](src/cfg.rs) が制御フローグラフです。
   - `Cfg`：前後の辺（通常の辺と例外の辺の両方）、`handler`、エントリから届くブロック、逆後順（reverse post-order）、出口。出口は、`Return` と、`handler` のない `Raise` です。
   - `Dominators`：支配木と支配辺境（Cooper・Harvey・Kennedy の方式）。
   - `PostDominators`：出口を 1 つにまとめた逆向きのグラフでの支配。出口に届かないブロック（無限ループ）は `None`。
   - `Loops`：自然ループ（ヘッダ・ラッチ・本体・深さ・親）。ヘッダがラッチを支配しない（既約な）流れはループとして数えません。
4. [callgraph.rs](src/callgraph.rs) がコールグラフです。呼び出しの解決は言語を知っているフロントエンドの仕事で、解決した辺（`Edge`）を `CallGraph::add` で渡します。
   - `Target`：ユニット内の関数（`Func`）、外の関数の完全修飾名（`External`。受け手が分からないメソッドは `.name`）、不明（`Unknown`）。
   - `Edge`：呼び出し元、呼び出しの文（`CallSite`）、確信度（名前から候補を選んだものは 1.0 より低い）、`bound`（先頭の引数が受け手）、`constructor`（オブジェクトを作る呼び出し）。1 つの呼び出しに複数の辺があってよい。
   - `sccs()`：強連結成分を、呼ばれる側から先の順に返します（再帰は 1 つの成分）。`with_min_confidence(c)` は、確信度が `c` 以上の辺だけのグラフを返します。
5. [summary.rs](src/summary.rs) が関数要約とデータフローです。ソースやシンクを知らずに、値に**ラベル**を付けて追います。`Param(i)` は i 番目の引数の値、`Origin(名前)` は外の関数や名前から来た値（`input`、`os.environ`）です。ポインタのある言語では、`Field(i, 位置)` が引数の先のメモリのその位置、`Shared(番地)` がグローバル変数の中身を表します。1 つの値の候補が 1 つのメモリの 8 か所を超えると、「そのメモリのどこか」にまとめます。
   - `analyze(unit, graph)` が、呼ばれる側から順に（再帰は収束するまで）関数ごとに前向きのデータフローを解きます。
   - `Summary`：戻り値に届くラベル（`returns`）と、引数が外の関数のどの引数に届くか（`param_sinks`。呼び出し先の関数を通るものも含む）。
   - `Summary::param_outs`：引数の先のメモリに、関数が書くもの。呼び出し元の `refs` のメモリに、位置をずらして書き込みます。
   - メモリの中身は、バイト位置の範囲ごとのラベルです（[contents.rs](src/contents.rs)）。グローバル変数への書き込みは `FunctionFlows::shared` に記録するだけで、読んだ側とは突き合わせません（呼び出しの順序は見ません。突き合わせは使う側の仕事です）。
   - `FunctionFlows`：関数の中の各呼び出しの引数に届くラベル（`CallFlow`。関数を通って届くときは `via`）と、戻り値のラベル。ソースとシンクのカタログを当てる汚染解析は、これを読みます。
   - 大きな関数でも事実が小さくなるように、ブロックの出口で、後で読まれない変数（生存変数の解析で分かる）を捨てます。1 か所でしか書かれない変数（一時変数の大半）は、ブロックごとに持たず、関数に 1 つだけ持ちます。再帰しない関数は 1 回、再帰のグループは、呼び出し先の要約が変わった関数だけを、前回の解の続きから、収束するまで解き直します。収束するように、グループの中の要約は増えるだけにし、`p + 8` で自分を呼ぶ関数の書き込みは、メモリの終わりまでとみなします。ブロックごとの事実は、変わらない部分を共有する表（[sparse.rs](src/sparse.rs)）に入れます。
   - 近似：コンテナは入れた値をすべて抱え込む（消えない）。モジュール変数を介した流れは追わない。
6. [taint.rs](src/taint.rs) が汚染解析です。`Catalog` は、言語ごとの入力元（`source`）・無害化（`sanitizer`）・シンク（`sink`）・それだけで問題になる呼び出し（`check`）をテキストで持ちます（書式は [taint.rs](src/taint.rs) の先頭に書いてあります）。
   - `Catalog` は、データフローの `Policy` でもあります。無害化関数の結果からラベルを消す、`when=shell=true` のような引数の条件で呼び出し先の名前に印を付ける、`param:request` のような名前の引数を入力元にする、をデータフローの中で行います。エンジンはカタログを知りません。
   - 条件は、辞書の中の値（`options.verify_signature=false`）、位置引数（`1=yaml.Loader`）、外部の名前（`Loader=yaml.Loader`）も見ます。変数で渡された値は、同じブロックの中の直前の代入までさかのぼります（途中で書き換えられていれば不明とします）。
   - `field:rfile` は、どのオブジェクトから読んでも入力元になる属性です。`lookup .get` は、最初の引数が結果を選ぶだけで、値としては流れないメソッドです。
   - `flow` は、外の関数がメモリに何を書くかです（`flow read to=1 from=input`、`flow strcat to=0 from=1 append`）。`flow` のある関数は、書いてあることだけをします。カタログにない関数は、渡されたメモリに何でも書きうるとみなします。
   - `except=` は、そのシンクでは問題にしない入力元（パスでの環境変数や起動引数、転送先での自分自身の URL）、`unless=` は、結果を渡しても安全な関数（`send_file` での `io.BytesIO`）です。
   - `pkg=pyyaml<5.4` のようなバージョンの条件は、データフローの前に `Catalog::for_packages` が当てます。宣言されたパッケージ（`Packages`）と、バージョンの範囲の比較は [packages.rs](src/packages.rs) にあります。
   - `scan(unit, flows, catalog)` が、入力元の値が届いたシンクと、`check` に当たる呼び出しを `TaintFinding`（規則・CWE・重大度・確信度・ソースの範囲・入力元・シンク・通った関数）にします。
7. [dataflow.rs](src/dataflow.rs) が、ワークリストで解く単調なデータフローの枠組みです。`Analysis` トレイトで方向・初期値・合流・ブロックごとの変換を与えると、`solve` がブロックの前後の事実を返します。例外の辺は、後ろ向きの解析ではハンドラ先頭の事実をブロック先頭に合流させ、前向きの解析では `raise_fact`（既定はブロックの前後の事実の合流）をハンドラへ流します。途中の文が前の文の効果を打ち消す解析では、`raise_fact` を上書きしてください。`Liveness`（生存変数）が使用例です。

## これから

コールグラフ、関数要約、汚染解析、Python のフロントエンドは [TODO.md](../../TODO.md) の「脆弱性解析」にあります。
