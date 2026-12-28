# bunkai-java

[bunkai-core](../bunkai-core/README.md) が読み込んだ class / JAR / JMOD 内のメソッドから Java 風のコードを生成します。
JVM のオペランドスタック、型、例外を扱う独自の経路で、制御構造と AST は
[bunkai-decomp](../bunkai-decomp/README.md) と共有します。

[全体の処理フロー](../../docs/architecture.md)

引数名はメソッド先頭の `LocalVariableTable`、`MethodParameters`、`arg0` などの自動名の順で選びます。`Exceptions` に記録された例外は、宣言順に `throws` に表示します。

## 実装をたどる

サービスでは `java-expressions` が JVM / Dalvik の式をブロック単位で復元し、`java-decompile` が例外領域を復元してメソッドを構造化します。どの候補も元の保護範囲に合わなければ、最初のブロックを使ってハンドラを別に出力します。`decompile` を直接呼ぶ場合も同じ順序です。

1. [lib.rs](src/lib.rs) の `decompile` が、メソッドの命令・CFG・型などを受け取ります。[types.rs](src/types.rs) が型ディスクリプタを解釈します。
2. [simulate.rs](src/simulate.rs) が、スタックへの積み下ろしを記号的に追って式と代入を作ります。[exceptions.rs](src/exceptions.rs) は例外テーブルから保護範囲とハンドラをまとめます。
3. [reach.rs](src/reach.rs) が Java の整数・型変換の意味を共通の到達可能性解析へ渡します。[cleanup.rs](src/cleanup.rs) が構造化前後のブロックや `goto` を整理します。
4. DEX（Dalvik）は [dalvik/](src/dalvik/mod.rs) が入口です。レジスタ型なので、先にレジスタごとの定義を使用でつないで変数に分け（[webs.rs](src/dalvik/webs.rs)）、使い方から型を決め（[infer.rs](src/dalvik/infer.rs)）、ブロックごとに式と代入を作ります（[lift.rs](src/dalvik/lift.rs)）。1 回しか使わない一時変数は 1 つの文にまとめ（[inline.rs](src/dalvik/inline.rs)）、変数名は debug info のローカル変数名、なければ型から付けます。`try/catch/finally` と `synchronized` は、例外テーブルから [tries.rs](src/dalvik/tries.rs) が組み立てます（`finally` は、各出口にあるコピーを同じ命令列として見つけて 1 つにまとめます。d8 は例外が出る命令しかテーブルに入れないので、`try` の本体はそこから流れをたどって求めます）。ここまでで JVM と同じ `Simulated` になり、以降は同じ経路です。ラムダは、`invoke-custom` も `$$ExternalSyntheticLambda` クラスも、本体の `lambda$` メソッドをデコンパイルして呼び出し側に `(x) -> …` として埋め込みます（[lambda.rs](src/dalvik/lambda.rs)。キャプチャした値は本体の引数へ代入し、本体は 1 行で出します）。ラムダは、`invoke-custom` も `$$ExternalSyntheticLambda` クラスも、本体の `lambda$` メソッドをデコンパイルして呼び出し側に `(x) -> …` として埋め込みます（[lambda.rs](src/dalvik/lambda.rs)）。分岐を含む `finally`、クラス単位の出力は未対応です。
5. 共通の構造化処理で `if`、ループ、`try` などの AST を作り、[print.rs](src/print.rs) で Java 風のコードにします。

## 設計上の要点

JVM の整数のゼロ除算や `null` 参照は例外になります。専用の経路でこの意味と型情報を保持します。

- **評価順と例外**：スタック上の値は式のまま持ち、文を出力する前に、変化しうる値や例外を投げうる値を一時変数に退避します。結果が使われない呼び出しやフィールド参照も削除しません。
- **ブロックをまたぐ値**は、スタックの深さごとの変数（`s0`）に入れます。
- **例外**：同じ範囲を持つハンドラは1つの `try` の `catch` 節にします。範囲が入れ子にならないメソッドは対象外です。
  - `structurize.rs` には、各 `try` の入口に置くノード（`Exit::Region`）として渡します。`Source::region` が中に含むブロックを、`Source::wrap` が文の組み立てを担当します。
  - `finally` はクラスファイルにありません。「全ての例外を受けて、コードを実行して投げ直す」ハンドラと同じ命令列が、`try` の全ての出口にある場合だけ、複製を除いて `finally` にします。コードが `monitorexit` なら `synchronized` です。そうでなければ `catch (Throwable ..)` のままにします（意味は同じです）。
  - 出力後に、例外を投げうる全ブロックが、例外テーブルのとおりの `try` に入っていることを検証します。一致しなければ、`try` を作らない出力に戻します。
- **到達しない分岐**：`bunkai-decomp` の `reach.rs` が、共有 AST 上で整数変数の範囲と偶奇をブロックをまたいで追い、結果が確定する分岐を返します。LLVM を通すネイティブでは、同じ役割を LLVM のパス（`sccp` / `constraint-elimination`）が担います。
  - 言語ごとの意味（変数の型、定数、型変換）は `Semantics` トレイトで与えます（Java は `bunkai-java` の `reach.rs`）。前提は「変数はブロック内の代入でしか変わらない」「整数は桁あふれで折り返す」の2つです。TypeScript のように満たさない言語では、そのまま使えません。
  - 条件の評価に呼び出しや例外の可能性がある分岐は残します。例外ハンドラには、ブロックのどの文の間からも入りうるとみなします。
  - 解析は、`finally` の複製が残っているバイトコードそのままのグラフで行います。まとめた `finally` の中の分岐は、全ての複製を代表するので取り除きません。
- **浮動小数点の比較**は NaN で結果が変わるので、`BinOp::FLt` などの反転できない演算子にします。
- 入力は信頼できないので、不正なバイトコードは panic ではなくエラーにします。
