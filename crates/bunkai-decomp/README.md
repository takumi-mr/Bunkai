# bunkai-decomp

基本ブロックのつながりから `if` やループを復元し、AST（式や文の木構造）を作ります。
ネイティブ経路では LLVM IR から式と文を作り、C 系の出力へ整えます。
[bunkai-java](../bunkai-java/README.md) は AST と制御構造の復元処理を共有します。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

1. [ir.rs](src/ir.rs) が LLVM IR をパースし、[structure.rs](src/structure.rs) が SSA の値（代入先が一意な中間値）を式に戻します。分岐ごとに値が変わる `phi` は、辺ごとの代入に落とします。
2. [cfg.rs](src/cfg.rs) が支配関係やループを調べ、[structurize.rs](src/structurize.rs) が合流位置やループの入口を使って文を組み立てます。[reach.rs](src/reach.rs) は Java 側から使う到達可能性解析です。
3. [proto.rs](src/proto.rs)、[structs.rs](src/structs.rs)、[datamodel.rs](src/datamodel.rs) で、既知の関数宣言、メモリへのアクセス、対象の型幅を出力に反映します。
4. [ast.rs](src/ast.rs) が C 風に出力します。C プロファイルでは [legalize.rs](src/legalize.rs) が型を整え、単体の C ファイルに書き出す場合は [unit.rs](src/unit.rs) が必要な宣言を加えます。

## 設計上の要点

- **独立性**：LLVM IR のパーサと、ブロックを受け取る共通の構造化処理を持ちます。LLVM と `bunkai-core` は実行時の依存に含まれず、テストでは `bunkai-core` と `bunkai-llvm` を使います。
- **全域性と評価順**
  - どのような CFG でも失敗させずに出力し、構造化できない辺は `goto` とラベルに落とします。
  - 式の畳み込みでは `load` と `call` の評価順を保ち、`store` や `call` をまたいで移動させません（`tests/structure.rs` の `store_order_kept` で検証）。
- **逆アセンブルとの行対応**
  - リフタが付与する `!dbg` 位置（行番号 ＝ 関数の最小アドレスからのオフセット + 1）を IR パーサが読み、AST の `Stmt::Loc` マーカーとして文の直前に運びます。
  - 新しい文に対応する位置マーカーを付けるときは `self.mark(&mut out)` を呼びます。
- **スタック変数と名前解決の分離**
  - リフタはスタックスロットへの書き込みごとに `llvm.dbg.value(値, 変数 = スロット名 "rbp-0x14")` を出力します（`dbg.declare` は GEP 経由で最適化により消えるため不使用）。
  - `structure.rs` の `slot_classes` が phi やキャストでつながる値を同一変数に束ね、`Function.slots`（C 変数名 → スロット）を返します。ユーザー定義名や AI の仮ラベル（`Annotations.var_names` / `suggested_vars`）の適用は `bunkai-service` 側で行い、`bunkai-decomp` は名前を持ちません。
- **データモデルと型表記**
  - AST はビット幅（`Ty::Int(32)` など）のみを保持し、`int` / `long` / `int32_t` などの表記は出力時に `DataModel` / `TypeStyle`（`to_c_styled` / `with_style`）が決定します。
  - `--standalone` の出力は、読み取った対象と違う環境でコンパイルされうるので、数値の 1 バイト型を `signed char` / `unsigned char` と明示します（画面の表示は対象の ABI に合わせて `char` を使います）。ライブラリ関数の型にある `char *` はそのままです。
  - 幅から型名文字列への変換は `Ty::c` に一元化し、他の場所で型名を直接文字列として書きません。バイナリからのデータモデル判定（`model_for`）は `bunkai-service::decompile` が担います。
- **型の推定**
  - プロトタイプ：表は `catalog/protos/*.txt` に 1 行 1 宣言の C で書き、[catalog.rs](src/catalog.rs) が読みます。ファイルがライブラリ 1 つに当たり、`@name` / `@description` / `@os` を持ちます。ライブラリを増やすときはファイルを足して `catalog.rs` の一覧に加えます。関数シグネチャ（`catalog/sigs/`）も同じ形式で、照合は [bunkai-service](../bunkai-service/README.md) が行います。`proto.rs` は型を解決して引きます。IAT / GOT のスロットを読んで呼ぶ命令は、リフタがインポート名の直接呼び出しにするので表が適用されます。UCRT の `_o_` 接頭辞は外して引きます。
  - 拡張（`zext` / `sext`）：C は値の型の符号で拡張するので、命令の拡張元の型へのキャストを内側に入れます。型が確定した後（`drop_known_casts`）に、値がすでにその型に収まる場合は省きます。
  - 符号（`signedness`）：符号なしの比較・除算・論理右シフトだけがあり、符号付きの根拠がない変数を `Ty::UInt` にします。メモリ読み出しの符号は、`sext` / `zext`（8・16 ビットのみ。32 ビットの `mov` は常にゼロ拡張するため）と比較から決めます。
  - 構造体（`structs.rs`）：言語プロファイルの書き換え（固定オフセットの形を読む）の後に適用します。添字アクセス、同じオフセットへの幅違いの書き込み、重なり、文字列らしい並びがあるポインタは変えません。同じオフセットの狭い読み出しは、広いフィールドの下位部分とみなします（対応アーキテクチャはすべてリトルエンディアン）。
- **コンパイルできる出力**
  - `legalize.rs` は、C が受け付けない型の混在（ポインタと整数の代入・引数・演算など）にキャストを入れます。C の言語プロファイルの出力すべてに適用します（Rust / Go の出力は疑似コードのままです）。
  - ポインタ演算は、`retype` が要素単位に直した形（大きさの分かる型を指す変数の加減）以外をバイト単位とみなします。
  - `unit.rs` が、型定義・構造体・プロトタイプ・グローバル変数の宣言と、`smin_i32` のような LLVM の演算の定義を加えて、1つの C ファイルにします。
  - 呼び出し元が戻り値を使う `void` の関数は、全関数を見た段階で値を返す関数に改めます。
  - 意味が変わっていないかは `crates/bunkai/tests/equiv.rs`（gcc でビルド → デコンパイル → clang で再ビルドして、同じ入力の結果を比較。x86-64 Linux のみ）で確認します。
- **構造体の共有と編集**
  - 3段階です。`facts`（1関数のポインタの使い方）、`solve`（全関数の `facts` から、同じ構造体を指すものをまとめる）、`Table::apply`（AST の書き換え）。
  - 型は、呼び出し先がそのポインタのフィールドを実際に読み書きする場合にだけ呼び出しを越えます。`free` のラッパーのような素通しの関数で、無関係な型がまとまらないようにするためです。レイアウトが矛盾する場合もまとめません。
