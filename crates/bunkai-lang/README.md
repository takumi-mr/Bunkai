# bunkai-lang

ネイティブバイナリの言語プロファイル（C / Rust / Go）を提供します。
解析前のシンボル補完、リフト時の呼び出し規約（ABI）の選択、構造化後の名前と表示の調整に関わります。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

- [lib.rs](src/lib.rs) の `recover_symbols` は Go のランタイムテーブルから関数名と開始アドレスを拾い、既存のシンボルを補います。[bunkai-service](../bunkai-service/README.md) が関数発見の前に呼びます。
- 同じファイルの `Lang` トレイトは、セクション名・シンボル・文字列による検出、ABI の指定、デマングル、AST の書き換えを定義します。CLI の `--lang` や GUI の設定で検出結果を上書きできます。
- [c.rs](src/c.rs) は既定のプロファイルです。[rust.rs](src/rust.rs) と [v0.rs](src/v0.rs) は Rust のシンボル名やランタイム呼び出しを整えます。[go.rs](src/go.rs) は `.gopclntab`、Go の ABI、文字列や戻り値などを扱います。

## Go の関数名の復元

[テーブルの読み取り](src/go/pclntab.rs) は、Go 1.2〜1.15 の旧形式と 1.16 以降の形式を、ヘッダのマジック値とバイト順に応じて読み取ります。ELF と Mach-O では専用セクション、PE では COFF の `runtime.pclntab`（Go 1.3 以前は `pclntab`）を起点に、関数のアドレスと名前を復元します。PE で COFF シンボルが除去されている場合は、テーブルの位置を特定できません。

Go 1.17 より前のバイナリの関数名も復元できます。デコンパイル時のスタック呼び出し規約への対応は別です。
