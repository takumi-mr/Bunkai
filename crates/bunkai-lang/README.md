# bunkai-lang

ネイティブバイナリの言語プロファイル（C / Rust / Go / Zig / Objective-C / Swift）を提供します。
解析前のシンボル補完、リフト時の呼び出し規約（ABI）の選択、構造化後の名前と表示の調整に関わります。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

- [lib.rs](src/lib.rs) の `recover_symbols` は Go と Objective-C のランタイムメタデータから関数名と開始アドレスを拾い、既存のシンボルを補います。[bunkai-service](../bunkai-service/README.md) が関数発見の前に呼びます。
- 同じファイルの `Lang` トレイトは、セクション名・シンボル・文字列による検出、ABI の指定、デマングル、AST の書き換えを定義します。CLI の `--lang` や GUI の設定で検出結果を上書きできます。
- [c.rs](src/c.rs) は既定のプロファイルです。[rust.rs](src/rust.rs) と [v0.rs](src/v0.rs) は Rust のシンボル名やランタイム呼び出しを整えます。[go.rs](src/go.rs) は `.gopclntab`、Go の ABI、文字列や戻り値などを扱います。

## Zig・Objective-C・Swift

- [Zig](src/zig.rs) は起動処理や標準ライブラリのシンボルで判定し、既知の panic 関数を呼び出した後の経路を LLVM IR で到達不能にします。Zig 0.15.2 の x86-64 ELF で確認しています。スライスとエラー共用体はポインタや整数として表示されます。
- [Objective-C](src/objc.rs) は Mach-O のメタデータで判定します。64 ビットのクラスとメタクラスを読み、ローカルシンボルが除去されていても `-[BunkaiCounter add:]` や `+[BunkaiCounter counter]` を復元します。arm64 の selector stub は呼び出し先を `_objc_msgSend$setValue:` のように表示します。
- [Swift](src/swift.rs) は Mach-O の Swift 5 メタデータ用セクションで判定します。Objective-C のクラス情報を含む Mach-O でも、Swift のセクションがあれば Swift を選びます。関数一覧や逆アセンブルでは `swift_arm64.BunkaiCounter.add(Swift.Int) -> Swift.Int` のような名前を表示します。疑似 C では同じ名前を識別子に整形します。解析を行う環境への Swift のインストールは不要です（[ADR-0020](../../docs/adr/0020-use-the-swift-backend-of-demangler.md)）。

サンプルの再ビルドはリポジトリのルートで行います。Zig は 0.15.2 と GNU `objcopy`、Mach-O は Xcode の macOS SDK が必要です。Mach-O は Apple clang 17.0.0 と Apple Swift 6.1.2 でビルドしました。

```sh
mkdir -p target
zig build-exe samples/zig_sample.zig -target x86_64-linux-musl -O ReleaseSafe -femit-bin=target/zig_sample.elf
objcopy --strip-debug target/zig_sample.elf samples/zig_sample.elf

xcrun clang -target arm64-apple-macos13.0 -O1 -fobjc-arc -framework Foundation \
  -Wl,-fixup_chains samples/objc_sample.m -o target/objc_arm64.macho
xcrun strip -x -o samples/objc_arm64.macho target/objc_arm64.macho
xcrun swiftc -target arm64-apple-macos13.0 -sdk "$(xcrun --sdk macosx --show-sdk-path)" \
  -O -Xlinker -fixup_chains samples/swift_sample.swift -o samples/swift_arm64.macho
```

## Go の関数名の復元

[テーブルの読み取り](src/go/pclntab.rs) は、Go 1.2〜1.15 の旧形式と 1.16 以降の形式を、ヘッダのマジック値とバイト順に応じて読み取ります。ELF と Mach-O では専用セクション、PE では COFF の `runtime.pclntab`（Go 1.3 以前は `pclntab`）を起点に、関数のアドレスと名前を復元します。PE で COFF シンボルが除去されている場合は、テーブルの位置を特定できません。

Go 1.17 より前の x86-64 バイナリでは、固定幅のスタックスロットからデコンパイル時の引数と戻り値を推定します。Go 1.16 と 1.17 は同じ形式のテーブルを使うので、埋め込まれたバージョンで区別します。間接呼び出しでは、スタック領域を渡してメモリへの影響を残します。

## コンパイラ情報と ABI のカタログ

[共通型と選択ルール](src/catalog.rs) は、コンパイラ名、実行ファイルのバージョン情報、アーキテクチャを扱います。バージョンを直接読み取れる形式は確定値を、テーブルの形式しか分からない場合はバージョン範囲を返します。範囲全体が条件に合う場合に、その ABI を選びます。

言語ごとの読み取りは `Lang::compiler_metadata` で実装し、関数のリフトに使う ABI はコード上の選択ルールに追加します。[Go のルール](src/go.rs) と [ビルド情報の読み取り](src/go/version.rs) を参照してください。
