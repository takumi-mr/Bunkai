# 依存ライブラリのテスト

このディレクトリで次のコマンドを実行すると、各形式のサンプルを作り直せます。通常のテストにはコンパイラは不要です。

| コマンド | 環境 | `run` から呼ぶ関数の解決経路 |
| --- | --- | --- |
| `pe.cmd` | x64 Native Tools Command Prompt（MSVC） | `root.dll` が参照する `middle.dll` の `answer` は `leaf.dll` の `leaf` に転送される |
| `sh elf.sh` | Linux x86-64、GCC、GNU ld | `libroot.so` の `DT_NEEDED` は `libmiddle.so` のみ。親の `DT_RPATH` を引き継いで `second/libleaf.so` の `leaf` を見つける |
| `sh macho.sh` | Linux、Clang、Rust 付属の LLD | arm64 の `libroot.dylib` が参照する `_leaf` は `libmiddle.dylib` 経由で再公開される。親の `LC_RPATH` で `second/libleaf.dylib` を見つける |

リポジトリ直下で `cargo test -p bunkai-service --test link` を実行すると、各 import の解決先ファイルとアドレスを検証できます。
