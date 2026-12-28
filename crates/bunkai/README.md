# bunkai

コマンドラインとブラウザ版の起動点です。ファイルと関数の指定を受け取り、
[bunkai-service](../bunkai-service/README.md) などの処理結果をターミナルへ出力します。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

- [main.rs](src/main.rs) が `funcs`、`disasm`、`lift`、`decompile` などの引数と出力を扱います。ネイティブのリフトは `bunkai-llvm` を呼び、デコンパイルはサービスの共通処理を使います。
- [server.rs](src/server.rs) は `bunkai serve` で [bunkai-api](../bunkai-api/README.md) のルータを TCP で公開し、バイナリに埋め込んだ `app/dist` も配信します。
- `bunkai mcp` は [bunkai-mcp](../bunkai-mcp/README.md) の stdio サーバを起動します。`bunkai label` は [bunkai-ai](../bunkai-ai/README.md) を使います。
- [tests/equiv.rs](tests/equiv.rs) は x86-64 Linux でサンプルをビルドし、デコンパイルした C の再ビルド後に同じ入力で結果を比較します。最適化レベルごとに解析結果を全関数で共有し、各関数の C は個別にコンパイルします。小さなサンプルで CLI の `decompile --standalone` とサービスの出力の一致も確認します。
