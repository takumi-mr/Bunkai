# bunkai-app

Tauri のデスクトップアプリです。React の画面を起動し、独自の URL スキームを通じて
[bunkai-api](../../crates/bunkai-api/README.md) のルータへリクエストを渡します。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

- [main.rs](src/main.rs) がアプリを起動し、[lib.rs](src/lib.rs) が `bunkai:` スキームとファイルダイアログを登録します。
- `bunkai_api::respond` がプロセス内で応答を返します。デスクトップ版はネットワークのポートを開かず、スキームとのオリジンの違いは API 側の CORS ヘッダで扱います。
- ビルドには `app/dist` が必要です。画面とクライアント側の構成は [React フロントエンド](../README.md) を参照してください。
