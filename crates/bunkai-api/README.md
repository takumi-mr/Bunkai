# bunkai-api

[bunkai-service](../bunkai-service/README.md) の操作を型付き HTTP API として公開します。
同じルータがブラウザ版の HTTP サーバとデスクトップ版のプロセス内リクエストを処理します。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

- [lib.rs](src/lib.rs) にルーティング、リクエストの検証、HTTP エラーへの変換、重い処理を `spawn_blocking` へ渡す処理があります。
- [examples/openapi.rs](examples/openapi.rs) が OpenAPI 定義を出力し、[tests/api.rs](tests/api.rs) が API を検証します。
- ファイルパスを直接扱う操作はデスクトップ用のルータに限ります。ブラウザの UI も共通の [api.ts](../../app/src/api.ts) を使います。

## 設計上の要点

- **OpenAPI**：定義は Rust のコードから生成します（utoipa）。`app/openapi.json` と、そこから作るフロントエンドの型 `app/src/schema.d.ts` はコミットします。定義が古ければ `task test`、型が古ければ `task lint` が失敗します。
- **API 追加・変更の手順**
  1. `crates/bunkai-service`：`Service` のメソッドを実装し、`types.rs` の型を返す
  2. `crates/bunkai-api/src/lib.rs`：`#[utoipa::path]` を付けたハンドラを書き、`routes` に登録する（重い処理は `blocking`）
  3. `task api` で定義と型を作り直し、`app/src/api.ts` に呼び出しを足す
- **型の注意点**：常に出力されるが `null` になりうるフィールドには `#[schema(required)]` を付けます（付けないと省略可能な型になります）。エラーは `{"error": "..."}` で、メッセージは英語です。型の生成ツールは TypeScript 5 の API が必要なため、`app/` とは別の `tools/openapi/` に置いています。
