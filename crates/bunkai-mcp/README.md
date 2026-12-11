# bunkai-mcp

MCP クライアント向けに静的解析や注釈操作を公開する stdio サーバです。
静的解析の呼び出し先は [bunkai-service](../bunkai-service/README.md) です。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

- [lib.rs](src/lib.rs) が JSON-RPC と操作ログを扱います。[tools.rs](src/tools.rs) の `TOOLS` 表がツールの引数と実行先を定義します。
- `naming_context` で推測材料を取得し、`suggest_name` でクライアントから受け取った候補を保存します。

## 設計上の要点

- 応答は JSON の生ダンプではなく LLM が読みやすい短いテキストにし、件数の多い一覧には `filter` / `limit` を設けます。
- 実機・プロセスを操作するツールは `hw: true`（`--allow-hw` 指定時のみ公開）、書き込み・リセット・消去を伴うツールは `destructive: true` とし、説明文にも人間への確認を求める旨を明記します。
- アドレス空間：静的解析ツールはファイル上のアドレス、デバッグツールは実行時アドレスを扱います。シンボル名からの解決時はロードバイアスを加算します。
