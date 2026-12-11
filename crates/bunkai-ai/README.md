# bunkai-ai

`bunkai label` で使う名前候補の推測を担当します。[bunkai-service](../bunkai-service/README.md) が
組み立てた解析情報を受け取り、候補名、確信度、根拠を返します。候補はサービスが注釈として扱います。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

- [lib.rs](src/lib.rs) が推測の要求と結果を扱い、[claude.rs](src/claude.rs) に Claude API との HTTP 通信を集約しています。
- [tests/mock.rs](tests/mock.rs) はモックサーバで HTTP のやり取りを検証します。
