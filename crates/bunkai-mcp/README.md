# bunkai-mcp

MCP クライアント向けに静的解析や注釈操作を公開する stdio サーバです。
静的解析の呼び出し先は [bunkai-service](../bunkai-service/README.md) です。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

- [lib.rs](src/lib.rs) が JSON-RPC と操作ログを扱います。[tools.rs](src/tools.rs) の `TOOLS` 表がツールの引数と実行先を定義します。
- [emu.rs](src/emu.rs) がエミュレータのツール（`emu_*`）で、[bunkai-emu](../bunkai-emu/README.md) の `Machine` をセッションごとに持ちます。`emu_call` だけはセッションを持たず、プログラムを読み直して 1 つの関数を呼びます。
- [policy.rs](src/policy.rs) が `--deny` の規則です。ツールの実行前に `tools.rs` の `run` が照合します。
- `naming_context` で推測材料を取得し、`suggest_name` でクライアントから受け取った候補を保存します。

## 設計上の要点

- 応答は JSON の生ダンプではなく LLM が読みやすい短いテキストにし、件数の多い一覧には `filter` / `limit` を設けます。
- 実機・プロセスを操作するツールは `hw: true`（`--allow-hw` 指定時のみ公開）、書き込み・リセット・消去を伴うツールは `destructive: true` とし、説明文にも人間への確認を求める旨を明記します。
- アドレス空間：静的解析ツールとエミュレータのツールはファイル上のアドレス、デバッグツールは実行時アドレスを扱います。デバッグツールでシンボル名から解決するときは、ロードバイアスを加算します。
- エミュレータのツールはデバイスやプロセスに触れないので `hw: false` です（[ADR-0025](../../docs/adr/0025-emulator-tools-for-agents-and-a-deny-policy.md)）。1 回の呼び出しで実行する命令数には上限（5,000 万）があります。
- `--deny` の規則は拒否だけを表します。ツール全体を拒否する規則に当たるツールは `tools/list` から外し、呼び出しも拒否します。コマンドのグロブつきの規則は呼び出しのときだけ照合します。
