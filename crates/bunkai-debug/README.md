# bunkai-debug

実行中の対象に接続し、デバッグ操作や UART コンソールを提供します。
静的解析の入口は [bunkai-core](../bunkai-core/README.md) で、MCP からの接続は
[bunkai-mcp](../bunkai-mcp/README.md) が仲介します。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

- [target.rs](src/target.rs) の `DebugTarget` がデバッグ操作の共通境界です。[gdb.rs](src/gdb.rs) が GDB RSP を実装します。
- [transport.rs](src/transport.rs) が TCP / シリアルの通信を扱います。[uart.rs](src/uart.rs) は UART コンソールを提供します。

## 設計上の要点

- GDB RSP 対応ターゲット（gdbserver、QEMU、OpenOCD、J-Link、Black Magic Probe）は `GdbRemote` で扱い、別方式（probe-rs など）を追加する場合は `DebugTarget` を実装します。
- レジスタ定義は接続先の `target.xml` から動的に取得し、アーキテクチャ固定のレジスタ表は持ちません。
- テストは `gdbserver` が無い環境では自動スキップされ、UART テストは擬似端末（pty）を使うため Unix 環境のみで実行されます。
