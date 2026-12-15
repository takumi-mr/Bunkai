# ベアメタルのデバッグ環境

Docker Compose v2 と Linux コンテナを使います。以下はリポジトリのルートで実行します。

| サービス | Bunkai の接続先 | ターゲット | コンテナ内の ELF |
|---|---|---|---|
| arm | `127.0.0.1:3331` | QEMU lm3s6965evb（Cortex-M3） | `/targets/arm.elf` |
| rv32 | `127.0.0.1:3332` | QEMU virt（RV32） | `/targets/rv32.elf` |
| rv64 | `127.0.0.1:3333` | QEMU virt（RV64） | `/targets/rv64.elf` |
| spike | `127.0.0.1:3334` | OpenOCD → 仮想 JTAG → Spike（RV64） | `/targets/rv64.elf` |

## 起動

```sh
docker compose -f docker/debug/compose.yaml build
docker compose -f docker/debug/compose.yaml up -d --wait
docker compose -f docker/debug/compose.yaml ps
```

起動時は GDB ポートの待ち受けを確認します。初回は Spike をソースからビルドします。QEMU だけを使うときは、次の 2 行で共通イメージを作って起動できます。

```sh
docker compose -f docker/debug/compose.yaml build arm
docker compose -f docker/debug/compose.yaml up -d --wait arm rv32 rv64
```

各プログラムはカウンターを更新し続けます。ARM の書き込み先は `0x20000000`、RISC-V は `counter` シンボルです。QEMU はリセット直後に停止するので、RISC-V では最初にブート ROM の命令を通ります。Spike は OpenOCD の接続時に停止します。物理 SWD、STM32 固有の動作、Black Magic Probe は対象外です。

## 接続と確認

GDB RSP のポートはホストのループバックだけに公開します。別のデバッガーを同時に接続しないでください。Bunkai で ELF が必要な場合は、例えば次のように取り出せます。

```sh
docker compose -f docker/debug/compose.yaml cp arm:/targets/arm.elf ./target/arm.elf
```

4 サービスを起動した状態で、Bunkai の GdbRemote からレジスターとメモリを読み、1 命令進めて PC が変わることを確認します。通常のテストでは実行しません。

```sh
cargo test -p bunkai-debug --test bare_metal -- --ignored --nocapture
```

個別に試す場合は末尾にサービス名を追加します。テスト後は切断されるので、初期状態から試し直すときは対象を再起動してください。

```sh
docker compose -f docker/debug/compose.yaml restart arm
docker compose -f docker/debug/compose.yaml logs spike
docker compose -f docker/debug/compose.yaml down
```
