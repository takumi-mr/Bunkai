# Kaiseki (解析)

Ghidra / IDA のようなバイナリ解析プラットフォームです。Rust 製の解析エンジンと、ブラウザで動く GUI を 1 つの実行ファイルにまとめています。

- **動作環境**: Windows / macOS / Linux（x86_64・ARM64）。ブラウザ以外の依存はありません。
- **読み込める形式**: ELF、PE (EXE/DLL)、Mach-O（Fat/Universal を含む）、ヘッダの無い Raw バイナリ（ファームウェア・シェルコード）
- **対応アーキテクチャ**: x86, x86-64, ARM, Thumb（ARM/Thumb の混在に対応）, AArch64, MIPS32/64（遅延スロットに対応）, PowerPC 32/64, RISC-V 32/64（圧縮命令 C 拡張を含む）

![listing](docs/screenshot-listing.png)

## 機能

| | |
|---|---|
| ローダ | セクション/セグメント、シンボル、インポート（PLT / IAT / Mach-O stubs）、エクスポート、依存ライブラリ |
| 自動解析 | 再帰下降による関数の発見（エントリ、シンボル、call 先、PLT/stub、init_array、プロローグ探索）、基本ブロックと CFG、末尾呼び出しの検出、noreturn ヒューリスティック、インポートサンクの名前解決 |
| 相互参照 | call / jump / data。rip 相対、ARM64 の `adrp+add/ldr`、RISC-V の `auipc+addi/ld`、ARM のリテラルプールと PIC の `add rX, pc`、ARM PLT のエミュレーションに対応 |
| 文字列 | ASCII / UTF-16LE。参照元の命令に注釈を表示 |
| GUI | シンボルツリー（関数・Imports・Exports・Strings・Sections）、リスティング、関数グラフ（CFG）、コールグラフ、Hex ビュー、インスペクタ（xref・呼び出し元/先） |
| アノテーション | 名前の変更・コメント。`<file>.kaiseki.json` に自動保存し、エクスポート/インポートも可能 |
| CLI | `info` `funcs` `disasm` `strings` `imports` `xrefs` `export` (JSON) |

## 使い方

```sh
cargo build --release
./target/release/kaiseki serve path/to/binary --open   # GUI (http://127.0.0.1:8765)
./target/release/kaiseki serve                         # 空で起動し、GUI 上でファイルをドロップ

./target/release/kaiseki info    samples/hello_x64.elf
./target/release/kaiseki disasm  samples/hello_x64.elf main
./target/release/kaiseki xrefs   samples/hello_x64.elf puts
./target/release/kaiseki export  samples/hello.exe > analysis.json
./target/release/kaiseki funcs firmware.bin --raw thumb --base 0x08000000
```

### GUI のキー操作（Ghidra / IDA 風）

| キー | 動作 |
|---|---|
| `G` | アドレス/シンボルへ移動 |
| `N` | 名前の変更（命令が参照している先、なければ現在の関数） |
| `;` | コメント |
| `Space` | リスティング ⇄ 関数グラフ |
| `Enter` / ダブルクリック | 参照先へ移動 |
| `Esc` / `Alt+←` / `Alt+→` | 戻る / 進む |
| `↑` `↓` | 行の移動 |

## 構成

```
crates/
  kaiseki-core/        解析エンジン（ライブラリ）
    loader.rs          ELF/PE/Mach-O/Raw → 共通モデル (Binary)   [goblin]
    disasm.rs          マルチアーキテクチャ逆アセンブル + 制御フロー分類   [capstone]
    analysis.rs        関数の発見、CFG、xref、サンク解決（rayon で並列化）
    strings.rs         文字列の抽出
  kaiseki/             CLI + HTTP サーバ (axum)
    ui/index.html      GUI（依存なしの SPA。バイナリに埋め込み）
samples/               テスト用バイナリ（build.sh で再生成）
```

GUI はローカルの HTTP API (`/api/*`) と通信します。そのため Tauri などでデスクトップアプリ化したり、エディタ拡張やスクリプトから同じ API を使ったりすることもできます。

## 性能の目安

31 MB の ELF（CPython、関数 46,000 個）を 4 コアで約 4 秒で解析します。

## ロードマップ

- [ ] デコンパイラ（IR へのリフト → SSA → 構造化 → 疑似 C）
- [ ] switch テーブルの解決、間接ジャンプの解析
- [ ] 型・構造体エディタ、呼び出し規約、スタック変数
- [ ] DWARF / PDB のデバッグ情報
- [ ] プロジェクト DB（複数ファイル、解析結果のキャッシュ）
- [ ] Python / Lua によるスクリプティング API、プラグイン
- [ ] バイナリ差分（BinDiff 風）
- [ ] デバッガ連携 (gdb-remote)
- [ ] Tauri によるネイティブデスクトップアプリ化
