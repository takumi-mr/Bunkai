# Bunkai (分解)

Ghidra / IDA のようなバイナリ解析プラットフォームです。Rust 製の解析エンジンに、React 製の GUI を組み合わせています。GUI は Tauri のデスクトップアプリとしても、ブラウザ版としても使えます。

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
| アノテーション | 名前の変更・コメント。`<file>.bunkai.json` に自動保存し、エクスポート/インポートも可能 |
| CLI | `info` `funcs` `disasm` `strings` `imports` `xrefs` `export` (JSON) |

## 使い方

### デスクトップアプリ（Tauri）

```sh
cd app
bun install
bun run tauri dev                 # 開発（ホットリロード）
bun run tauri build               # インストーラ（.msi / .dmg / .deb / .AppImage）を作成
../target/release/bunkai-app path/to/binary   # ファイルを指定して起動
```

ファイルはネイティブのダイアログから開くか、ウィンドウにドラッグ＆ドロップします。Linux では先に Tauri 用のシステムライブラリ（webkit2gtk など）が必要です。CI の `.github/workflows/ci.yml` を参照してください。

### ブラウザ版と CLI

```sh
(cd app && bun install && bun run build)   # UI をビルドする（bunkai に埋め込まれる）
cargo build --release -p bunkai
./target/release/bunkai serve path/to/binary --open   # http://127.0.0.1:8765

./target/release/bunkai info    samples/hello_x64.elf
./target/release/bunkai disasm  samples/hello_x64.elf main
./target/release/bunkai xrefs   samples/hello_x64.elf puts
./target/release/bunkai export  samples/hello.exe > analysis.json
./target/release/bunkai funcs firmware.bin --raw thumb --base 0x08000000
```

UI だけを開発するときは、`bunkai serve <file>` を起動したまま `cd app && bun run dev` を実行します。`/api` は Vite が bunkai に転送します。

### キー操作（Ghidra / IDA 風）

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
  bunkai-core/         解析エンジン（ローダ、逆アセンブラ、関数/CFG/xref 解析）
  bunkai-service/      UI 向け API（セッション、アノテーション、JSON 応答）
  bunkai/              CLI + ブラウザ版の HTTP サーバ (axum)。app/dist を埋め込む
app/                   フロントエンド（bun + Vite + React + TypeScript + zustand）
  src/api.ts           通信層：Tauri では invoke、ブラウザでは fetch を使う
  src/components/      シンボル一覧、リスティング、関数グラフ、コールグラフ、Hex、インスペクタ
  src/graph/           グラフのレイアウト（Sugiyama 方式の簡易版）とパン/ズーム
  src-tauri/           デスクトップアプリ（Tauri 2）。コマンドは bunkai-service を呼ぶだけ
samples/               テスト用バイナリ（build.sh で再生成）
```

React の UI は 1 つのコードで、デスクトップ版（Tauri IPC）とブラウザ版（HTTP）の両方に対応しています。どちらの経路も `bunkai-service` の同じ関数を呼びます。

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
- [ ] アプリのアイコン（現在は Tauri の既定アイコン）
