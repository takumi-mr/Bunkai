# AGENTS.md

AI エージェントおよび開発者向けの作業ガイドです。

## プロジェクト概要

Bunkai は Rust 製の解析エンジンと React + TypeScript 製の GUI（Tauri 2 デスクトップ / ブラウザ両対応）によるバイナリ解析プラットフォームです。

## 参照ドキュメント

作業内容に応じて以下を参照してください。

- [README.md](README.md)：機能一覧、対応形式・アーキテクチャ、CLI / GUI / MCP / デコンパイラの使い方、クレート構成
- [docs/architecture.md](docs/architecture.md)：バイナリを読み込んでからコードを復元するまでの流れと、各クレート直下の README へのリンク
- [docs/adr/](docs/adr/README.md)：設計上の決定（ADR）とその理由・退けた案の一覧
- [TODO.md](TODO.md)：タスク一覧とロードマップ
- [Taskfile.yml](Taskfile.yml)：ビルド・実行・検証のコマンド（`task` で一覧。CI も同じタスクを実行する）
- [.github/workflows/ci.yml](.github/workflows/ci.yml)：PR と `main` で実行する format・lint・test（Linux x86_64 のみ）
- [.github/workflows/adr.yml](.github/workflows/adr.yml)：ADR の検証（ADR Guard / ADR Immutability）
- [.github/workflows/release.yml](.github/workflows/release.yml)：タグ（`v*`）で実行する各 OS のテストと release ビルド、必要なシステムパッケージ
- [.github/workflows/release-please.yml](.github/workflows/release-please.yml)：リリース PR の作成と、マージ後のタグ付け・release ビルド（設定は [release-please-config.json](release-please-config.json)）

## 運用ルール

### タスク管理

- 作業を始める前に [TODO.md](TODO.md) を確認する。
- TODO.md には、まだ終わっていない作業と、後の作業に残す申し送り（試した結果、判断の前提、確認できていないこと）だけを書く。
  - 終わった項目は `[x]` にせず、削除する。完了の記録（CHANGELOG のような内容）は書かない。経緯はコミットと PR に、決定の理由は ADR に残す。
  - 作業中に新しく見つかった課題や後続の作業は追記する。

### Architecture Decision Records（ADR）

次の作成基準のどれか 1 つに当てはまる決定をするときは、ADR を作る（[ADR-0001](docs/adr/0001-record-architecture-decisions.md)）。

- **作成基準**
  - 元に戻すコストが大きい：データ形式・プロトコル・公開 API・永続化の方式
  - 依存関係を追加・置換・削除する
  - 設計書から外れる、または設計書にない方式を選ぶ
  - 開発フローや CI の必須条件を変える：ブランチ保護・必須チェック・リリースの方式・開発者向けのツール
  - 有力な代替案を退ける：却下の理由を残す価値がある
- **作成しなくてよいもの**：バグ修正、既存の決定の範囲内でのリファクタリング、テストの追加、決定済みの内容に設計書や README を合わせる更新、命名・フォーマット・局所的な実装の選択。
- **迷ったとき**：半年後に来た人が「なぜこうなっている？」と疑問に思い、その答えがコードや PR から自明でないなら作る。
- **配置と命名**
  - `docs/adr/NNNN-kebab-case-title.md`（4 桁ゼロ埋めの連番）とする。
  - [docs/adr/template.md](docs/adr/template.md) をコピーして作り、[docs/adr/README.md](docs/adr/README.md) の一覧に追記する。
  - 並行する PR と番号が衝突したら、後からマージする側が次の空き番号に振り直し、参照している箇所も直す。
- **言語と構成**
  - ADR は英語で書く。
  - 次の 4 項目を簡潔にまとめる。
    - Status：Proposed / Accepted / Deprecated / Superseded by ADR-XXXX
    - Context：なぜ今その決定が必要か
    - Decision：何を決めたか（退けた主な案とその理由を含む）
    - Consequences：良い影響・悪い影響・残る課題
- **タイミング**
  - ADR は、その決定を実装・反映する PR と同じ PR に含める。
  - 決定だけを先に合意する場合は、`docs/` ブランチで Proposed として出す（[ADR-0031](docs/adr/0031-merge-proposed-adrs-and-accept-them-with-the-implementation.md)）。
    - 合意できたら、Proposed のまま `main` にマージしてよい。Proposed の間は本文を直してよい。
    - 決定を最初にコードへ入れる PR で、Status を Accepted にする（一覧も直す）。実装が複数の PR にわたるときは、残りを TODO.md に書く。
    - 実装しないことになった Proposed の ADR は、削除せず `Deprecated` にする。
  - ADR が設計書（README・`docs/`・各クレートの README）と食い違うときは、設計書も同じ PR で直す。Proposed の ADR は、Accepted にする PR で直す。
- **不変性**
  - Accepted の ADR は、編集・削除・リネームしない。
  - 決定を変えるときは新しい ADR を作り、古い ADR は Status 行だけを `Superseded by ADR-XXXX` か `Deprecated` にする。Status を変えたら、一覧の Status も同じ PR で直す。
  - 誤字・リンク切れの修正に限り、PR に `adr-amend` ラベルを付けると、Accepted の ADR の本文を編集できる（警告として記録される）。削除とリネームは、ラベルがあってもできない。
- **CI による検証**
  - CI の [ADR ワークフロー](.github/workflows/adr.yml) が、上のルールを検証する。
    - **ADR Guard**：番号の重複、タイトル（`# ADR-NNNN:`）とファイル名の番号の不一致、一覧への記載漏れ、ファイルと一覧の Status の不一致を検出する。
    - **ADR Immutability**：PR で、Accepted の ADR の変更を検出する。
  - ローカルでは `task adr-check` で同じ検証を実行できる（Python 3 が必要。`task check` にも含まれる）。

### ビルドと検証

- 変更後は `task fmt` と `task check`（format 確認・lint・test）を通す。
- API を変えたら `task api` で `app/openapi.json` と型を作り直す。
- **Rust**：edition 2024。clippy は警告ゼロ。
- **フロントエンド**（`app/`）：TypeScript strict。UI を変更した場合は `task serve -- <binary>` で動作確認する。エミュレータ（`crates/bunkai-emu`）は WebAssembly としてビルドして UI に組み込むので、`rustup target add wasm32-unknown-unknown` が必要（`task emu:wasm`。`task ui` などが自動で実行する。`app/src/emu/bunkai_emu.wasm` は生成物でコミットしない）。
- **LLVM がない環境**（Windows / macOS など）：Docker があれば、`task docker:test`（LLVM ありのテスト）、`task docker:equiv`（x86-64 / AArch64 / RISC-V の差分テスト）、`task docker:regress DIR=<バイナリのフォルダ>`（大きいバイナリの `lift --all` / `decompile --all`）で確認する。環境は [docker/dev.Dockerfile](docker/dev.Dockerfile)、任意のコマンドは `task docker:run -- <command>`。
- **回帰確認**
  - 解析エンジン（`bunkai-core`）の変更時：変更の前後で `task regress:core OUT=<dir>`（`samples/` の全バイナリの `funcs` / `disasm` / `export`）を実行して比較し、検出される関数数や名前が悪化していないこと（リファクタリングでは出力が完全一致すること）を確認する。
  - デコンパイラ（`bunkai-llvm` / `bunkai-decomp`）の変更時：大きいバイナリに対して `task regress:decomp -- <binary>`（`lift --all` / `decompile --all`）を実行し、失敗数や未定義変数を読む関数が 0 であること、未リフト命令や `goto` の割合が悪化していないことを確認する。
    - 回帰確認の対象は **約 30MB まで**（例：bash 約 2MB・2,500 関数、coreutils 級の約 1MB、Bunkai 自身の 28MB・1.8 万関数）。`lift --all` / `decompile --all` は全コアで並列に走り、16 コアでは Bunkai 自身でそれぞれ 13 秒・20 秒（`funcs` / `disasm` / `export` は 4 / 3 / 14 秒）、ピークメモリは約 3.3 GiB。コアやメモリが少ない環境では時間がコア数に反比例して延びるので、`--profile` で内訳を確認する。
    - それより大きいバイナリは、ベンチとして手動で実行するときだけ使う。時間の内訳は `bunkai lift --all --profile <binary>` / `bunkai decompile --all --profile <binary>` で見られる。
  - Java のデコンパイラ（`bunkai-java`）や共通の構造化（`structurize.rs`）の変更時：大きい JAR（184MB・約 30 万メソッドで 27 秒）に対して `bunkai decompile --all <jar>`（Java は `lift` 非対応）を実行し、失敗（`jsr` / `ret` を除く）や未定義変数を読むメソッドがなく、`goto` が増えていないことを確認する。
  - 脆弱性の検出器（`bunkai-vuln`）の変更時：`task vuln:eval -- samples/vuln_eval`（gcc が要る。LLVM がない環境では `task docker:run -- bunkai vuln-eval samples/vuln_eval`）で、CWE ごとの検出率が下がらず、誤検出が増えていないことを確認する。Python の規則（`bunkai-py` / `bunkai-flow`）の変更時は `task vuln:eval -- samples/vuln_eval_py`（コンパイラも LLVM も要らない）。
  - AI 名前推測の材料（`naming_context`）の変更時：`bunkai label --eval` で精度を比較する。

### Git・PR 運用

- すべての変更はブランチを切って PR 経由で行い、`main` には直接 push しない。
- push 前にリモートに更新が入っている場合は、`main` の最新変更を取り込んでから push する。
- リリース管理に `release-please` を使用するため、コミットメッセージ（および PR タイトル）は Conventional Commits 形式（`<type>(<scope>): <summary>`、破壊的変更がある場合は `<type>(<scope>)!: <summary>`）にする。
- バージョン番号は release-please が更新するので手で変えない。内部クレートの依存を追加するときは、行末に `# x-release-please-version` を付け、そのファイルや新しいクレートを `release-please-config.json` の `extra-files` に追加する。
  - `<type>`：`feat` / `fix` / `docs` / `refactor` / `test` / `ci` / `chore` など
  - `<scope>`：変更対象のクレート名（`bunkai-core` / `bunkai-service` / `bunkai-api` / `bunkai-debug` / `bunkai-mcp` / `bunkai-ai` / `bunkai-llvm` / `bunkai-decomp` / `bunkai-java` / `bunkai-lang` / `bunkai-emu` / `bunkai-vuln` / `bunkai` / `bunkai-app`）またはフロントエンド（`app`）のいずれかを指定する（リポジトリ横断の `docs` / `ci` 等を除く）

### コーディング・ドキュメント規約

- コード中のコメントは英語、ドキュメント（`README.md` / `AGENTS.md` / `TODO.md` / `docs/`）は日本語で記述する。
- **多言語対応はフロントエンド（`app/`）の中だけで完結させる。** API の応答（エラーメッセージを含む）は英語にし、言語の指定を受け取ったり、翻訳を返したりしない。CLI と MCP の出力も英語にする。
- UI の文言はコンポーネントに直接書かず、`app/src/i18n/` の `en.ts` と `ja.ts` に追加する。
- 外部 API（Claude API など）に関わるテストはモックサーバを使い、実 API を呼び出さない。API キーをコードやテストに含めない。

### 禁止事項

- 生成物やローカル状態（`app/dist`、`app/node_modules`、`target/`、`*.bunkai.json`）をコミットしない。
- 動作確認していない対応状況（OS・アーキテクチャ・ファイル形式）を [README.md](README.md) に書かない。
