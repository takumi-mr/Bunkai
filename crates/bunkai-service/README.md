# bunkai-service

CLI・GUI・MCP から使う解析処理とセッションをまとめます。
バイト列から `Program` を作り、目的の関数の解析結果とユーザーの注釈を表示用のデータにします。
GUI と MCP は `Service` のメソッドを使い、CLI の一部は同じクレートの共通関数を直接呼びます。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

- [lib.rs](src/lib.rs) の `analyze_bytes` が読み込み、言語由来のシンボル補完、静的解析をつなぎます。`Service` がセッション、名前、コメント、解析結果の取得を扱います。
- [decompile.rs](src/decompile.rs) の `render` が JVM とネイティブの経路を選びます。ネイティブでは最適化済みのパース結果と引数推定を `Program::artifacts` に共有し、言語別の AST 書き換えや型復元を経て出力します。行と元の命令アドレスも対応づけます。
- [types.rs](src/types.rs) に API 境界へ渡す型、[project.rs](src/project.rs) にファイル一覧・注釈・解析キャッシュの永続化があります。
- [signatures.rs](src/signatures.rs) は、静的リンクされた libc などの名前のない関数を、コードのキー（呼び出し先やデータのアドレスなどリンカが埋める部分を空にしたハッシュ。`bunkai-core` の `signature.rs`）でカタログのシグネチャと照合して名付けます。`bunkai sigs <unstripped binary> --name <lib>` が、名前のある関数からシグネチャのファイルを作ります。出力を `crates/bunkai-decomp/catalog/sigs/` に置き、`catalog.rs` の `SIGS` に加えるとカタログに入ります。同じコードの別名（`strtoimax` と `strtoumax` など）は区別できず、先に載っている名前になります。
- [naming.rs](src/naming.rs) が AI 向けの推測材料を組み立てます。候補は注釈として保持し、表示では人が付けた名前を優先します。

## 設計上の要点

- **アドレス表現**
  - JSON API ではアドレスを常に `"0x..."` 形式の 16 進文字列で返します（JavaScript の `number` が `2^53` を超える 64 ビットアドレスを正確に扱えないため）。
  - フロントエンドでのアドレス比較・計算には `BigInt`（`app/src/util.ts` の `big` / `hex`）を使います。

### 構造体の共有と編集

- `Table` は `bunkai-service::decompile` が言語ごとに一度だけ作り、`Program.artifacts` に置きます。LLVM の最適化は並列、`facts` はアドレス順に逐次で行います（引数の数の推定が呼び出し順に依存するため、出力を毎回同じにする）。`SHARE_LIMIT` を超えるバイナリは、要求に応じた求め方では関数ごとに解きます。
- ユーザーの編集（`structs::Edit`、`Annotations.structs`）は、`s1` のような番号ではなく「関数のアドレスと変数名」の組（`sites`）に紐付けます。解析が変わって番号がずれても、同じ構造体に適用されます。
- デコンパイル表示の構造体宣言から、名前、型、バイトオフセットを指定してフィールドを追加できます。ほかのフィールドと重なる指定はエラーになります。追加したフィールドの型を空にして確定すると削除できます。

### 解析の進み具合と中断

- [progress.rs](src/progress.rs) の `Progress` が、ファイルを開く間のノード（`load`、パスごと、`signatures`）の状態と所要時間を持ちます。`GET /api/pipeline` が読み、`POST /api/pipeline/cancel` が中断を求めます。どちらもセッションのロックを取らないので、開く処理の最中にも答えます。
- 中断はパスの境目で効きます（`bunkai-core` の `PassObserver`）。中断された開く処理は `cancelled` のエラーで終わります（[ADR-0038](../../docs/adr/0038-show-the-analysis-as-a-pipeline-with-progress-and-cancel.md)）。

- 脆弱性スキャンも `scan` ノードとして進捗を出し、中断できます。中断したスキャンはエラーにせず、見終えた関数の結果を `stopped: true` で返します（[ADR-0041](../../docs/adr/0041-stop-a-long-scan-and-keep-what-it-found.md)）。

### アプリの設定とワークスペースのファイル

- [settings.rs](src/settings.rs) が、アプリの設定（最近使ったワークスペースとその数）を利用者の設定フォルダの `settings.json` に読み書きします。壊れたファイルは既定値として読み、書き込みは一時ファイル経由です。API は `GET` / `PUT /api/settings`（デスクトップのみ）で、ワークスペースを作る・開くと先頭に記録します（[ADR-0043](../../docs/adr/0043-keep-app-settings-in-a-user-config-file.md)）。
- `Project::remove` はファイルの項目と、それを説明するデバッグファイル、注釈、キャッシュを消します。ファイル本体はプロジェクトのコピーだけ消します。`Project::replace` はプロジェクトのコピーを新しいファイルに置き換え、ID・注釈・読み込みの設定を残します。

### パイプラインの設定

- `bunkai.toml`（カレントディレクトリ、または `--config`）の `[pipeline]` で、開くときに走らせるものを選びます（`profile = "fast" | "standard" | "full"`、`passes`、`signatures`、`decompile = "off" | "lazy" | "background" | "eager"`）。読み込みは [config.rs](src/config.rs)、`config::set` で一度だけ決め、`analyze_binary` とサービスが参照します。`passes` を指定したときは、プロジェクトの解析キャッシュを使いません（[ADR-0042](../../docs/adr/0042-choose-the-pipeline-in-bunkai-toml.md)）。

### デコンパイラの準備

- 全関数から求める共有の情報（構造体・戻り値の型）は、`with_background_decompile` で作った `Service`（サーバーとデスクトップアプリ）ではファイルを開いた後に裏のスレッドで 64 関数ずつ進めます。その間のデコンパイルは関数ごとの経路で答えるので、最初の関数を待たせません。終わると共有の情報を使います。
- CLI とテストは従来どおり、最初の要求で最後まで求めます。`SHARE_LIMIT` を超えるバイナリは、裏の準備でだけ共有します（各関数の AST は保持しません）（[ADR-0039](../../docs/adr/0039-prepare-the-decompiler-in-the-background.md)）。

### 関数の編集

- `define_function` / `undefine_function`（`POST /api/function/define`・`undefine`）は、ユーザーが関数の始まりを直す操作です。`bunkai-core` が `requires` / `provides` から影響のあるパス（`xrefs`、`thunks`）だけを求めて実行し直し、`labels` などは再利用します。実行し直したパスは応答とパイプライン図に出ます。
- 編集は `Annotations.function_edits` に保存し、ファイルを開き直すと一度にやり直します（[ADR-0040](../../docs/adr/0040-edit-functions-and-run-only-the-passes-that-depend-on-them.md)）。

### プロジェクト

- 開いている対象は、プログラムか、ソースのツリー（[sources.rs](src/sources.rs)）のどちらか 1 つです（[ADR-0068](../../docs/adr/0068-open-source-trees-as-a-second-kind-of-target.md)）。`open_path` に `.py` かディレクトリ（プロジェクトを除く）を渡すとツリーになり、`GET /api/target` が種類、`GET /api/sources` がファイルの一覧、`GET /api/sources/text` が本文を返します。
  - 本文は読み込んだ時点のもので、診断と表示で同じものを使います。診断のたびに読み直し、内容が変わると `revision` が変わります。
  - 読めるのはツリーのファイルだけです（要求されたパスを開くことはしません）。プログラムが要る操作はエラーになります。
- プロジェクトはディレクトリで、`bunkai-project.json`（ファイル一覧と `version`）、`files/<id>/annotations.json`、解析の要約 `cache/<id>.json`、解析スナップショット `cache/<id>.analysis.msgpack` を持ちます。APK を追加すると、APK 自体と、その中のネイティブライブラリ（`member`）が別々のファイルとして並びます（[ADR-0048](../../docs/adr/0048-keep-apk-native-libraries-as-project-files.md)）。
- ファイルのパスは、プロジェクトの中や隣にあるものは相対パス、それ以外は絶対パスで保存します。
- `id` はディレクトリ名に使うため、読み込み時に区切り文字や `..` を拒否します（他人が作った一覧を開くことがあるため）。
- 解析スナップショットには関数・CFG・xref・ラベルを保存します。再オープン時はバイナリの SHA-256、読み込みオプション、解析器とキャッシュ形式のバージョンを照合し、スナップショットのチェックサムを確認します。キャッシュが古い場合や壊れている場合は再解析します。[ADR-0023](../../docs/adr/0023-cache-project-analysis-snapshots.md)
- `Service::open_path` がプロジェクトを受け付けるので、`serve`・MCP の `open`・デスクトップアプリは同じ経路で開けます。

### 名前の推測と保存

- **優先順位と保存先**：推測結果は `Annotations.suggested`（関数・データ）および `suggested_vars`（関数ごとのスタックスロット・引数レジスタ）に確信度・根拠・出どころ付きで保存します。`rename` とは分離されており、`Session::name_ex` は「人が付けた名前 ＞ 仮の名前（自動名のときのみ適用） ＞ 解析・シンボルの名前」の優先順で解決します。
- **推測コンテキストと評価**：推測材料の生成は `bunkai-service/src/naming.rs` の `naming_context` に共通化されており、CLI の `bunkai label` と MCP の `naming_context` が同じ関数を使います。評価モード（`hide` / `--eval`）ではシンボル由来の名前を `sub_` / `data_` に伏せ、インポートと文字列のみを残します。
