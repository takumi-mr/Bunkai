# React フロントエンド

デスクトップ版とブラウザ版で、関数一覧・逆アセンブル・グラフ・デコンパイルなどの画面を共有します。
[api.ts](src/api.ts) がどちらの実行環境でも同じ [HTTP API](../crates/bunkai-api/README.md) を呼びます。

## 実装をたどる

- [store.ts](src/store.ts) は画面の選択状態やデータ更新を扱います。
- [DecompileView.tsx](src/components/DecompileView.tsx) は表示名と行ごとの命令アドレスを受け取り、逆アセンブルと選択位置を同期します。
- API のアドレスは16進文字列で、比較や演算には [util.ts](src/util.ts) の `BigInt` ベースの関数を使います。
- デスクトップ固有の起動処理は [bunkai-app](src-tauri/README.md) にあります。

## 表示言語と描画

- 翻訳はフロントエンドだけで行います（i18next）。API の応答とエラーメッセージは英語のままです。
  - 文言は `app/src/i18n/en.ts` に追加し、同じキーを `ja.ts` に書きます。`ja` は `en` の型を持つので、抜けや余分なキー、`t()` のキーの打ち間違いは型チェックで失敗します。
  - コンポーネントでは `useTranslation()` の `t` を使います（言語を変えると再描画されます）。ストアなどコンポーネントの外では `i18n.t` を使います。
  - 言語を足すときは、ファイルを追加して `i18n/index.ts` の `LANGUAGES` と `resources` に登録します。
- 環境差分（ファイルダイアログ、プロジェクト保存など）は `isTauri` で分岐します。
- 行数の多い一覧（関数一覧、リスティング）は全行を DOM に出さず、`@tanstack/react-virtual` で可視範囲のみ描画します。
- グローバル状態は `src/store.ts`（zustand）に集約し、アノテーション変更時は `refresh()` で `rev` を進めて関連ビューを再取得させます。
