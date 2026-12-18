# bunkai-python

PyO3 で `bunkai-service` を Python から呼ぶ拡張です。Python ソースの解析を担当する `bunkai-py` とは別です。

## インストール

Rust と Python 3.10 以降の CPython を用意し、リポジトリ直下で仮想環境を有効にして実行します。ビルド時に pip が maturin を取得します。

```sh
python -m pip install ./crates/bunkai-python
python crates/bunkai-python/tests/test_analysis.py
```

## 使い方

```python
from bunkai import Analysis

db = Analysis("samples/hello_x64.elf")
print(db.info()["arch"])
addr = db.resolve("main")["addr"]
for block in db.function(addr)["blocks"]:
    print(block["insns"])
print(db.xrefs(addr))
```

`Analysis` はファイルまたはプロジェクトのパスを受け取ります。戻り値は GUI と同じ形式の辞書やリストです。アドレスは `"0x11bb"` のような文字列で渡します。

| メソッド | 内容 |
| --- | --- |
| `info()`、`functions()`、`symbols()`、`strings()` | ファイル情報、関数一覧、シンボル、文字列 |
| `resolve(query)`、`function(addr)` | 名前やアドレスの解決、関数のブロックと命令 |
| `xrefs(addr)`、`callgraph(addr)` | 相互参照と呼び出し関係 |
| `hex(addr, length=256)` | バイト列など。`bytes` は16進文字列。最大65,536バイト |
| `decompile(addr)` | デコンパイル結果。ネイティブコードには PATH 上の LLVM 18 の `opt` が必要 |
| `rename(addr, name)`、`comment(addr, text)` | 名前とコメントを保存。通常のファイルでは隣の `*.bunkai.json` に書き込む |

不正な引数には `ValueError`、対象がない場合は `LookupError`、内部エラーには `RuntimeError` を送出します。GUI 内の Python で使える機能は[ルートの README](../../README.md#python-スクリプト)を参照してください。
