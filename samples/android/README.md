# samples/android

テスト用の Android サンプルです。`Demo.java`（`javac --release 8` の後に `d8` で DEX にしたものが `classes.dex`）と、`AndroidManifest.xml` を `aapt2 link` でバイナリ XML にして `classes.dex` を加えたものが `sample.apk` です。

`sample.apk` には、ネイティブライブラリの例として `samples/libgreet.so` を `lib/x86_64/libgreet.so` として入れてあります。

`Dec.java` は DEX のデコンパイラの確認用です。`javac -g --release 8` の後に `d8 --debug --min-api 26` で作ったものが `dec.dex`（ラムダは `$$ExternalSyntheticLambda` クラスになる）、`--no-desugaring` を足したものが `dec_indy.dex`（ラムダが `invoke-custom` のまま残る）です。
