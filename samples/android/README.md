# samples/android

テスト用の Android サンプルです。`Demo.java`（`javac --release 8` の後に `d8` で DEX にしたものが `classes.dex`）と、`AndroidManifest.xml` を `aapt2 link` でバイナリ XML にして `classes.dex` を加えたものが `sample.apk` です。

`sample.apk` には、ネイティブライブラリの例として `samples/libgreet.so` を `lib/x86_64/libgreet.so` として入れてあります。
