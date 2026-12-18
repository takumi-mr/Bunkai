#!/bin/sh
set -eu
mkdir -p first second
build() {
    gcc -shared -nostdlib -fPIC -s "$@"
}
build leaf.c -o second/libleaf.so
build middle.c -Lsecond -lleaf -o first/libmiddle.so
# Only the root has a search path. Its leaf import is indirect.
build root.c -Danswer=leaf -Lfirst -Wl,--no-as-needed -lmiddle \
    -Wl,--disable-new-dtags,-rpath,'$ORIGIN/first:$ORIGIN/second' -o libroot.so