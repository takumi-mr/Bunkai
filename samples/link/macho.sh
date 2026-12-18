#!/bin/sh
set -eu
mkdir -p first second
tmp=$(mktemp -d)
trap 'rm -f "$tmp/leaf.o" "$tmp/middle.o" "$tmp/root.o"; rmdir "$tmp"' EXIT
for src in leaf middle; do
    clang -target arm64-apple-macos13 -c "$src.c" -o "$tmp/$src.o"
done
clang -target arm64-apple-macos13 -Danswer=leaf -c root.c -o "$tmp/root.o"
ld64() {
    rust-lld -flavor darwin -arch arm64 -platform_version macos 13.0 13.0 -dylib -fixup_chains "$@"
}
export PATH="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin:$PATH"
ld64 "$tmp/leaf.o" -install_name @rpath/libleaf.dylib -o second/libleaf.dylib
ld64 "$tmp/middle.o" -reexport_library second/libleaf.dylib \
    -install_name @rpath/libmiddle.dylib -o first/libmiddle.dylib
ld64 "$tmp/root.o" first/libmiddle.dylib -Lsecond \
    -rpath @loader_path/first -rpath @loader_path/second -o libroot.dylib
