#!/bin/sh
# Rebuilds the Mach-O test binaries of the protection checks. Needs a Mac with Xcode's
# command line tools (clang, codesign); run it in the samples folder. All are ad hoc signed.
set -e
clang -O1 -arch arm64 -fno-stack-protector -D_FORTIFY_SOURCE=0 -o macho_plain.macho macho_protect.c
clang -O1 -arch arm64 -fstack-protector-strong -o macho_unsigned.macho macho_protect.c
codesign --remove-signature macho_unsigned.macho
clang -O1 -arch arm64 -arch x86_64 -fstack-protector-strong -o macho_universal.macho macho_protect.c
clang -O1 -arch arm64e -fstack-protector-strong -o macho_arm64e.macho macho_protect.c
clang -O1 -arch arm64 -fstack-protector-strong -o macho_hardened.macho macho_protect.c
codesign --force --options runtime --entitlements macho_entitlements.plist -s - macho_hardened.macho
clang -O1 -arch arm64 -fobjc-arc -framework Foundation -o macho_arc.macho macho_objc.m
clang -O1 -arch arm64 -fno-objc-arc -framework Foundation -o macho_noarc.macho macho_objc.m
