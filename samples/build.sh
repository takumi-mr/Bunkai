#!/bin/sh
# Rebuilds the test binaries. Needs gcc, clang, lld (ld.lld, lld-link, ld64.lld), llvm-dlltool,
# and binutils for RISC-V (riscv64-linux-gnu-ld).
set -e
cd "$(dirname "$0")"
gcc -O1 -o hello_x64.elf hello.c
gcc -O1 -o vuln_recovered.elf vuln_recovered.c
# x86-64 code in a 32-bit ELF class (x32: 32-bit long and pointers; needs gcc-multilib and a kernel with x32)
gcc -O1 -mx32 -o hello_x32.elf hello_x32.c
# a shared library and an app that imports from it (they are linked by the loader's directory lookup)
gcc -O1 -shared -fPIC -Wl,-soname,libgreet.so -o libgreet.so libgreet.c
gcc -O1 -o app_dyn.elf app_dyn.c -L. -lgreet
# slots of the GOT, relocated by DT_RELR (without relaxation, which would remove them)
gcc -O1 -shared -fPIC -s -Wl,-Bsymbolic,-z,pack-relative-relocs,--no-relax -o got.so got.c
# jump tables (relative entries: gcc with CET's `notrack jmp`, and clang's plain `jmp`)
gcc -O1 -o switch_gcc.elf switch.c
clang -O1 -o switch_clang.elf switch.c
# the same on AArch64 and RISC-V: tables with different shapes (the functions called are not defined)
aarch64-linux-gnu-gcc -O2 -nostdlib -static -Wl,-e,main -o switch_arm64.elf switch_calls.c
riscv64-linux-gnu-gcc -O2 -nostdlib -static -Wl,-e,main -o switch_rv64_gcc.elf switch_calls.c
clang -O2 --target=riscv64-linux-gnu -march=rv64gc -ffreestanding -c switch_calls.c -o /tmp/switch_rv64.o
riscv64-linux-gnu-ld -e main -o switch_rv64_clang.elf /tmp/switch_rv64.o
gcc -O2 -nostdlib -static -Wl,-e,main -o switch_calls_gcc.elf switch_calls.c
clang -O2 -nostdlib -static -fuse-ld=bfd -Wl,-e,main -o switch_calls_clang.elf switch_calls.c
gcc -O1 -fno-builtin -fno-stack-protector -U_FORTIFY_SOURCE -o vuln_api.elf vuln_api.c
# DWARF names: with the symbol table, and without it
gcc -g -O1 -o dbg.elf dbg.c
objcopy --strip-all --keep-section='.debug*' dbg.elf dbg_nosym.elf
for t in aarch64-linux-gnu:arm64 riscv64-linux-gnu:rv64 mips-linux-gnu:mips armv7-linux-gnueabihf:thumb; do
  tt=${t%%:*}; n=${t##*:}; extra=""; [ "$n" = thumb ] && extra=-mthumb
  clang -O1 --target=$tt $extra -w -c hello_nohdr.c -o hello_$n.o
  ld.lld -o hello_$n.elf hello_$n.o -e main --pie -z notext
done
# a freestanding RV32IM program that the emulator can run (no libc)
clang -O1 --target=riscv32 -march=rv32im -mabi=ilp32 -ffreestanding -fno-pic -fno-builtin -w -c emu_rv32.c -o emu_rv32.o
riscv64-linux-gnu-ld -m elf32lriscv -Ttext=0x10000 -e _start --no-relax -o emu_rv32.elf emu_rv32.o
clang -O1 --target=x86_64-pc-windows-msvc -c pe.c -o pe.obj
llvm-dlltool -m i386:x86-64 -d k32.def -l k32.lib
llvm-dlltool -m i386:x86-64 -d u32.def -l u32.lib
lld-link /entry:start /subsystem:windows /out:hello.exe pe.obj k32.lib u32.lib
clang -O1 --target=arm64-apple-macos11 -w -c hello_nohdr.c -o hello_macho.o
ld64.lld -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup -o hello_arm64.macho hello_macho.o -e _main
# Java (needs a JDK)
javac --release 17 -encoding utf-8 -d java java/Hello.java
javac --release 17 -d java java/Flow.java
javac --release 17 -d java java/Throws.java
javac --release 17 -d java java/Opaque.java
jar --create --file java/hello.jar --main-class Hello -C java Hello.class
# protections that leave no symbol (checksec): guard reads, stack probes, PAC and BTI. Stripped and without libc.
gcc -O1 -nostdlib -static -s -fstack-protector-all -fstack-clash-protection -Wl,-e,main -o protect_x64.elf protect.c
gcc -O1 -nostdlib -static -s -fno-stack-protector -fno-stack-clash-protection -Wl,-e,main -o protect_x64_plain.elf protect.c
aarch64-linux-gnu-gcc -O1 -nostdlib -static -s -mbranch-protection=standard -fstack-clash-protection -Wl,-e,main,-z,force-bti -o protect_arm64.elf protect.c
# Aggregate results through a hidden first argument, described by DWARF (needs rustc)
rustc --edition 2024 -C opt-level=2 -g -C panic=abort -C relocation-model=static \
  -C link-arg=-nostartfiles -C link-arg=-static -o rust_sret.elf rust_sret.rs
