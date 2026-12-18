# ADR-0065: Lift system calls by the convention of the OS the binary is for

- Status: Accepted
- Date: 2026-12-18

## Context

The lifter did not lift `syscall` (x86-64), `svc #0` (AArch64) or `ecall` (RISC-V). It left a
`__bunkai_unlifted` marker and changed no register, so the code after a system call read the
system call number in place of its result. The register analysis (`clobber.rs`) took such an
instruction to change every register. A function that made a system call then looked as if it
destroyed every caller-saved register, and a value GCC's `-fipa-ra` keeps in one across a call to
it was lost in the caller. System calls are common in C libraries and static binaries: in the
RISC-V glibc, 521 of the 584 instructions that were not lifted were `ecall`.

The kernel saves and restores every register on a context switch. Across the system call itself,
the registers that change are a matter of the system's convention, and that convention differs
between systems. Linux returns the result in rax / x0 / a0, and x86-64 `syscall` also overwrites
rcx and r11. FreeBSD and macOS return a second value in rdx and report an error in the carry flag.
Windows programs make system calls through `ntdll`, and the numbers change between versions.

## Decision

- On Linux ELF files (`Toolchain::is_linux_elf`: an OS ABI of System V or GNU/Linux, or none),
  lift a system call as `result = __bunkai_syscall(number, a1, ..., a6)`, a call of an external
  function. The convention is in `bunkai-llvm/src/syscall.rs`:
  - x86-64: number in rax; arguments in rdi, rsi, rdx, r10, r8, r9; result in rax; rcx and r11
    become unknown.
  - AArch64: number in x8; arguments in x0–x5; result in x0.
  - RISC-V: number in a7; arguments in a0–a5; result in a0.
- The register analysis takes a system call to change only those registers. It reads the number,
  and the argument registers up to the last one its block sets. The number of arguments depends
  on the call, and treating all six as inputs made every function that makes a system call look
  as if it took them.
- The decompiler prints the call as `raw_syscall(SYS_write, fd, buf, n)`.
  - The number is named from tables taken from the Linux headers: `catalog/syscalls/` holds one
    for x86-64 and one for the generic table of AArch64 and 64-bit RISC-V.
  - The arguments are cut to as many as the C library function of the same name takes (`write`:
    three), when the catalog has a prototype for it that is not variadic.
  - `--standalone` defines `raw_syscall` with `syscall(2)`. The name is not `syscall`, which
    returns -1 and sets `errno`, because the kernel returns `-errno` and the code tests for that.
- Other systems keep the instruction unlifted, and it may change every register, as before.

Rejected alternatives:

- **Model every system call as changing every register.** This was the state before, and it loses
  values in the callers of system call wrappers.
- **Lift system calls on every OS with the Linux convention.** It would be silently wrong on
  FreeBSD and macOS: their error flag and second result would be lost.
- **Print the call as `syscall(...)`.** Readers and a recompiled program would take the C library's
  `-1`/`errno` meaning, which is not what the code checks for.

## Consequences

- The result of a system call reaches the code after it. Values kept across a function that makes
  one survive in the caller.
- System calls are named in the output.
- An OS ABI of 0 (System V) is taken to be Linux, as `is_linux_elf` already does for structure
  layouts. OpenBSD and NetBSD binaries that say 0 would get the Linux convention.
- Left to do:
  - Conventions of other systems.
  - The tables of 32-bit RISC-V and 32-bit Arm.
  - Calls that do not return (`exit_group`) as the end of the code.
