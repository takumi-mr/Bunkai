# ADR-0066: Lift BSD and Darwin system calls from one Linux-shaped call

- Status: Accepted
- Date: 2026-12-19

## Context

ADR-0065 lifts system calls on Linux only. It leaves four gaps:

- On other systems the instruction stays unlifted and changes every register.
- `exit` and `exit_group` do not end the code.
- 32-bit RISC-V has no table of names.
- OpenBSD and NetBSD set the ELF OS ABI to 0 (System V), as Linux does, so they get the Linux
  convention.

The BSDs and Darwin differ from Linux in how a call reports a failure. Linux returns `-errno` in
the result register. The BSDs and Darwin return the positive error number and set the carry flag
(FreeBSD on RISC-V sets t0 to 1). They can also return a second value in rdx / x1 / a1, which
`pipe` and `fork` use.

## Decision

- **One call for every system.** Every convention is lifted as the same external call,
  `__bunkai_syscall(number, ...)`, and it returns what Linux returns.
  - For a BSD convention, the lifter derives the registers from that result:
    - `failed = r > -4096` (unsigned);
    - the result register gets `failed ? -r : r`;
    - the carry flag (or t0) gets `failed`.
  - The second result is read through `__bunkai_syscall_second(r)`, a pure function of the
    first, printed `raw_syscall_second(v)`. `--standalone` defines it as 0, because `syscall(2)`
    does not give it.
  - The decompiler output is then the same on every system: `raw_syscall(SYS_x, ...)` returning
    `-errno`, followed by the code's own test of the carry flag, which becomes a test of the
    result.
- **Conventions.** They are in `bunkai-llvm/src/syscall.rs`.

  | system | instruction | number | result | second result | failure | also changes |
  |---|---|---|---|---|---|---|
  | FreeBSD, NetBSD, OpenBSD (x86-64) | `syscall` | rax | rax | rdx | carry flag | rcx, r11, r8–r10 (taken as changed to be safe: FreeBSD's fast return path does not restore them all) |
  | FreeBSD (AArch64) | `svc #0` | x8 | x0 | x1 | carry flag | |
  | FreeBSD (RISC-V) | `ecall` | t0 | a0 | a1 | t0 | |
  | Darwin (x86-64) | `syscall` | rax, with the class in bits 24 and up | rax | rdx | carry flag | rcx, r11 |
  | Darwin (AArch64) | `svc #0x80` | x16 | x0 | x1 | carry flag | |

  - The systems are told apart as follows:
    - a Mach-O file is Darwin;
    - an ELF file uses its OS ABI.
  - OpenBSD and NetBSD on AArch64 and RISC-V are left unlifted, because their conventions were not
    checked.
- **Telling the BSDs from Linux.** When the OS ABI is 0, the ELF loader looks at the notes. A note
  owned by `OpenBSD`, `NetBSD` or `FreeBSD` sets the OS ABI to that system's (12, 2, 9). This is
  how those systems mark their binaries (`.note.openbsd.ident`, `.note.netbsd.ident`,
  `.note.tag`). Every use of `Toolchain::is_linux_elf` then stops taking them for Linux.
- **Calls that do not return.** After the call, the lifter branches to `unreachable` when the
  number is one of the convention's exits:
  - `exit` and `exit_group` on Linux;
  - `exit` on the BSDs and Darwin.

  A constant number ends the code there. A number that is not constant only tells LLVM that the
  call returned, so it was not an exit.
- **Tables.**
  - Each table is generated from its system's own source:
    - FreeBSD from `sys/kern/syscalls.master`;
    - Darwin from XNU `bsd/kern/syscalls.master`;
    - 32-bit RISC-V from the Linux headers for rv32 (`fcntl64`, `mmap2`, `clock_gettime64`).
  - On Darwin x86-64, only class 2 (the BSD calls) is named. Mach traps keep their numbers.

Rejected alternatives:

- **A second intrinsic per failure style (`__bunkai_syscall_bsd` returning the errno and the
  flag).** The decompiler and `--standalone` would need a second helper. The output would also
  depend on the system, though the meaning is the same.
- **Leaving the second result `undef`.** LLVM may drop the stores of an `undef` value, so the
  `pipe` / `fork` wrappers that store rdx would lose that store.
- **Reading the second result through `__bunkai_ret1`, as other calls with a second result
  register do.** The decompiler prints such calls as `a, b := f()`, which is not C.
- **Telling OpenBSD and NetBSD apart by the interpreter path (`/usr/libexec/ld.so`).** Static
  binaries have none. Every binary of these systems has the note.

## Consequences

- System calls in FreeBSD and Darwin code reach the code after them with their result and error
  flag. NetBSD and OpenBSD x86-64 calls do too, but without names.
- OpenBSD and NetBSD binaries no longer get the Linux convention, Linux structure layouts, or the
  Linux syscall table.
- The code after `exit_group` is no longer decompiled as reachable.
- The FreeBSD conventions were checked on the `libsys.so.7` of FreeBSD 15.0 (amd64, arm64), where
  the system call stubs are: 434 and 428 calls are lifted, all but one named. The Darwin, NetBSD
  and OpenBSD conventions are checked by unit tests only.
- Left to do:
  - The conventions of OpenBSD and NetBSD on AArch64 and RISC-V, and their tables.
  - Mach trap names.
  - 32-bit Arm and x86, which the lifter does not lift.
