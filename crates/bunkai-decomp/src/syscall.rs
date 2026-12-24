//! Names of system calls by number, for the calls the lifter makes of them
//! (`__bunkai_syscall(number, ...)`, printed as `raw_syscall(SYS_write, ...)`).

use crate::datamodel::DataModel;
use crate::ir::{Func, Op, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

/// Which table of system call numbers a binary uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    /// x86-64 (`<asm/unistd_64.h>`)
    LinuxX86_64,
    /// the generic table of AArch64 and 64-bit RISC-V (`<asm-generic/unistd.h>`)
    LinuxGeneric,
    /// 32-bit RISC-V: the generic table with 64-bit offsets and times (`fcntl64`, `mmap2`)
    LinuxRiscV32,
    /// FreeBSD, the same on every architecture
    FreeBsd,
    /// Darwin on AArch64 (the number as `<sys/syscall.h>` gives it)
    Darwin,
    /// Darwin on x86-64, where the number carries its class in bits 24 and up (2 for the BSD calls)
    DarwinX86_64,
}

fn parse(text: &'static str) -> HashMap<i128, &'static str> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let (n, name) = l.trim().split_once(' ')?;
            Some((n.parse().ok()?, name.trim()))
        })
        .collect()
}

/// The name of system call `n` (`write`), without the `SYS_` prefix.
pub fn name(table: Table, n: i128) -> Option<&'static str> {
    static X86_64: OnceLock<HashMap<i128, &'static str>> = OnceLock::new();
    static GENERIC: OnceLock<HashMap<i128, &'static str>> = OnceLock::new();
    static RISCV32: OnceLock<HashMap<i128, &'static str>> = OnceLock::new();
    static FREEBSD: OnceLock<HashMap<i128, &'static str>> = OnceLock::new();
    static DARWIN: OnceLock<HashMap<i128, &'static str>> = OnceLock::new();
    let n = match table {
        Table::DarwinX86_64 if n >> 24 == 2 => n & 0xff_ffff,
        Table::DarwinX86_64 => return None,
        _ => n,
    };
    let t = match table {
        Table::LinuxX86_64 => {
            X86_64.get_or_init(|| parse(include_str!("../catalog/syscalls/linux-x86_64.txt")))
        }
        Table::LinuxGeneric => {
            GENERIC.get_or_init(|| parse(include_str!("../catalog/syscalls/linux-generic.txt")))
        }
        Table::LinuxRiscV32 => {
            RISCV32.get_or_init(|| parse(include_str!("../catalog/syscalls/linux-riscv32.txt")))
        }
        Table::FreeBsd => {
            FREEBSD.get_or_init(|| parse(include_str!("../catalog/syscalls/freebsd.txt")))
        }
        Table::Darwin | Table::DarwinX86_64 => {
            DARWIN.get_or_init(|| parse(include_str!("../catalog/syscalls/darwin.txt")))
        }
    };
    t.get(&n).copied()
}

/// How many arguments the call of `called` takes, when the first two are `args`: as many as the
/// library function of the same name (`write`: three).
fn arguments(called: &str, args: [Option<&Value>; 2], model: &DataModel) -> Option<usize> {
    if called == "futex" {
        // the library has none; the operation says it, apart from its flags
        return match args[1] {
            Some(Value::Int(op)) => match op & 0x7f {
                // wait, lock: also a timeout
                0 | 6 => Some(4),
                // wake, unlock
                1 | 7 => Some(3),
                _ => None,
            },
            _ => None,
        };
    }
    crate::proto::lookup(called, model)
        .filter(|p| !p.variadic)
        .map(|p| p.params.len())
}

/// Leave out what the registers held beyond the arguments of the system calls of `f`, so that it
/// does not look used.
pub fn trim(f: &mut Func, table: Table, model: &DataModel) {
    let mut any = false;
    for i in f.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Op::Call {
            callee: Value::Global(g),
            args,
        } = &mut i.op
            && g == "__bunkai_syscall"
            && let Some(Value::Int(n)) = args.first()
            && let Some(called) = name(table, *n)
            && let Some(n) = arguments(called, [args.get(1), args.get(2)], model)
        {
            for a in args.iter_mut().skip(1 + n) {
                any |= *a != Value::Undef;
                *a = Value::Undef;
            }
        }
    }
    if any {
        crate::along::sweep(f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_name_the_calls_of_each_table() {
        assert_eq!(name(Table::LinuxX86_64, 1), Some("write"));
        assert_eq!(name(Table::LinuxX86_64, 231), Some("exit_group"));
        assert_eq!(name(Table::LinuxGeneric, 64), Some("write"));
        assert_eq!(name(Table::LinuxGeneric, 93), Some("exit"));
        assert_eq!(name(Table::LinuxX86_64, 100_000), None);
        assert_eq!(name(Table::LinuxRiscV32, 222), Some("mmap2"));
        assert_eq!(name(Table::FreeBsd, 4), Some("write"));
        assert_eq!(name(Table::FreeBsd, 477), Some("mmap"));
        assert_eq!(name(Table::Darwin, 4), Some("write"));
        assert_eq!(name(Table::DarwinX86_64, 0x200_0004), Some("write"));
        // a Mach trap
        assert_eq!(name(Table::DarwinX86_64, 0x100_001f), None);
    }
}
