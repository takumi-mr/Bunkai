//! Names of Linux system calls by number, for the calls the lifter makes of them
//! (`__bunkai_syscall(number, ...)`, printed as `raw_syscall(SYS_write, ...)`).

use std::collections::HashMap;
use std::sync::OnceLock;

/// Which table of system call numbers a binary uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    /// x86-64 (`<asm/unistd_64.h>`)
    LinuxX86_64,
    /// the generic table of AArch64 and 64-bit RISC-V (`<asm-generic/unistd.h>`)
    LinuxGeneric,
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
    let t = match table {
        Table::LinuxX86_64 => {
            X86_64.get_or_init(|| parse(include_str!("../catalog/syscalls/linux-x86_64.txt")))
        }
        Table::LinuxGeneric => {
            GENERIC.get_or_init(|| parse(include_str!("../catalog/syscalls/linux-generic.txt")))
        }
    };
    t.get(&n).copied()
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
    }
}
