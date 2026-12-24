//! Functions that take a variable number of arguments.
//!
//! The prologue of one saves the argument registers its caller may have used, for `va_arg` to
//! find them in memory, all next to each other: `f(const char *fmt, ...)` saves rsi to r9 and
//! xmm0 to xmm7 on x86-64, x1 to x7 and q0 to q7 on AArch64. RISC-V passes the floating-point
//! ones in the integer registers too, and saves those right below the arguments on the stack.

use super::{Convention, saves_float_args};
use crate::abi::Abi;
use crate::operand::{self, Operand};
use bunkai_core::{Arch, Format, Function, Program};
use std::collections::BTreeSet;

/// How many named parameters `f` has, if it takes more arguments after them.
pub(super) fn fixed(prog: &Program, f: &Function, abi: &Abi, c: Convention) -> Option<usize> {
    if abi.uses_go_stack()
        || abi.positional()
        || !abi.results.is_empty()
        || prog.bin.info.format != Format::Elf
    {
        return None;
    }
    let arch = prog.bin.info.arch;
    let (saves, count) = match arch {
        Arch::X86_64 => (x86_saves(f, abi), abi.args.len()),
        Arch::Arm64 | Arch::RiscV64 => (
            crate::lift::argument_saves(prog, f, abi),
            crate::lift::argument_registers(prog),
        ),
        _ => return None,
    };
    let first = if arch == Arch::RiscV64 {
        // up to the arguments on the stack
        let base = -8 * count as i64;
        consecutive(&saves, count, |b| *b == base)
    } else if c.floats != 0 && saves_float_args(prog, f, c) {
        consecutive(&saves, count, |_| true)
    } else {
        return None;
    };
    // the language asks for one, and a function that saves them all may do so for another reason
    (first > 0 && (first < count || arch != Arch::RiscV64)).then_some(first)
}

/// The first of the `count` argument registers saved in a row with the last one. Each of `saves`
/// is a register, by its position, and where it goes.
fn consecutive(saves: &[(usize, i64)], count: usize, area: impl Fn(&i64) -> bool) -> usize {
    let bases: BTreeSet<i64> = saves.iter().map(|(k, at)| at - 8 * *k as i64).collect();
    bases
        .into_iter()
        .filter(area)
        .map(|base| {
            let saved = |k: &usize| saves.contains(&(*k, base + 8 * *k as i64));
            count - (0..count).rev().take_while(saved).count()
        })
        .min()
        .unwrap_or(count)
}

/// The argument registers `f` stores relative to the register that it stores the last one to.
fn x86_saves(f: &Function, abi: &Abi) -> Vec<(usize, i64)> {
    let stores: Vec<(usize, usize, i64)> = f
        .blocks
        .iter()
        .flat_map(|b| &b.insns)
        .filter(|i| i.mnemonic == "mov")
        .filter_map(|i| {
            let ops = operand::split(&i.op_str);
            let [dst, src] = ops[..] else { return None };
            match (operand::parse(dst), operand::parse(src)) {
                (Some(Operand::Mem(m)), Some(Operand::Reg(r)))
                    if m.size == 8 && m.index.is_none() && m.seg.is_none() =>
                {
                    let k = abi.args.iter().position(|&a| a == r.id)?;
                    Some((m.base?.id, k, m.disp))
                }
                _ => None,
            }
        })
        .collect();
    let last = abi.args.len().wrapping_sub(1);
    let base = stores.iter().find(|s| s.1 == last).map(|s| s.0);
    stores
        .into_iter()
        .filter(|s| Some(s.0) == base)
        .map(|(_, k, at)| (k, at))
        .collect()
}
