//! The width of each global variable, from how the whole binary reads and writes it.
//!
//! A global the code only ever reads and writes whole, with one integer width, is declared as an
//! integer of that width (`@g = external global i32`); the decompiler then shows it as a variable
//! of that type instead of a cast pointer (`g` for `*(int *)&g`). Anything else stays a byte
//! (`external global i8`): a global whose address is taken (it may be an array or a structure, or
//! passed to a callee), one read with two widths or through the floating-point units, and one
//! another access reaches into.
//!
//! The declaration of a global with a known width carries its alignment
//! (`external global i8, align 1`): that is how the decompiler, which reads the IR LLVM printed
//! again, tells a known byte from a global of unknown type.
//!
//! Only x86-64 is analysed: its instructions name the address they access (`[rip + ..]`).

use crate::operand::{Operand, RIP, XMM, parse, split};
use bunkai_core::{Arch, Program};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

/// Global address -> its width in bits, for the globals that have a single one.
pub type Widths = HashMap<u64, u32>;

#[derive(Clone, Copy, PartialEq)]
enum Use {
    Width(u32),
    /// its address is taken, it is read with two widths, or not as an integer
    Other,
}

/// See the module documentation. Computed once per program.
pub fn widths(prog: &Program) -> Arc<Widths> {
    prog.artifacts
        .get_or_init_shared("llvm.global-widths", || analyse(prog))
}

fn analyse(prog: &Program) -> Widths {
    if prog.bin.info.arch != Arch::X86_64 {
        return Widths::new();
    }
    let mut uses: BTreeMap<u64, Use> = BTreeMap::new();
    let mut note = |a: u64, u: Use| {
        uses.entry(a)
            .and_modify(|old| {
                if *old != u {
                    *old = Use::Other;
                }
            })
            .or_insert(u);
    };
    for f in prog.functions.values() {
        for i in f.blocks.iter().flat_map(|b| &b.insns) {
            let ops: Vec<Option<Operand>> = split(&i.op_str).into_iter().map(parse).collect();
            let mut accessed = false;
            for op in &ops {
                let Some(Operand::Mem(m)) = op else {
                    continue;
                };
                if m.seg.is_some() || m.index.is_some() {
                    continue;
                }
                let a = match m.base.map(|b| b.id) {
                    Some(RIP) => i.mem_ref,
                    None => Some(m.disp as u64),
                    _ => None,
                };
                let Some(a) = a else {
                    continue;
                };
                accessed = true;
                // the integer units read and write it; the floating-point and vector ones,
                // whose loads the lifter keeps as integers, do not say its type
                let float = i.mnemonic.starts_with('f')
                    || ops
                        .iter()
                        .any(|o| o.is_none() || matches!(o, Some(Operand::Reg(r)) if r.id >= XMM));
                let u = match m.size {
                    1 | 2 | 4 | 8 if i.mnemonic != "lea" && !float => Use::Width(m.size * 8),
                    _ => Use::Other,
                };
                note(a, u);
            }
            // an address in an immediate (`mov edi, 0x404040`) or an operand the parser does not
            // know
            if !accessed && let Some(a) = i.mem_ref {
                note(a, Use::Other);
            }
        }
    }
    // an access that reaches into another one: a structure or an array
    let strings: HashSet<u64> = prog.strings.iter().map(|s| s.addr).collect();
    let starts: Vec<(u64, Use)> = uses.into_iter().collect();
    let mut widths = Widths::new();
    // the end of the furthest-reaching access before the one looked at
    let mut reach = 0u64;
    for (k, &(a, u)) in starts.iter().enumerate() {
        let Use::Width(bits) = u else {
            continue;
        };
        let end = a + u64::from(bits / 8);
        let overlapped = reach > a || starts.get(k + 1).is_some_and(|&(next, _)| next < end);
        reach = reach.max(end);
        if !overlapped && !strings.contains(&a) && !prog.functions.contains_key(&a) {
            widths.insert(a, bits);
        }
    }
    widths
}
