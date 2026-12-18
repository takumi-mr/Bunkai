//! The width of each global variable, from how the whole binary reads and writes it.
//!
//! A global the code only ever reads and writes whole, with one integer width, is declared as an
//! integer of that width (`@g = external global i32`); the decompiler then shows it as a variable
//! of that type instead of a cast pointer (`g` for `*(int *)&g`). Anything else stays a byte
//! (`external global i8`): a global whose address is taken (it may be an array or a structure, or
//! passed to a callee), one read with two widths or through the floating-point units, and one
//! another access reaches into.
//!
//! The symbol table can say more: a data object of 1, 2, 4 or 8 bytes is a variable of that width
//! even when its address is taken, as nothing past it is the same object. Position-independent
//! code takes the address of nearly every global (`lea rax, [rip + g]`, then `mov eax, [rax]`),
//! so most globals are known this way, also on the architectures not analysed here. Such a
//! global stays a byte when the code reads or writes it whole with another width, or when an
//! access reaches into it; a global the symbol table gives another size (a structure, an array)
//! stays a byte as well.
//!
//! The declaration of a global with a known width carries its alignment
//! (`external global i8, align 1`): that is how the decompiler, which reads the IR LLVM printed
//! again, tells a known byte from a global of unknown type.
//!
//! Only the instructions of x86-64 are analysed: they name the address they access
//! (`[rip + ..]`).

use crate::operand::{Operand, RIP, XMM, parse, split};
use bunkai_core::loader::SymbolKind;
use bunkai_core::{Arch, Program};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Global address -> its width in bits, for the globals that have a single one.
pub type Widths = HashMap<u64, u32>;

#[derive(Clone, Copy, PartialEq)]
enum Use {
    Width(u32),
    /// it is read with two widths, or not as an integer
    Other,
}

/// See the module documentation. Computed once per program.
pub fn widths(prog: &Program) -> Arc<Widths> {
    prog.artifacts
        .get_or_init_shared("llvm.global-widths", || analyse(prog))
}

fn analyse(prog: &Program) -> Widths {
    let mut uses: BTreeMap<u64, Use> = BTreeMap::new();
    // addresses taken (`lea`, an immediate), not accessed there
    let mut addressed: BTreeSet<u64> = BTreeSet::new();
    if prog.bin.info.arch == Arch::X86_64 {
        accesses(prog, &mut uses, &mut addressed);
    }
    let strings: HashSet<u64> = prog.strings.iter().map(|s| s.addr).collect();
    let plain = |a: u64| !strings.contains(&a) && !prog.functions.contains_key(&a);
    // the width each global is declared with, before the overlaps are looked at
    let mut chosen: BTreeMap<u64, u32> = uses
        .iter()
        .filter(|(a, _)| !addressed.contains(a))
        .filter_map(|(&a, &u)| match u {
            Use::Width(bits) => Some((a, bits)),
            Use::Other => None,
        })
        .collect();
    for s in &prog.bin.symbols {
        if s.kind != SymbolKind::Object || s.size == 0 {
            continue;
        }
        let bits = s.size * 8;
        // an object of another size: a structure or an array, or the access reaches past it
        if !matches!(bits, 8 | 16 | 32 | 64) {
            chosen.remove(&s.addr);
            continue;
        }
        let bits = bits as u32;
        match uses.get(&s.addr) {
            None => {}
            Some(Use::Width(w)) if *w == bits => {}
            Some(_) => {
                chosen.remove(&s.addr);
                continue;
            }
        }
        chosen.insert(s.addr, bits);
    }
    // an access that reaches into another one: a structure or an array
    let points: BTreeSet<u64> = uses.keys().chain(&addressed).copied().collect();
    let mut widths = Widths::new();
    // the end of the furthest-reaching access before the one looked at
    let mut reach = 0u64;
    for (&a, &bits) in &chosen {
        let end = a + u64::from(bits / 8);
        let inside = points.range(a + 1..end).next().is_some();
        let overlapped = reach > a || inside;
        reach = reach.max(end);
        if !overlapped && plain(a) {
            widths.insert(a, bits);
        }
    }
    widths
}

/// How the instructions read and write each address they name.
fn accesses(prog: &Program, uses: &mut BTreeMap<u64, Use>, addressed: &mut BTreeSet<u64>) {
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
                if i.mnemonic == "lea" {
                    addressed.insert(a);
                    continue;
                }
                let u = match m.size {
                    1 | 2 | 4 | 8 if !float => Use::Width(m.size * 8),
                    _ => Use::Other,
                };
                note(a, u);
            }
            // an address in an immediate (`mov edi, 0x404040`), or an operand the parser does
            // not know
            if !accessed && let Some(a) = i.mem_ref {
                if ops.iter().all(Option::is_some) {
                    addressed.insert(a);
                } else {
                    note(a, Use::Other);
                }
            }
        }
    }
}
