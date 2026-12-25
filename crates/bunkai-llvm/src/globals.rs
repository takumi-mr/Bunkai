//! The width of each global variable, from how the whole binary reads and writes it.
//!
//! A global the code only ever reads and writes whole, with one integer width, is declared as an
//! integer of that width (`@g = external global i32`); the decompiler then shows it as a variable
//! of that type instead of a cast pointer (`g` for `*(int *)&g`). Anything else stays a byte
//! (`external global i8`): a global whose address is taken (it may be an array or a structure, or
//! passed to a callee), one read with two widths or through the floating-point units, and one
//! another access reaches into.
//!
//! Position-independent code takes the address of nearly every global (`lea rax, [rip + g]`,
//! then `mov eax, [rax]`). The register that `lea` sets is followed along the paths of the
//! function for as long as it, or a register it is copied into, holds the address: the accesses
//! through it (`[rax]`, `[rax + 8]`) are accesses of `g` and what follows it. The address is
//! taken only when it goes anywhere else: into memory, to a call, into arithmetic or an index,
//! back to the caller, or out of the function. So a stripped binary has widths too.
//!
//! The symbol table can say more: a data object of 1, 2, 4 or 8 bytes is a variable of that width
//! even when its address is taken, as nothing past it is the same object, also on the
//! architectures not analysed here. Such a global stays a byte when the code reads or writes it
//! whole with another width, or when an access reaches into it; a global the symbol table gives
//! another size (a structure, an array) stays a byte as well.
//!
//! The declaration of a global with a known width carries its alignment
//! (`external global i8, align 1`): that is how the decompiler, which reads the IR LLVM printed
//! again, tells a known byte from a global of unknown type.
//!
//! Only the instructions of x86-64 are analysed: they name the address they access
//! (`[rip + ..]`).

use crate::operand::{Operand, RIP, XMM, parse, split};
use bunkai_core::loader::SymbolKind;
use bunkai_core::{Arch, Flow, Program};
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

/// The data objects of the symbol table: where each starts, and where it ends.
fn objects(prog: &Program) -> Arc<BTreeMap<u64, u64>> {
    prog.artifacts
        .get_or_init_shared("llvm.global-objects", || {
            prog.bin
                .symbols
                .iter()
                .filter(|s| s.kind == SymbolKind::Object && s.size > 0)
                .map(|s| (s.addr, s.addr + s.size))
                .collect()
        })
}

/// The start of the variable that the symbol table says is at `a`.
pub(crate) fn object_at(prog: &Program, a: u64) -> Option<u64> {
    let objects = objects(prog);
    let (&start, &end) = objects.range(..=a).next_back()?;
    (a < end).then_some(start)
}

fn analyse(prog: &Program) -> Widths {
    let mut found = Found::default();
    if prog.bin.info.arch == Arch::X86_64 {
        accesses(prog, &mut found);
    }
    // what the symbol table says is one data object: such a global keeps the width of its
    // symbol, and is judged by the accesses that name it alone
    let in_object = |a: u64| object_at(prog, a).is_some();
    let Found {
        mut uses,
        mut addressed,
        escaped,
        through,
    } = found;
    // elsewhere, an address is taken only where it goes on beyond the accesses through it
    addressed.retain(|&a| in_object(a) || escaped.contains(&a));
    let mut note = |a: u64, u: Use| {
        uses.entry(a)
            .and_modify(|old| {
                if *old != u {
                    *old = Use::Other;
                }
            })
            .or_insert(u);
    };
    for (a, u) in through {
        if !in_object(a) {
            note(a, u);
        }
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
        // an address made with an offset that wraps around is no global
        let Some(end) = a.checked_add(u64::from(bits / 8)) else {
            continue;
        };
        let inside = points.range(a + 1..end).next().is_some();
        let overlapped = reach > a || inside;
        reach = reach.max(end);
        if !overlapped && plain(a) {
            widths.insert(a, bits);
        }
    }
    widths
}

/// How the instructions use the global addresses.
#[derive(Default)]
struct Found {
    /// how the instructions that name each address read and write it
    uses: BTreeMap<u64, Use>,
    /// addresses taken (`lea`, an immediate), not accessed there
    addressed: BTreeSet<u64>,
    /// of those, the ones that go on beyond the accesses through them
    escaped: BTreeSet<u64>,
    /// the accesses made through an address that `lea` takes
    through: Vec<(u64, Use)>,
}

/// How the instructions read and write each address they name.
fn accesses(prog: &Program, found: &mut Found) {
    let Found {
        uses,
        addressed,
        escaped,
        through: reached,
    } = found;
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
        let starts: HashMap<u64, usize> = f
            .blocks
            .iter()
            .enumerate()
            .map(|(n, b)| (b.start, n))
            .collect();
        for (at, b) in f.blocks.iter().enumerate() {
            for (k, i) in b.insns.iter().enumerate() {
                let ops: Vec<Option<Operand>> = split(&i.op_str).into_iter().map(parse).collect();
                // `lea reg, [rip + g]`: what the function does with `reg` is what it does with `g`
                if i.mnemonic == "lea"
                    && let (Some(Some(Operand::Reg(r))), Some(Some(Operand::Mem(m))), Some(g)) =
                        (ops.first(), ops.get(1), i.mem_ref)
                    && m.base.map(|b| b.id) == Some(RIP)
                    && m.index.is_none()
                    && r.id < RIP
                {
                    addressed.insert(g);
                    match through(f, &starts, at, k + 1, r.id) {
                        Some(seen) => reached
                            .extend(seen.into_iter().map(|(d, u)| (g.wrapping_add(d as u64), u))),
                        None => {
                            escaped.insert(g);
                        }
                    }
                    continue;
                }
                one(i, &ops, &mut note, addressed, escaped);
            }
        }
    }
}

/// Registers that a call takes its arguments in (System V), and those it may change.
const ARGS: [usize; 6] = [7, 6, 2, 1, 8, 9];
const CLOBBERED: [usize; 9] = [0, 1, 2, 6, 7, 8, 9, 10, 11];

/// How many instructions the address in a register is followed through.
const FOLLOW: usize = 512;

/// The accesses made through the address in register `id` (offset from it, how), from
/// instruction `k` of block `at` on, along every path for as long as a register holds it
/// (copies included); `None` when the address goes anywhere else: into memory, a call,
/// an index, arithmetic, out of the function, or further than [`FOLLOW`] instructions.
fn through(
    f: &bunkai_core::Function,
    starts: &HashMap<u64, usize>,
    at: usize,
    k: usize,
    id: usize,
) -> Option<Vec<(i64, Use)>> {
    let mut seen = vec![];
    let mut steps = 0;
    let mut done = HashSet::new();
    // the registers that hold the address, one bit each
    let mut work = vec![(at, k, 1u32 << id)];
    while let Some((b, from, held)) = work.pop() {
        if from == 0 && !done.insert((b, held)) {
            continue;
        }
        let block = &f.blocks[b];
        let rest = &block.insns[from.min(block.insns.len())..];
        steps += rest.len();
        if steps > FOLLOW {
            return None;
        }
        let held = scan(rest, held, &mut seen)?;
        if held == 0 {
            continue;
        }
        // still held when the block ends
        match block.insns.last().map(|i| (i.flow, i.targets.is_empty())) {
            // returned, or kept by a register the caller expects back as it was
            Some((Flow::Ret, _)) => {
                if held & 1 != 0 {
                    return None;
                }
                continue;
            }
            Some((Flow::Halt, _)) => continue,
            Some((Flow::IndirectJump, true)) | None => return None,
            _ => {}
        }
        // a jump out of the function (a tail call) passes the registers on
        if let Some(t) = block
            .insns
            .last()
            .filter(|i| matches!(i.flow, Flow::Jump | Flow::CondJump))
            .and_then(|i| i.target)
            && !starts.contains_key(&t)
        {
            return None;
        }
        for s in &block.succs {
            work.push((*starts.get(s)?, 0, held));
        }
    }
    Some(seen)
}

/// Follows the address in the registers `held` (one bit each) through `rest`: the
/// registers that still hold it at the end, or `None` when it goes elsewhere.
fn scan(rest: &[bunkai_core::Insn], mut held: u32, seen: &mut Vec<(i64, Use)>) -> Option<u32> {
    let has = |held: u32, r: &crate::operand::Reg| r.id < 16 && held & (1 << r.id) != 0;
    for i in rest {
        if held == 0 {
            break;
        }
        let ops: Vec<Option<Operand>> = split(&i.op_str).into_iter().map(parse).collect();
        if i.mnemonic == "call" {
            // passed to the callee, which may do anything with it
            if ARGS.iter().any(|&r| held & (1 << r) != 0) {
                return None;
            }
            for r in CLOBBERED {
                held &= !(1 << r);
            }
            continue;
        }
        // `xor eax, eax` and the like set the register without reading it
        if matches!(i.mnemonic.as_str(), "xor" | "sub" | "pxor")
            && ops.len() == 2
            && ops[0] == ops[1]
            && let Some(Operand::Reg(r)) = &ops[0]
        {
            if r.id < 16 {
                held &= !(1 << r.id);
            }
            continue;
        }
        // a copy into another register: both hold it
        if i.mnemonic == "mov"
            && let [Some(Operand::Reg(d)), Some(Operand::Reg(s))] = ops.as_slice()
            && has(held, s)
            && d.bits == 64
            && s.bits == 64
            && d.id < 16
        {
            held |= 1 << d.id;
            continue;
        }
        // the first operand of these is written, not read
        let writes_first = matches!(
            i.mnemonic.as_str(),
            "mov" | "movzx" | "movsx" | "movsxd" | "movabs" | "lea" | "pop"
        ) || i.mnemonic.starts_with("set");
        let mut killed = None;
        for (n, op) in ops.iter().enumerate() {
            match op {
                Some(Operand::Mem(m)) => {
                    if m.index.is_some_and(|(r, _)| has(held, &r)) {
                        return None;
                    }
                    if !m.base.is_some_and(|b| has(held, &b)) {
                        continue;
                    }
                    // a pointer made from it, or an element picked by an index
                    if i.mnemonic == "lea" || m.index.is_some() || m.seg.is_some() {
                        return None;
                    }
                    seen.push((m.disp, how(i, &ops, m.size)));
                }
                Some(Operand::Reg(r)) if n == 0 && writes_first => {
                    // a write of part of it leaves no address either
                    killed = Some(r.id);
                }
                // the address itself is used: kept, passed on, computed with
                Some(Operand::Reg(r))
                    if has(held, r) && !matches!(i.mnemonic.as_str(), "cmp" | "test") =>
                {
                    return None;
                }
                None => return None,
                _ => {}
            }
        }
        if let Some(r) = killed.filter(|&r| r < 16) {
            held &= !(1 << r);
        }
    }
    Some(held)
}

/// How an instruction reads or writes the `size` bytes of a memory operand: as an integer of
/// that width, or not.
fn how(i: &bunkai_core::Insn, ops: &[Option<Operand>], size: u32) -> Use {
    // the integer units read and write it; the floating-point and vector ones, whose loads
    // the lifter keeps as integers, do not say its type
    let float = i.mnemonic.starts_with('f')
        || ops
            .iter()
            .any(|o| o.is_none() || matches!(o, Some(Operand::Reg(r)) if r.id >= XMM));
    match size {
        1 | 2 | 4 | 8 if !float => Use::Width(size * 8),
        _ => Use::Other,
    }
}

/// The global addresses that one instruction names (`[rip + g]`, an immediate).
fn one(
    i: &bunkai_core::Insn,
    ops: &[Option<Operand>],
    note: &mut impl FnMut(u64, Use),
    addressed: &mut BTreeSet<u64>,
    escaped: &mut BTreeSet<u64>,
) {
    let mut accessed = false;
    for op in ops {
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
        if i.mnemonic == "lea" {
            addressed.insert(a);
            escaped.insert(a);
            continue;
        }
        note(a, how(i, ops, m.size));
    }
    // an address in an immediate (`mov edi, 0x404040`), or an operand the parser does
    // not know
    if !accessed && let Some(a) = i.mem_ref {
        if ops.iter().all(Option::is_some) {
            addressed.insert(a);
            escaped.insert(a);
        } else {
            note(a, Use::Other);
        }
    }
}
