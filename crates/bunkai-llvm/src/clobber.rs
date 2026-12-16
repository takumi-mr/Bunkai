//! Which registers a call really changes.
//!
//! A calling convention lets a callee overwrite the caller-saved registers, but GCC's
//! `-fipa-ra` (on at `-O2`) looks into local callees and keeps values and arguments in
//! the ones they leave alone. So a register survives a call when the callee never
//! writes it and the caller reads it afterwards, itself or as the argument of a later
//! call. All other caller-saved registers stay unknown after the call, as the
//! convention says.

use crate::abi::Abi;
use crate::operand::{self, Operand};
use bunkai_core::disasm::{Flow, Insn};
use bunkai_core::lift::{Address, Condition, Effect, Registers, Semantics, Value};
use bunkai_core::{Arch, Function, Program};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

/// One bit per register, numbered like the lifter numbers them.
pub(crate) type Set = u128;

fn bit(r: usize) -> Set {
    1u128.checked_shl(r as u32).unwrap_or(0)
}

const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RBX: usize = 3;
const RSI: usize = 6;
const RDI: usize = 7;
/// xmm0..xmm15
const XMMS: Set = 0xffff << operand::XMM;

#[derive(Clone, Copy, PartialEq)]
enum Transfer {
    None,
    Call,
    /// a jump to another function
    Tail,
    /// a conditional jump to another function
    Branch,
    Ret,
}

/// What an instruction does to the registers.
#[derive(Clone, Copy)]
struct Step {
    at: u64,
    reads: Set,
    /// may be changed
    writes: Set,
    /// is certainly replaced as a whole
    kills: Set,
    transfer: Transfer,
    /// the function of the binary control goes to; `None` for imports and pointers
    target: Option<u64>,
}

impl Step {
    fn new(at: u64) -> Self {
        Step {
            at,
            reads: 0,
            writes: 0,
            kills: 0,
            transfer: Transfer::None,
            target: None,
        }
    }
}

struct Block {
    start: u64,
    succs: Vec<u64>,
    steps: Vec<Step>,
}

#[derive(Clone, Copy, Default)]
struct Summary {
    /// registers the function may change, its callees included
    writes: Set,
    /// registers whose value on entry it uses
    inputs: Set,
}

/// The registers the calling convention is about.
#[derive(Clone, Copy)]
struct Convention {
    args: Set,
    clobbered: Set,
    result: Set,
}

impl Convention {
    fn new(abi: &Abi, result: usize) -> Self {
        let set = |regs: &[usize]| regs.iter().fold(0, |s, &r| s | bit(r));
        Convention {
            args: set(&abi.args),
            clobbered: set(&abi.clobbered),
            result: bit(result),
        }
    }
}

struct Summaries(HashMap<u64, Summary>);

impl Summaries {
    /// Imports, thunks and pointers may change everything the convention allows.
    fn of(&self, target: Option<u64>, c: Convention) -> Summary {
        target
            .and_then(|t| self.0.get(&t).copied())
            .unwrap_or(Summary {
                writes: c.clobbered,
                inputs: 0,
            })
    }
}

// ---- x86-64

/// `got` is the function an indirect `call` / `jmp` reaches through the GOT.
fn x86_step(i: &Insn, got: Option<u64>, blocks: &BTreeSet<u64>) -> Step {
    let mut s = Step::new(i.addr);
    let mnemonic = i.mnemonic.as_str();
    let (prefix, m) = match mnemonic.split_once(' ') {
        Some((p, m)) => (p, m),
        None => ("", mnemonic),
    };
    let ops: Vec<Option<Operand>> = operand::split(&i.op_str)
        .into_iter()
        .map(operand::parse)
        .collect();
    // registers an operand mentions, as a value or in an address
    let mentioned = |op: &Option<Operand>| match op {
        Some(Operand::Reg(r)) => bit(r.id),
        Some(Operand::Mem(m)) => {
            m.base.map_or(0, |r| bit(r.id)) | m.index.map_or(0, |(r, _)| bit(r.id))
        }
        _ => 0,
    };
    let all = |s: &mut Step| s.reads = ops.iter().fold(s.reads, |a, op| a | mentioned(op));
    let leaves = i.target.filter(|t| !blocks.contains(t));
    match i.flow {
        Flow::Ret => {
            s.transfer = Transfer::Ret;
            return s;
        }
        Flow::Call | Flow::IndirectCall => {
            all(&mut s);
            s.transfer = Transfer::Call;
            s.target = i.target.filter(|_| i.flow == Flow::Call).or(got);
            return s;
        }
        Flow::Jump if leaves.is_some() => {
            s.transfer = Transfer::Tail;
            s.target = leaves;
            return s;
        }
        Flow::CondJump => {
            if m.starts_with("loop") {
                s.reads = bit(RCX);
                s.writes = bit(RCX);
            }
            if leaves.is_some() {
                s.transfer = Transfer::Branch;
                s.target = leaves;
            }
            return s;
        }
        Flow::Jump => return s,
        Flow::IndirectJump => {
            all(&mut s);
            if got.is_some() {
                s.transfer = Transfer::Tail;
                s.target = got;
            }
            return s;
        }
        _ => {}
    }
    // ymm and zmm registers are not told apart from the xmm register they extend
    if i.op_str.contains("ymm") || i.op_str.contains("zmm") || m == "vzeroall" {
        all(&mut s);
        s.reads |= XMMS;
        s.writes |= XMMS;
        return s;
    }
    let a = bit(RAX);
    let ad = bit(RAX) | bit(RDX);
    let string = matches!(
        m,
        "movsb" | "movsw" | "movsd" | "movsq" | "cmpsb" | "cmpsw" | "cmpsd" | "cmpsq"
    ) && !ops.iter().any(|op| matches!(op, Some(Operand::Reg(_))))
        || ["stos", "lods", "scas"].iter().any(|p| m.starts_with(p))
        || prefix.starts_with("rep") && (m.starts_with("ins") || m.starts_with("outs"));
    if string {
        s.reads = a | bit(RCX) | bit(RDX) | bit(RSI) | bit(RDI);
        s.writes = a | bit(RCX) | bit(RSI) | bit(RDI);
        return s;
    }
    match m {
        // read only
        "cmp" | "test" | "push" | "bt" | "ptest" | "ucomiss" | "ucomisd" | "comiss" | "comisd"
        | "nop" => {
            if m != "nop" {
                all(&mut s);
            }
        }
        "mul" | "div" | "idiv" | "imul" if ops.len() == 1 => {
            all(&mut s);
            s.reads |= if m.ends_with("div") { ad } else { a };
            s.writes = ad;
            s.kills = ad;
        }
        "cdq" | "cqo" | "cwd" => {
            s.reads = a;
            s.writes = bit(RDX);
            s.kills = if m == "cwd" { 0 } else { bit(RDX) };
        }
        "cbw" | "cwde" | "cdqe" => {
            s.reads = a;
            s.writes = a;
        }
        "cpuid" => {
            s.reads = a | bit(RCX);
            s.writes = a | bit(RBX) | bit(RCX) | bit(RDX);
            s.kills = s.writes;
        }
        "rdtsc" | "rdtscp" | "rdmsr" | "rdpmc" | "xgetbv" => {
            s.reads = bit(RCX);
            s.writes = ad | if m == "rdtscp" { bit(RCX) } else { 0 };
        }
        "lahf" | "xlatb" => {
            s.reads = a | bit(RBX);
            s.writes = a;
        }
        // the mask goes to xmm0
        "pcmpestrm" | "pcmpistrm" | "vpcmpestrm" | "vpcmpistrm" => {
            all(&mut s);
            s.reads |= if m.contains("estr") { ad } else { 0 };
            s.writes = bit(operand::XMM);
        }
        "pcmpestri" | "pcmpistri" | "vpcmpestri" | "vpcmpistri" => {
            all(&mut s);
            s.reads |= ad;
            s.writes = bit(RCX);
        }
        "syscall" | "sysenter" | "int" => {
            s.writes = Set::MAX;
        }
        "xchg" | "xadd" | "cmpxchg" | "cmpxchg8b" | "cmpxchg16b" | "mulx" => {
            all(&mut s);
            for op in ops.iter().take(2) {
                if let Some(Operand::Reg(r)) = op {
                    s.writes |= bit(r.id);
                }
            }
            if m.starts_with("cmpxchg") {
                s.reads |= ad;
                s.writes |= if m == "cmpxchg" { a } else { ad };
            }
            if m == "mulx" {
                s.reads |= bit(RDX);
            }
        }
        _ => {
            all(&mut s);
            let Some(Some(Operand::Reg(dst))) = ops.first() else {
                return s;
            };
            let d = bit(dst.id);
            s.writes = d;
            // `xor eax, eax` does not use the old value
            let zeroing = matches!(m, "xor" | "sub" | "sbb") && ops.first() == ops.get(1);
            let replaces = zeroing
                || ["mov", "set", "cvt", "pextr", "vmov", "vcvt"]
                    .iter()
                    .any(|p| m.starts_with(p))
                || matches!(m, "lea" | "pop" | "popcnt" | "lzcnt" | "tzcnt" | "pmovmskb")
                || matches!(
                    m,
                    "imul" | "andn" | "bextr" | "shlx" | "shrx" | "sarx" | "rorx"
                ) && ops.len() == 3;
            if replaces {
                // read only where a source mentions it
                s.reads = ops.iter().skip(1).fold(0, |a, op| a | mentioned(op));
                if zeroing {
                    s.reads &= !d;
                }
            }
            // a write of 8 or 16 bits keeps the rest, a conditional move may do nothing
            if dst.bits >= 32 && !m.starts_with("cmov") {
                s.kills = d;
            }
        }
    }
    s
}

// ---- architectures lowered to effects

fn effect_step(i: &Insn, sem: Option<&Semantics>, regs: Registers, blocks: &BTreeSet<u64>) -> Step {
    let mut s = Step::new(i.addr);
    let reg = |r: bunkai_core::lift::Reg| {
        if r.id == regs.zero {
            0
        } else {
            bit(usize::from(r.id))
        }
    };
    let value = |v: Value| match v {
        Value::Reg(r) | Value::Shift(r, ..) | Value::Extend(r, ..) => reg(r),
        Value::Imm(_) => 0,
    };
    let address = |a: Address| match a {
        Address::Absolute(_) => 0,
        Address::Base(r, _) => reg(r),
        Address::Indexed(a, b, _) | Address::Extended(a, b, ..) => reg(a) | reg(b),
    };
    let condition = |c: Condition| match c {
        Condition::Compare(_, _, a, b) => value(a) | value(b),
        Condition::Bit(r, ..) => reg(r),
        Condition::Nzcv(_) => 0,
    };
    let leaves = i.target.filter(|t| !blocks.contains(t));
    match i.flow {
        Flow::Ret => s.transfer = Transfer::Ret,
        Flow::Call | Flow::IndirectCall => {
            s.transfer = Transfer::Call;
            s.target = i.target;
        }
        Flow::Jump if leaves.is_some() => {
            s.transfer = Transfer::Tail;
            s.target = leaves;
        }
        Flow::CondJump if leaves.is_some() => {
            s.transfer = Transfer::Branch;
            s.target = leaves;
        }
        _ => {}
    }
    let Some(sem) = sem else {
        // nothing is known about what it changes
        s.writes = Set::MAX;
        return s;
    };
    // effects are in order: what an earlier one wrote is no input of the instruction
    for &effect in &sem.effects {
        let (reads, dst) = match effect {
            Effect::Move(d, v)
            | Effect::Extend(d, v, ..)
            | Effect::Unary { dst: d, src: v, .. } => (value(v), Some(d)),
            Effect::Binary { dst, a, b, .. } => (value(a) | value(b), dst),
            Effect::AddWithCarry { dst, a, b, .. } => (value(a) | value(b), Some(dst)),
            Effect::MultiplyAdd(d, a, b, c, _) => (value(a) | value(b) | value(c), Some(d)),
            Effect::Bitfield {
                dst: d,
                src,
                keep_dst,
                ..
            } => (value(src) | if keep_dst { reg(d) } else { 0 }, Some(d)),
            Effect::Extract { dst: d, hi, lo, .. } => (value(hi) | value(lo), Some(d)),
            Effect::Insert(d, ..) => (reg(d), Some(d)),
            Effect::Select(d, c, a, b) => (condition(c) | value(a) | value(b), Some(d)),
            Effect::Load(d, a, ..)
            | Effect::AtomicLoad {
                dst: d, addr: a, ..
            } => (address(a), Some(d)),
            Effect::Store(v, a, _) => (value(v) | address(a), None),
            Effect::FloatBinary { dst: d, a, b, .. }
            | Effect::FloatCompare { dst: d, a, b, .. } => (value(a) | value(b), Some(d)),
            Effect::FloatUnary { dst: d, src, .. }
            | Effect::FloatConvert { dst: d, src, .. }
            | Effect::IntToFloat { dst: d, src, .. }
            | Effect::FloatToInt { dst: d, src, .. }
            | Effect::SimdDup { dst: d, src, .. } => (value(src), Some(d)),
            Effect::FloatMulAdd {
                dst: d,
                a,
                b,
                addend,
                ..
            } => (value(a) | value(b) | value(addend), Some(d)),
            Effect::FloatCmpFlags { a, b, .. } => (value(a) | value(b), None),
            Effect::SimdExtractLane { dst: d, src, .. }
            | Effect::SimdCountBits { dst: d, src, .. }
            | Effect::SimdAddAcross { dst: d, src, .. } => (reg(src), Some(d)),
            Effect::SimdInsertLane { dst: d, src, .. } => (reg(d) | value(src), Some(d)),
            Effect::SimdBinary { dst: d, a, b, .. } => (reg(a) | value(b), Some(d)),
            Effect::SimdFloatBinary { dst: d, a, b, .. } => (reg(a) | reg(b), Some(d)),
            Effect::AtomicStore {
                status, val, addr, ..
            } => (value(val) | address(addr), status),
            Effect::AtomicRmw { dst, val, addr, .. } => (value(val) | address(addr), dst),
            Effect::AtomicCas {
                expected_dst,
                desired,
                addr,
                ..
            } => (
                reg(expected_dst) | value(desired) | address(addr),
                Some(expected_dst),
            ),
            Effect::Fence => (0, None),
        };
        s.reads |= reads & !s.kills;
        if let Some(d) = dst {
            s.writes |= reg(d);
            s.kills |= reg(d);
        }
    }
    s.reads |= sem.condition.map_or(0, condition) | sem.indirect.map_or(0, address);
    s
}

// ---- data flow

fn blocks_of(prog: &Program, f: &Function) -> Vec<Block> {
    let starts: BTreeSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    let arch = prog.bin.info.arch;
    let plugin = prog.arch_plugin();
    let regs = (arch != Arch::X86_64)
        .then(|| plugin.lift_registers(arch))
        .flatten();
    f.blocks
        .iter()
        .map(|b| {
            let mut steps: Vec<Step> = match regs {
                Some(regs) => {
                    let lowered = plugin.lift_block(arch, &b.insns);
                    b.insns
                        .iter()
                        .zip(&lowered)
                        .map(|(i, sem)| effect_step(i, sem.as_ref(), regs, &starts))
                        .collect()
                }
                None => b
                    .insns
                    .iter()
                    .map(|i| x86_step(i, crate::through_got(prog, i), &starts))
                    .collect(),
            };
            // code that goes somewhere the analysis does not follow may do anything
            if let (Some(i), Some(s)) = (b.insns.last(), steps.last_mut())
                && b.succs.is_empty()
                && matches!(i.flow, Flow::Seq | Flow::IndirectJump)
                && s.target.is_none()
            {
                s.writes = Set::MAX;
            }
            Block {
                start: b.start,
                succs: b.succs.clone(),
                steps,
            }
        })
        .collect()
}

/// Registers that are read later, going backwards over one instruction. `exit` is
/// what the function leaves behind for its caller, `after` sees what is live after
/// each transfer to another function.
fn before(
    s: &Step,
    mut live: Set,
    exit: Set,
    summaries: &Summaries,
    c: Convention,
    after: &mut impl FnMut(&Step, Set),
) -> Set {
    match s.transfer {
        Transfer::None => live &= !s.kills,
        Transfer::Ret => live = exit,
        Transfer::Call => {
            let g = summaries.of(s.target, c);
            after(s, live & !g.writes);
            live &= !(g.writes | c.result);
            live |= g.inputs & c.args;
        }
        Transfer::Tail | Transfer::Branch => {
            let g = summaries.of(s.target, c);
            after(s, exit & !g.writes);
            // the caller gets what the other function does not change
            let through = (g.inputs & c.args) | (exit & !g.writes);
            if s.transfer == Transfer::Tail {
                live = through;
            } else {
                live |= through;
            }
        }
    }
    live | s.reads
}

/// The registers live on entry to each block.
fn liveness(
    blocks: &[Block],
    exit: Set,
    summaries: &Summaries,
    c: Convention,
) -> HashMap<u64, Set> {
    let mut entry: HashMap<u64, Set> = blocks.iter().map(|b| (b.start, 0)).collect();
    loop {
        let mut changed = false;
        for b in blocks.iter().rev() {
            let out = b
                .succs
                .iter()
                .fold(0, |s, t| s | entry.get(t).copied().unwrap_or(0));
            let live = b
                .steps
                .iter()
                .rev()
                .fold(out, |l, s| before(s, l, exit, summaries, c, &mut |_, _| {}));
            if entry.insert(b.start, live) != Some(live) {
                changed = true;
            }
        }
        if !changed {
            return entry;
        }
    }
}

fn summarize(prog: &Program, c: Convention) -> Summaries {
    let mut code = HashMap::new();
    let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut summaries = Summaries(HashMap::new());
    for (&addr, f) in &prog.functions {
        if f.thunk_of.is_some() || f.blocks.is_empty() {
            continue;
        }
        let blocks = blocks_of(prog, f);
        let mut writes = 0;
        for s in blocks.iter().flat_map(|b| &b.steps) {
            writes |= s.writes;
            if s.transfer == Transfer::None || s.transfer == Transfer::Ret {
                continue;
            }
            match s.target {
                Some(t) if prog.functions.get(&t).is_some_and(|g| g.thunk_of.is_none()) => {
                    callers.entry(t).or_default().push(addr);
                }
                _ => writes |= c.clobbered,
            }
        }
        summaries.0.insert(
            addr,
            Summary {
                writes: writes & c.clobbered,
                inputs: 0,
            },
        );
        code.insert(addr, blocks);
    }
    // what a function changes spreads to its callers
    let mut pending: BTreeSet<u64> = code.keys().copied().collect();
    while let Some(addr) = pending.pop_first() {
        let writes = summaries.of(Some(addr), c).writes;
        for caller in callers.get(&addr).into_iter().flatten() {
            if let Some(s) = summaries.0.get_mut(caller)
                && s.writes | writes != s.writes
            {
                s.writes |= writes;
                pending.insert(*caller);
            }
        }
    }
    // and so does what it takes, for a function that only passes it on
    let mut pending: BTreeSet<u64> = code.keys().copied().collect();
    while let Some(addr) = pending.pop_first() {
        let blocks = &code[&addr];
        let inputs = liveness(blocks, 0, &summaries, c)
            .get(&addr)
            .copied()
            .unwrap_or(0);
        if let Some(s) = summaries.0.get_mut(&addr)
            && s.inputs != inputs
        {
            s.inputs = inputs;
            pending.extend(callers.get(&addr).into_iter().flatten());
        }
    }
    summaries
}

/// The registers each call (or jump to another function) in `f` leaves as they were
/// and that are used afterwards, by the address of the instruction. `result` is the
/// register values are returned in.
pub(crate) fn kept(prog: &Program, f: &Function, abi: &Abi, result: usize) -> HashMap<u64, Set> {
    let mut kept = HashMap::new();
    // Go has its own convention and its compiler does not do this
    if abi.uses_go_stack() || !abi.results.is_empty() {
        return kept;
    }
    let c = Convention::new(abi, result);
    let summaries: Arc<Summaries> = prog
        .artifacts
        .get_or_init_shared(&format!("llvm.registers.{}", abi.name), || {
            summarize(prog, c)
        });
    let blocks = blocks_of(prog, f);
    let entry = liveness(&blocks, c.result, &summaries, c);
    for b in &blocks {
        let out = b
            .succs
            .iter()
            .fold(0, |s, t| s | entry.get(t).copied().unwrap_or(0));
        b.steps.iter().rev().fold(out, |l, s| {
            before(s, l, c.result, &summaries, c, &mut |s, live| {
                if live & c.clobbered != 0 {
                    *kept.entry(s.at).or_insert(0) |= live & c.clobbered;
                }
            })
        });
    }
    kept
}
