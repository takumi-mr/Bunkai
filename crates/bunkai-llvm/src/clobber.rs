//! Which registers a call really changes.
//!
//! A calling convention lets a callee overwrite the caller-saved registers, but GCC's
//! `-fipa-ra` (on at `-O2`) looks into local callees and keeps values and arguments in
//! the ones they leave alone. So a register survives a call when the callee never
//! writes it and the caller reads it afterwards, itself or as the argument of a later
//! call. All other caller-saved registers stay unknown after the call, as the
//! convention says.
//!
//! The same summaries give the floating-point signature of a function (see [`float_sig`]).

use crate::abi::{Abi, FloatSig};
use crate::operand::{self, Operand};
use bunkai_core::disasm::{Flow, Insn};
use bunkai_core::lift::{Address, Condition, Effect, Registers, Semantics, Value};
use bunkai_core::{Arch, Function, Program};
use std::collections::{BTreeSet, HashMap, HashSet};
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
    /// registers it writes on every way to its return
    must: Set,
}

/// The registers the calling convention is about.
#[derive(Clone, Copy)]
struct Convention {
    /// the argument registers, floating-point ones included
    args: Set,
    clobbered: Set,
    result: Set,
    /// the floating-point argument registers; the first carries a floating-point result
    floats: Set,
    /// see [`Abi::import_floats`]
    imports: fn(&str) -> Option<FloatSig>,
}

impl Convention {
    fn new(abi: &Abi, result: usize) -> Self {
        let set = |regs: &[usize]| regs.iter().fold(0, |s, &r| s | bit(r));
        let floats = set(&abi.float_args);
        Convention {
            args: set(&abi.args) | floats,
            clobbered: set(&abi.clobbered),
            result: bit(result),
            floats,
            imports: abi.import_floats,
        }
    }

    /// The first `n` floating-point argument registers.
    fn first_floats(&self, n: usize) -> Set {
        let mut set = 0;
        let mut rest = self.floats;
        for _ in 0..n {
            let low = rest.isolate_lowest_one();
            set |= low;
            rest &= !low;
        }
        set
    }

    /// The register a floating-point result comes back in.
    fn float_result(&self) -> Set {
        self.floats & self.floats.wrapping_neg()
    }
}

struct Summaries {
    of: HashMap<u64, Summary>,
    /// functions that return a floating-point value
    float_results: HashSet<u64>,
}

impl Summaries {
    /// Imports, thunks and pointers may change everything the convention allows.
    fn of(&self, target: Option<u64>, c: Convention) -> Summary {
        target
            .and_then(|t| self.of.get(&t).copied())
            .unwrap_or(Summary {
                writes: c.clobbered,
                inputs: 0,
                must: 0,
            })
    }

    /// What a function leaves for its caller to read.
    fn exit(&self, f: u64, c: Convention) -> Set {
        if self.float_results.contains(&f) {
            c.result | c.float_result()
        } else {
            c.result
        }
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
    if m == "vzeroall" {
        s.writes = XMMS;
        s.kills = XMMS;
        return s;
    }
    // ymm and zmm registers stand for the xmm register they extend
    if i.op_str.contains("ymm") || i.op_str.contains("zmm") {
        let pieces = operand::split(&i.op_str);
        let regs = |p: &str| vector(p).map_or_else(|| mentioned(&operand::parse(p)), bit);
        let sources = pieces.iter().skip(1).fold(0, |a, p| a | regs(p));
        match pieces.first().map(|p| (vector(p), operand::parse(p))) {
            // a register written as a whole (no `{k1}` mask)
            Some((Some(dst), _)) => {
                s.writes = bit(dst);
                if zeroing(m, &pieces) {
                    s.kills = bit(dst);
                } else if replaces_vector(m, pieces.len()) {
                    s.reads = sources;
                    s.kills = bit(dst);
                } else {
                    s.reads = sources | bit(dst);
                }
            }
            // `vpmovmskb eax, ymm0`
            Some((None, Some(Operand::Reg(dst)))) => {
                s.reads = sources;
                s.writes = bit(dst.id);
                s.kills = bit(dst.id);
            }
            // a store
            Some((None, Some(Operand::Mem(_)))) => {
                s.reads = pieces.iter().fold(0, |a, p| a | regs(p));
            }
            _ => {
                all(&mut s);
                s.reads |= XMMS;
                s.writes |= XMMS;
            }
        }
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
            let zeroing = zeroing(m, &operand::split(&i.op_str));
            let replaces = zeroing
                || ["mov", "set", "cvt", "pextr", "vmov", "vcvt"]
                    .iter()
                    .any(|p| m.starts_with(p))
                || dst.id >= operand::XMM && replaces_vector(m, ops.len())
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

/// `xor eax, eax`, `pxor xmm0, xmm0`, `vxorps xmm1, xmm1, xmm1`: a value that does not depend on
/// the register.
fn zeroing(m: &str, ops: &[&str]) -> bool {
    let vex = m.starts_with('v') && ops.len() == 3;
    let base = if vex { &m[1..] } else { m };
    let same = if vex {
        ops[1].trim() == ops[2].trim()
    } else {
        ops.len() == 2 && ops[0].trim() == ops[1].trim()
    };
    same && (matches!(
        base,
        "xor" | "sub" | "sbb" | "pxor" | "xorps" | "xorpd" | "pandn"
    ) || ["psub", "pcmpeq"].iter().any(|p| base.starts_with(p)))
}

/// A vector instruction that writes its first operand without reading it: the three-operand
/// forms of AVX (but not the ones that accumulate into it), and the SSE operations whose result
/// does not depend on the destination (`sqrtsd xmm1, xmm0` only keeps its upper half).
fn replaces_vector(m: &str, operands: usize) -> bool {
    let accumulates = [
        "vfm",
        "vfnm",
        "vpdp",
        "vpmadd52",
        "vpermi2",
        "vpermt2",
        "vpternlog",
    ]
    .iter()
    .any(|p| m.starts_with(p));
    let unary = [
        "sqrt",
        "rcp",
        "rsqrt",
        "round",
        "pshufd",
        "pshufhw",
        "pshuflw",
        "pmovzx",
        "pmovsx",
        "pabs",
        "lddqu",
        "vbroadcast",
        "vpbroadcast",
        "vperm",
    ]
    .iter()
    .any(|p| m.starts_with(p));
    unary && !accumulates || m.starts_with('v') && operands == 3 && !accumulates
}

/// The xmm register an `xmmN` / `ymmN` / `zmmN` operand (N < 16) is.
fn vector(op: &str) -> Option<usize> {
    let op = op.trim();
    let n = ["xmm", "ymm", "zmm"]
        .iter()
        .find_map(|p| op.strip_prefix(p))?
        .parse::<usize>()
        .ok()
        .filter(|&n| n < 16)?;
    Some(operand::XMM + n)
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
                    .map(|i| {
                        let mut s = x86_step(i, crate::through_got(prog, i), &starts);
                        // a call or jump through the import table goes to its slot (see
                        // `import_summaries`)
                        if s.target.is_none()
                            && let Some(slot) = import_slot(prog, i)
                        {
                            if i.flow == Flow::IndirectJump {
                                s.transfer = Transfer::Tail;
                            }
                            s.target = Some(slot);
                        }
                        s
                    })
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

/// The import table slot a `call [rip+...]` / `jmp [rip+...]` goes through.
fn import_slot(prog: &Program, i: &Insn) -> Option<u64> {
    if !matches!(i.flow, Flow::IndirectCall | Flow::IndirectJump) {
        return None;
    }
    let slot = i.mem_ref?;
    prog.labels
        .get(&slot)
        .is_some_and(|l| l.starts_with("__imp_"))
        .then_some(slot)
}

/// What a call to an imported function does, by the address it is called at (its PLT stub or its
/// import table slot), for the ones whose floating-point signature the catalog knows (`sqrt`).
fn import_summaries(prog: &Program, c: Convention) -> Vec<(u64, Summary, bool)> {
    let thunks = prog
        .functions
        .iter()
        .filter_map(|(&a, f)| Some((a, f.thunk_of.as_deref()?)));
    let slots = prog
        .labels
        .iter()
        .filter_map(|(&a, l)| Some((a, l.strip_prefix("__imp_")?)));
    thunks
        .chain(slots)
        .filter_map(|(a, name)| {
            let sig = (c.imports)(name.split('@').next().unwrap_or(name))?;
            let inputs = if sig.variadic {
                0
            } else {
                c.first_floats(sig.params.len())
            };
            let returns = sig.result.is_some();
            let summary = Summary {
                writes: c.clobbered,
                inputs,
                must: if returns { c.float_result() } else { 0 },
            };
            Some((a, summary, returns))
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
    let mut summaries = Summaries {
        of: HashMap::new(),
        float_results: HashSet::new(),
    };
    if c.floats != 0 {
        for (a, summary, returns) in import_summaries(prog, c) {
            summaries.of.insert(a, summary);
            if returns {
                summaries.float_results.insert(a);
            }
        }
    }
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
        summaries.of.insert(
            addr,
            Summary {
                writes: writes & c.clobbered,
                inputs: 0,
                must: 0,
            },
        );
        code.insert(addr, blocks);
    }
    // what a function changes spreads to its callers
    let mut pending: BTreeSet<u64> = code.keys().copied().collect();
    while let Some(addr) = pending.pop_first() {
        let writes = summaries.of(Some(addr), c).writes;
        for caller in callers.get(&addr).into_iter().flatten() {
            if let Some(s) = summaries.of.get_mut(caller)
                && s.writes | writes != s.writes
            {
                s.writes |= writes;
                pending.insert(*caller);
            }
        }
    }
    // and so does what it takes, for a function that only passes it on
    let mut pending: BTreeSet<u64> = code.keys().copied().collect();
    let variadic: HashSet<u64> = code
        .keys()
        .copied()
        .filter(|a| c.floats != 0 && saves_float_args(&prog.functions[a]))
        .collect();
    while let Some(addr) = pending.pop_first() {
        let blocks = &code[&addr];
        let mut inputs = liveness(blocks, 0, &summaries, c)
            .get(&addr)
            .copied()
            .unwrap_or(0);
        // how many floating-point arguments it gets is up to the caller (and in `al`)
        if variadic.contains(&addr) {
            inputs &= !c.floats;
        }
        if let Some(s) = summaries.of.get_mut(&addr)
            && s.inputs != inputs
        {
            s.inputs = inputs;
            pending.extend(callers.get(&addr).into_iter().flatten());
        }
    }
    if c.floats != 0 {
        float_results(prog, &code, &callers, &mut summaries, c);
    }
    summaries
}

/// A variadic function of System V saves every floating-point argument register for `va_arg`
/// (`test al, al; je ...; movaps [rsp+0x50], xmm0; ...; movaps [rsp+0xc0], xmm7`).
fn saves_float_args(f: &Function) -> bool {
    let mut saved: Set = 0;
    for i in f.blocks.iter().flat_map(|b| &b.insns) {
        let m = i.mnemonic.strip_prefix('v').unwrap_or(&i.mnemonic);
        if !matches!(m, "movaps" | "movups" | "movdqa" | "movdqu") {
            continue;
        }
        if let [dst, src] = operand::split(&i.op_str)[..]
            && dst.contains('[')
            && let Some(r) = vector(src)
        {
            saved |= bit(r);
        }
    }
    let first = (operand::XMM..operand::XMM + 8).fold(0, |a, r| a | bit(r));
    saved & first == first
}

/// Finds the functions that return a floating-point value. A function leaves something in the
/// result register whatever it returns, so it must write the register on every way to its return,
/// and also either have a caller that reads the register after the call, or end each way to its
/// return with a value just written to the register (see [`leaves_float`]).
fn float_results(
    prog: &Program,
    code: &HashMap<u64, Vec<Block>>,
    callers: &HashMap<u64, Vec<u64>>,
    summaries: &mut Summaries,
    c: Convention,
) {
    let mut pending: BTreeSet<u64> = code.keys().copied().collect();
    while let Some(addr) = pending.pop_first() {
        let entry = prog.functions[&addr].addr;
        let must = must_write(&code[&addr], entry, summaries, c);
        if let Some(s) = summaries.of.get_mut(&addr)
            && s.must != must
        {
            s.must = must;
            pending.extend(callers.get(&addr).into_iter().flatten());
        }
    }
    let result = c.float_result();
    let imported = summaries.float_results.clone();
    loop {
        let mut read = imported.clone();
        for (&addr, blocks) in code {
            let exit = summaries.exit(addr, c);
            let entry = liveness(blocks, exit, summaries, c);
            for b in blocks {
                let out = b
                    .succs
                    .iter()
                    .fold(0, |s, t| s | entry.get(t).copied().unwrap_or(0));
                b.steps.iter().rev().fold(out, |live, s| {
                    let after = match s.transfer {
                        Transfer::Call => live,
                        Transfer::Tail | Transfer::Branch => exit,
                        Transfer::None | Transfer::Ret => 0,
                    };
                    if after & result != 0
                        && let Some(t) = s.target
                    {
                        read.insert(t);
                    }
                    before(s, live, exit, summaries, c, &mut |_, _| {})
                });
            }
        }
        for (&addr, blocks) in code {
            if leaves_float(blocks, summaries, c) {
                read.insert(addr);
            }
        }
        read.retain(|t| summaries.of.get(t).is_some_and(|s| s.must & result != 0));
        if read == summaries.float_results {
            return;
        }
        summaries.float_results = read;
    }
}

/// Whether every return of `blocks` comes right after a write of the floating-point result
/// register that nothing reads, with no such write of the integer one: `addsd xmm0, xmm1; ret`,
/// but not `mulsd xmm0, xmm0; movsd [rdi], xmm0; ret` (a `void` function storing what it computed)
/// nor `cvttsd2si eax, xmm0; ret` (an integer result).
fn leaves_float(blocks: &[Block], summaries: &Summaries, c: Convention) -> bool {
    let index: HashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(k, b)| (b.start, k))
        .collect();
    let mut preds: Vec<Vec<usize>> = vec![vec![]; blocks.len()];
    for (k, b) in blocks.iter().enumerate() {
        for t in &b.succs {
            if let Some(&n) = index.get(t) {
                preds[n].push(k);
            }
        }
    }
    // a jump to a function that returns one (`jmp sqrt`) returns it too; a jump to another
    // function is for `must_write` to judge
    let tails = blocks.iter().filter_map(|b| match b.steps.last() {
        Some(s) if s.transfer == Transfer::Tail => Some(
            s.target
                .is_some_and(|t| summaries.float_results.contains(&t)),
        ),
        _ => None,
    });
    let mut tails = tails.filter(|&returns| returns).peekable();
    let tail_returns = tails.peek().is_some();
    let mut rets = blocks
        .iter()
        .enumerate()
        .filter(|(_, b)| b.steps.last().is_some_and(|s| s.transfer == Transfer::Ret))
        .peekable();
    if rets.peek().is_none() {
        return tail_returns;
    }
    let mut seen = HashSet::new();
    rets.all(|(k, b)| {
        leaves_float_from(
            blocks,
            &preds,
            k,
            b.steps.len() - 1,
            false,
            &mut seen,
            summaries,
            c,
        )
    })
}

/// [`leaves_float`] backwards from step `end` of block `k`; `int_read`: the integer result
/// register is read on the way to the return.
#[allow(clippy::too_many_arguments)]
fn leaves_float_from(
    blocks: &[Block],
    preds: &[Vec<usize>],
    k: usize,
    end: usize,
    mut int_read: bool,
    seen: &mut HashSet<(usize, bool)>,
    summaries: &Summaries,
    c: Convention,
) -> bool {
    let result = c.float_result();
    for s in blocks[k].steps[..end].iter().rev() {
        match s.transfer {
            Transfer::Call => {
                return s
                    .target
                    .is_some_and(|t| summaries.float_results.contains(&t));
            }
            Transfer::Tail | Transfer::Ret => return false,
            Transfer::Branch | Transfer::None => {}
        }
        if s.writes & c.result != 0 && !int_read {
            return false;
        }
        if s.writes & result != 0 {
            return true;
        }
        if s.reads & result != 0 {
            return false;
        }
        int_read |= s.reads & c.result != 0;
    }
    // a loop back to where this already looked finds nothing new
    if !seen.insert((k, int_read)) {
        return true;
    }
    !preds[k].is_empty()
        && preds[k].iter().all(|&p| {
            let end = blocks[p].steps.len();
            leaves_float_from(blocks, preds, p, end, int_read, seen, summaries, c)
        })
}

/// The registers `blocks` certainly write before they return (or jump to another function),
/// whichever way they go.
fn must_write(blocks: &[Block], entry: u64, summaries: &Summaries, c: Convention) -> Set {
    let index: HashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(k, b)| (b.start, k))
        .collect();
    let Some(&first) = index.get(&entry).or_else(|| blocks.first().map(|_| &0)) else {
        return 0;
    };
    let mut at: Vec<Option<Set>> = vec![None; blocks.len()];
    at[first] = Some(0);
    let mut work = vec![first];
    let mut done: Option<Set> = None;
    let mut end = |w: Set| done = Some(done.map_or(w, |d| d & w));
    while let Some(k) = work.pop() {
        let mut w = at[k].unwrap_or(0);
        let mut ended = false;
        for s in &blocks[k].steps {
            match s.transfer {
                Transfer::None => w |= s.kills,
                Transfer::Call => w |= summaries.of(s.target, c).must,
                Transfer::Ret => {
                    end(w);
                    ended = true;
                }
                Transfer::Tail => {
                    end(w | summaries.of(s.target, c).must);
                    ended = true;
                }
                Transfer::Branch => end(w | summaries.of(s.target, c).must),
            }
            if ended {
                break;
            }
        }
        if ended {
            continue;
        }
        for t in &blocks[k].succs {
            let Some(&n) = index.get(t) else { continue };
            let new = at[n].map_or(w, |x| x & w);
            if at[n] != Some(new) {
                at[n] = Some(new);
                work.push(n);
            }
        }
    }
    done.unwrap_or(0)
}

fn shared(prog: &Program, abi: &Abi, c: Convention) -> Arc<Summaries> {
    prog.artifacts
        .get_or_init_shared(&format!("llvm.registers.{}", abi.name), || {
            summarize(prog, c)
        })
}

/// The floating-point signature of `f` (x86-64): it takes a parameter in each floating-point
/// argument register up to the last one it reads on entry (itself or by passing it on), and returns
/// a value when [`float_results`] says so. The types come from the instructions that read the
/// parameters and write the result (`addsd`: `double`, `addss`: `float`; `double` when they do not
/// tell).
pub(crate) fn float_sig(prog: &Program, f: &Function, abi: &Abi) -> FloatSig {
    float_sig_within(prog, f, abi, 4)
}

/// [`float_sig`], looking `depth` callees deep for the type of a parameter passed on.
fn float_sig_within(prog: &Program, f: &Function, abi: &Abi, depth: u32) -> FloatSig {
    if abi.float_args.is_empty()
        || abi.uses_go_stack()
        || !abi.results.is_empty()
        || prog.bin.info.arch != Arch::X86_64
    {
        return FloatSig::default();
    }
    if let Some(name) = &f.thunk_of {
        return (abi.import_floats)(name.split('@').next().unwrap_or(name)).unwrap_or_default();
    }
    let summaries = shared(prog, abi, Convention::new(abi, 0));
    let Some(s) = summaries.of.get(&f.addr) else {
        return FloatSig::default();
    };
    let count = abi
        .float_args
        .iter()
        .rposition(|&r| s.inputs & bit(r) != 0)
        .map_or(0, |k| k + 1);
    let regs = &abi.float_args[..count];
    let starts: BTreeSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    let mut blocks: Vec<_> = f.blocks.iter().collect();
    blocks.sort_by_key(|b| b.start);
    // each parameter has the type of the first instruction that reads it and tells
    let mut types: Vec<Option<&'static str>> = vec![None; count];
    // the registers that hold each parameter whose type is still open, copies included
    // (`movaps xmm2, xmm0; ...; mulss xmm0, xmm2`, `movaps xmm2, xmm0; andps xmm2, mask;
    // ucomiss xmm2, ...`)
    let mut held: Vec<Set> = regs.iter().map(|&r| bit(r)).collect();
    for i in blocks.iter().flat_map(|b| &b.insns) {
        if held.iter().all(|&h| h == 0) {
            break;
        }
        let step = x86_step(i, None, &starts);
        let t = precision(&i.mnemonic, true);
        // what an instruction that does not tell the type writes still holds the parameter
        let copy = operand::split(&i.op_str)
            .first()
            .and_then(|op| {
                vector(op).or(match operand::parse(op) {
                    Some(Operand::Reg(r)) => Some(r.id),
                    _ => None,
                })
            })
            .filter(|&d| t.is_none() && step.writes & bit(d) != 0);
        for (k, h) in held.iter_mut().enumerate() {
            if *h & step.reads == 0 {
                *h &= !step.kills;
                continue;
            }
            if let Some(t) = t {
                types[k] = Some(t);
                *h = 0;
                continue;
            }
            *h &= !step.kills;
            if let Some(dst) = copy {
                *h |= bit(dst);
            }
        }
        if step.transfer != Transfer::None {
            // a parameter passed on has the type the callee gives it
            if let Some(g) = step.target.and_then(|t| prog.functions.get(&t))
                && depth > 0
            {
                let theirs = float_sig_within(prog, g, abi, depth - 1).params;
                for (j, t) in theirs.into_iter().enumerate() {
                    for (k, h) in held.iter().enumerate() {
                        if *h & bit(abi.float_args[j]) != 0 && types[k].is_none() {
                            types[k] = Some(t);
                        }
                    }
                }
            }
            held.fill(0);
        }
    }
    let result = summaries.float_results.contains(&f.addr).then(|| {
        // the type of the last instruction to write the register before a return
        let r = abi.float_args[0];
        let mut votes = blocks.iter().filter_map(|b| {
            let last = b.insns.last()?;
            if last.flow != Flow::Ret {
                return None;
            }
            // through the moves (`movaps xmm0, xmm2`, `movq xmm0, rax`) that do not tell
            let mut want = r;
            b.insns.iter().rev().find_map(|i| {
                let ops = operand::split(&i.op_str);
                let step = x86_step(i, None, &starts);
                if step.transfer != Transfer::None && step.transfer != Transfer::Ret {
                    return Some(None);
                }
                if ops.first().copied().and_then(vector) != Some(want) {
                    return None;
                }
                let t = precision(&i.mnemonic, false);
                let m = i.mnemonic.strip_prefix('v').unwrap_or(&i.mnemonic);
                if t.is_none() && m.starts_with("mov") {
                    want = ops.get(1).copied().and_then(vector).unwrap_or(want);
                    return None;
                }
                Some(t)
            })?
        });
        votes.next().unwrap_or("double")
    });
    FloatSig {
        params: types.into_iter().map(|t| t.unwrap_or("double")).collect(),
        result,
        variadic: false,
    }
}

/// The floating-point type an SSE / AVX instruction reads (`src`) or writes, when its mnemonic
/// tells: `float` for the single-precision forms, `double` for the double-precision ones. Moves
/// and bitwise operations, which compilers use for both, do not tell.
fn precision(m: &str, src: bool) -> Option<&'static str> {
    let m = m.strip_prefix('v').unwrap_or(m);
    // the bits of a register in a general one, or the other way round
    match m {
        "movd" => return Some("float"),
        "movq" => return Some("double"),
        _ => {}
    }
    let of = |s: &str| match s {
        "ss" | "ps" => Some("float"),
        "sd" | "pd" => Some("double"),
        _ => None,
    };
    if let Some((from, to)) = m
        .strip_prefix("cvtt")
        .or_else(|| m.strip_prefix("cvt"))
        .and_then(|r| r.split_once('2'))
    {
        let side = if src { from } else { to };
        return of(side.get(..2)?);
    }
    let ambiguous = [
        "movap", "movup", "movntp", "and", "or", "xor", "unpck", "shuf", "blend",
    ]
    .iter()
    .any(|p| m.starts_with(p))
        || matches!(m, "movhlps" | "movlhps" | "movmskps" | "movmskpd");
    if ambiguous {
        return None;
    }
    of(m.get(m.len().saturating_sub(2)..)?)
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
    let summaries = shared(prog, abi, c);
    let blocks = blocks_of(prog, f);
    let exit = summaries.exit(f.addr, c);
    let entry = liveness(&blocks, exit, &summaries, c);
    for b in &blocks {
        let out = b
            .succs
            .iter()
            .fold(0, |s, t| s | entry.get(t).copied().unwrap_or(0));
        b.steps.iter().rev().fold(out, |l, s| {
            before(s, l, exit, &summaries, c, &mut |s, live| {
                if live & c.clobbered != 0 {
                    *kept.entry(s.at).or_insert(0) |= live & c.clobbered;
                }
            })
        });
    }
    kept
}
