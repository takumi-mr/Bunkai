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
use bunkai_core::lift::{Address, Condition, Effect, Reg, Registers, Semantics, Value};
use bunkai_core::{Arch, Function, Program};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

mod pointer;
mod results;
mod variadic;

pub(crate) use pointer::pointer_calls;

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
    /// the argument registers a callee of unknown arity may take here (see [`arguments_set`])
    upto: Set,
    /// checks the stack canary (`sub rax, fs:[0x28]`): only the flags of the result matter
    guard: bool,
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
            upto: 0,
            guard: false,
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
    /// registers it may use besides: the argument registers of a callee of unknown arity, which
    /// a caller keeps across an earlier call but does not count as its own inputs (so that they do
    /// not spread to the callers of every function that calls through a pointer)
    maybe: Set,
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
    /// see [`Abi::positional`]
    positional: bool,
    /// the integer argument registers, in order
    ints: [Set; 16],
    /// whether a call keeps alive what its callee may read (see [`Summary::maybe`])
    maybe: bool,
}

impl Convention {
    fn new(abi: &Abi, result: usize) -> Self {
        let set = |regs: &[usize]| regs.iter().fold(0, |s, &r| s | bit(r));
        let floats = set(&abi.float_args);
        let mut ints = [0; 16];
        for (slot, &r) in ints.iter_mut().zip(&abi.args) {
            *slot = bit(r);
        }
        Convention {
            args: set(&abi.args) | floats,
            clobbered: set(&abi.clobbered),
            result: bit(result),
            floats,
            imports: abi.import_floats,
            positional: abi.positional(),
            ints,
            maybe: false,
        }
    }

    /// All integer argument registers: what a call to a function of unknown arity may read.
    fn all_ints(&self) -> Set {
        self.ints.iter().fold(0, |s, r| s | r)
    }

    /// The `k`th floating-point argument register.
    fn float_reg(&self, k: usize) -> Set {
        let mut rest = self.floats;
        for _ in 0..k {
            rest &= !rest.isolate_lowest_one();
        }
        rest.isolate_lowest_one()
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
    /// the exported functions that the catalog of library prototypes knows to return one, and
    /// its type: a library that is itself analysed says by name what its functions return
    named_floats: HashMap<u64, &'static str>,
    /// functions that take a variable number of arguments, and how many they name
    variadic: HashMap<u64, usize>,
}

impl Summaries {
    /// Imports, thunks and pointers may change everything the convention allows, and may take as
    /// many integer arguments as there are registers for them: a value the caller keeps in an
    /// argument register across an earlier call may be one of them.
    fn of(&self, target: Option<u64>, c: Convention) -> Summary {
        target
            .and_then(|t| self.of.get(&t).copied())
            .unwrap_or(Summary {
                writes: c.clobbered,
                inputs: 0,
                maybe: c.all_ints(),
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

impl Summary {
    /// The registers a call at `s` keeps alive for the callee.
    fn reads(&self, s: &Step, c: Convention) -> Set {
        if c.maybe {
            self.inputs | self.maybe & s.upto
        } else {
            self.inputs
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
    s.guard = matches!(m, "sub" | "xor")
        && matches!(ops.get(1), Some(Some(Operand::Mem(m)))
            if m.seg.as_deref() == Some("fs") && m.disp == 0x28 && m.base.is_none() && m.index.is_none());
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

fn value_reg(v: Value) -> Option<Reg> {
    match v {
        Value::Reg(r) | Value::Shift(r, ..) | Value::Extend(r, ..) => Some(r),
        Value::Imm(_) => None,
    }
}

fn address_regs(a: Address) -> [Option<Reg>; 2] {
    match a {
        Address::Absolute(_) => [None, None],
        Address::Base(r, _) => [Some(r), None],
        Address::Indexed(a, b, _) | Address::Extended(a, b, ..) => [Some(a), Some(b)],
    }
}

fn condition_regs(c: Condition) -> [Option<Reg>; 2] {
    match c {
        Condition::Compare(_, _, a, b) => [value_reg(a), value_reg(b)],
        Condition::Bit(r, ..) => [Some(r), None],
        Condition::Nzcv(_) => [None, None],
    }
}

/// The registers an effect reads, at the width it reads them, and the one it writes.
pub(crate) fn effect_regs(effect: Effect) -> (Vec<Reg>, Option<Reg>) {
    let v = value_reg;
    let (reads, dst): (Vec<Option<Reg>>, Option<Reg>) = match effect {
        Effect::Move(d, x) | Effect::Extend(d, x, ..) | Effect::Unary { dst: d, src: x, .. } => {
            (vec![v(x)], Some(d))
        }
        Effect::Binary { dst, a, b, .. } => (vec![v(a), v(b)], dst),
        Effect::AddWithCarry { dst, a, b, .. } => (vec![v(a), v(b)], Some(dst)),
        Effect::MultiplyAdd(d, a, b, c, _) => (vec![v(a), v(b), v(c)], Some(d)),
        Effect::Bitfield {
            dst: d,
            src,
            keep_dst,
            ..
        } => (vec![v(src), keep_dst.then_some(d)], Some(d)),
        Effect::Extract { dst: d, hi, lo, .. } => (vec![v(hi), v(lo)], Some(d)),
        Effect::Insert(d, ..) => (vec![Some(d)], Some(d)),
        Effect::Select(d, c, a, b) => {
            let [x, y] = condition_regs(c);
            (vec![x, y, v(a), v(b)], Some(d))
        }
        Effect::Load(d, a, ..)
        | Effect::AtomicLoad {
            dst: d, addr: a, ..
        } => (address_regs(a).to_vec(), Some(d)),
        Effect::Store(x, a, _) => {
            let [p, q] = address_regs(a);
            (vec![v(x), p, q], None)
        }
        Effect::FloatBinary { dst: d, a, b, .. } | Effect::FloatCompare { dst: d, a, b, .. } => {
            (vec![v(a), v(b)], Some(d))
        }
        Effect::FloatUnary { dst: d, src, .. }
        | Effect::FloatConvert { dst: d, src, .. }
        | Effect::IntToFloat { dst: d, src, .. }
        | Effect::FloatToInt { dst: d, src, .. }
        | Effect::SimdDup { dst: d, src, .. } => (vec![v(src)], Some(d)),
        Effect::FloatMulAdd {
            dst: d,
            a,
            b,
            addend,
            ..
        } => (vec![v(a), v(b), v(addend)], Some(d)),
        Effect::FloatCmpFlags { a, b, .. } => (vec![v(a), v(b)], None),
        Effect::SimdExtractLane { dst: d, src, .. }
        | Effect::SimdCountBits { dst: d, src, .. }
        | Effect::SimdAddAcross { dst: d, src, .. } => (vec![Some(src)], Some(d)),
        Effect::SimdInsertLane { dst: d, src, .. } => (vec![Some(d), v(src)], Some(d)),
        Effect::SimdBinary { dst: d, a, b, .. } => (vec![Some(a), v(b)], Some(d)),
        Effect::SimdFloatBinary { dst: d, a, b, .. } => (vec![Some(a), Some(b)], Some(d)),
        Effect::AtomicStore {
            status, val, addr, ..
        } => {
            let [p, q] = address_regs(addr);
            (vec![v(val), p, q], status)
        }
        Effect::AtomicRmw { dst, val, addr, .. } => {
            let [p, q] = address_regs(addr);
            (vec![v(val), p, q], dst)
        }
        Effect::AtomicCas {
            expected_dst,
            desired,
            addr,
            ..
        } => {
            let [p, q] = address_regs(addr);
            (
                vec![Some(expected_dst), v(desired), p, q],
                Some(expected_dst),
            )
        }
        Effect::Fence => (vec![], None),
        Effect::CondCompare { cond, a, b, .. } => {
            let [x, y] = condition_regs(cond);
            (vec![x, y, v(a), v(b)], None)
        }
        Effect::Call { dst, args, .. } => (args.map(|a| v(a?)).to_vec(), dst),
    };
    (reads.into_iter().flatten().collect(), dst)
}

fn effect_step(i: &Insn, sem: Option<&Semantics>, regs: Registers, blocks: &BTreeSet<u64>) -> Step {
    let mut s = Step::new(i.addr);
    let reg = |r: Reg| {
        if r.id == regs.zero {
            0
        } else {
            bit(usize::from(r.id))
        }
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
        let (reads, dst) = effect_regs(effect);
        s.reads |= reads.into_iter().fold(0, |a, r| a | reg(r)) & !s.kills;
        if let Some(d) = dst {
            s.writes |= reg(d);
            s.kills |= reg(d);
        }
    }
    let more = sem.condition.map_or([None; 2], condition_regs);
    let more = more
        .into_iter()
        .chain(sem.indirect.map_or([None; 2], address_regs));
    s.reads |= more.flatten().fold(0, |a, r| a | reg(r));
    s
}

/// How many floating-point arguments a variadic call at `at` passes (AArch64, where no register
/// says): up to the last argument register its block writes before it, since its last call.
pub(crate) fn float_args_set(prog: &Program, f: &Function, at: u64, abi: &Abi) -> usize {
    let arch = prog.bin.info.arch;
    let plugin = prog.arch_plugin();
    let (Some(regs), Some(b)) = (
        plugin.lift_registers(arch),
        f.blocks
            .iter()
            .find(|b| b.insns.iter().any(|i| i.addr == at)),
    ) else {
        return 0;
    };
    let starts: BTreeSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    let lowered = plugin.lift_block(arch, &b.insns);
    let c = Convention::new(abi, result_register(prog));
    let summaries = shared(prog, abi, c);
    let mut written: Set = 0;
    for (i, sem) in b.insns.iter().zip(&lowered) {
        if i.addr == at {
            break;
        }
        let s = effect_step(i, sem.as_ref(), regs, &starts);
        if s.transfer == Transfer::None {
            written |= s.kills;
        } else {
            // the result of one call may be the argument of the next (`printf("%f", mean(..))`)
            let returns = s
                .target
                .is_some_and(|t| summaries.float_results.contains(&t));
            written = if returns { c.float_result() } else { 0 };
        }
    }
    // the arguments take the registers in order: one set for the call means the ones before it
    // carry arguments too (`fmul d1, d0, d2; bl printf` passes the caller's own d0 on)
    abi.float_args
        .iter()
        .rposition(|&r| written & bit(r) != 0)
        .map_or(0, |k| k + 1)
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
            // a system call reads its number and changes what its convention says. How many
            // arguments it takes depends on the number: it reads the argument registers up to the
            // last one the block sets for it (a register the function got on entry and passes on
            // would otherwise look like an input of every function that makes a system call)
            let names = regs.map_or(&operand::GPRS[..], |r| r.names);
            let id = |n: &str| names.iter().position(|x| *x == n);
            let set = |regs: &[&str]| regs.iter().filter_map(|n| id(n)).fold(0, |a, r| a | bit(r));
            let mut written: Set = 0;
            for (i, s) in b.insns.iter().zip(&mut steps) {
                if let Some(c) = crate::syscall::convention(prog, i) {
                    let last = c
                        .args
                        .iter()
                        .rposition(|n| id(n).is_some_and(|r| written & bit(r) != 0));
                    s.reads = set(&[c.number]) | last.map_or(0, |k| set(&c.args[..=k]));
                    s.writes = c.writes().filter_map(id).fold(0, |a, r| a | bit(r));
                    s.kills = s.writes;
                }
                written = if s.transfer == Transfer::None {
                    written | s.kills
                } else {
                    0
                };
            }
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
/// import table slot), for the ones whose prototype the catalog knows (`sqrt`, `strcpy`): it reads
/// the registers of its parameters, and of a variadic one (`printf`) all integer argument
/// registers.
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
            // the integer parameters take the next integer register, or that of their position
            let ints = sig.params.iter().enumerate().filter(|(_, t)| t.is_none());
            let ints = ints.enumerate().fold(0, |s, (n, (k, _))| {
                s | c
                    .ints
                    .get(if c.positional { k } else { n })
                    .copied()
                    .unwrap_or(0)
            });
            let sig = crate::abi::by_register(sig, c.positional, c.floats.count_ones() as usize);
            let inputs = ints
                | if sig.variadic {
                    0
                } else {
                    sig.floats().fold(0, |s, (k, _)| s | c.float_reg(k))
                };
            let returns = sig.result.is_some();
            let summary = Summary {
                writes: c.clobbered,
                inputs,
                // and what a variadic one takes beyond its parameters
                maybe: if sig.variadic { c.all_ints() } else { 0 },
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
            live |= g.reads(s, c) & c.args;
        }
        Transfer::Tail | Transfer::Branch => {
            let g = summaries.of(s.target, c);
            after(s, exit & !g.writes);
            // the caller gets what the other function does not change
            let through = (g.reads(s, c) & c.args) | (exit & !g.writes);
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

fn summarize(prog: &Program, abi: &Abi, c: Convention) -> Summaries {
    let mut code = HashMap::new();
    let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut summaries = Summaries {
        of: HashMap::new(),
        float_results: HashSet::new(),
        named_floats: prog
            .bin
            .exports
            .iter()
            .filter_map(|e| Some((e.addr, (c.imports)(&e.name)?.result?)))
            .collect(),
        variadic: HashMap::new(),
    };
    for (a, summary, returns) in import_summaries(prog, c) {
        summaries.of.insert(a, summary);
        if returns && c.floats != 0 {
            summaries.float_results.insert(a);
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
                ..Default::default()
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
    let saves_floats: HashSet<u64> = code
        .keys()
        .copied()
        .filter(|a| c.floats != 0 && saves_float_args(prog, &prog.functions[a], c))
        .collect();
    summaries.variadic = code
        .keys()
        .filter_map(|a| Some((*a, variadic::fixed(prog, &prog.functions[a], abi, c)?)))
        .collect();
    while let Some(addr) = pending.pop_first() {
        let blocks = &code[&addr];
        let mut inputs = liveness(blocks, 0, &summaries, c)
            .get(&addr)
            .copied()
            .unwrap_or(0);
        // how many floating-point arguments it gets is up to the caller (and in `al`)
        if saves_floats.contains(&addr) {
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

/// A variadic function saves every floating-point argument register for `va_arg`
/// (`test al, al; je ...; movaps [rsp+0x50], xmm0; ...; movaps [rsp+0xc0], xmm7` on x86-64,
/// `stp q0, q1, [sp, #0x50]; ...` on AArch64).
fn saves_float_args(prog: &Program, f: &Function, c: Convention) -> bool {
    let arch = prog.bin.info.arch;
    if arch != Arch::X86_64 {
        let plugin = prog.arch_plugin();
        let mut saved: Set = 0;
        for b in &f.blocks {
            for sem in plugin.lift_block(arch, &b.insns).into_iter().flatten() {
                for e in sem.effects {
                    if let Effect::Store(Value::Reg(r), ..) = e {
                        saved |= bit(usize::from(r.id));
                    }
                }
            }
        }
        return saved & c.floats == c.floats;
    }
    let mut saved: Set = 0;
    for i in f.blocks.iter().flat_map(|b| &b.insns) {
        let m = i.mnemonic.strip_prefix('v').unwrap_or(&i.mnemonic);
        if !matches!(
            m,
            "movaps" | "movups" | "movapd" | "movupd" | "movdqa" | "movdqu"
        ) {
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
        let mut left = HashSet::new();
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
            if summaries.named_floats.contains_key(&addr)
                || leaves_float(blocks, addr, summaries, c)
            {
                left.insert(addr);
            }
        }
        // one that a caller reads must have written it; what a function leaves there itself may
        // also be the argument that came in it
        let has = |t: &u64, or_input: bool| {
            let s = summaries.of.get(t);
            s.is_some_and(|s| (s.must | if or_input { s.inputs } else { 0 }) & result != 0)
        };
        read.retain(|t| has(t, false));
        read.extend(left.into_iter().filter(|t| has(t, true)));
        if read == summaries.float_results {
            return;
        }
        summaries.float_results = read;
    }
}

/// Whether every return of `blocks` comes right after a write of the floating-point result
/// register that nothing reads, with no such write of the integer one: `addsd xmm0, xmm1; ret`,
/// but not `mulsd xmm0, xmm0; movsd [rdi], xmm0; ret` (a `void` function storing what it computed)
/// nor `cvttsd2si eax, xmm0; ret` (an integer result). Some of the returns may leave the argument
/// that came in the register as it is (`fmax`).
fn leaves_float(blocks: &[Block], entry: u64, summaries: &Summaries, c: Convention) -> bool {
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
    let entry = index.get(&entry).copied();
    let mut seen = HashSet::new();
    let mut written = false;
    for (k, b) in rets {
        let end = b.steps.len() - 1;
        let from = From {
            blocks,
            preds: &preds,
            entry,
            summaries,
            c,
        };
        match from.leaves(k, end, Read::default(), &mut seen) {
            Some(w) => written |= w,
            None => return false,
        }
    }
    written
}

/// What is read on the way to the return.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
struct Read {
    /// the integer result register
    int: bool,
    /// the floating-point result register
    float: bool,
}

/// [`leaves_float`] backwards from a return.
struct From<'a> {
    blocks: &'a [Block],
    preds: &'a [Vec<usize>],
    entry: Option<usize>,
    summaries: &'a Summaries,
    c: Convention,
}

impl From<'_> {
    /// Whether what is in the register at step `end` of block `k` is written for the caller
    /// (`Some(true)`), or is what the function got there (`Some(false)`), whichever way it gets
    /// there; `None` where it is something else.
    fn leaves(
        &self,
        k: usize,
        end: usize,
        mut read: Read,
        seen: &mut HashSet<(usize, Read)>,
    ) -> Option<bool> {
        let result = self.c.float_result();
        for s in self.blocks[k].steps[..end].iter().rev() {
            match s.transfer {
                Transfer::Call => {
                    let returns = s
                        .target
                        .is_some_and(|t| self.summaries.float_results.contains(&t));
                    return (returns && !read.float).then_some(true);
                }
                Transfer::Tail | Transfer::Ret => return None,
                Transfer::Branch | Transfer::None => {}
            }
            if s.guard {
                // what it is computed from is read here, and is no result either
                read.int = true;
                continue;
            }
            if s.writes & self.c.result != 0 && !read.int {
                return None;
            }
            if s.writes & result != 0 {
                return (!read.float).then_some(true);
            }
            read.float |= s.reads & result != 0;
            read.int |= s.reads & self.c.result != 0;
        }
        // a loop back to where this already looked finds nothing new
        if !seen.insert((k, read)) {
            return Some(false);
        }
        if self.preds[k].is_empty() && self.entry != Some(k) {
            return None;
        }
        let mut written = false;
        for &p in &self.preds[k] {
            written |= self.leaves(p, self.blocks[p].steps.len(), read, seen)?;
        }
        Some(written)
    }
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

/// The register a function returns an integer in: rax, x0, a0.
fn result_register(prog: &Program) -> usize {
    let arch = prog.bin.info.arch;
    if arch == Arch::X86_64 {
        return 0;
    }
    prog.arch_plugin()
        .lift_registers(arch)
        .map_or(0, |r| usize::from(r.args[0]))
}

/// Whether nothing comes back from the function at `a` (see [`results`]).
pub(crate) fn no_result(prog: &Program, abi: &Abi, a: u64) -> bool {
    results::without_result(prog, abi, result_register(prog)).contains(&a)
}

fn shared(prog: &Program, abi: &Abi, c: Convention) -> Arc<Summaries> {
    prog.artifacts
        .get_or_init_shared(&format!("llvm.registers.{}", abi.name), || {
            summarize(prog, abi, c)
        })
}

/// The floating-point signature of `f`: it takes a parameter in each floating-point argument
/// register up to the last one it reads on entry (itself or by passing it on), and returns a value
/// when [`float_results`] says so. Where each argument has a position (Microsoft x64), it takes
/// one in each of those registers it reads, and none in the others. The types come from the instructions that read the parameters
/// and write the result (`addsd`: `double`, `addss`: `float`; on AArch64 and RISC-V the width the
/// register is used at, `d0` / `s0`; `double` when they do not tell).
pub(crate) fn float_sig(prog: &Program, f: &Function, abi: &Abi) -> FloatSig {
    float_sig_within(prog, f, abi, 4)
}

/// [`float_sig`], looking `depth` callees deep for the type of a parameter passed on.
fn float_sig_within(prog: &Program, f: &Function, abi: &Abi, depth: u32) -> FloatSig {
    if abi.float_args.is_empty() || abi.uses_go_stack() || !abi.results.is_empty() {
        return FloatSig::default();
    }
    if let Some(name) = &f.thunk_of {
        return abi
            .import_sig(name.split('@').next().unwrap_or(name))
            .unwrap_or_default();
    }
    let summaries = shared(prog, abi, Convention::new(abi, result_register(prog)));
    let Some(s) = summaries.of.get(&f.addr) else {
        return FloatSig::default();
    };
    let read = |r: usize| s.inputs & bit(r) != 0;
    let count = abi
        .float_args
        .iter()
        .rposition(|&r| read(r))
        .map_or(0, |k| k + 1);
    // the registers that carry a parameter
    let taken: Vec<bool> = abi.float_args[..count]
        .iter()
        .map(|&r| !abi.positional() || read(r))
        .collect();
    let regs: Vec<usize> = abi.float_args[..count]
        .iter()
        .zip(&taken)
        .filter_map(|(&r, &t)| t.then_some(r))
        .collect();
    let returns = summaries.float_results.contains(&f.addr);
    let (types, result) = if prog.bin.info.arch == Arch::X86_64 {
        x86_float_types(prog, f, abi, &regs, returns, depth)
    } else {
        effect_float_types(prog, f, abi, &regs, returns, depth)
    };
    let named = summaries.named_floats.get(&f.addr).copied();
    let result = result.and(named).or(result);
    let mut types = types.into_iter();
    let params = taken
        .iter()
        .map(|&t| t.then(|| types.next().flatten().unwrap_or("double")))
        .collect();
    FloatSig {
        params,
        result,
        void: false,
        // RISC-V passes them all in the integer registers
        variadic: prog.bin.info.arch != Arch::RiscV64 && summaries.variadic.contains_key(&f.addr),
    }
}

/// How many named parameters `f` has, if it takes a variable number of arguments after them
/// (see [`variadic`]).
pub(crate) fn named_parameters(prog: &Program, f: &Function, abi: &Abi) -> Option<usize> {
    if abi.uses_go_stack() || f.thunk_of.is_some() {
        return None;
    }
    let summaries = shared(prog, abi, Convention::new(abi, result_register(prog)));
    summaries.variadic.get(&f.addr).copied()
}

/// The types of a parameter passed on to a function of the binary, as that function takes them.
fn passed_on(
    prog: &Program,
    abi: &Abi,
    target: Option<u64>,
    held: &[Set],
    types: &mut [Option<&'static str>],
    depth: u32,
) {
    let Some(g) = target.and_then(|t| prog.functions.get(&t)) else {
        return;
    };
    if depth == 0 {
        return;
    }
    let theirs = float_sig_within(prog, g, abi, depth - 1);
    for (k, t) in theirs.floats() {
        let Some(&r) = abi.float_args.get(k) else {
            continue;
        };
        for (k, h) in held.iter().enumerate() {
            if *h & bit(r) != 0 && types[k].is_none() {
                types[k] = Some(t);
            }
        }
    }
}

/// The types of the parameters in `regs` and of the result, from SSE / AVX mnemonics.
fn x86_float_types(
    prog: &Program,
    f: &Function,
    abi: &Abi,
    regs: &[usize],
    returns: bool,
    depth: u32,
) -> (Vec<Option<&'static str>>, Option<&'static str>) {
    let count = regs.len();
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
            passed_on(prog, abi, step.target, &held, &mut types, depth);
            held.fill(0);
        }
    }
    let result = returns.then(|| {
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
    (types, result)
}

/// The floating-point type a register access tells: `s0` / `.s` is a `float`, `d0` / `.d` a
/// `double`; a whole vector register (`q0`) does not tell.
fn width_type(r: Reg) -> Option<&'static str> {
    match r.bits {
        32 => Some("float"),
        64 => Some("double"),
        _ => None,
    }
}

/// [`x86_float_types`] for the architectures lowered to effects, where each access to a register
/// says how wide it is: a parameter has the type of the first access that reads it at a width
/// (`fadd d0, d0, d1`, `fsd fa0, 0(a0)`), and copies of the whole register are followed.
fn effect_float_types(
    prog: &Program,
    f: &Function,
    abi: &Abi,
    regs: &[usize],
    returns: bool,
    depth: u32,
) -> (Vec<Option<&'static str>>, Option<&'static str>) {
    let arch = prog.bin.info.arch;
    let plugin = prog.arch_plugin();
    let mut types: Vec<Option<&'static str>> = vec![None; regs.len()];
    let Some(registers) = plugin.lift_registers(arch) else {
        return (types, returns.then_some("double"));
    };
    let starts: BTreeSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    let mut blocks: Vec<_> = f.blocks.iter().collect();
    blocks.sort_by_key(|b| b.start);
    let lowered: Vec<_> = blocks
        .iter()
        .map(|b| plugin.lift_block(arch, &b.insns))
        .collect();
    let id = |r: Reg| bit(usize::from(r.id));
    let mut held: Vec<Set> = regs.iter().map(|&r| bit(r)).collect();
    'scan: for (b, sems) in blocks.iter().zip(&lowered) {
        for (i, sem) in b.insns.iter().zip(sems) {
            if held.iter().all(|&h| h == 0) {
                break 'scan;
            }
            for &e in sem.iter().flat_map(|s| &s.effects) {
                let (reads, dst) = effect_regs(e);
                for (k, h) in held.iter_mut().enumerate() {
                    let read = reads.iter().find(|&&r| *h & id(r) != 0);
                    if let Some(t) = read.and_then(|&r| width_type(r)) {
                        types[k] = Some(t);
                        *h = 0;
                        continue;
                    }
                    let copy = matches!(e, Effect::Move(..)) && read.is_some();
                    if let Some(d) = dst {
                        *h &= !id(d);
                        if copy {
                            *h |= id(d);
                        }
                    }
                }
            }
            let step = effect_step(i, sem.as_ref(), registers, &starts);
            if step.transfer != Transfer::None {
                passed_on(prog, abi, step.target, &held, &mut types, depth);
                held.fill(0);
            }
        }
    }
    let result = returns.then(|| {
        // the width of the last write of the register before a return, through copies
        let mut votes = blocks.iter().zip(&lowered).filter_map(|(b, sems)| {
            if b.insns.last()?.flow != Flow::Ret {
                return None;
            }
            let mut want = abi.float_args[0];
            for (i, sem) in b.insns.iter().zip(sems).rev() {
                if !matches!(i.flow, Flow::Seq | Flow::Ret) {
                    return None;
                }
                for &e in sem.as_ref()?.effects.iter().rev() {
                    let Some(d) = effect_regs(e).1.filter(|&d| usize::from(d.id) == want) else {
                        continue;
                    };
                    if let Some(t) = width_type(d) {
                        return Some(t);
                    }
                    match e {
                        Effect::Move(_, Value::Reg(src)) => want = usize::from(src.id),
                        _ => return None,
                    }
                }
            }
            None
        });
        votes.next().unwrap_or("double")
    });
    (types, result)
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

/// For each call and jump to another function, the integer argument registers up to the last one
/// that holds a value the function set (and not the address it calls): the arguments a callee of
/// unknown arity may take. The arguments take the registers in order, so one set for the call
/// means the ones before it carry arguments too, while a register that still holds what the
/// function got on entry, past the last one set, is most likely no argument.
fn arguments_set(blocks: &mut [Block], summaries: &Summaries, c: Convention) {
    let ints = c.all_ints();
    let mut preds: HashMap<u64, Vec<usize>> = HashMap::new();
    for (k, b) in blocks.iter().enumerate() {
        for &t in &b.succs {
            preds.entry(t).or_default().push(k);
        }
    }
    // the argument registers that may hold a value the function set, at the end of each block
    let mut out = vec![0 as Set; blocks.len()];
    let start = |k: usize, out: &[Set]| {
        let preds = preds.get(&blocks[k].start).into_iter().flatten();
        preds.fold(0, |a, &p| a | out[p])
    };
    let set_by = |s: &Step, set: Set| match s.transfer {
        Transfer::None => set | s.writes & ints,
        _ => set & !summaries.of(s.target, c).writes,
    };
    loop {
        let mut changed = false;
        for (k, b) in blocks.iter().enumerate() {
            let end = b.steps.iter().fold(start(k, &out), |set, s| set_by(s, set));
            if end != out[k] {
                out[k] = end;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let starts: Vec<Set> = (0..blocks.len()).map(|k| start(k, &out)).collect();
    for (b, mut set) in blocks.iter_mut().zip(starts) {
        for s in &mut b.steps {
            if s.transfer != Transfer::None {
                let given = set & !s.reads;
                s.upto = match c.ints.iter().rposition(|&r| r & given != 0) {
                    Some(last) => c.ints[..=last].iter().fold(0, |a, r| a | r),
                    None => 0,
                };
            }
            set = set_by(s, set);
        }
    }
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
    let c = Convention { maybe: true, ..c };
    let mut blocks = blocks_of(prog, f);
    arguments_set(&mut blocks, &summaries, c);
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
