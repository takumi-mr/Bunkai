//! x86-64 → LLVM IR (text).
//!
//! The lifted function keeps every general purpose register and the four
//! arithmetic flags in allocas, so LLVM's `sroa` / `mem2reg` turn them into
//! SSA values. The stack is not a register: a static stack-height analysis
//! gives every instruction its `rsp` (and frame-pointer `rbp`) offset from the
//! entry `rsp`, and stack accesses become accesses to one `%frame` alloca, so
//! spilled locals also turn into SSA values. The analysis follows MSVC's large
//! frames too: the size probed by `__chkstk` before `sub rsp, rax`, a frame
//! pointer into the middle of the frame (`lea rbp, [rsp+0x20]`) and the frame
//! freed through r11 (`lea r11, [rsp+N]; mov rsp, r11`). Conditions are taken straight
//! from the last flag-setting instruction of the block when possible
//! (`cmp a, b; jg` → `icmp sgt a, b`), with flag allocas as the fallback.
//!
//! Calls follow an [`Abi`] (System V, Microsoft x64 or Go): its argument registers
//! in, rax out, its caller-saved registers clobbered.
//!
//! Under System V a function also takes `double` / `float` parameters, after the others, in
//! the xmm registers it reads on entry, and may return one in xmm0 instead of rax (see
//! [`clobber::float_sig`]); AArch64 and RISC-V do the same with v0..v7 and fa0..fa7. A call to
//! a function of the binary, or to an import the catalog knows, passes and returns them the
//! same way; indirect calls do not.
//!
//! Where the ABI passes further arguments on the stack (Microsoft x64 above the
//! shadow space, System V right above the return address), a function takes one
//! more parameter per slot above its entry `rsp` that it accesses (`%arg_a5`,
//! `%arg_a7`, ...). A call to a function of the binary passes as many as that
//! function takes. For imports and indirect calls the count is guessed at the
//! call site: the contiguous outgoing slots stored in the block that the caller
//! never reads back, and those it pushed and frees right after the call.

use crate::clobber;
use crate::operand::{
    GPRS, Mem, Operand, RBP, RIP, RSP, Reg, VECTOR_TEMP, XMM, YMM_HIGH, parse, split,
};

/// r11, the register MSVC frees a large frame through (see [`Stack::r11`])
const R11: usize = 11;
use bunkai_core::lift::Registers;
use bunkai_core::{Arch, Flow, Format, Function, Insn, Program};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;

/// The slots of the floating-point argument registers of x86-64.
const XMMS: [&str; 8] = [
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
];

pub use crate::abi::Abi;
mod avx;
pub(crate) mod canary;
mod go_stack;
pub(crate) mod got;
#[path = "integer.rs"]
mod integer;
mod packed;
pub(crate) use integer::{argument_registers, argument_saves};
/// Bytes above the entry rsp kept in the frame (return address, stack arguments).
const ABOVE: i64 = 64;
/// Most stack arguments modelled; accesses further up are not taken for parameters.
const MAX_STACK_ARGS: i64 = 16;

/// A name usable as a quoted LLVM identifier.
/// A name as it appears inside `@"..."`.
pub fn ident(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '"' || c == '\\' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Default)]
struct Stack {
    rsp: Option<i64>,
    /// rbp holds a stack address (frame pointer)
    rbp: Option<i64>,
    /// the constant last moved into rax: the size MSVC's `__chkstk` probes before `sub rsp, rax`
    /// (the probe returns with rax unchanged)
    rax: Option<i64>,
    /// r11 holds a stack address: MSVC frees a large frame with `lea r11, [rsp+N]`,
    /// restores registers through `[r11+..]` and ends with `mov rsp, r11`
    r11: Option<i64>,
}

/// Stack height at the start of every block. Where paths of different heights meet (a loop
/// that moves `rsp`, as the probes of a buffer of a size known only at run time do), the height
/// is not known.
fn stack_heights(f: &Function) -> HashMap<u64, Stack> {
    let index: HashMap<u64, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();
    let mut at: HashMap<u64, Stack> = HashMap::new();
    let Some(first) = f
        .blocks
        .iter()
        .find(|b| b.start == f.addr)
        .or(f.blocks.first())
    else {
        return at;
    };
    at.insert(
        first.start,
        Stack {
            rsp: Some(0),
            ..Stack::default()
        },
    );
    let mut work = vec![first.start];
    while let Some(s) = work.pop() {
        let b = &f.blocks[index[&s]];
        let mut st = at[&s];
        for i in &b.insns {
            st = step(st, i);
        }
        for succ in &b.succs {
            if !index.contains_key(succ) {
                continue;
            }
            match at.get_mut(succ) {
                None => {
                    at.insert(*succ, st);
                    work.push(*succ);
                }
                Some(old) if old.rsp.is_some() && old.rsp != st.rsp => {
                    old.rsp = None;
                    work.push(*succ);
                }
                Some(_) => {}
            }
        }
    }
    at
}

/// Every instruction of the function with the stack state in front of it.
fn with_stack<'a>(
    f: &'a Function,
    heights: &'a HashMap<u64, Stack>,
) -> impl Iterator<Item = (Stack, &'a Insn)> {
    f.blocks.iter().flat_map(move |b| {
        let st = heights.get(&b.start).copied().unwrap_or_default();
        b.insns.iter().scan(st, |st, i| {
            let before = *st;
            *st = step(before, i);
            Some((before, i))
        })
    })
}

/// Stack slots an instruction names: (operand index, offset from the entry rsp, access).
fn slots(st: Stack, i: &Insn) -> impl Iterator<Item = (usize, i64, Mem)> {
    split(&i.op_str)
        .into_iter()
        .map(parse)
        .enumerate()
        .filter_map(move |(k, op)| {
            let Some(Operand::Mem(m)) = op else {
                return None;
            };
            let base = match m.base.map(|r| r.id) {
                Some(RSP) => st.rsp,
                Some(RBP) => st.rbp,
                Some(R11) => st.r11,
                _ => None,
            };
            Some((k, base? + m.disp, m))
        })
}

/// Match stable DWARF frame-relative locals to the AMD64 lifter's stack slots.
pub fn debug_stack_names(prog: &Program, f: &Function) -> BTreeMap<String, String> {
    use bunkai_core::debuginfo::DebugFrameBase;

    let Some(debug) = prog.bin.debug.functions.get(&f.addr) else {
        return BTreeMap::new();
    };
    if prog.bin.info.arch != bunkai_core::Arch::X86_64 || debug.locals.is_empty() {
        return BTreeMap::new();
    }
    let heights = stack_heights(f);
    let mut by_slot = BTreeMap::new();
    for (state, insn) in with_stack(f, &heights) {
        for (_, offset, mem) in slots(state, insn) {
            let Some(base) = mem
                .base
                .filter(|_| mem.index.is_none() && mem.seg.is_none())
            else {
                continue;
            };
            let frame_offset = match (debug.frame_base, base.id) {
                (Some(DebugFrameBase::Cfa), _) => offset.checked_sub(8),
                (Some(DebugFrameBase::Register(register)), RBP) if register.0 == 6 => {
                    Some(mem.disp)
                }
                (Some(DebugFrameBase::Register(register)), RSP) if register.0 == 7 => {
                    Some(mem.disp)
                }
                _ => None,
            };
            let mut names = debug
                .locals
                .iter()
                .filter(|local| Some(local.frame_offset) == frame_offset);
            let name = names
                .next()
                .filter(|_| names.next().is_none())
                .map(|local| local.name.as_str());
            by_slot
                .entry(stack_slot_key(base.id, mem.disp))
                .and_modify(|previous| {
                    if *previous != name {
                        *previous = None;
                    }
                })
                .or_insert(name);
        }
    }
    by_slot
        .into_iter()
        .filter_map(|(slot, name)| Some((slot, name?.into())))
        .collect()
}

fn stack_slot_key(reg: usize, displacement: i64) -> String {
    let reg = GPRS[reg];
    let sign = if displacement < 0 { '-' } else { '+' };
    format!("{reg}{sign}0x{:x}", displacement.unsigned_abs())
}

/// How many arguments the function takes on the stack: up to the highest slot above the shadow
/// space (and the return address) that it accesses.
fn stack_params(f: &Function, heights: &HashMap<u64, Stack>, abi: &Abi) -> usize {
    let Some(first) = abi.stack_args.map(|o| o + 8) else {
        return 0;
    };
    with_stack(f, heights)
        .filter(|(_, i)| i.mnemonic != "lea")
        .flat_map(|(st, i)| slots(st, i))
        .filter(|(_, o, m)| m.index.is_none() && *o >= first)
        .map(|(_, o, m)| (o - first) / 8 + if m.size == 10 { 2 } else { 1 })
        .filter(|n| *n <= MAX_STACK_ARGS)
        .max()
        .unwrap_or(0) as usize
}

/// Which of the stack parameters of `f` are the first half of a `long double` (see
/// [`crate::x87`]): a load takes it whole, from a slot aligned for one.
fn long_params(f: &Function, heights: &HashMap<u64, Stack>, abi: &Abi) -> BTreeSet<usize> {
    let first = abi.stack_args.map_or(0, |o| o + 8);
    with_stack(f, heights)
        .filter(|(_, i)| i.mnemonic == "fld")
        .flat_map(|(st, i)| slots(st, i))
        .filter(|(_, o, m)| m.size == 10 && m.index.is_none() && *o >= first)
        .filter(|(_, o, _)| (o - first) % 16 == 0 && (o - first) / 8 + 1 < MAX_STACK_ARGS)
        .map(|(_, o, _)| ((o - first) / 8) as usize)
        .collect()
}

/// Stack slots the function reads or takes the address of: they are its variables, not
/// arguments on their way to a callee.
fn read_slots(f: &Function, heights: &HashMap<u64, Stack>) -> BTreeSet<i64> {
    with_stack(f, heights)
        .flat_map(|(st, i)| {
            let store = i.mnemonic.starts_with("mov") || i.mnemonic.starts_with("vmov");
            slots(st, i)
                .filter(move |(k, ..)| !(store && *k == 0))
                .flat_map(|(_, o, m)| [Some(o), (m.size == 16).then_some(o + 8)])
                .flatten()
        })
        .collect()
}

/// Calls to MSVC's stack probe (`__chkstk`): the call right before `sub rsp, rax`. The probe
/// touches the pages of the frame about to be allocated and changes no register, so it is left
/// out of the IR.
fn stack_probes(f: &Function) -> BTreeSet<u64> {
    f.blocks
        .iter()
        .flat_map(|b| b.insns.windows(2))
        .filter(|w| {
            w[0].mnemonic == "call"
                && w[1].mnemonic == "sub"
                && w[1].op_str.replace(' ', "") == "rsp,rax"
        })
        .map(|w| w[0].addr)
        .collect()
}

/// The first address after the prologue: past the first call, or where the function reserves its
/// stack. A `push` there is an argument, even if the caller frees it only when it returns.
fn after_prologue(f: &Function) -> u64 {
    let insns = f.blocks.iter().flat_map(|b| &b.insns);
    insns
        .filter(|i| i.mnemonic == "call" || i.mnemonic == "sub" && i.op_str.starts_with("rsp,"))
        .map(|i| i.addr)
        .min()
        .unwrap_or(u64::MAX)
}

/// Bytes of stack a call's caller frees after it, before it changes the stack pointer in any
/// other way (`call f; add rsp, 0x10`): the arguments it pushed for the call. A `push` before a
/// call is otherwise just as likely a register saved by the prologue (see [`after_prologue`]).
fn call_cleanup(f: &Function) -> HashMap<u64, i64> {
    f.blocks
        .iter()
        .flat_map(|b| (0..b.insns.len()).map(|k| &b.insns[k..]))
        .filter(|w| w[0].mnemonic == "call")
        .filter_map(|w| {
            let moves = |i: &&Insn| {
                matches!(i.mnemonic.as_str(), "push" | "pop" | "leave")
                    || i.flow != Flow::Seq
                    || i.mnemonic != "cmp" && i.op_str.starts_with("rsp,")
            };
            let after = w[1..].iter().find(moves)?;
            let ops: Vec<Option<Operand>> = split(&after.op_str).into_iter().map(parse).collect();
            let n = match (after.mnemonic.as_str(), &ops[..]) {
                ("add", [Some(Operand::Reg(r)), Some(Operand::Imm(n))]) if r.id == RSP => *n,
                ("lea", [Some(Operand::Reg(r)), Some(Operand::Mem(m))])
                    if r.id == RSP && m.base.is_some_and(|b| b.id == RSP) && m.index.is_none() =>
                {
                    m.disp
                }
                _ => return None,
            };
            (n > 0).then_some((w[0].addr, n))
        })
        .collect()
}

/// Effect of one instruction on the stack state.
fn step(mut st: Stack, i: &Insn) -> Stack {
    let ops: Vec<Option<Operand>> = split(&i.op_str).into_iter().map(parse).collect();
    let is = |k: usize, id: usize, bits: u32| matches!(ops.get(k), Some(Some(Operand::Reg(r))) if r.id == id && r.bits == bits);
    let imm = |k: usize| match ops.get(k) {
        Some(Some(Operand::Imm(v))) => Some(*v),
        _ => None,
    };
    let add = |o: Option<i64>, d: i64| o.map(|x| x + d);
    // r11 is a scratch register: a call or any write forgets it (`lea r11, ..` below sets it again)
    if i.mnemonic == "call"
        || matches!(ops.first(), Some(Some(Operand::Reg(r))) if r.id == R11)
            && !matches!(i.mnemonic.as_str(), "cmp" | "test" | "push")
    {
        st.r11 = None;
    }
    // `mov eax, 0x1050; call __chkstk; sub rsp, rax`: the probe keeps rax, and so does a jump
    // (only that sequence is followed: any other instruction naming rax, or one that may write it
    // implicitly, forgets the constant)
    let rax = match i.mnemonic.as_str() {
        "mov" if is(0, 0, 64) || is(0, 0, 32) => imm(1),
        "call" => st.rax,
        "sub" if is(0, RSP, 64) => st.rax,
        m if m.starts_with('j') => st.rax,
        "push" | "lea" | "mov" if !matches!(ops.first(), Some(Some(Operand::Reg(r))) if r.id == 0) => {
            st.rax
        }
        _ => None,
    };
    match i.mnemonic.as_str() {
        "push" => st.rsp = add(st.rsp, -8),
        "pop" => {
            if is(0, RBP, 64) {
                st.rbp = None;
            }
            st.rsp = add(st.rsp, 8);
        }
        "sub" if is(0, RSP, 64) && is(1, 0, 64) => st.rsp = st.rax.and_then(|v| add(st.rsp, -v)),
        "sub" if is(0, RSP, 64) => st.rsp = imm(1).and_then(|v| add(st.rsp, -v)),
        "add" if is(0, RSP, 64) => st.rsp = imm(1).and_then(|v| add(st.rsp, v)),
        "and" if is(0, RSP, 64) => {} // realignment: keep the offset (approximation)
        "mov" if is(0, RBP, 64) && is(1, RSP, 64) => st.rbp = st.rsp,
        "mov" if is(0, RSP, 64) && is(1, RBP, 64) => st.rsp = st.rbp,
        "mov" if is(0, RSP, 64) && is(1, R11, 64) => st.rsp = st.r11,
        "leave" => {
            st.rsp = add(st.rbp, 8);
            st.rbp = None;
        }
        "lea" if is(0, RSP, 64) || is(0, RBP, 64) || is(0, R11, 64) => {
            let v = match ops.get(1) {
                Some(Some(Operand::Mem(m))) if m.index.is_none() => match m.base {
                    Some(b) if b.id == RBP => add(st.rbp, m.disp),
                    Some(b) if b.id == RSP => add(st.rsp, m.disp),
                    _ => None,
                },
                _ => None,
            };
            // MSVC's frame pointer points into the frame: `lea rbp, [rsp+0x20]`
            if is(0, RSP, 64) {
                st.rsp = v;
            } else if is(0, RBP, 64) {
                st.rbp = v;
            } else {
                st.r11 = v;
            }
        }
        _ => {
            // any other write to rbp makes it an ordinary register
            if is(0, RBP, 64) || matches!(ops.first(), Some(Some(Operand::Reg(r))) if r.id == RBP) {
                let writes = !matches!(i.mnemonic.as_str(), "cmp" | "test" | "push");
                if writes {
                    st.rbp = None;
                }
            }
            if matches!(ops.first(), Some(Some(Operand::Reg(r))) if r.id == RSP)
                && !matches!(i.mnemonic.as_str(), "cmp" | "test" | "push")
            {
                st.rsp = None;
            }
        }
    }
    st.rax = rax;
    st
}

/// The last flag-setting operation in the current block.
#[derive(Clone)]
enum Flags {
    /// a - b (cmp / sub)
    Sub {
        ty: String,
        a: String,
        b: String,
        r: String,
    },
    /// logic result (test / and / or / xor): CF = OF = 0
    Logic { ty: String, r: String },
    /// result only (add, inc, dec, shifts, ...): ZF / SF reliable
    Result { ty: String, r: String },
    /// `comiss` / `ucomisd` ...: zf, cf and pf are stored
    Comis,
    /// floating-point comparison (AArch64 `fcmp`)
    FCmp { ty: String, a: String, b: String },
    /// AArch64 `ccmp`: the flags of a comparison if the `i1` holds, else these N, Z, C and V
    Cond {
        cond: String,
        inner: Box<Self>,
        nzcv: u8,
    },
}

struct Lifter<'a> {
    prog: &'a Program,
    f: &'a Function,
    out: String,
    tmp: usize,
    /// declared callees / globals: name -> declaration
    decls: BTreeMap<String, String>,
    blocks: BTreeSet<u64>,
    frame_size: i64,
    frame_low: i64,
    st: Stack,
    flags: Option<Flags>,
    /// the parity flag is read somewhere: only then is it computed
    uses_parity: bool,
    unlifted: usize,
    unlifted_mn: Vec<String>,
    /// does the function use 256-bit registers? Their upper halves have slots then
    uses_ymm: bool,
    /// blocks synthesized for conditional tail calls
    extra: String,
    /// attach `!dbg` locations carrying the machine address (as offset from `base`)
    locs: bool,
    abi: Abi,
    registers: Option<Registers>,
    base: u64,
    cur: Option<u64>,
    /// the index of the jump table that the block's jump is about to use (see [`JumpTable`])
    table_index: Option<String>,
    /// registers that survive the call or jump of an instruction (see [`clobber`])
    kept: HashMap<u64, clobber::Set>,
    used: std::collections::BTreeSet<u64>,
    /// stack slots written so far (`rbp-0x14`): metadata index and width of the first store
    slot_vars: BTreeMap<String, (usize, u32)>,
    /// see [`read_slots`]
    read_slots: BTreeSet<i64>,
    /// rsp-relative stores of the current block since the last call: offset -> bits
    outgoing: BTreeMap<i64, u32>,
    /// [`stack_params`] of the functions of the binary asked about so far
    stack_params: HashMap<u64, usize>,
    /// [`long_params`] of the same functions
    long_params: HashMap<u64, BTreeSet<usize>>,
    go_stack: Option<std::sync::Arc<go_stack::Layout>>,
    /// see [`stack_probes`]
    probes: BTreeSet<u64>,
    /// slots `push`ed in the current block since the last call
    pushed: BTreeSet<i64>,
    /// the height of the stack is not known somewhere (`sub rsp, rdx` allocates a variable size):
    /// `%rsp` then holds its value
    dynamic_rsp: bool,
    /// see [`after_prologue`]
    after_prologue: u64,
    /// see [`call_cleanup`]
    cleanup: HashMap<u64, i64>,
    /// see [`canary`]
    canary: HashSet<u64>,
    /// [`clobber::float_sig`] of the functions of the binary asked about so far
    float_sigs: HashMap<u64, crate::abi::FloatSig>,
    /// the calls through a pointer that show floating-point arguments or a result, by address
    /// (computed for the first such call)
    pointer_sigs: Option<HashMap<u64, crate::abi::FloatSig>>,
}

/// Imports that never return. The analysis only sees this for direct calls.
fn import_never_returns(n: &str) -> bool {
    matches!(
        n.strip_prefix("_o_").unwrap_or(n),
        "exit"
            | "_exit"
            | "abort"
            | "ExitProcess"
            | "ExitThread"
            | "longjmp"
            | "__stack_chk_fail"
            | "__assert_fail"
    )
}

/// first metadata id of the per-address `DILocation`s
const LOC0: u64 = 100;
/// first metadata id of the per-slot `DILocalVariable`s (each followed by its type)
const VAR0: u64 = 2_000_000_000;

/// `Some((rep, base))` for a string instruction that moves or fills memory: `movsb`,
/// `rep stosq`, ... (`movsd` is also an SSE instruction: it has no memory-to-memory form).
fn string_op<'a>(m: &'a str, ops: &[Operand]) -> Option<(&'a str, &'a str)> {
    let (rep, base) = m.split_once(' ').unwrap_or(("", m));
    if !matches!(rep, "" | "rep" | "repe" | "repne" | "repz" | "repnz") {
        return None;
    }
    if matches!(
        base,
        "cmpsb" | "cmpsw" | "cmpsd" | "cmpsq" | "scasb" | "scasw" | "scasd" | "scasq"
    ) {
        let mem = |o: &Operand, id| matches!(o,Operand::Mem(m) if m.base.is_some_and(|r| r.id==id && r.bits==64));
        return match ops {
            [a, b] if base.starts_with("cmps") && mem(a, 6) && mem(b, 7) => Some((rep, base)),
            [Operand::Reg(r), b] if base.starts_with("scas") && r.id == 0 && mem(b, 7) => {
                Some((rep, base))
            }
            _ => None,
        };
    }
    if !matches!(rep, "" | "rep") {
        return None;
    }
    let ok = matches!(
        base,
        "movsb" | "movsw" | "movsd" | "movsq" | "stosb" | "stosw" | "stosd" | "stosq"
    );
    let memory = ops
        .iter()
        .all(|o| matches!(o, Operand::Mem(_) | Operand::Reg(_)));
    let sse = ops
        .iter()
        .any(|o| matches!(o, Operand::Reg(r) if r.id >= XMM));
    (ok && memory
        && !sse
        && ops.len() == 2
        && matches!(ops[0], Operand::Mem(_))
        && (base.starts_with("stos") || matches!(ops[1], Operand::Mem(_))))
    .then_some((rep, base))
}

fn ty(bits: u32) -> String {
    format!("i{bits}")
}

impl Lifter<'_> {
    fn names(&self) -> &'static [&'static str] {
        self.registers.map_or(&GPRS, |r| r.names)
    }

    fn word(&self) -> String {
        ty(self.registers.map_or(64, |r| r.bits))
    }

    fn reg_slot_ty(&self, reg: usize) -> String {
        match self.registers {
            Some(r) if u8::try_from(reg).is_ok_and(|id| id >= r.vec_base) => ty(r.vec_bits),
            _ => self.word(),
        }
    }

    fn return_reg(&self) -> &'static str {
        self.registers
            .map_or("rax", |r| r.names[usize::from(r.args[0])])
    }

    fn return_index(&self) -> usize {
        self.registers.map_or(0, |r| usize::from(r.args[0]))
    }

    fn ret(&mut self) {
        if let Some(layout) = self.go_stack.clone() {
            self.go_ret(&layout);
            return;
        }
        if let Some(t) = self.float_sig(self.f.addr).result {
            let v = match t {
                crate::x87::LONG => self.st(0),
                _ => self.float_reg(0, t),
            };
            self.emit(format!("ret {t} {v}"));
            return;
        }
        let word = self.word();
        if clobber::no_result(self.prog, &self.abi, self.f.addr) {
            self.emit(format!("ret {word} undef"));
            return;
        }
        let mut v = self.calc(format!("load {word}, ptr %{}", self.return_reg()));
        if self.swift_call(&self.f.name).throws {
            let error = self.swift_error();
            let error = self.calc(format!("load {word}, ptr %{error}"));
            let marker = "__bunkai_swift_return";
            self.decls.entry(marker.into()).or_insert_with(|| {
                format!("declare {word} @{marker}({word}, {word}) memory(none) nounwind willreturn")
            });
            v = self.calc(format!("call {word} @{marker}({word} {v}, {word} {error})"));
        }
        self.emit(format!("ret {word} {v}"));
    }

    fn swift_call(&self, name: &str) -> crate::abi::SwiftCall {
        self.abi
            .swift
            .map_or_else(Default::default, |classify| classify(self.prog, name))
    }

    fn swift_context(&self) -> usize {
        if self.registers.is_some() { 20 } else { 13 }
    }

    fn swift_error(&self) -> &'static str {
        if self.registers.is_some() {
            "x21"
        } else {
            "r12"
        }
    }

    fn entry_args(&self) -> Vec<usize> {
        let mut args = self.abi.args.clone();
        if self.swift_call(&self.f.name).context {
            args.insert(0, self.swift_context());
        }
        args
    }

    fn t(&mut self) -> String {
        self.tmp += 1;
        let prefix = if self.registers.is_some() { "tmp" } else { "t" };
        format!("%{prefix}{}", self.tmp)
    }
    fn emit(&mut self, s: impl AsRef<str>) {
        self.out.push_str("  ");
        self.out.push_str(s.as_ref());
        if self.locs
            && let Some(a) = self.cur
            && let Some(d) = a
                .checked_sub(self.base)
                .filter(|d| *d < u32::MAX as u64 - 2)
        {
            self.used.insert(d);
            let _ = write!(self.out, ", !dbg !{}", LOC0 + d);
        }
        self.out.push('\n');
    }
    fn calc(&mut self, expr: impl AsRef<str>) -> String {
        let t = self.t();
        self.emit(format!("{t} = {}", expr.as_ref()));
        t
    }

    /// The name that decides what a call to `a` clobbers: for the entry into the middle of
    /// `runtime.duffzero` / `duffcopy` (Go jumps into the unrolled body), the function itself.
    fn callee_name(&self, a: u64) -> String {
        let name = self.name_of(a);
        if self.abi.name == "go"
            && name.starts_with("sub_")
            && let Some(f) = self.prog.functions.values().find(|f| {
                matches!(f.name.as_str(), "runtime.duffzero" | "runtime.duffcopy")
                    && (f.addr..f.addr + f.size).contains(&a)
            })
        {
            return f.name.clone();
        }
        name
    }

    fn name_of(&self, a: u64) -> String {
        self.prog
            .labels
            .get(&a)
            .cloned()
            .or_else(|| self.prog.functions.get(&a).map(|f| f.name.clone()))
            .unwrap_or_else(|| format!("sub_{a:x}"))
    }
    /// `runtime.concatstringN` with five or more strings: the buffer and four strings fill the
    /// nine argument registers, the other strings (two words each) are passed on the stack.
    fn go_concat_stack_words(&self, a: u64) -> Option<usize> {
        if self.abi.name != "go" {
            return None;
        }
        let name = self.name_of(a);
        let n: usize = crate::abi::strip_go_abi(&name)
            .strip_prefix("runtime.concatstring")?
            .parse()
            .ok()?;
        (n >= 5).then(|| 2 * (n - 4))
    }

    /// The floating-point parameters and result of a function of the binary (none for unknown
    /// targets).
    fn float_sig(&mut self, a: u64) -> crate::abi::FloatSig {
        if self.go_stack.is_some() {
            return Default::default();
        }
        let Some(g) = self.prog.functions.get(&a) else {
            return Default::default();
        };
        let (prog, abi) = (self.prog, &self.abi);
        let sig = self.float_sigs.entry(a).or_insert_with(|| {
            let mut sig = clobber::float_sig(prog, g, abi);
            let found = crate::x87::results(prog, abi);
            if crate::x87::applies(prog, abi) && crate::x87::returns(prog, abi, a, &found) {
                sig.result = Some(crate::x87::LONG);
            }
            sig
        });
        sig.clone()
    }

    /// The `long double` parameters and result of an imported function, from the catalog.
    fn import_long_sig(&self, name: &str) -> Option<crate::abi::LongSig> {
        let applies = self.registers.is_none() && crate::x87::applies(self.prog, &self.abi);
        applies.then(|| (self.abi.import_longs)(name)).flatten()
    }

    /// How many stack slots the call of `target`, or of the function `import`, passes, and which
    /// of them are the first half of a `long double`.
    fn stack_layout(
        &mut self,
        target: Option<u64>,
        import: Option<&str>,
    ) -> (Option<usize>, BTreeSet<usize>) {
        let thunk = target
            .and_then(|a| self.prog.functions.get(&a)?.thunk_of.as_deref())
            .or(import);
        if let Some(sig) = thunk.and_then(|n| self.import_long_sig(n)) {
            let slots = (0..sig.params).map(|k| 2 * k).collect();
            return (Some(2 * sig.params), slots);
        }
        let count = target.and_then(|a| self.callee_stack_params(a));
        let longs = target.and_then(|a| self.long_params.get(&a)).cloned();
        (count, longs.unwrap_or_default())
    }

    /// What the call through a pointer at the current instruction passes and gets back.
    fn pointer_float_sig(&mut self) -> crate::abi::FloatSig {
        let (prog, f, abi) = (self.prog, self.f, &self.abi);
        let sigs = self
            .pointer_sigs
            .get_or_insert_with(|| clobber::pointer_calls(prog, f, abi));
        self.cur
            .and_then(|at| sigs.get(&at).cloned())
            .unwrap_or_default()
    }

    /// The floating-point parameters and result of an imported function, from the catalog.
    fn import_float_sig(&self, name: &str) -> crate::abi::FloatSig {
        if self.go_stack.is_some() || self.abi.float_args.is_empty() {
            return Default::default();
        }
        let mut sig = self.abi.import_sig(name).unwrap_or_default();
        if self.import_long_sig(name).is_some_and(|s| s.result) {
            sig.result = Some(crate::x87::LONG);
        }
        sig
    }

    /// The IR types of the parameters of a function that takes `count` integer ones (registers,
    /// then the stack) and the floating-point ones of `float`: those after the others, or where
    /// each argument has a position, in place of the integer register of their position. `longs`:
    /// the parameters that are the first half of a `long double`.
    fn param_types(
        &self,
        count: usize,
        longs: &BTreeSet<usize>,
        float: &crate::abi::FloatSig,
    ) -> Vec<String> {
        let mut types: Vec<String> = (0..count)
            .filter(|k| *k == 0 || !longs.contains(&(k - 1)))
            .map(|k| match longs.contains(&k) {
                true => crate::x87::LONG.into(),
                false => self.word(),
            })
            .collect();
        if self.abi.positional() {
            for (k, t) in float.floats() {
                if let Some(slot) = types.get_mut(k) {
                    *slot = t.to_string();
                }
            }
        } else {
            types.extend(float.floats().map(|(_, t)| t.to_string()));
        }
        if float.variadic {
            types.push("...".into());
        }
        types
    }

    /// How many floating-point arguments the variadic call at the current instruction passes in
    /// registers: what x86-64 sets `al` to, the registers AArch64 sets before the call. RISC-V
    /// passes them in the integer registers, and so do Apple's and Microsoft's AArch64 (Apple's on
    /// the stack).
    fn variadic_floats(&self) -> usize {
        match (self.prog.bin.info.arch, self.prog.bin.info.format) {
            // Microsoft x64 passes them in the integer registers too
            (Arch::X86_64, Format::Pe) => 0,
            (Arch::X86_64, _) => self.vector_count().unwrap_or(0),
            (Arch::Arm64, Format::Elf) => self.cur.map_or(0, |at| {
                clobber::float_args_set(self.prog, self.f, at, &self.abi)
            }),
            _ => 0,
        }
    }

    /// How many vector registers the variadic call at the current instruction passes: what it
    /// sets `al` to right before (`mov eax, 1`, `xor eax, eax`).
    fn vector_count(&self) -> Option<usize> {
        let at = self.cur?;
        let b = self
            .f
            .blocks
            .iter()
            .find(|b| b.insns.iter().any(|i| i.addr == at))?;
        for i in b.insns.iter().rev().skip_while(|i| i.addr != at).skip(1) {
            if i.flow != Flow::Seq {
                return None;
            }
            let ops = split(&i.op_str);
            let rax = |o: Option<&&str>| matches!(o.and_then(|o| parse(o)), Some(Operand::Reg(r)) if r.id == 0);
            if !rax(ops.first()) || matches!(i.mnemonic.as_str(), "cmp" | "test" | "push") {
                continue;
            }
            return match (i.mnemonic.as_str(), ops.get(1).and_then(|o| parse(o))) {
                ("mov", Some(Operand::Imm(n))) => usize::try_from(n).ok().filter(|&n| n <= 8),
                ("xor", _) if rax(ops.get(1)) => Some(0),
                _ => None,
            };
        }
        None
    }

    /// The slot of the `k`th floating-point argument register (xmm`k`, v`k`, fa`k`), and how wide
    /// it is.
    fn float_slot(&self, k: usize) -> (&'static str, u32) {
        match self.registers {
            Some(r) => {
                let reg = self.abi.float_args[k];
                let wide = u8::try_from(reg).is_ok_and(|id| id >= r.vec_base);
                (r.names[reg], if wide { r.vec_bits } else { r.bits })
            }
            None => (XMMS[k], 128),
        }
    }

    /// The value of the `k`th floating-point argument register as a `double` or `float` (`t`).
    fn float_reg(&mut self, k: usize, t: &str) -> String {
        let bits = if t == "float" { 32 } else { 64 };
        let (slot, width) = self.float_slot(k);
        let v = self.calc(format!("load i{width}, ptr %{slot}"));
        let v = if width > bits {
            self.calc(format!("trunc i{width} {v} to i{bits}"))
        } else {
            v
        };
        self.calc(format!("bitcast i{bits} {v} to {t}"))
    }

    /// Puts `v`, a `double` or `float` (`t`), in the `k`th floating-point argument register.
    fn set_float_reg(&mut self, k: usize, t: &str, v: &str) {
        let bits = if t == "float" { 32 } else { 64 };
        let (slot, width) = self.float_slot(k);
        let v = self.calc(format!("bitcast {t} {v} to i{bits}"));
        let v = if width > bits {
            self.calc(format!("zext i{bits} {v} to i{width}"))
        } else {
            v
        };
        self.emit(format!("store i{width} {v}, ptr %{slot}"));
    }

    /// Stack arguments of a function of the binary; `None` for imports and unknown targets.
    fn callee_stack_params(&mut self, a: u64) -> Option<usize> {
        let g = self.prog.functions.get(&a)?;
        if g.thunk_of.is_some() || self.variadic(a) {
            return None;
        }
        let prog = self.prog;
        let abi = &self.abi;
        let regs = self.registers;
        Some(*self.stack_params.entry(a).or_insert_with(|| {
            if let Some(regs) = regs {
                integer::callee_stack_params(prog, g, abi, regs)
            } else if abi.stack_args.is_some() {
                let heights = stack_heights(g);
                if crate::x87::applies(prog, abi) {
                    self.long_params.insert(a, long_params(g, &heights, abi));
                }
                stack_params(g, &heights, abi)
            } else {
                0
            }
        }))
    }
    /// Whether the function at `a` takes a variable number of arguments.
    fn variadic(&self, a: u64) -> bool {
        self.prog
            .functions
            .get(&a)
            .is_some_and(|g| clobber::named_parameters(self.prog, g, &self.abi).is_some())
    }

    fn go_callee(&self, addr: u64) -> Option<std::sync::Arc<go_stack::Layout>> {
        if addr == self.f.addr {
            self.go_stack.clone()
        } else {
            go_stack::for_callee(self.prog, addr)
        }
    }

    /// The name of the import whose pointer slot (IAT / GOT) `i` calls or jumps through.
    fn imported(&self, op: &Operand, i: &Insn) -> Option<String> {
        let Operand::Mem(m) = op else {
            return None;
        };
        if m.seg.is_some() || m.index.is_some() {
            return None;
        }
        let slot = match m.base.map(|b| b.id) {
            Some(RIP) => i.mem_ref?,
            None => m.disp as u64,
            _ => return None,
        };
        let name = ident(self.prog.labels.get(&slot)?.strip_prefix("__imp_")?);
        // the thunk of an import is named after it: keep that one an indirect jump
        (name != ident(&self.name_of(self.f.addr))).then_some(name)
    }
    /// `@"name"` of an imported function
    fn import_ref(&mut self, name: &str) -> String {
        let (word, params) = if self.go_stack.is_some() {
            ("void".to_owned(), "ptr".to_owned())
        } else {
            let word = self.word();
            let registers = self.abi.args.len() + usize::from(self.swift_call(name).context);
            let float = self.import_float_sig(name);
            let (stack, longs) = self.stack_layout(None, Some(name));
            let longs = longs.into_iter().map(|k| registers + k).collect();
            let count = registers + stack.unwrap_or(0);
            let params = self.param_types(count, &longs, &float).join(", ");
            (float.result.map_or(word, str::to_owned), params)
        };
        self.decls
            .entry(name.to_string())
            .or_insert_with(|| format!("declare {word} @\"{name}\"({params})"));
        format!("@\"{name}\"")
    }
    /// `@"name"` of a function, declared when not the one being lifted
    fn func_ref(&mut self, a: u64) -> String {
        let mut n = ident(&self.name_of(a));
        if a != self.f.addr {
            // two functions may share a name (Go has assembly stubs under the same symbol)
            if n == ident(&self.name_of(self.f.addr)) {
                n = format!("{n}_{a:x}");
            }
            let (word, params) = if self.go_stack.is_some() {
                self.go_callee(a).map_or_else(
                    || ("void".to_owned(), "ptr".to_owned()),
                    |layout| {
                        (
                            layout.ret_ty().to_owned(),
                            vec!["i64"; layout.args.len()].join(", "),
                        )
                    },
                )
            } else {
                let word = self.word();
                let registers = self.abi.args.len() + usize::from(self.swift_call(&n).context);
                let (stack, longs) = self.stack_layout(Some(a), None);
                let longs = longs.into_iter().map(|k| registers + k).collect();
                let count = registers + self.go_concat_stack_words(a).or(stack).unwrap_or(0);
                let float = self.float_sig(a);
                let params = self.param_types(count, &longs, &float).join(", ");
                (float.result.map_or(word, str::to_owned), params)
            };
            if self.go_stack.is_some()
                && self
                    .decls
                    .get(&n)
                    .is_some_and(|decl| decl != &format!("declare {word} @\"{n}\"({params})"))
            {
                n = format!("{n}_{a:x}");
            }
            self.decls
                .entry(n.clone())
                .or_insert_with(|| format!("declare {word} @\"{n}\"({params})"));
        }
        format!("@\"{n}\"")
    }
    /// pointer to a global at an absolute address
    fn global(&mut self, a: u64) -> String {
        if self.prog.functions.contains_key(&a) {
            return self.func_ref(a);
        }
        let n = match self.prog.labels.get(&a) {
            Some(l) => ident(l),
            None => match crate::globals::object_at(self.prog, a) {
                Some(start) if start != a && self.prog.labels.contains_key(&start) => {
                    let object = self.global(start);
                    return format!(
                        "getelementptr inbounds (i8, ptr {object}, i64 {})",
                        a - start
                    );
                }
                _ => format!("g_{a:x}"),
            },
        };
        // see [`crate::globals`]
        let ty = match crate::globals::widths(self.prog).get(&a) {
            Some(bits) => format!("i{bits}, align {}", bits / 8),
            None => "i8".into(),
        };
        self.decls
            .entry(format!("g:{n}"))
            .or_insert_with(|| format!("@\"{n}\" = external global {ty} ; 0x{a:x}"));
        format!("@\"{n}\"")
    }

    /// A system call (see [`crate::syscall`]): its result is what `__bunkai_syscall` returns for
    /// the number and the arguments, and the other registers it changes are unknown.
    fn syscall(&mut self, c: &crate::syscall::Convention) {
        let word = self.word();
        let mut args = vec![];
        for r in std::iter::once(c.number).chain(c.args) {
            let v = self.calc(format!("load {word}, ptr %{r}"));
            args.push(format!("{word} {v}"));
        }
        let params = vec![word.as_str(); args.len()].join(", ");
        self.decls
            .entry("__bunkai_syscall".into())
            .or_insert_with(|| format!("declare {word} @__bunkai_syscall({params})"));
        let r = self.calc(format!(
            "call {word} @__bunkai_syscall({})",
            args.join(", ")
        ));
        use crate::syscall::Failure;
        if matches!(c.failure, Failure::Negative) {
            self.emit(format!("store {word} {r}, ptr %{}", c.result));
        } else {
            // the call returns `-errno` on failure; the BSDs return the error number and say so
            // in the carry flag (or a register)
            let failed = self.calc(format!("icmp ugt {word} {r}, -4096"));
            let errno = self.calc(format!("sub {word} 0, {r}"));
            let v = self.calc(format!("select i1 {failed}, {word} {errno}, {word} {r}"));
            self.emit(format!("store {word} {v}, ptr %{}", c.result));
            match c.failure {
                Failure::Register(reg) => {
                    let f = self.calc(format!("zext i1 {failed} to {word}"));
                    self.emit(format!("store {word} {f}, ptr %{reg}"));
                }
                _ => {
                    self.flags = None;
                    self.emit(format!("store i1 {failed}, ptr %cf"));
                }
            }
        }
        if let Some(second) = c.second {
            self.decls
                .entry("__bunkai_syscall_second".into())
                .or_insert_with(|| {
                    format!("declare {word} @__bunkai_syscall_second({word}) readnone nounwind willreturn")
                });
            let v = self.calc(format!("call {word} @__bunkai_syscall_second({word} {r})"));
            self.emit(format!("store {word} {v}, ptr %{second}"));
        }
        for reg in c.clobbered {
            self.emit(format!("store {word} undef, ptr %{reg}"));
        }
        // `exit` and `exit_group` do not come back: past the call the number was neither, so a
        // constant one ends the code here
        if !c.exits.is_empty() {
            let n = args[0].split_once(' ').map_or("", |(_, v)| v).to_string();
            let mut exits = vec![];
            for e in c.exits {
                exits.push(self.calc(format!("icmp eq {word} {n}, {e}")));
            }
            let mut exit = exits[0].clone();
            for e in &exits[1..] {
                exit = self.calc(format!("or i1 {exit}, {e}"));
            }
            let dead = self.dead_block(self.cur.unwrap_or_default());
            let back = format!("syscall_back_{}", self.tmp);
            self.emit(format!("br i1 {exit}, label {dead}, label %{back}"));
            let _ = writeln!(self.out, "{back}:");
        }
    }

    fn unlifted(&mut self, i: &Insn) {
        self.unlifted += 1;
        self.unlifted_mn.push(i.mnemonic.clone());
        self.decls
            .entry("__bunkai_unlifted".into())
            .or_insert_with(|| "declare void @__bunkai_unlifted(i64)".into());
        self.emit(format!("call void @__bunkai_unlifted(i64 {})", i.addr));
        self.out.pop(); // append the disassembly after any !dbg attachment
        let _ = writeln!(self.out, " ; {} {}", i.mnemonic, i.op_str);
        self.flags = None;
    }

    /// The low `bits` of an xmm register, or a memory operand of that size, as an integer.
    fn scalar(&mut self, op: &Operand, bits: u32, i: &Insn) -> Option<String> {
        if matches!(op, Operand::Reg(r) if r.id >= XMM) {
            let x = self.read(op, 128, i)?;
            Some(self.calc(format!("trunc i128 {x} to i{bits}")))
        } else if let Some(c) = self.constant(op, bits, i) {
            Some(c)
        } else {
            self.read(op, bits, i)
        }
    }

    /// The value of a read-only memory operand (`movsd xmm0, [rip+0x2010]`: the `1.0` a
    /// compiler keeps in `.rodata`), as an integer constant.
    fn constant(&self, op: &Operand, bits: u32, i: &Insn) -> Option<String> {
        let Operand::Mem(m) = op else {
            return None;
        };
        if m.base.map(|b| b.id) != Some(RIP) || m.index.is_some() || m.seg.is_some() {
            return None;
        }
        let a = i.mem_ref?;
        let s = self.prog.bin.section_at(a)?;
        if s.write || s.exec || !s.contains(a + u64::from(bits / 8) - 1) {
            return None;
        }
        let bytes = self.prog.bin.read(a, (bits / 8) as usize)?;
        // as a signed constant of the width (the mask of `andps xmm0, [rip+...]` is 128 bits)
        Some(match bits {
            8 => i8::from_le_bytes(bytes.try_into().ok()?).to_string(),
            16 => i16::from_le_bytes(bytes.try_into().ok()?).to_string(),
            32 => i32::from_le_bytes(bytes.try_into().ok()?).to_string(),
            64 => i64::from_le_bytes(bytes.try_into().ok()?).to_string(),
            80 => {
                let mut full = [0; 16];
                full[..10].copy_from_slice(bytes);
                i128::from_le_bytes(full).to_string()
            }
            128 => i128::from_le_bytes(bytes.try_into().ok()?).to_string(),
            _ => return None,
        })
    }

    /// Writes `v` (`bits` wide) to the low bits of the xmm register `dst`, and the rest of
    /// `upper` (an i128: the register itself, or the first source of the `v` forms).
    fn put_scalar(
        &mut self,
        dst: &Operand,
        upper: &str,
        v: &str,
        bits: u32,
        i: &Insn,
    ) -> Option<()> {
        let z = self.calc(format!("zext i{bits} {v} to i128"));
        let kept = self.calc(format!("and i128 {upper}, {}", -(1i128 << bits)));
        let full = self.calc(format!("or i128 {kept}, {z}"));
        self.write(dst, &full, 128, i)
    }

    fn float_compare(&mut self, fty: &str, x: &str, y: &str) {
        // unordered: zf = cf = pf = 1; a < b: cf; a == b: zf
        let zf = self.calc(format!("fcmp ueq {fty} {x}, {y}"));
        let cf = self.calc(format!("fcmp ult {fty} {x}, {y}"));
        let pf = self.calc(format!("fcmp uno {fty} {x}, {y}"));
        self.emit(format!("store i1 {zf}, ptr %zf"));
        self.emit(format!("store i1 {cf}, ptr %cf"));
        self.emit(format!("store i1 {pf}, ptr %pf"));
        self.emit("store i1 false, ptr %sf");
        self.emit("store i1 false, ptr %of");
        self.flags = Some(Flags::Comis);
    }
    fn st(&mut self, k: usize) -> String {
        self.calc(format!("load x86_fp80, ptr %st{k}"))
    }
    fn put_st(&mut self, k: usize, v: &str) {
        self.emit(format!("store x86_fp80 {v}, ptr %st{k}"));
    }

    fn push_st(&mut self, v: &str) {
        for k in (1..8).rev() {
            let x = self.st(k - 1);
            self.put_st(k, &x);
        }
        self.put_st(0, v);
    }
    fn pop_st(&mut self) {
        for k in 0..7 {
            let x = self.st(k + 1);
            self.put_st(k, &x);
        }
        self.put_st(7, "undef");
    }

    /// A pure function of the x87 (or C library) that has no operation in LLVM.
    fn x87_call(&mut self, name: &str, ret: &str, args: &[&str]) -> String {
        // `atan2l` itself is made of the instruction
        let own = ident(&self.name_of(self.f.addr)) == name;
        let name = &if own {
            format!("__x87_{name}")
        } else {
            name.to_string()
        };
        self.decls.entry(name.into()).or_insert_with(|| {
            format!(
                "declare {ret} @{name}({}) memory(none) nounwind willreturn",
                vec!["x86_fp80"; args.len()].join(", ")
            )
        });
        let args: Vec<String> = args.iter().map(|a| format!("x86_fp80 {a}")).collect();
        self.calc(format!("call {ret} @{name}({})", args.join(", ")))
    }
    /// `llvm.<f>.f80`
    fn x87_function(&mut self, f: &str, x: &str) -> String {
        let name = format!("llvm.{f}.f80");
        self.decls
            .entry(name.clone())
            .or_insert_with(|| format!("declare x86_fp80 @{name}(x86_fp80)"));
        self.calc(format!("call x86_fp80 @{name}(x86_fp80 {x})"))
    }

    // Logical slots survive block boundaries and become SSA values after mem2reg.
    // Assume a valid stack and masked exceptions, as for scalar SSE.
    fn x87(&mut self, m: &str, i: &Insn) -> Option<()> {
        let args = split(&i.op_str);
        let index = |s: &str| -> Option<usize> {
            if s == "st" {
                return Some(0);
            }
            s.strip_prefix("st(")?
                .strip_suffix(')')?
                .parse()
                .ok()
                .filter(|k: &usize| *k < 8)
        };
        let last = args.last().copied();
        let mem = last
            .and_then(parse)
            .filter(|o| matches!(o, Operand::Mem(_)));
        let read = |lf: &mut Self| -> Option<String> {
            if let Some(op) = &mem {
                let w = width_of(op);
                if w == 80 {
                    let Operand::Mem(place) = op else { return None };
                    if let Some(c) = lf.constant(op, w, i) {
                        return Some(lf.calc(format!("bitcast i80 {c} to x86_fp80")));
                    }
                    let p = lf.address(place, i)?;
                    return Some(lf.calc(format!("load x86_fp80, ptr {p}, align 1")));
                }
                let v = match lf.constant(op, w, i) {
                    Some(c) => c,
                    None => lf.read(op, w, i)?,
                };
                if m == "fild" {
                    return Some(lf.calc(format!("sitofp i{w} {v} to x86_fp80")));
                }
                let t = match w {
                    32 => "float",
                    64 => "double",
                    _ => return None,
                };
                let x = lf.calc(format!("bitcast i{w} {v} to {t}"));
                Some(lf.calc(format!("fpext {t} {x} to x86_fp80")))
            } else {
                Some(lf.st(index(last?)?))
            }
        };
        match m {
            "fld" | "fild" | "fld1" | "fldz" | "fldpi" | "fldl2e" | "fldl2t" | "fldlg2"
            | "fldln2" => {
                let v = match m {
                    "fld1" => "0xK3FFF8000000000000000".into(),
                    "fldz" => "0xK00000000000000000000".into(),
                    "fldpi" => "0xK4000C90FDAA22168C235".into(),
                    "fldl2e" => "0xK3FFFB8AA3B295C17F0BC".into(),
                    "fldl2t" => "0xK4000D49A784BCD1B8AFE".into(),
                    "fldlg2" => "0xK3FFD9A209A84FBCFF799".into(),
                    "fldln2" => "0xK3FFEB17217F7D1CF79AC".into(),
                    _ => read(self)?,
                };
                self.push_st(&v);
            }
            "fst" | "fstp" => {
                let x = self.st(0);
                if let Some(op) = &mem {
                    let w = width_of(op);
                    let t = match w {
                        32 => "float",
                        64 => "double",
                        80 => "",
                        _ => return None,
                    };
                    if w == 80 {
                        self.write(op, &x, w, i)?;
                    } else {
                        let x = self.calc(format!("fptrunc x86_fp80 {x} to {t}"));
                        let v = self.calc(format!("bitcast {t} {x} to i{w}"));
                        self.write(op, &v, w, i)?;
                    }
                } else {
                    self.put_st(index(last?)?, &x);
                }
            }
            "fxch" => {
                let k = index(last.unwrap_or("st(1)"))?;
                let x = self.st(0);
                let y = self.st(k);
                self.put_st(0, &y);
                self.put_st(k, &x);
            }
            "fcomi" | "fucomi" | "fcomip" | "fucomip" | "fcompi" | "fucompi" => {
                let x = self.st(0);
                let y = read(self)?;
                self.float_compare("x86_fp80", &x, &y);
            }
            "fadd" | "faddp" | "fmul" | "fmulp" | "fsub" | "fsubp" | "fsubr" | "fsubrp"
            | "fdiv" | "fdivp" | "fdivr" | "fdivrp" => {
                let op = m.trim_end_matches('p').trim_end_matches('r');
                // Capstone omits the implicit ST(0) source of popping forms.
                let (dst, y) = if m.ends_with('p') {
                    (index(args.first().copied().unwrap_or("st(1)"))?, self.st(0))
                } else {
                    let dst = if args.len() == 2 { index(args[0])? } else { 0 };
                    (dst, read(self)?)
                };
                let x = self.st(dst);
                let (a, b) = if m.contains('r') { (y, x) } else { (x, y) };
                let v = self.calc(format!("{op} x86_fp80 {a}, {b}"));
                self.put_st(dst, &v);
            }
            "fchs" => {
                let x = self.st(0);
                let y = self.calc(format!("fneg x86_fp80 {x}"));
                self.put_st(0, &y);
            }
            "fabs" | "fsqrt" | "frndint" | "fsin" | "fcos" => {
                let x = self.st(0);
                let y = self.x87_function(
                    match m {
                        "frndint" => "rint",
                        "fabs" => "fabs",
                        _ => &m[1..],
                    },
                    &x,
                );
                self.put_st(0, &y);
                if matches!(m, "fsin" | "fcos") {
                    // C2 clear: the operand was in range
                    self.emit("store i16 0, ptr %fpsw");
                }
            }
            "fsincos" | "fptan" => {
                let x = self.st(0);
                let (y, pushed) = if m == "fptan" {
                    let y = self.x87_call("tanl", "x86_fp80", &[&x]);
                    (y, "0xK3FFF8000000000000000".to_string())
                } else {
                    (self.x87_function("sin", &x), self.x87_function("cos", &x))
                };
                self.put_st(0, &y);
                self.push_st(&pushed);
                self.emit("store i16 0, ptr %fpsw");
            }
            "fpatan" | "fyl2x" | "fyl2xp1" => {
                let (x, y) = (self.st(0), self.st(1));
                let v = if m == "fpatan" {
                    self.x87_call("atan2l", "x86_fp80", &[&y, &x])
                } else {
                    let x = if m == "fyl2x" {
                        x
                    } else {
                        self.calc(format!("fadd x86_fp80 {x}, 0xK3FFF8000000000000000"))
                    };
                    let l = self.x87_function("log2", &x);
                    self.calc(format!("fmul x86_fp80 {y}, {l}"))
                };
                self.pop_st();
                self.put_st(0, &v);
            }
            "f2xm1" => {
                let x = self.st(0);
                let v = self.x87_function("exp2", &x);
                let v = self.calc(format!("fsub x86_fp80 {v}, 0xK3FFF8000000000000000"));
                self.put_st(0, &v);
            }
            "fscale" => {
                let (x, y) = (self.st(0), self.st(1));
                let n = self.x87_function("trunc", &y);
                let p = self.x87_function("exp2", &n);
                let v = self.calc(format!("fmul x86_fp80 {x}, {p}"));
                self.put_st(0, &v);
            }
            // the exponent, with the significand pushed over it
            "fxtract" => {
                let x = self.st(0);
                let e = self.x87_call("logbl", "x86_fp80", &[&x]);
                let v = self.x87_call("significandl", "x86_fp80", &[&x]);
                self.put_st(0, &e);
                self.push_st(&v);
            }
            "ffreep" => self.pop_st(),
            "fprem" | "fprem1" => {
                let (x, y) = (self.st(0), self.st(1));
                let v = if m == "fprem" {
                    self.calc(format!("frem x86_fp80 {x}, {y}"))
                } else {
                    self.x87_call("remainderl", "x86_fp80", &[&x, &y])
                };
                // C2 clear: the reduction is complete; the others have bits of the quotient
                let q = self.x87_call("__x87_quotient_bits", "i16", &[&x, &y]);
                let q = self.calc(format!("and i16 {q}, 17152"));
                self.emit(format!("store i16 {q}, ptr %fpsw"));
                self.put_st(0, &v);
            }
            "fcmovb" | "fcmove" | "fcmovbe" | "fcmovu" | "fcmovnb" | "fcmovne" | "fcmovnbe"
            | "fcmovnu" => {
                let c = self.cond(match &m[5..] {
                    "u" => "p",
                    "nu" => "np",
                    cc => cc,
                });
                let (x, y) = (self.st(0), self.st(index(last?)?));
                let v = self.calc(format!("select i1 {c}, x86_fp80 {y}, x86_fp80 {x}"));
                self.put_st(0, &v);
            }
            // comparisons that leave their result in the status word: C0 = below, C2 =
            // unordered, C3 = equal
            "fcom" | "fcomp" | "fcompp" | "fucom" | "fucomp" | "fucompp" | "ftst" | "ficom"
            | "ficomp" => {
                let x = self.st(0);
                let y = match m {
                    "ftst" => "0xK00000000000000000000".into(),
                    "ficom" | "ficomp" => {
                        let op = mem.as_ref()?;
                        let w = width_of(op);
                        let v = self.read(op, w, i)?;
                        self.calc(format!("sitofp i{w} {v} to x86_fp80"))
                    }
                    _ if last.is_none() => self.st(1),
                    _ => read(self)?,
                };
                let mut word = String::from("0");
                for (pred, bit) in [("ult", 0x100), ("uno", 0x400), ("ueq", 0x4000)] {
                    let c = self.calc(format!("fcmp {pred} x86_fp80 {x}, {y}"));
                    let c = self.calc(format!("select i1 {c}, i16 {bit}, i16 0"));
                    word = self.calc(format!("or i16 {word}, {c}"));
                }
                self.emit(format!("store i16 {word}, ptr %fpsw"));
                if m.ends_with("pp") {
                    self.pop_st();
                }
            }
            "fxam" => {
                let x = self.st(0);
                let v = self.x87_call("__x87_fxam", "i16", &[&x]);
                self.emit(format!("store i16 {v}, ptr %fpsw"));
            }
            "fnstsw" | "fstsw" => {
                let compares = |i: &Insn| {
                    [
                        "fcom", "fucom", "ficom", "ftst", "fxam", "fprem", "fsin", "fcos", "fptan",
                    ]
                    .iter()
                    .any(|p| i.mnemonic.starts_with(p))
                        && !i.mnemonic.ends_with('i')
                };
                let f = self.f;
                let v = if f.blocks.iter().flat_map(|b| &b.insns).any(compares) {
                    self.calc("load i16, ptr %fpsw")
                } else {
                    // the exceptions raised so far, which are not modelled
                    self.decls
                        .entry("__x87_status".into())
                        .or_insert_with(|| "declare i16 @__x87_status()".into());
                    self.calc("call i16 @__x87_status()")
                };
                self.write(&parse(last?)?, &v, 16, i)?;
            }
            "fnclex" | "fclex" | "fnop" | "ffree" | "fwait" => return Some(()),
            "fninit" | "finit" => {
                self.emit("store i16 895, ptr %fpcw");
                self.emit("store i16 0, ptr %fpsw");
            }
            // the control word: its rounding control decides how `fistp` converts
            "fnstcw" | "fstcw" => {
                let v = self.calc("load i16, ptr %fpcw");
                self.write(mem.as_ref()?, &v, 16, i)?;
            }
            "fldcw" => {
                let v = self.read(mem.as_ref()?, 16, i)?;
                self.emit(format!("store i16 {v}, ptr %fpcw"));
            }
            // the whole state but the registers: the control word, the status word, the tags (all
            // empty) and the place of the last instruction, which is not modelled
            "fnstenv" | "fstenv" => {
                let cw = self.calc("load i16, ptr %fpcw");
                let sw = self.calc("load i16, ptr %fpsw");
                let words = [&cw, &sw].map(|v| self.calc(format!("zext i16 {v} to i32")));
                let words = [&words[0], &words[1], "65535", "0", "0", "0", "0"];
                for (k, v) in words.iter().enumerate() {
                    self.write(&self.environment(mem.as_ref()?, k)?, v, 32, i)?;
                }
                // every exception is masked from here
                let cw = self.calc(format!("or i16 {cw}, 63"));
                self.emit(format!("store i16 {cw}, ptr %fpcw"));
            }
            "fldenv" => {
                for (k, slot) in ["fpcw", "fpsw"].iter().enumerate() {
                    let v = self.read(&self.environment(mem.as_ref()?, k)?, 16, i)?;
                    self.emit(format!("store i16 {v}, ptr %{slot}"));
                }
            }
            "fist" | "fistp" | "fisttp" => {
                let op = mem.as_ref()?;
                let w = width_of(op);
                if !matches!(w, 16 | 32 | 64) {
                    return None;
                }
                let x = self.st(0);
                let r = if m == "fisttp" {
                    x
                } else {
                    // 0: to nearest, 1: down, 2: up, 3: toward zero
                    let cw = self.calc("load i16, ptr %fpcw");
                    let rc = self.calc(format!("lshr i16 {cw}, 10"));
                    let rc = self.calc(format!("and i16 {rc}, 3"));
                    let mut r = String::new();
                    for (k, f) in ["rint", "floor", "ceil", "trunc"].iter().enumerate().rev() {
                        self.decls
                            .entry(format!("llvm.{f}.f80"))
                            .or_insert_with(|| format!("declare x86_fp80 @llvm.{f}.f80(x86_fp80)"));
                        let v = self.calc(format!("call x86_fp80 @llvm.{f}.f80(x86_fp80 {x})"));
                        r = if k == 3 {
                            v
                        } else {
                            let is = self.calc(format!("icmp eq i16 {rc}, {k}"));
                            self.calc(format!("select i1 {is}, x86_fp80 {v}, x86_fp80 {r}"))
                        };
                    }
                    r
                };
                let v = self.calc(format!("fptosi x86_fp80 {r} to i{w}"));
                self.write(op, &v, w, i)?;
            }
            _ => return None,
        }
        if m.ends_with('p') || matches!(m, "fcompi" | "fucompi") {
            self.pop_st();
        }
        Some(())
    }

    /// The `k`th word of what `fnstenv` stores at `op` (one relative to `rip` is left alone).
    fn environment(&self, op: &Operand, k: usize) -> Option<Operand> {
        match op {
            Operand::Mem(m) if m.base.is_none_or(|b| b.id != RIP) => Some(Operand::Mem(Mem {
                size: 4,
                disp: m.disp + 4 * k as i64,
                ..m.clone()
            })),
            _ => None,
        }
    }

    /// Scalar SSE arithmetic, conversions and comparisons, and a few shuffles.
    /// `None`: not one of them; `Some(None)`: one that cannot be lifted this way.
    fn sse(&mut self, m: &str, ops: &[Operand], i: &Insn) -> Option<Option<()>> {
        let base = m.strip_prefix('v').unwrap_or(m);
        let vex = base.len() != m.len();
        // the double forms: addsd, comisd, cvtsi2sd, cvttsd2si, ...
        let sd = base.contains("sd");
        let (fty, bits) = if sd { ("double", 64) } else { ("float", 32) };
        let is_xmm = |o: &Operand| matches!(o, Operand::Reg(r) if r.id >= XMM);
        let arith = ["add", "sub", "mul", "div", "min", "max", "sqrt"]
            .iter()
            .find(|op| {
                base.strip_prefix(**op)
                    .is_some_and(|s| s == "ss" || s == "sd")
            });
        if let Some(op) = arith {
            return Some((|| {
                let n = ops.len();
                if n < 2 || !is_xmm(&ops[0]) || (n == 3) != vex {
                    return None;
                }
                // `d, a, b` of the v forms; `d, b` otherwise (a is d)
                let (a, b) = if n == 3 {
                    (&ops[1], &ops[2])
                } else {
                    (&ops[0], &ops[n - 1])
                };
                let upper = self.read(a, 128, i)?;
                let y = self.scalar(b, bits, i)?;
                let y = self.calc(format!("bitcast i{bits} {y} to {fty}"));
                let r = if *op == "sqrt" {
                    let f = format!("llvm.sqrt.{}", if sd { "f64" } else { "f32" });
                    self.decls
                        .entry(f.clone())
                        .or_insert_with(|| format!("declare {fty} @{f}({fty})"));
                    self.calc(format!("call {fty} @{f}({fty} {y})"))
                } else {
                    let x = self.scalar(a, bits, i)?;
                    let x = self.calc(format!("bitcast i{bits} {x} to {fty}"));
                    match *op {
                        "min" | "max" => {
                            // the second operand wins when they are equal or unordered
                            let c = self.calc(format!(
                                "fcmp {} {fty} {x}, {y}",
                                if *op == "min" { "olt" } else { "ogt" }
                            ));
                            self.calc(format!("select i1 {c}, {fty} {x}, {fty} {y}"))
                        }
                        _ => self.calc(format!("f{op} {fty} {x}, {y}")),
                    }
                };
                let r = self.calc(format!("bitcast {fty} {r} to i{bits}"));
                self.put_scalar(&ops[0], &upper, &r, bits, i)
            })());
        }
        match base {
            "comiss" | "comisd" | "ucomiss" | "ucomisd" => Some((|| {
                if ops.len() != 2 || !is_xmm(&ops[0]) {
                    return None;
                }
                let x = self.scalar(&ops[0], bits, i)?;
                let y = self.scalar(&ops[1], bits, i)?;
                let x = self.calc(format!("bitcast i{bits} {x} to {fty}"));
                let y = self.calc(format!("bitcast i{bits} {y} to {fty}"));
                self.float_compare(fty, &x, &y);
                Some(())
            })()),
            // integer -> float: `cvtsi2sd xmm0, eax`; the v form has the register to keep first
            "cvtsi2ss" | "cvtsi2sd" => Some((|| {
                let n = ops.len();
                if !(2..=3).contains(&n) || !is_xmm(&ops[0]) {
                    return None;
                }
                let src = &ops[n - 1];
                let iw = width_of(src);
                if iw != 32 && iw != 64 {
                    return None;
                }
                let upper = self.read(&ops[n - 2], 128, i)?;
                let v = self.read(src, iw, i)?;
                let f = self.calc(format!("sitofp i{iw} {v} to {fty}"));
                let f = self.calc(format!("bitcast {fty} {f} to i{bits}"));
                self.put_scalar(&ops[0], &upper, &f, bits, i)
            })()),
            // Assume the default MXCSR rounding mode for non-truncating conversions.
            "cvtss2si" | "cvtsd2si" | "cvttss2si" | "cvttsd2si" => Some((|| {
                if ops.len() != 2 {
                    return None;
                }
                let iw = width_of(&ops[0]);
                if iw != 32 && iw != 64 {
                    return None;
                }
                let x = self.scalar(&ops[1], bits, i)?;
                let x = self.calc(format!("bitcast i{bits} {x} to {fty}"));
                let x = if base.starts_with("cvtt") {
                    x
                } else {
                    let name = format!("llvm.roundeven.f{bits}");
                    self.decls
                        .entry(name.clone())
                        .or_insert_with(|| format!("declare {fty} @{name}({fty})"));
                    self.calc(format!("call {fty} @{name}({fty} {x})"))
                };
                let v = self.calc(format!("fptosi {fty} {x} to i{iw}"));
                self.write(&ops[0], &v, iw, i)
            })()),
            // float <-> double
            "cvtss2sd" | "cvtsd2ss" => Some((|| {
                let n = ops.len();
                if !(2..=3).contains(&n) || !is_xmm(&ops[0]) {
                    return None;
                }
                let (from, to) = if base == "cvtss2sd" {
                    ((32, "float"), (64, "double"))
                } else {
                    ((64, "double"), (32, "float"))
                };
                let upper = self.read(&ops[n - 2], 128, i)?;
                let x = self.scalar(&ops[n - 1], from.0, i)?;
                let x = self.calc(format!("bitcast i{} {x} to {}", from.0, from.1));
                let op = if from.0 < to.0 { "fpext" } else { "fptrunc" };
                let r = self.calc(format!("{op} {} {x} to {}", from.1, to.1));
                let r = self.calc(format!("bitcast {} {r} to i{}", to.1, to.0));
                self.put_scalar(&ops[0], &upper, &r, to.0, i)
            })()),
            // 64-bit halves
            "movhlps" | "movlhps" | "movhps" | "movlps" | "movhpd" | "movlpd" if !vex => {
                Some((|| {
                    if ops.len() != 2 {
                        return None;
                    }
                    let half = |lf: &mut Self, v: &str, hi: bool| {
                        let s = if hi {
                            lf.calc(format!("lshr i128 {v}, 64"))
                        } else {
                            v.to_string()
                        };
                        lf.calc(format!("and i128 {s}, {}", u64::MAX))
                    };
                    if is_xmm(&ops[0]) {
                        let d = self.read(&ops[0], 128, i)?;
                        let (s64, into_high, from_high) = match base {
                            "movlhps" => (self.read(&ops[1], 128, i)?, true, false),
                            "movhlps" => (self.read(&ops[1], 128, i)?, false, true),
                            "movhps" | "movhpd" => (self.read(&ops[1], 64, i)?, true, false),
                            _ => (self.read(&ops[1], 64, i)?, false, false),
                        };
                        // movhps / movlps move 64 bits from memory; the others take a whole register or 128 bits
                        let mem = matches!(base, "movhps" | "movhpd" | "movlps" | "movlpd");
                        let s = if mem {
                            self.calc(format!("zext i64 {s64} to i128"))
                        } else {
                            half(self, &s64, from_high)
                        };
                        let (keep, put) = if into_high {
                            (
                                half(self, &d, false),
                                self.calc(format!("shl i128 {s}, 64")),
                            )
                        } else {
                            let hi = self.calc(format!("lshr i128 {d}, 64"));
                            (self.calc(format!("shl i128 {hi}, 64")), s)
                        };
                        let r = self.calc(format!("or i128 {keep}, {put}"));
                        self.write(&ops[0], &r, 128, i)
                    } else {
                        // movhps / movlps to memory
                        let s = self.read(&ops[1], 128, i)?;
                        let hi = matches!(base, "movhps" | "movhpd");
                        let v = half(self, &s, hi);
                        let v = self.calc(format!("trunc i128 {v} to i64"));
                        self.write(&ops[0], &v, 64, i)
                    }
                })())
            }
            _ => None,
        }
    }

    /// `movs` / `stos` / `cmps` / `scas` (with `rep`: the count is in rcx). The direction flag is taken as
    /// clear, which the System V and Microsoft ABIs guarantee at calls and returns.
    fn string_op(&mut self, prefix: &str, base: &str) {
        let rep = !prefix.is_empty();
        let compare = base.starts_with("cmps") || base.starts_with("scas");
        let source = base.starts_with("cmps") || base.starts_with("movs");
        let size: u32 = match base.as_bytes()[base.len() - 1] {
            b'b' => 1,
            b'w' => 2,
            b'd' => 4,
            _ => 8,
        };
        let bits = size * 8;
        let t = ty(bits);
        let reg = |id: usize, bits: u32| Reg { id, bits, shift: 0 };
        let (rcx, rsi, rdi) = (reg(1, 64), reg(6, 64), reg(7, 64));
        let movs = base.starts_with("movs");
        let advance = |lf: &mut Self, r: Reg, bytes: &str| {
            let v = lf.read_reg(r);
            let v = lf.calc(format!("add i64 {v}, {bytes}"));
            lf.write_reg(r, &v);
        };
        if rep && !compare && (movs || size == 1) {
            // one call replaces the loop: memcpy(rdi, rsi, rcx * size) / memset(rdi, al, rcx)
            let n = self.read_reg(rcx);
            let bytes = if size > 1 {
                self.calc(format!("mul i64 {n}, {size}"))
            } else {
                n
            };
            let dst = self.read_reg(rdi);
            let (name, second) = if movs {
                ("memcpy", self.read_reg(rsi))
            } else {
                let al = self.read_reg(reg(0, 8));
                ("memset", self.calc(format!("zext i8 {al} to i64")))
            };
            let callee = self.import_ref(name);
            let mut args = vec![
                format!("i64 {dst}"),
                format!("i64 {second}"),
                format!("i64 {bytes}"),
            ];
            args.resize(self.abi.args.len().max(3), "i64 0".into());
            self.emit(format!("call i64 {callee}({})", args.join(", ")));
            advance(self, rdi, &bytes);
            if movs {
                advance(self, rsi, &bytes);
            }
            self.write_reg(rcx, "0");
            return;
        }
        // a loop (or one element): the registers live in memory, so it is a plain loop
        let id = self.tmp;
        let body = format!("%rep_body_{id}");
        let head = format!("%rep_head_{id}");
        let end = format!("%rep_end_{id}");
        if rep {
            self.emit(format!("br label {head}"));
            let _ = writeln!(self.out, "{}:", &head[1..]);
            let n = self.read_reg(rcx);
            let z = self.calc(format!("icmp eq i64 {n}, 0"));
            self.emit(format!("br i1 {z}, label {end}, label {body}"));
            let _ = writeln!(self.out, "{}:", &body[1..]);
        }
        let dst = self.read_reg(rdi);
        let dst = self.calc(format!("inttoptr i64 {dst} to ptr"));
        let v = if source {
            let s = self.read_reg(rsi);
            let s = self.calc(format!("inttoptr i64 {s} to ptr"));
            self.calc(format!("load {t}, ptr {s}, align 1"))
        } else {
            self.read_reg(reg(0, bits))
        };
        if compare {
            let b = self.calc(format!("load {t}, ptr {dst}, align 1"));
            let r = self.calc(format!("sub {t} {v}, {b}"));
            self.set_flags(Flags::Sub { ty: t, a: v, b, r });
        } else {
            self.emit(format!("store {t} {v}, ptr {dst}"));
        }
        advance(self, rdi, &size.to_string());
        if source {
            advance(self, rsi, &size.to_string());
        }
        if rep {
            let n = self.read_reg(rcx);
            let n = self.calc(format!("sub i64 {n}, 1"));
            self.write_reg(rcx, &n);
            if compare {
                let z = self.calc("load i1, ptr %zf");
                let (yes, no) = if matches!(prefix, "repne" | "repnz") {
                    (&end, &head)
                } else {
                    (&head, &end)
                };
                self.emit(format!("br i1 {z}, label {yes}, label {no}"));
                // Zero iterations reach the exit with the incoming flags.
                self.flags = None;
            } else {
                self.emit(format!("br label {head}"));
            }
            let _ = writeln!(self.out, "{}:", &end[1..]);
        }
    }

    // ---- registers
    fn read_reg(&mut self, r: Reg) -> String {
        if r.id == RIP {
            return "0".into(); // replaced by the caller (rip-relative operands use mem_ref)
        }
        if r.id >= XMM {
            return self.calc(format!("load i128, ptr %{}", vector_slot(r.id)));
        }
        if r.id == RSP && self.st.rsp.is_none() && self.dynamic_rsp {
            let v = self.calc("load i64, ptr %rsp");
            return self.narrow(v, r);
        }
        if r.id == RSP || (r.id == RBP && self.st.rbp.is_some()) {
            let off = if r.id == RSP {
                self.st.rsp
            } else {
                self.st.rbp
            };
            let p = self.stack_ptr(off.unwrap_or(0));
            let v = self.calc(format!("ptrtoint ptr {p} to i64"));
            return self.narrow(v, r);
        }
        let v = self.calc(format!("load i64, ptr %{}", GPRS[r.id]));
        self.narrow(v, r)
    }
    fn narrow(&mut self, v: String, r: Reg) -> String {
        if r.bits == 64 {
            return v;
        }
        let v = if r.shift > 0 {
            self.calc(format!("lshr i64 {v}, {}", r.shift))
        } else {
            v
        };
        self.calc(format!("trunc i64 {v} to {}", ty(r.bits)))
    }
    fn write_reg(&mut self, r: Reg, v: &str) {
        if r.id == RSP {
            // tracked statically, and kept as a value where the height becomes unknown
            if self.dynamic_rsp && r.bits == 64 {
                self.emit(format!("store i64 {v}, ptr %rsp"));
            }
            return;
        }
        if r.id >= XMM {
            self.emit(format!("store i128 {v}, ptr %{}", vector_slot(r.id)));
            return;
        }
        let name = GPRS[r.id];
        let full = match (r.bits, r.shift) {
            (64, _) => v.to_string(),
            (32, _) => self.calc(format!("zext i32 {v} to i64")),
            (bits, shift) => {
                let old = self.calc(format!("load i64, ptr %{name}"));
                let mask = !(((1u64 << bits) - 1) << shift) as i64;
                let kept = self.calc(format!("and i64 {old}, {mask}"));
                let z = self.calc(format!("zext {} {v} to i64", ty(bits)));
                let z = if shift > 0 {
                    self.calc(format!("shl i64 {z}, {shift}"))
                } else {
                    z
                };
                self.calc(format!("or i64 {kept}, {z}"))
            }
        };
        self.emit(format!("store i64 {full}, ptr %{name}"));
    }

    // ---- memory
    /// `rbp-0x14` style name of the stack slot a memory operand addresses (same spelling as the
    /// naming module), when it is one the frame model resolves.
    fn slot_key(&self, m: &Mem) -> Option<String> {
        if !self.locs || m.seg.is_some() || m.index.is_some() {
            return None;
        }
        let b = m.base?;
        let known = match b.id {
            RSP => self.st.rsp.is_some(),
            RBP => self.st.rbp.is_some(),
            _ => false,
        };
        known.then(|| stack_slot_key(b.id, m.disp))
    }
    /// Say that `v` is what the slot holds now: a debug value LLVM carries through mem2reg,
    /// which is how the decompiler learns which variable an SSA value is.
    fn slot_value(&mut self, key: &str, bits: u32, v: &str) {
        if bits == 0 || bits > 64 {
            return;
        }
        let n = self.slot_vars.len();
        let id = self.slot_vars.entry(key.to_string()).or_insert((n, bits)).0;
        self.decls
            .entry("dbg.value".into())
            .or_insert_with(|| "declare void @llvm.dbg.value(metadata, metadata, metadata)".into());
        self.emit(format!(
            "call void @llvm.dbg.value(metadata {} {v}, metadata !{}, metadata !DIExpression())",
            ty(bits),
            VAR0 + 2 * id as u64
        ));
    }
    /// Keep `%rsp` at the height known here, for the paths on which it is not known.
    fn mirror_rsp(&mut self, h: i64) {
        let p = self.stack_ptr(h);
        let v = self.calc(format!("ptrtoint ptr {p} to i64"));
        self.emit(format!("store i64 {v}, ptr %rsp"));
    }
    fn stack_ptr(&mut self, off: i64) -> String {
        let idx = off - self.frame_low;
        self.calc(format!("getelementptr inbounds i8, ptr %frame, i64 {idx}"))
    }
    /// Does `fs` point to the data of the thread? Not on Windows and macOS.
    fn fs_is_thread(&self) -> bool {
        use bunkai_core::loader::Format;
        matches!(self.prog.bin.info.format, Format::Elf | Format::Raw)
    }
    /// Pointer for a memory operand. `None` when it cannot be lifted.
    fn address(&mut self, m: &Mem, i: &Insn) -> Option<String> {
        if m.seg.is_some() {
            // fs:[rax] etc: thread-local data (initial-exec TLS reads the offset from the GOT into
            // a register). `gs`, and `fs` elsewhere, is an opaque pure address of the offset
            if m.base.is_some_and(|b| b.id == RIP || b.id == RSP) {
                return None;
            }
            let off = if m.base.is_none() && m.index.is_none() {
                m.disp.to_string()
            } else {
                self.sum(m)?
            };
            if m.seg.as_deref() == Some("fs") && self.fs_is_thread() {
                let thread = self.thread_pointer();
                let a = self.calc(format!("add i64 {thread}, {off}"));
                return Some(self.calc(format!("inttoptr i64 {a} to ptr")));
            }
            self.decls.entry("__bunkai_tls".into()).or_insert_with(|| {
                "declare ptr @__bunkai_tls(i64) memory(none) nounwind willreturn".into()
            });
            return Some(self.calc(format!("call ptr @__bunkai_tls(i64 {off})")));
        }
        let base = m.base.map(|b| b.id);
        if base == Some(RIP) {
            let a = i.mem_ref?;
            return Some(self.global(a));
        }
        // stack slots
        if m.index.is_none() {
            let off = match base {
                Some(RSP) => self.st.rsp,
                Some(RBP) if self.st.rbp.is_some() => self.st.rbp,
                Some(R11) if self.st.r11.is_some() => self.st.r11,
                _ => None,
            };
            if let Some(o) = off {
                return Some(self.stack_ptr(o + m.disp));
            }
            if base == Some(RSP) && !self.dynamic_rsp {
                return None;
            }
        }
        if base.is_none() && m.index.is_none() {
            return Some(self.global(m.disp as u64));
        }
        let a = self.sum(m)?;
        Some(self.calc(format!("inttoptr i64 {a} to ptr")))
    }

    /// The address `v` as that of the function or the variable that is there, in a program that
    /// is always loaded at one address: its code has the addresses as plain numbers. A number
    /// that only looks like one keeps its value.
    fn fixed(&mut self, v: i64) -> Option<String> {
        self.is_fixed(v)
            .then(|| format!("ptrtoint (ptr {} to i64)", self.global(v as u64)))
    }

    /// See [`Self::fixed`].
    pub(crate) fn is_fixed(&self, v: i64) -> bool {
        /// below it are the addresses of files that can be loaded anywhere, and small numbers
        const LOWEST: u64 = 0x10000;
        let Ok(a) = u64::try_from(v) else {
            return false;
        };
        let info = &self.prog.bin.info;
        a >= LOWEST
            && info.base >= LOWEST
            && info.format != Format::Raw
            && (self.prog.functions.contains_key(&a)
                || self.prog.bin.section_at(a).is_some_and(|s| !s.exec))
    }

    /// The base, the scaled index and the displacement of a memory operand, added up.
    fn sum(&mut self, m: &Mem) -> Option<String> {
        let mut sum: Option<String> = None;
        if let Some(b) = m.base {
            sum = Some(self.read_reg(Reg { bits: 64, ..b }));
        }
        if let Some((r, s)) = m.index {
            let v = self.read_reg(Reg { bits: 64, ..r });
            let v = if s != 1 {
                self.calc(format!("mul i64 {v}, {s}"))
            } else {
                v
            };
            sum = Some(match sum {
                Some(x) => self.calc(format!("add i64 {x}, {v}")),
                None => v,
            });
        }
        let mut a = sum?;
        if m.disp != 0
            && let Some(g) = self.fixed(m.disp)
        {
            a = self.calc(format!("add i64 {a}, {g}"));
        } else if m.disp != 0 {
            a = self.calc(format!("add i64 {a}, {}", m.disp));
        }
        Some(a)
    }

    fn read(&mut self, op: &Operand, bits: u32, i: &Insn) -> Option<String> {
        Some(match op {
            Operand::Reg(r) => self.read_reg(*r),
            Operand::Imm(v)
                if bits == 64
                    && let Some(g) = self.fixed(*v) =>
            {
                g
            }
            Operand::Imm(v) => {
                let v = if bits < 64 {
                    (*v as i128 & ((1i128 << bits) - 1)) as i64
                } else {
                    *v
                };
                // as a signed constant of the right width
                let v = if bits < 64 && v >= 1 << (bits - 1) {
                    v - (1 << bits)
                } else {
                    v
                };
                v.to_string()
            }
            Operand::Mem(m) if self.is_canary(m) => "undef".into(),
            // an unnamed constant (`mov eax, [rip+0x2024]` loading a `float` at -O0)
            Operand::Mem(_)
                if let Some(c) = i
                    .mem_ref
                    .filter(|a| !self.prog.labels.contains_key(a))
                    .and_then(|_| self.constant(op, bits, i)) =>
            {
                c
            }
            Operand::Mem(Mem {
                base: Some(Reg { id: RIP, .. }),
                seg: None,
                ..
            }) if bits == 64
                && let Some(v) = i.mem_ref.and_then(|a| self.got_value(a)) =>
            {
                v
            }
            // the first word of what `fs` points to is its own address
            Operand::Mem(Mem {
                base: None,
                index: None,
                seg: Some(s),
                disp: 0,
                ..
            }) if bits == 64 && s == "fs" && self.fs_is_thread() => self.thread_pointer(),
            Operand::Mem(m) => {
                let p = self.address(m, i)?;
                self.calc(format!("load {}, ptr {p}, align 1", ty(bits)))
            }
        })
    }
    fn write(&mut self, op: &Operand, v: &str, bits: u32, i: &Insn) -> Option<()> {
        match op {
            Operand::Reg(r) => self.write_reg(*r, v),
            Operand::Mem(m) => {
                let slot = self.slot_key(m);
                let p = self.address(m, i)?;
                if m.base.is_some_and(|b| b.id == RSP)
                    && m.index.is_none()
                    && m.seg.is_none()
                    && let Some(rsp) = self.st.rsp
                {
                    let o = rsp + m.disp;
                    self.outgoing
                        .insert(o, if bits == 80 { 80 } else { bits.min(64) });
                    if bits == 128 {
                        self.outgoing.insert(o + 8, 64);
                    }
                }
                // the only value of ten bytes is that of a register of the x87
                let t = if bits == 80 {
                    crate::x87::LONG.into()
                } else {
                    ty(bits)
                };
                self.emit(format!("store {t} {v}, ptr {p}, align 1"));
                if let Some(k) = slot
                    && bits != 80
                {
                    self.slot_value(&k, bits, v);
                }
            }
            Operand::Imm(_) => return None,
        }
        Some(())
    }

    // ---- flags
    fn add_with_carry(&mut self, ty: &str, a: &str, b: &str) -> (String, String) {
        let carry = self.calc("load i1, ptr %cf");
        let extra = self.calc(format!("zext i1 {carry} to {ty}"));
        let partial = self.calc(format!("add {ty} {a}, {b}"));
        let result = self.calc(format!("add {ty} {partial}, {extra}"));
        (result, carry)
    }

    /// Carry and signed overflow for a wrapping sum, including its carry-in.
    fn add_flag_values(
        &mut self,
        ty: &str,
        a: &str,
        b: &str,
        result: &str,
        carry: Option<&str>,
    ) -> (String, String) {
        let lower = self.calc(format!("icmp ult {ty} {result}, {a}"));
        let carry_out = if let Some(carry) = carry {
            // b + carry may be exactly one full word, leaving a unchanged.
            let same = self.calc(format!("icmp eq {ty} {result}, {a}"));
            let full_word = self.calc(format!("and i1 {same}, {carry}"));
            self.calc(format!("or i1 {lower}, {full_word}"))
        } else {
            lower
        };
        let ab = self.calc(format!("xor {ty} {a}, {b}"));
        let same_sign = self.calc(format!("xor {ty} {ab}, -1"));
        let changed_sign = self.calc(format!("xor {ty} {a}, {result}"));
        let overflow = self.calc(format!("and {ty} {same_sign}, {changed_sign}"));
        let overflow = self.calc(format!("icmp slt {ty} {overflow}, 0"));
        (carry_out, overflow)
    }

    fn set_x86_add_flags(&mut self, ty: String, a: &str, b: &str, r: String, carry: Option<&str>) {
        let (cf, of) = self.add_flag_values(&ty, a, b, &r, carry);
        self.set_flags(Flags::Result { ty, r });
        self.emit(format!("store i1 {cf}, ptr %cf"));
        self.emit(format!("store i1 {of}, ptr %of"));
    }

    fn set_flags(&mut self, fl: Flags) {
        let (zf, sf, cf, of) = match &fl {
            Flags::Sub { ty, a, b, r } => {
                let zf = self.calc(format!("icmp eq {ty} {a}, {b}"));
                let sf = self.calc(format!("icmp slt {ty} {r}, 0"));
                let cf = self.calc(format!("icmp ult {ty} {a}, {b}"));
                let x1 = self.calc(format!("xor {ty} {a}, {b}"));
                let x2 = self.calc(format!("xor {ty} {a}, {r}"));
                let x = self.calc(format!("and {ty} {x1}, {x2}"));
                let of = self.calc(format!("icmp slt {ty} {x}, 0"));
                (zf, sf, Some(cf), Some(of))
            }
            Flags::Logic { ty, r } => {
                let zf = self.calc(format!("icmp eq {ty} {r}, 0"));
                let sf = self.calc(format!("icmp slt {ty} {r}, 0"));
                (zf, sf, Some("false".into()), Some("false".into()))
            }
            Flags::Result { ty, r } => {
                let zf = self.calc(format!("icmp eq {ty} {r}, 0"));
                let sf = self.calc(format!("icmp slt {ty} {r}, 0"));
                (zf, sf, None, None)
            }
            Flags::FCmp { .. } | Flags::Comis | Flags::Cond { .. } => {
                self.flags = Some(fl);
                return;
            }
        };
        self.emit(format!("store i1 {zf}, ptr %zf"));
        self.emit(format!("store i1 {sf}, ptr %sf"));
        if self.uses_parity
            && let Flags::Sub { ty, r, .. } | Flags::Logic { ty, r } | Flags::Result { ty, r } = &fl
        {
            let pf = self.parity(ty, r);
            self.emit(format!("store i1 {pf}, ptr %pf"));
        }
        if let Some(cf) = cf {
            self.emit(format!("store i1 {cf}, ptr %cf"));
        }
        if let Some(of) = of {
            self.emit(format!("store i1 {of}, ptr %of"));
        }
        self.flags = Some(fl);
    }

    /// `lock add [m], v` and the like: a read-modify-write of memory that other threads see as one.
    fn locked(&mut self, m: &str, ops: &[Operand], w: u32, i: &Insn) -> Option<()> {
        let Some(Operand::Mem(mem)) = ops.first() else {
            return None;
        };
        if matches!(m, "xadd" | "cmpxchg" | "cmpxchg8b" | "cmpxchg16b") {
            return self.exchange(m, ops, w, i);
        }
        let t = ty(w);
        let bit = matches!(m, "bts" | "btr" | "btc");
        let v = match (m, ops.get(1)) {
            ("inc", _) => "1".into(),
            ("dec" | "not", _) => "-1".into(),
            // with a register, the bit number reaches past the operand
            (_, Some(Operand::Imm(n))) if bit => (n & i64::from(w - 1)).to_string(),
            (_, Some(o)) if !bit => self.read(o, w, i)?,
            _ => return None,
        };
        let operand = match m {
            "bts" | "btc" => self.calc(format!("shl {t} 1, {v}")),
            "btr" => {
                let b = self.calc(format!("shl {t} 1, {v}"));
                self.calc(format!("xor {t} {b}, -1"))
            }
            _ => v.clone(),
        };
        let op = match m {
            "add" | "inc" | "dec" => "add",
            "sub" => "sub",
            "and" | "btr" => "and",
            "or" | "bts" => "or",
            "xor" | "not" | "btc" => "xor",
            _ => return None,
        };
        let p = self.address(mem, i)?;
        let old = self.calc(format!("atomicrmw {op} ptr {p}, {t} {operand} seq_cst"));
        if bit {
            let c = self.calc(format!("lshr {t} {old}, {v}"));
            let c = self.calc(format!("trunc {t} {c} to i1"));
            self.emit(format!("store i1 {c}, ptr %cf"));
            self.flags = None;
            return Some(());
        }
        if m == "not" {
            return Some(());
        }
        let r = self.calc(format!("{op} {t} {old}, {operand}"));
        match m {
            "add" => self.set_x86_add_flags(t, &old, &operand, r, None),
            "sub" => self.set_flags(Flags::Sub {
                ty: t,
                a: old,
                b: operand,
                r,
            }),
            "inc" | "dec" => self.set_flags(Flags::Result { ty: t, r }),
            _ => self.set_flags(Flags::Logic { ty: t, r }),
        }
        Some(())
    }

    /// `xadd`, `cmpxchg` and its double-width forms, `lock`ed or not.
    fn exchange(&mut self, m: &str, ops: &[Operand], w: u32, i: &Insn) -> Option<()> {
        let half = |id, bits| Reg { id, bits, shift: 0 };
        if m == "xadd" {
            let t = ty(w);
            let v = self.read(&ops[1], w, i)?;
            let old = if let Operand::Mem(mem) = &ops[0] {
                let p = self.address(mem, i)?;
                self.calc(format!("atomicrmw add ptr {p}, {t} {v} seq_cst"))
            } else {
                self.read(&ops[0], w, i)?
            };
            let r = self.calc(format!("add {t} {old}, {v}"));
            self.write(&ops[1], &old, w, i)?;
            if matches!(ops[0], Operand::Reg(_)) {
                self.write(&ops[0], &r, w, i)?;
            }
            self.set_x86_add_flags(t, &old, &v, r, None);
            return Some(());
        }
        let double = match m {
            "cmpxchg8b" => 32,
            "cmpxchg16b" => 64,
            _ => 0,
        };
        let bits = if double > 0 { double * 2 } else { w };
        let t = ty(bits);
        // rdx:rax and rcx:rbx for the double-width forms
        let pair = |lf: &mut Self, hi: usize, lo: usize| {
            let h = lf.read_reg(half(hi, double));
            let l = lf.read_reg(half(lo, double));
            let h = lf.calc(format!("zext i{double} {h} to {t}"));
            let l = lf.calc(format!("zext i{double} {l} to {t}"));
            let h = lf.calc(format!("shl {t} {h}, {double}"));
            lf.calc(format!("or {t} {h}, {l}"))
        };
        let (expected, new) = if double > 0 {
            (pair(self, 2, 0), pair(self, 1, 3))
        } else {
            let e = self.read_reg(half(0, w));
            (e, self.read(&ops[1], w, i)?)
        };
        let (old, done) = if let Operand::Mem(mem) = &ops[0] {
            let p = self.address(mem, i)?;
            let r = self.calc(format!(
                "cmpxchg ptr {p}, {t} {expected}, {t} {new} seq_cst seq_cst"
            ));
            (
                self.calc(format!("extractvalue {{ {t}, i1 }} {r}, 0")),
                self.calc(format!("extractvalue {{ {t}, i1 }} {r}, 1")),
            )
        } else {
            let old = self.read(&ops[0], w, i)?;
            let done = self.calc(format!("icmp eq {t} {old}, {expected}"));
            let v = self.calc(format!("select i1 {done}, {t} {new}, {t} {old}"));
            self.write(&ops[0], &v, w, i)?;
            (old, done)
        };
        if double > 0 {
            let lo = self.calc(format!("trunc {t} {old} to i{double}"));
            let hi = self.calc(format!("lshr {t} {old}, {double}"));
            let hi = self.calc(format!("trunc {t} {hi} to i{double}"));
            self.write_reg(half(0, double), &lo);
            self.write_reg(half(2, double), &hi);
        } else {
            self.write_reg(half(0, w), &old);
        }
        self.emit(format!("store i1 {done}, ptr %zf"));
        self.flags = None;
        Some(())
    }

    /// The parity flag of the last result: an even number of ones in its low byte.
    fn parity(&mut self, ty: &str, r: &str) -> String {
        let low = if ty == "i8" {
            r.to_string()
        } else {
            self.calc(format!("trunc {ty} {r} to i8"))
        };
        self.decls
            .entry("llvm.ctpop.i8".into())
            .or_insert_with(|| "declare i8 @llvm.ctpop.i8(i8)".into());
        let n = self.calc(format!("call i8 @llvm.ctpop.i8(i8 {low})"));
        let odd = self.calc(format!("trunc i8 {n} to i1"));
        self.calc(format!("xor i1 {odd}, true"))
    }

    /// i1 value of a condition code (`e`, `ne`, `g`, `ae`, ...).
    fn cond(&mut self, cc: &str) -> String {
        let (neg, base) = match cc {
            "ne" | "nz" => (true, "e"),
            "z" => (false, "e"),
            "nae" | "c" => (false, "b"),
            "nb" | "nc" => (true, "b"),
            "ae" => (true, "b"),
            "na" => (false, "be"),
            "nbe" => (false, "a"),
            "nge" => (false, "l"),
            "nl" => (true, "l"),
            "ge" => (true, "l"),
            "ng" => (false, "le"),
            "nle" => (false, "g"),
            "ns" => (true, "s"),
            "no" => (true, "o"),
            "np" | "po" => (true, "p"),
            "pe" => (false, "p"),
            x => (false, x),
        };
        let direct = match (&self.flags, base) {
            (Some(Flags::Sub { ty, a, b, .. }), _) => {
                let p = match base {
                    "e" => Some("eq"),
                    "b" => Some("ult"),
                    "be" => Some("ule"),
                    "a" => Some("ugt"),
                    "l" => Some("slt"),
                    "le" => Some("sle"),
                    "g" => Some("sgt"),
                    _ => None,
                };
                p.map(|p| format!("icmp {p} {ty} {a}, {b}"))
            }
            (Some(Flags::Logic { ty, r }), _) => match base {
                "e" | "be" => Some(format!("icmp eq {ty} {r}, 0")),
                "a" => Some(format!("icmp ne {ty} {r}, 0")),
                "s" | "l" => Some(format!("icmp slt {ty} {r}, 0")),
                "le" => Some(format!("icmp sle {ty} {r}, 0")),
                "g" => Some(format!("icmp sgt {ty} {r}, 0")),
                "b" | "o" => Some("and i1 false, false".to_string()),
                _ => None,
            },
            (Some(Flags::Result { ty, r }), "e") => Some(format!("icmp eq {ty} {r}, 0")),
            (Some(Flags::Result { ty, r }), "s") => Some(format!("icmp slt {ty} {r}, 0")),
            _ => None,
        };
        let v = match direct {
            Some(e) => self.calc(e),
            None => {
                let ld = |s: &mut Self, f: &str| s.calc(format!("load i1, ptr %{f}"));
                match base {
                    "e" => ld(self, "zf"),
                    "b" => ld(self, "cf"),
                    "s" => ld(self, "sf"),
                    "o" => ld(self, "of"),
                    "be" => {
                        let (c, z) = (ld(self, "cf"), ld(self, "zf"));
                        self.calc(format!("or i1 {c}, {z}"))
                    }
                    "a" => {
                        let (c, z) = (ld(self, "cf"), ld(self, "zf"));
                        let o = self.calc(format!("or i1 {c}, {z}"));
                        self.calc(format!("xor i1 {o}, true"))
                    }
                    "l" => {
                        let (s, o) = (ld(self, "sf"), ld(self, "of"));
                        self.calc(format!("xor i1 {s}, {o}"))
                    }
                    "le" => {
                        let (s, o, z) = (ld(self, "sf"), ld(self, "of"), ld(self, "zf"));
                        let l = self.calc(format!("xor i1 {s}, {o}"));
                        self.calc(format!("or i1 {l}, {z}"))
                    }
                    "g" => {
                        let (s, o, z) = (ld(self, "sf"), ld(self, "of"), ld(self, "zf"));
                        let l = self.calc(format!("xor i1 {s}, {o}"));
                        let le = self.calc(format!("or i1 {l}, {z}"));
                        self.calc(format!("xor i1 {le}, true"))
                    }
                    "p" => ld(self, "pf"),
                    _ => self.calc("freeze i1 poison"),
                }
            }
        };
        if neg {
            self.calc(format!("xor i1 {v}, true"))
        } else {
            v
        }
    }

    // ---- calls
    /// The stack arguments of a call to `target`, or to the imported function `import`, with their
    /// types (`tail`: a `jmp`, so they sit where the return address of this function's own frame
    /// says, one slot higher on x86-64).
    fn stack_arguments(
        &mut self,
        target: Option<u64>,
        import: Option<&str>,
        tail: bool,
    ) -> Vec<String> {
        let go_extra = target.and_then(|a| self.go_concat_stack_words(a));
        let Some(shadow) = self.abi.stack_args.or(go_extra.map(|_| 0)) else {
            return vec![];
        };
        let word_bits = self.registers.map_or(64, |r| r.bits);
        let step = i64::from(word_bits / 8);
        let first = if self.registers.is_some() {
            self.st.rsp.map(|r| r + shadow)
        } else {
            self.st
                .rsp
                .map(|r| r + shadow + if tail { step } else { 0 })
        };
        let (count, mut longs) = match go_extra {
            Some(_) => (go_extra, BTreeSet::new()),
            None => self.stack_layout(target, import),
        };
        let whole = |lf: &Self, o: i64| lf.outgoing.get(&o) == Some(&80);
        let n = count.unwrap_or_else(|| match first {
            Some(first) if !tail => (0..MAX_STACK_ARGS)
                .map(|k| first + step * k)
                .take_while(|o| {
                    if whole(self, *o) || whole(self, o - 8) {
                        return true;
                    }
                    let stored = self.outgoing.contains_key(o) && !self.read_slots.contains(o);
                    // pushed for this call: freed again right after it
                    let freed = self.cur.and_then(|a| self.cleanup.get(&a)).copied();
                    stored || self.pushed.contains(o) && freed.is_some_and(|n| *o < first + n)
                })
                .count(),
            _ => 0,
        });
        if count.is_none()
            && let Some(first) = first
        {
            longs = (0..n)
                .filter(|&k| whole(self, first + step * k as i64))
                .collect();
        }
        let top = self.frame_low + self.frame_size;
        let word = ty(word_bits);
        (0..n)
            .filter(|&k| k == 0 || !longs.contains(&(k - 1)))
            .map(|k| {
                let long = longs.contains(&k);
                let (t, size) = match long {
                    true => (crate::x87::LONG, 2 * step),
                    false => (word.as_str(), step),
                };
                let at = first.map(|f| f + step * k as i64);
                let Some(o) = at.filter(|o| o + size <= top) else {
                    return format!("{t} undef");
                };
                if long {
                    let p = self.stack_ptr(o);
                    let v = self.calc(format!("load {t}, ptr {p}, align 1"));
                    return format!("{t} {v}");
                }
                let bits = self
                    .outgoing
                    .get(&o)
                    .copied()
                    .unwrap_or(word_bits)
                    .min(word_bits);
                let p = self.stack_ptr(o);
                let v = self.calc(format!("load {}, ptr {p}, align 1", ty(bits)));
                let v = if bits < word_bits {
                    self.calc(format!("zext {} {v} to {word}", ty(bits)))
                } else {
                    v
                };
                format!("{word} {v}")
            })
            .collect()
    }

    /// A call of `callee`: a function of the binary at `target`, the imported function `import`,
    /// or neither (a pointer).
    fn call(&mut self, callee: String, target: Option<u64>, import: Option<&str>, tail: bool) {
        if self.go_stack.is_some() {
            self.go_call(callee, target, tail);
            return;
        }
        let word = self.word();
        let swift = callee
            .strip_prefix("@\"")
            .and_then(|name| name.strip_suffix('"'))
            .map_or_else(crate::abi::SwiftCall::default, |name| self.swift_call(name));
        let mut args = vec![];
        let mut registers = self.abi.args.clone();
        if swift.context {
            registers.insert(0, self.swift_context());
        }
        for r in registers {
            let v = self.calc(format!("load {word}, ptr %{}", self.names()[r]));
            args.push(format!("{word} {v}"));
        }
        args.extend(self.stack_arguments(target, import, tail));
        let fixed = args.len();
        let mut float = match (target, import) {
            (Some(tg), _) => self.float_sig(tg),
            (None, Some(name)) => self.import_float_sig(name),
            (None, None) => self.pointer_float_sig(),
        };
        let positional = self.abi.positional();
        if float.variadic && !positional {
            // varargs travel as `double`
            float.params = vec![Some("double"); self.variadic_floats()];
        }
        for (k, t) in float.floats().collect::<Vec<_>>() {
            let v = self.float_reg(k, t);
            match args.get_mut(k) {
                // in place of the integer register of its position
                Some(slot) if positional => *slot = format!("{t} {v}"),
                _ => args.push(format!("{t} {v}")),
            }
        }
        self.outgoing.clear();
        self.pushed.clear();
        let custom = target.and_then(|tg| (self.abi.custom_clobbers)(&self.callee_name(tg)));
        let rt = float.result.map_or(word.clone(), str::to_owned);
        // a variadic callee is called with its type
        let ty = if float.variadic {
            let fixed: Vec<&str> = args[..fixed]
                .iter()
                .map(|a| a.split(' ').next().unwrap_or(""))
                .collect();
            format!("{rt} ({}, ...)", fixed.join(", "))
        } else {
            rt
        };
        let r = self.calc(format!("call {ty} {callee}({})", args.join(", ")));
        if let Some(only) = custom {
            if let Some(&first) = only.first() {
                self.emit(format!("store {word} {r}, ptr %{}", self.names()[first]));
            }
            for &reg in only.get(1..).unwrap_or(&[]) {
                let rt = self.reg_slot_ty(reg);
                self.emit(format!("store {rt} undef, ptr %{}", self.names()[reg]));
            }
            self.flags = None;
            return;
        }
        // `undef`, not `poison`: `sete al` keeps the other bits of the register, and
        // poison among them would spoil the byte that was written
        // some callees leave registers alone that the caller still needs
        let kept = self.cur.and_then(|a| self.kept.get(&a).copied());
        let survives =
            |reg: usize| kept.is_some_and(|k| (reg as u32) < 128 && k & (1u128 << reg) != 0);
        for reg in self.abi.clobbered.clone() {
            if survives(reg) {
                continue;
            }
            if self.registers.is_none() && reg >= XMM {
                self.emit(format!("store i128 undef, ptr %xmm{}", reg - XMM));
                if self.uses_ymm {
                    self.emit(format!("store i128 undef, ptr %ymm{}_high", reg - XMM));
                }
            } else {
                let rt = self.reg_slot_ty(reg);
                self.emit(format!("store {rt} undef, ptr %{}", self.names()[reg]));
            }
        }
        if float.result == Some(crate::x87::LONG) {
            self.push_st(&r);
        } else if let Some(t) = float.result {
            // the result comes back in xmm0 / v0 / fa0 (rax was clobbered above)
            self.set_float_reg(0, t, &r);
        } else if !survives(self.return_index()) {
            // With further result registers, the first one is read through `__bunkai_ret0`
            // as well: an equality test on it then cannot replace the call result that
            // the `__bunkai_retN` reads name with a constant.
            let first = if self.abi.results.is_empty() {
                r.clone()
            } else {
                self.extra_result(0, &r)
            };
            self.emit(format!("store {word} {first}, ptr %{}", self.return_reg()));
        }
        // further result registers: values the callee produced, known only through the call
        for (k, reg) in self.abi.results.clone().into_iter().enumerate() {
            let v = self.extra_result(k + 1, &r);
            self.emit(format!("store {word} {v}, ptr %{}", self.names()[reg]));
        }
        if swift.throws {
            let error = self.extra_result(1, &r);
            self.emit(format!("store {word} {error}, ptr %{}", self.swift_error()));
        }
        self.flags = None;
    }

    fn extra_result(&mut self, n: usize, call: &str) -> String {
        let word = self.word();
        self.decls
            .entry(format!("__bunkai_ret{n}"))
            .or_insert_with(|| {
                format!("declare {word} @__bunkai_ret{n}({word}) readnone nounwind willreturn")
            });
        self.calc(format!("call {word} @__bunkai_ret{n}({word} {call})"))
    }

    /// A block that tail-calls `tg` (conditional jump out of the function).
    fn tail_block(&mut self, tg: u64) -> String {
        let name = format!("tail_{tg:x}_{}", self.tmp);
        let (out, flags) = (std::mem::take(&mut self.out), self.flags.take());
        let c = self.func_ref(tg);
        let (outgoing, pushed) = (self.outgoing.clone(), self.pushed.clone());
        self.call(c, Some(tg), None, true);
        (self.outgoing, self.pushed) = (outgoing, pushed);
        self.finish_tail_call(tg);
        let body = std::mem::replace(&mut self.out, out);
        self.flags = flags;
        let _ = write!(self.extra, "{name}:\n{body}");
        format!("%{name}")
    }

    fn finish_tail_call(&mut self, target: u64) {
        if (self.abi.never_returns)(&self.name_of(target)) {
            self.emit("unreachable");
        } else {
            self.ret();
        }
    }
    /// An indirect `jmp` is a tail call when the stack is as it was on entry (the return
    /// address on top, as before a `ret`) and the destination is no entry of a table:
    /// neither indexed (`jmp [idx*8 + table]`) nor made by adding a table base to a
    /// register (`add rax, rdx; jmp rax`), the shapes of a `switch` no table was found for.
    fn tail_call_through_pointer(&self, i: &Insn, op: &Operand) -> bool {
        if self.st.rsp != Some(0) || self.go_stack.is_some() {
            return false;
        }
        match op {
            Operand::Mem(m) => m.index.is_none(),
            Operand::Reg(r) => {
                let previous = self
                    .f
                    .blocks
                    .iter()
                    .flat_map(|b| b.insns.windows(2))
                    .find(|w| w[1].addr == i.addr)
                    .map(|w| &w[0]);
                !previous.is_some_and(|p| {
                    p.mnemonic == "add"
                        && split(&p.op_str)
                            .first()
                            .and_then(|o| parse(o))
                            .is_some_and(|o| matches!(o, Operand::Reg(d) if d.id == r.id))
                })
            }
            Operand::Imm(_) => false,
        }
    }

    fn dead_block(&mut self, a: u64) -> String {
        let name = format!("dead_{a:x}_{}", self.tmp);
        let _ = write!(self.extra, "{name}:\n  unreachable\n");
        format!("%{name}")
    }

    fn label(a: u64) -> String {
        format!("%bb_{a:x}")
    }

    /// Lift one instruction. Returns true when it ended the block.
    fn insn(&mut self, i: &Insn, last: bool, fall: Option<u64>, noreturn: bool) -> bool {
        self.cur = Some(i.addr);
        let parsed = split(&i.op_str)
            .into_iter()
            .map(parse)
            .collect::<Option<Vec<_>>>();
        // the CET prefix of `notrack jmp rax` changes nothing about the jump
        let m = i.mnemonic.strip_prefix("notrack ").unwrap_or(&i.mnemonic);
        let width = |o: &Operand| match o {
            Operand::Reg(r) => r.bits,
            Operand::Mem(m) => m.size * 8,
            Operand::Imm(_) => 64,
        };
        // the value of the index register of a jump table, where it is read
        if self.f.jump_tables.values().any(|t| t.index_at == i.addr)
            && let Some(ops) = &parsed
            && let Some((r, _)) = ops.iter().find_map(|o| match o {
                Operand::Mem(m) => m.index,
                _ => None,
            })
        {
            let v = self.read_reg(r);
            self.table_index = Some(if r.bits < 64 {
                self.calc(format!("zext i{} {v} to i64", r.bits))
            } else {
                v
            });
        }
        let ok = if self.probes.contains(&i.addr) {
            Some(false)
        } else if let Some(c) = crate::syscall::convention(self.prog, i) {
            self.syscall(c);
            Some(false)
        } else if m.starts_with('f') {
            self.x87(m, i).map(|_| false)
        } else {
            parsed.and_then(|ops| {
                let w0 = ops.first().map(width).unwrap_or(64);
                let done = self.semantic(i, m, &ops, w0, fall, last && noreturn);
                if done.is_some() {
                    self.clear_upper(m, ops.first());
                }
                done
            })
        };
        let ended = match ok {
            Some(e) => e,
            None => {
                self.unlifted(i);
                false
            }
        };
        let before = self.st.rsp;
        self.st = step(self.st, i);
        if self.dynamic_rsp
            && !ended
            && self.st.rsp != before
            && let Some(h) = self.st.rsp
        {
            self.mirror_rsp(h);
        }
        if last && !ended {
            match fall {
                Some(n) if self.blocks.contains(&n) => {
                    self.emit(format!("br label {}", Self::label(n)));
                }
                _ => self.emit("unreachable"),
            }
        }
        ended
    }

    /// The meaning of one instruction. `None` = not supported.
    fn semantic(
        &mut self,
        i: &Insn,
        m: &str,
        ops: &[Operand],
        w: u32,
        fall: Option<u64>,
        noreturn: bool,
    ) -> Option<bool> {
        let t = ty(w);
        if let Some(op) = m.strip_prefix("lock ") {
            return self.locked(op, ops, w, i).map(|()| false);
        }
        if let Some((rep, base)) = string_op(m, ops) {
            self.string_op(rep, base);
            return Some(false);
        }
        if let Some(done) = self
            .wide(m, ops, i)
            .or_else(|| self.sse(m, ops, i))
            .or_else(|| self.packed(m, ops, i))
        {
            done?;
            return Some(false);
        }
        match m {
            "nop" | "endbr64" | "endbr32" | "pause" | "prefetcht0" | "prefetcht1"
            | "prefetcht2" | "prefetchnta" | "prefetchw" | "wait" | "emms" => {}
            // the state of the processor, read through functions that `bunkai-decomp` defines
            "cpuid" => {
                let args = [0, 1].map(|id| {
                    self.read_reg(Reg {
                        id,
                        bits: 32,
                        shift: 0,
                    })
                });
                for (id, name) in ["eax", "ecx", "edx", "ebx"].iter().enumerate() {
                    let f = format!("__x86_cpuid_{name}");
                    self.decls.entry(f.clone()).or_insert_with(|| {
                        format!("declare i32 @{f}(i32, i32) memory(none) nounwind willreturn")
                    });
                    let v = self.calc(format!("call i32 @{f}(i32 {}, i32 {})", args[0], args[1]));
                    self.write_reg(
                        Reg {
                            id,
                            bits: 32,
                            shift: 0,
                        },
                        &v,
                    );
                }
            }
            "rdtsc" | "rdtscp" | "xgetbv" => {
                let v = if m == "xgetbv" {
                    let n = self.read_reg(Reg {
                        id: 1,
                        bits: 32,
                        shift: 0,
                    });
                    self.decls
                        .entry("__x86_xgetbv".into())
                        .or_insert_with(|| "declare i64 @__x86_xgetbv(i32)".into());
                    self.calc(format!("call i64 @__x86_xgetbv(i32 {n})"))
                } else {
                    self.decls
                        .entry("__x86_rdtsc".into())
                        .or_insert_with(|| "declare i64 @__x86_rdtsc()".into());
                    self.calc("call i64 @__x86_rdtsc()")
                };
                let low = self.calc(format!("and i64 {v}, 4294967295"));
                let high = self.calc(format!("lshr i64 {v}, 32"));
                self.write_reg(
                    Reg {
                        id: 0,
                        bits: 64,
                        shift: 0,
                    },
                    &low,
                );
                self.write_reg(
                    Reg {
                        id: 2,
                        bits: 64,
                        shift: 0,
                    },
                    &high,
                );
                if m == "rdtscp" {
                    self.decls
                        .entry("__x86_processor_id".into())
                        .or_insert_with(|| "declare i32 @__x86_processor_id()".into());
                    let id = self.calc("call i32 @__x86_processor_id()");
                    self.write_reg(
                        Reg {
                            id: 1,
                            bits: 32,
                            shift: 0,
                        },
                        &id,
                    );
                }
            }
            "hlt" | "ud2" | "int3" => {
                self.emit("unreachable");
                return Some(true);
            }
            "mov" | "movabs" => {
                // pick the width from whichever operand has one
                let w = if matches!(ops[0], Operand::Mem(ref x) if x.size == 0) {
                    width_of(&ops[1])
                } else {
                    w
                };
                // `mov edi, offset table` clears the upper half
                if let (Operand::Reg(r), Operand::Imm(v)) = (&ops[0], &ops[1])
                    && r.bits == 32
                    && let Some(g) = self.fixed(*v)
                {
                    self.write_reg(Reg { bits: 64, ..*r }, &g);
                } else {
                    let v = self.read(&ops[1], w, i)?;
                    self.write(&ops[0], &v, w, i)?;
                }
            }
            "movzx" | "movsx" | "movsxd" => {
                let ws = width_of(&ops[1]);
                let v = self.read(&ops[1], ws, i)?;
                let op = if m == "movzx" { "zext" } else { "sext" };
                let v = if ws < w {
                    self.calc(format!("{op} {} {v} to {t}", ty(ws)))
                } else {
                    v
                };
                self.write(&ops[0], &v, w, i)?;
            }
            "lea" => {
                let Operand::Mem(mem) = &ops[1] else {
                    return None;
                };
                let p = self.address(
                    &Mem {
                        size: 0,
                        ..mem.clone()
                    },
                    i,
                )?;
                let v = self.calc(format!("ptrtoint ptr {p} to i64"));
                let v = if w < 64 {
                    self.calc(format!("trunc i64 {v} to {t}"))
                } else {
                    v
                };
                if !matches!(ops[0], Operand::Reg(r) if r.id == RSP) || self.dynamic_rsp {
                    self.write(&ops[0], &v, w, i)?;
                }
            }
            "add" | "sub" | "and" | "or" | "xor" | "cmp" | "test" => {
                // `cmp rsp, rdx` / `test` only read it: their flags are lifted as any other
                if matches!(ops[0], Operand::Reg(r) if r.id == RSP) && !matches!(m, "cmp" | "test")
                {
                    // a stack adjustment, tracked statically; one of a size not known (`sub rsp,
                    // rdx` for `alloca`) leaves the height to `%rsp`
                    if self.dynamic_rsp
                        && matches!(m, "add" | "sub" | "and")
                        && (self.st.rsp.is_none() || step(self.st, i).rsp.is_none())
                    {
                        let a = self.read_reg(Reg {
                            id: RSP,
                            bits: 64,
                            shift: 0,
                        });
                        let b = self.read(&ops[1], 64, i)?;
                        let r = self.calc(format!("{m} i64 {a}, {b}"));
                        self.emit(format!("store i64 {r}, ptr %rsp"));
                    }
                    return Some(false);
                }
                let (mut a, mut b) = (self.read(&ops[0], w, i)?, self.read(&ops[1], w, i)?);
                // `xor eax, eax` / `sub eax, eax` set a register to 0 whatever it held (even undefined)
                let same = matches!((&ops[0], &ops[1]), (Operand::Reg(x), Operand::Reg(y)) if x.id == y.id && x.bits == y.bits && x.shift == y.shift);
                if same && matches!(m, "xor" | "sub") {
                    (a, b) = ("0".into(), "0".into());
                }
                let (op, kind) = match m {
                    "add" => ("add", 0),
                    "sub" | "cmp" => ("sub", 1),
                    "and" | "test" => ("and", 2),
                    "or" => ("or", 2),
                    _ => ("xor", 2),
                };
                let r = self.calc(format!("{op} {t} {a}, {b}"));
                if m != "cmp" && m != "test" {
                    self.write(&ops[0], &r, w, i)?;
                }
                match kind {
                    0 => self.set_x86_add_flags(t, &a, &b, r, None),
                    1 => self.set_flags(Flags::Sub { ty: t, a, b, r }),
                    _ => self.set_flags(Flags::Logic { ty: t, r }),
                }
            }
            "inc" | "dec" | "neg" | "not" => {
                let a = self.read(&ops[0], w, i)?;
                let r = match m {
                    "inc" => self.calc(format!("add {t} {a}, 1")),
                    "dec" => self.calc(format!("sub {t} {a}, 1")),
                    "neg" => self.calc(format!("sub {t} 0, {a}")),
                    _ => self.calc(format!("xor {t} {a}, -1")),
                };
                self.write(&ops[0], &r, w, i)?;
                match m {
                    "not" => {}
                    // carry: the operand was not 0 (`neg eax; sbb eax, eax`)
                    "neg" => self.set_flags(Flags::Sub {
                        ty: t,
                        a: "0".into(),
                        b: a,
                        r,
                    }),
                    // the carry flag stays as it was
                    _ => {
                        let edge = -(1i128 << (w - 1));
                        let edge = if m == "inc" { edge } else { -(edge + 1) };
                        let of = self.calc(format!("icmp eq {t} {r}, {edge}"));
                        self.set_flags(Flags::Result { ty: t, r });
                        self.emit(format!("store i1 {of}, ptr %of"));
                    }
                }
            }
            "imul" if ops.len() >= 2 => {
                let (a, b) = if ops.len() == 3 {
                    (self.read(&ops[1], w, i)?, self.read(&ops[2], w, i)?)
                } else {
                    (self.read(&ops[0], w, i)?, self.read(&ops[1], w, i)?)
                };
                let r = self.calc(format!("mul {t} {a}, {b}"));
                // carry and overflow: the full product does not fit
                let wide = ty(w * 2);
                let x = self.calc(format!("sext {t} {a} to {wide}"));
                let y = self.calc(format!("sext {t} {b} to {wide}"));
                let full = self.calc(format!("mul {wide} {x}, {y}"));
                let kept = self.calc(format!("sext {t} {r} to {wide}"));
                let lost = self.calc(format!("icmp ne {wide} {full}, {kept}"));
                self.write(&ops[0], &r, w, i)?;
                self.set_flags(Flags::Result { ty: t, r });
                self.emit(format!("store i1 {lost}, ptr %cf"));
                self.emit(format!("store i1 {lost}, ptr %of"));
            }
            "shl" | "sal" | "shr" | "sar" => {
                let a = self.read(&ops[0], w, i)?;
                let n = match ops.get(1) {
                    Some(Operand::Imm(v)) => (v & if w == 64 { 63 } else { 31 }).to_string(),
                    Some(o @ Operand::Reg(_)) => {
                        let c = self.read(o, 8, i)?;
                        let c = self.calc(format!("and i8 {c}, {}", if w == 64 { 63 } else { 31 }));
                        if w > 8 {
                            self.calc(format!("zext i8 {c} to {t}"))
                        } else {
                            c
                        }
                    }
                    None => "1".into(),
                    _ => return None,
                };
                let op = match m {
                    "shr" => "lshr",
                    "sar" => "ashr",
                    _ => "shl",
                };
                let r = self.calc(format!("{op} {t} {a}, {n}"));
                self.write(&ops[0], &r, w, i)?;
                // the last bit shifted out, where the count is known
                let out = n
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (1..=w).contains(n))
                    .map(|n| if op == "shl" { w - n } else { n - 1 });
                self.set_flags(Flags::Result { ty: t.clone(), r });
                if let Some(bit) = out {
                    let c = self.calc(format!("lshr {t} {a}, {bit}"));
                    let c = self.calc(format!("trunc {t} {c} to i1"));
                    self.emit(format!("store i1 {c}, ptr %cf"));
                }
            }
            "cdqe" | "cwde" | "cbw" => {
                let bits = match m {
                    "cbw" => 8,
                    "cwde" => 16,
                    _ => 32,
                };
                let (id, shift) = (0, 0);
                let v = self.read_reg(Reg { id, bits, shift });
                let to = 2 * bits;
                let v = self.calc(format!("sext {} {v} to {}", ty(bits), ty(to)));
                self.write_reg(
                    Reg {
                        id,
                        bits: to,
                        shift,
                    },
                    &v,
                );
            }
            "cwd" | "cdq" | "cqo" => {
                let bits = match m {
                    "cwd" => 16,
                    "cdq" => 32,
                    _ => 64,
                };
                let v = self.read_reg(Reg {
                    id: 0,
                    bits,
                    shift: 0,
                });
                let s = self.calc(format!("ashr {} {v}, {}", ty(bits), bits - 1));
                self.write_reg(
                    Reg {
                        id: 2,
                        bits,
                        shift: 0,
                    },
                    &s,
                );
            }
            "push" if self.st.rsp.is_none() && self.dynamic_rsp => {
                let v = self.read(&ops[0], 64, i)?;
                let sp = self.read_reg(Reg {
                    id: RSP,
                    bits: 64,
                    shift: 0,
                });
                let sp = self.calc(format!("sub i64 {sp}, 8"));
                self.emit(format!("store i64 {sp}, ptr %rsp"));
                let p = self.calc(format!("inttoptr i64 {sp} to ptr"));
                self.emit(format!("store i64 {v}, ptr {p}"));
            }
            "pop" if self.st.rsp.is_none() && self.dynamic_rsp => {
                let sp = self.read_reg(Reg {
                    id: RSP,
                    bits: 64,
                    shift: 0,
                });
                let p = self.calc(format!("inttoptr i64 {sp} to ptr"));
                let v = self.calc(format!("load i64, ptr {p}"));
                let up = self.calc(format!("add i64 {sp}, 8"));
                self.emit(format!("store i64 {up}, ptr %rsp"));
                if let Operand::Reg(r) = ops[0]
                    && r.id == RBP
                {
                    self.st.rbp = None;
                }
                self.write(&ops[0], &v, 64, i)?;
            }
            "push" => {
                let v = self.read(&ops[0], 64, i)?;
                let off = self.st.rsp? - 8;
                let p = self.stack_ptr(off);
                self.emit(format!("store i64 {v}, ptr {p}"));
                if i.addr > self.after_prologue || matches!(ops[0], Operand::Imm(_)) {
                    self.outgoing.insert(off, 64);
                }
                self.pushed.insert(off);
            }
            "pop" => {
                let p = self.stack_ptr(self.st.rsp?);
                let v = self.calc(format!("load i64, ptr {p}"));
                if let Operand::Reg(r) = ops[0]
                    && r.id == RBP
                {
                    self.st.rbp = None;
                }
                self.write(&ops[0], &v, 64, i)?;
            }
            "leave" => {
                let p = self.stack_ptr(self.st.rbp?);
                let v = self.calc(format!("load i64, ptr {p}"));
                self.emit(format!("store i64 {v}, ptr %rbp"));
            }
            "call" => {
                let target = i
                    .target
                    .filter(|_| i.flow == Flow::Call)
                    .or_else(|| crate::through_got(self.prog, i));
                let import = match target {
                    None => self.imported(&ops[0], i),
                    Some(_) => None,
                };
                let never = target.is_some_and(|tg| (self.abi.never_returns)(&self.name_of(tg)))
                    || import.as_deref().is_some_and(import_never_returns);
                let callee = match (target, &import) {
                    (Some(tg), _) => self.func_ref(tg),
                    (None, Some(name)) => self.import_ref(name),
                    (None, None) => {
                        let v = self.read(&ops[0], 64, i)?;
                        self.calc(format!("inttoptr i64 {v} to ptr"))
                    }
                };
                self.call(callee, target, import.as_deref(), false);
                if noreturn || never {
                    // noreturn call (exit, abort, __stack_chk_fail)
                    self.emit("unreachable");
                    return Some(true);
                }
            }
            "ret" => {
                self.ret();
                return Some(true);
            }
            "jmp" => {
                match i.target.or_else(|| crate::through_got(self.prog, i)) {
                    Some(tg) if self.blocks.contains(&tg) => {
                        self.emit(format!("br label {}", Self::label(tg)));
                        return Some(true);
                    }
                    Some(tg) => {
                        // tail call
                        let c = self.func_ref(tg);
                        self.call(c, Some(tg), None, true);
                        self.finish_tail_call(tg);
                        return Some(true);
                    }
                    None if self.imported(&ops[0], i).is_some() => {
                        // tail call through the import table
                        let name = self.imported(&ops[0], i)?;
                        let c = self.import_ref(&name);
                        self.call(c, None, Some(&name), true);
                        if noreturn || import_never_returns(&name) {
                            self.emit("unreachable");
                        } else {
                            self.ret();
                        }
                        return Some(true);
                    }
                    None if let (Some(t), Some(index)) =
                        (self.f.jump_tables.get(&i.addr), self.table_index.take()) =>
                    {
                        // a `switch`: the destinations by index, anything else cannot happen
                        let dead = self.dead_block(i.addr);
                        let cases: Vec<String> = t
                            .entries
                            .iter()
                            .enumerate()
                            .map(|(k, e)| {
                                let to = if self.blocks.contains(e) {
                                    Self::label(*e)
                                } else {
                                    dead.clone()
                                };
                                format!("i64 {k}, label {to}")
                            })
                            .collect();
                        self.emit(format!(
                            "switch i64 {index}, label {dead} [ {} ]",
                            cases.join(" ")
                        ));
                        return Some(true);
                    }
                    None if self.f.observed.contains_key(&i.addr) => {
                        // the targets a run reached, and anything else as it was (ADR-0062)
                        let v = self.read(&ops[0], 64, i)?;
                        self.decls
                            .entry("__bunkai_indirect_jump".into())
                            .or_insert_with(|| "declare void @__bunkai_indirect_jump(i64)".into());
                        self.decls.entry("__bunkai_observed".into()).or_insert_with(|| {
                        "declare i64 @__bunkai_observed(i64) memory(none) nounwind willreturn"
                            .into()
                    });
                        let seen = self.calc(format!("call i64 @__bunkai_observed(i64 {v})"));
                        let unknown = format!("unknown_{:x}", i.addr);
                        let _ = write!(
                            self.extra,
                            "{unknown}:\n  call void @__bunkai_indirect_jump(i64 {v})\n  unreachable\n"
                        );
                        let cases: Vec<String> = self.f.observed[&i.addr]
                            .iter()
                            .filter(|t| self.blocks.contains(t))
                            .map(|t| format!("i64 {t}, label {}", Self::label(*t)))
                            .collect();
                        self.emit(format!(
                            "switch i64 {seen}, label %{unknown} [ {} ]",
                            cases.join(" ")
                        ));
                        return Some(true);
                    }
                    None if self.tail_call_through_pointer(i, &ops[0]) => {
                        // the frame is gone: a tail call through a function pointer
                        let v = self.read(&ops[0], 64, i)?;
                        let c = self.calc(format!("inttoptr i64 {v} to ptr"));
                        // (the block has no successor only because the destination is not known)
                        self.call(c, None, None, true);
                        self.ret();
                        return Some(true);
                    }
                    None => {
                        let v = self.read(&ops[0], 64, i)?;
                        self.decls
                            .entry("__bunkai_indirect_jump".into())
                            .or_insert_with(|| "declare void @__bunkai_indirect_jump(i64)".into());
                        self.emit(format!("call void @__bunkai_indirect_jump(i64 {v})"));
                        self.emit("unreachable");
                        return Some(true);
                    }
                }
            }
            // 128-bit moves and logic (struct copies, zeroing); zmm are not modelled
            "movups" | "movaps" | "movdqa" | "movdqu" | "movupd" | "movapd" | "lddqu"
            | "vmovups" | "vmovaps" | "vmovdqa" | "vmovdqu" | "vmovdqa64" | "vmovdqu64"
            | "vmovdqu8" | "vmovdqa32" | "vmovdqu32"
                if ops.len() == 2 && width_of(&ops[0]).max(width_of(&ops[1])) == 128 =>
            {
                let v = self.read(&ops[1], 128, i)?;
                self.write(&ops[0], &v, 128, i)?;
            }
            "movd" | "movq" | "vmovd" | "vmovq" | "movsd" | "movss" | "vmovsd" | "vmovss"
                if ops.len() == 2 =>
            {
                // movd / movss move 32 bits, movq / movsd 64
                let bits = if m.ends_with("ss") || (m.ends_with('d') && !m.ends_with("sd")) {
                    32
                } else {
                    64
                };
                let xmm = |o: &Operand| matches!(o, Operand::Reg(r) if r.id >= XMM);
                let v = if xmm(&ops[1]) {
                    let x = self.read(&ops[1], 128, i)?;
                    self.calc(format!("trunc i128 {x} to i{bits}"))
                } else if let Some(c) = xmm(&ops[0])
                    .then(|| self.constant(&ops[1], bits, i))
                    .flatten()
                {
                    c
                } else {
                    self.read(&ops[1], bits, i)?
                };
                if xmm(&ops[0]) {
                    let merge = m.contains("movs") && xmm(&ops[1]);
                    let z = self.calc(format!("zext i{bits} {v} to i128"));
                    let full = if merge {
                        let old = self.read(&ops[0], 128, i)?;
                        let mask = format!("-{}", 1u128 << bits);
                        let kept = self.calc(format!("and i128 {old}, {mask}"));
                        self.calc(format!("or i128 {kept}, {z}"))
                    } else {
                        z
                    };
                    self.write(&ops[0], &full, 128, i)?;
                } else {
                    self.write(&ops[0], &v, bits, i)?;
                }
            }
            "rol" | "ror" | "shld" | "shrd" => {
                // funnel shifts: rol x, n = fshl(x, x, n); shld a, b, n = fshl(a, b, n)
                let a = self.read(&ops[0], w, i)?;
                let (b, cnt) = if m.starts_with("sh") {
                    (self.read(&ops[1], w, i)?, ops.get(2))
                } else {
                    (a.clone(), ops.get(1))
                };
                let n = match cnt {
                    Some(Operand::Imm(v)) => v.to_string(),
                    Some(o @ Operand::Reg(_)) => {
                        let c = self.read(o, 8, i)?;
                        if w > 8 {
                            self.calc(format!("zext i8 {c} to {t}"))
                        } else {
                            c
                        }
                    }
                    None => "1".into(),
                    _ => return None,
                };
                let f = if m == "rol" || m == "shld" {
                    "fshl"
                } else {
                    "fshr"
                };
                let (x, y) = if m == "shrd" { (b, a) } else { (a, b) };
                self.decls
                    .entry(format!("llvm.{f}.{t}"))
                    .or_insert_with(|| format!("declare {t} @llvm.{f}.{t}({t}, {t}, {t})"));
                let r = self.calc(format!("call {t} @llvm.{f}.{t}({t} {x}, {t} {y}, {t} {n})"));
                self.write(&ops[0], &r, w, i)?;
                self.flags = None;
            }
            "bswap" => {
                let a = self.read(&ops[0], w, i)?;
                self.decls
                    .entry(format!("llvm.bswap.{t}"))
                    .or_insert_with(|| format!("declare {t} @llvm.bswap.{t}({t})"));
                let r = self.calc(format!("call {t} @llvm.bswap.{t}({t} {a})"));
                self.write(&ops[0], &r, w, i)?;
            }
            "xchg" => {
                if ops[0] == ops[1] {
                    return Some(false);
                }
                // with memory it is atomic, with or without `lock`
                for (mem, reg) in [(0, 1), (1, 0)] {
                    if let Operand::Mem(x) = &ops[mem] {
                        let w = width_of(&ops[reg]);
                        let v = self.read(&ops[reg], w, i)?;
                        let p = self.address(x, i)?;
                        let old =
                            self.calc(format!("atomicrmw xchg ptr {p}, {} {v} seq_cst", ty(w)));
                        self.write(&ops[reg], &old, w, i)?;
                        return Some(false);
                    }
                }
                let a = self.read(&ops[0], w, i)?;
                let b = self.read(&ops[1], w, i)?;
                self.write(&ops[0], &b, w, i)?;
                self.write(&ops[1], &a, w, i)?;
            }
            "bt" | "bts" | "btr" | "btc" => {
                // with memory and a register, the bit number reaches past the operand
                if matches!((&ops[0], &ops[1]), (Operand::Mem(_), Operand::Reg(_))) {
                    return None;
                }
                let a = self.read(&ops[0], w, i)?;
                let n = self.read(&ops[1], w, i)?;
                let n = self.calc(format!("and {t} {n}, {}", w - 1));
                let x = self.calc(format!("lshr {t} {a}, {n}"));
                let c = self.calc(format!("trunc {t} {x} to i1"));
                self.emit(format!("store i1 {c}, ptr %cf"));
                if m != "bt" {
                    let bit = self.calc(format!("shl {t} 1, {n}"));
                    let r = match m {
                        "bts" => self.calc(format!("or {t} {a}, {bit}")),
                        "btc" => self.calc(format!("xor {t} {a}, {bit}")),
                        _ => {
                            let keep = self.calc(format!("xor {t} {bit}, -1"));
                            self.calc(format!("and {t} {a}, {keep}"))
                        }
                    };
                    self.write(&ops[0], &r, w, i)?;
                }
                self.flags = None;
            }
            "bsf" | "bsr" | "tzcnt" | "lzcnt" | "popcnt" if w >= 16 => {
                let src = self.read(&ops[1], w, i)?;
                let zero = self.calc(format!("icmp eq {t} {src}, 0"));
                let f = match m {
                    "bsf" | "tzcnt" => "cttz",
                    "bsr" | "lzcnt" => "ctlz",
                    _ => "ctpop",
                };
                let r = if f == "ctpop" {
                    self.decls
                        .entry(format!("llvm.ctpop.{t}"))
                        .or_insert_with(|| format!("declare {t} @llvm.ctpop.{t}({t})"));
                    self.calc(format!("call {t} @llvm.ctpop.{t}({t} {src})"))
                } else {
                    self.decls
                        .entry(format!("llvm.{f}.{t}"))
                        .or_insert_with(|| format!("declare {t} @llvm.{f}.{t}({t}, i1)"));
                    // `bsf` / `bsr` leave the destination as it was when the source is 0;
                    // `tzcnt` / `lzcnt` give the width
                    let poison = m.starts_with('b');
                    self.calc(format!("call {t} @llvm.{f}.{t}({t} {src}, i1 {poison})"))
                };
                let r = match m {
                    "bsr" => {
                        let top = self.calc(format!("sub {t} {}, {r}", w - 1));
                        let old = self.read(&ops[0], w, i)?;
                        self.calc(format!("select i1 {zero}, {t} {old}, {t} {top}"))
                    }
                    "bsf" => {
                        let old = self.read(&ops[0], w, i)?;
                        self.calc(format!("select i1 {zero}, {t} {old}, {t} {r}"))
                    }
                    _ => r,
                };
                self.write(&ops[0], &r, w, i)?;
                match m {
                    "tzcnt" | "lzcnt" => {
                        let z = self.calc(format!("icmp eq {t} {r}, 0"));
                        self.emit(format!("store i1 {z}, ptr %zf"));
                        self.emit(format!("store i1 {zero}, ptr %cf"));
                    }
                    "popcnt" => {
                        self.emit(format!("store i1 {zero}, ptr %zf"));
                        for f in ["cf", "of", "sf"] {
                            self.emit(format!("store i1 false, ptr %{f}"));
                        }
                    }
                    _ => self.emit(format!("store i1 {zero}, ptr %zf")),
                }
                self.flags = None;
            }
            "mul" | "div" | "idiv" | "imul" if ops.len() == 1 && w == 8 => {
                // ax = al * src, or al = ax / src and ah = ax % src
                let ax = Reg {
                    id: 0,
                    bits: 16,
                    shift: 0,
                };
                let src = self.read(&ops[0], 8, i)?;
                let signed = m.starts_with('i');
                let ext = if signed { "sext" } else { "zext" };
                let y = self.calc(format!("{ext} i8 {src} to i16"));
                if m.ends_with("mul") {
                    let al = self.read_reg(Reg {
                        id: 0,
                        bits: 8,
                        shift: 0,
                    });
                    let x = self.calc(format!("{ext} i8 {al} to i16"));
                    let p = self.calc(format!("mul i16 {x}, {y}"));
                    self.write_reg(ax, &p);
                } else {
                    let n = self.read_reg(ax);
                    let (dv, rm) = if signed {
                        ("sdiv", "srem")
                    } else {
                        ("udiv", "urem")
                    };
                    let q = self.calc(format!("{dv} i16 {n}, {y}"));
                    let r = self.calc(format!("{rm} i16 {n}, {y}"));
                    let q = self.calc(format!("trunc i16 {q} to i8"));
                    let r = self.calc(format!("trunc i16 {r} to i8"));
                    self.write_reg(
                        Reg {
                            id: 0,
                            bits: 8,
                            shift: 0,
                        },
                        &q,
                    );
                    self.write_reg(
                        Reg {
                            id: 0,
                            bits: 8,
                            shift: 8,
                        },
                        &r,
                    );
                }
                self.flags = None;
            }
            "mul" | "div" | "idiv" | "imul" if ops.len() == 1 && w >= 16 => {
                // rdx:rax op src
                let (ax, dx) = (
                    Reg {
                        id: 0,
                        bits: w,
                        shift: 0,
                    },
                    Reg {
                        id: 2,
                        bits: w,
                        shift: 0,
                    },
                );
                let wide = format!("i{}", w * 2);
                let src = self.read(&ops[0], w, i)?;
                let signed = m.starts_with('i');
                let ext = if signed { "sext" } else { "zext" };
                let a = self.read_reg(ax);
                let (q, r) = if m.ends_with("mul") {
                    let x = self.calc(format!("{ext} {t} {a} to {wide}"));
                    let y = self.calc(format!("{ext} {t} {src} to {wide}"));
                    let p = self.calc(format!("mul {wide} {x}, {y}"));
                    let lo = self.calc(format!("trunc {wide} {p} to {t}"));
                    let h = self.calc(format!("lshr {wide} {p}, {w}"));
                    let hi = self.calc(format!("trunc {wide} {h} to {t}"));
                    (lo, hi)
                } else {
                    let d = self.read_reg(dx);
                    let hi = self.calc(format!("zext {t} {d} to {wide}"));
                    let hi = self.calc(format!("shl {wide} {hi}, {w}"));
                    let lo = self.calc(format!("zext {t} {a} to {wide}"));
                    let n = self.calc(format!("or {wide} {hi}, {lo}"));
                    let y = self.calc(format!("{ext} {t} {src} to {wide}"));
                    let (dv, rm) = if signed {
                        ("sdiv", "srem")
                    } else {
                        ("udiv", "urem")
                    };
                    let q = self.calc(format!("{dv} {wide} {n}, {y}"));
                    let r = self.calc(format!("{rm} {wide} {n}, {y}"));
                    let q = self.calc(format!("trunc {wide} {q} to {t}"));
                    let r = self.calc(format!("trunc {wide} {r} to {t}"));
                    (q, r)
                };
                self.write_reg(ax, &q);
                self.write_reg(dx, &r);
                if m.ends_with("mul") {
                    // carry and overflow: the high half says more than the sign of the low one
                    let fits = if signed {
                        self.calc(format!("ashr {t} {q}, {}", w - 1))
                    } else {
                        "0".into()
                    };
                    let lost = self.calc(format!("icmp ne {t} {r}, {fits}"));
                    self.emit(format!("store i1 {lost}, ptr %cf"));
                    self.emit(format!("store i1 {lost}, ptr %of"));
                }
                self.flags = None;
            }
            "adc" => {
                let a = self.read(&ops[0], w, i)?;
                let b = self.read(&ops[1], w, i)?;
                let (r, carry) = self.add_with_carry(&t, &a, &b);
                self.write(&ops[0], &r, w, i)?;
                self.set_x86_add_flags(t, &a, &b, r, Some(&carry));
            }
            "sbb" => {
                let same = ops[0] == ops[1];
                let (a, b) = if same {
                    // `sbb eax, eax` depends on the carry only
                    ("0".to_string(), "0".to_string())
                } else {
                    (self.read(&ops[0], w, i)?, self.read(&ops[1], w, i)?)
                };
                let carry = self.calc("load i1, ptr %cf");
                let c = self.calc(format!("zext i1 {carry} to {t}"));
                let d = self.calc(format!("sub {t} {a}, {b}"));
                let r = self.calc(format!("sub {t} {d}, {c}"));
                self.write(&ops[0], &r, w, i)?;
                let below = self.calc(format!("icmp ult {t} {a}, {b}"));
                let equal = self.calc(format!("icmp eq {t} {a}, {b}"));
                let borrow = self.calc(format!("and i1 {equal}, {carry}"));
                let cf = self.calc(format!("or i1 {below}, {borrow}"));
                let x1 = self.calc(format!("xor {t} {a}, {b}"));
                let x2 = self.calc(format!("xor {t} {a}, {r}"));
                let x = self.calc(format!("and {t} {x1}, {x2}"));
                let of = self.calc(format!("icmp slt {t} {x}, 0"));
                self.set_flags(Flags::Result { ty: t, r });
                self.emit(format!("store i1 {cf}, ptr %cf"));
                self.emit(format!("store i1 {of}, ptr %of"));
            }
            "lfence" | "sfence" | "mfence" => self.emit("fence seq_cst"),
            "andn" => {
                let a = self.read(&ops[1], w, i)?;
                let b = self.read(&ops[2], w, i)?;
                let a = self.calc(format!("xor {t} {a}, -1"));
                let r = self.calc(format!("and {t} {a}, {b}"));
                self.write(&ops[0], &r, w, i)?;
                self.set_flags(Flags::Logic { ty: t, r });
            }
            "blsr" | "blsi" | "blsmsk" => {
                let a = self.read(&ops[1], w, i)?;
                let r = if m == "blsi" {
                    let n = self.calc(format!("sub {t} 0, {a}"));
                    self.calc(format!("and {t} {a}, {n}"))
                } else {
                    let n = self.calc(format!("add {t} {a}, -1"));
                    let op = if m == "blsr" { "and" } else { "xor" };
                    self.calc(format!("{op} {t} {a}, {n}"))
                };
                let zero = self.calc(format!("icmp eq {t} {a}, 0"));
                self.write(&ops[0], &r, w, i)?;
                self.set_flags(Flags::Result { ty: t, r });
                let cf = if m == "blsi" {
                    self.calc(format!("xor i1 {zero}, true"))
                } else {
                    zero
                };
                self.emit(format!("store i1 {cf}, ptr %cf"));
                self.emit("store i1 false, ptr %of");
            }
            "bzhi" => {
                // the bits below the index in the low byte of the last operand
                let a = self.read(&ops[1], w, i)?;
                let n = self.read(&ops[2], w, i)?;
                let n = self.calc(format!("and {t} {n}, 255"));
                let all = self.calc(format!("icmp uge {t} {n}, {w}"));
                let low = self.calc(format!("and {t} {n}, {}", w - 1));
                let bit = self.calc(format!("shl {t} 1, {low}"));
                let mask = self.calc(format!("add {t} {bit}, -1"));
                let cut = self.calc(format!("and {t} {a}, {mask}"));
                let r = self.calc(format!("select i1 {all}, {t} {a}, {t} {cut}"));
                self.write(&ops[0], &r, w, i)?;
                self.set_flags(Flags::Result { ty: t, r });
                self.emit(format!("store i1 {all}, ptr %cf"));
                self.emit("store i1 false, ptr %of");
            }
            "shlx" | "shrx" | "sarx" | "rorx" => {
                let a = self.read(&ops[1], w, i)?;
                let n = match &ops[2] {
                    Operand::Imm(v) => (v & i64::from(w - 1)).to_string(),
                    o => {
                        let n = self.read(o, w, i)?;
                        self.calc(format!("and {t} {n}, {}", w - 1))
                    }
                };
                let r = if m == "rorx" {
                    self.decls
                        .entry(format!("llvm.fshr.{t}"))
                        .or_insert_with(|| format!("declare {t} @llvm.fshr.{t}({t}, {t}, {t})"));
                    self.calc(format!(
                        "call {t} @llvm.fshr.{t}({t} {a}, {t} {a}, {t} {n})"
                    ))
                } else {
                    let op = match m {
                        "shlx" => "shl",
                        "shrx" => "lshr",
                        _ => "ashr",
                    };
                    self.calc(format!("{op} {t} {a}, {n}"))
                };
                self.write(&ops[0], &r, w, i)?;
            }
            "mulx" => {
                let d = self.read_reg(Reg {
                    id: 2,
                    bits: w,
                    shift: 0,
                });
                let b = self.read(&ops[2], w, i)?;
                let wide = ty(w * 2);
                let x = self.calc(format!("zext {t} {d} to {wide}"));
                let y = self.calc(format!("zext {t} {b} to {wide}"));
                let p = self.calc(format!("mul {wide} {x}, {y}"));
                let lo = self.calc(format!("trunc {wide} {p} to {t}"));
                let hi = self.calc(format!("lshr {wide} {p}, {w}"));
                let hi = self.calc(format!("trunc {wide} {hi} to {t}"));
                // the high half wins where both go to one register
                self.write(&ops[1], &lo, w, i)?;
                self.write(&ops[0], &hi, w, i)?;
            }
            "xadd" | "cmpxchg" | "cmpxchg8b" | "cmpxchg16b" => {
                return self.exchange(m, ops, w, i).map(|()| false);
            }
            _ if m.starts_with('j') && i.flow == Flow::CondJump => {
                let c = self.cond(&m[1..]);
                let tg = i.target?;
                let a = if self.blocks.contains(&tg) {
                    Self::label(tg)
                } else {
                    self.tail_block(tg)
                };
                let b = match fall {
                    Some(n) if self.blocks.contains(&n) => Self::label(n),
                    _ => self.dead_block(i.end()),
                };
                self.branch(&c, (Some(tg), &a), (fall, &b));
                return Some(true);
            }
            _ if m.starts_with("set") => {
                let c = self.cond(&m[3..]);
                let v = self.calc(format!("zext i1 {c} to i8"));
                self.write(&ops[0], &v, 8, i)?;
            }
            _ if m.starts_with("cmov") => {
                let c = self.cond(&m[4..]);
                let a = self.read(&ops[0], w, i)?;
                let b = self.read(&ops[1], w, i)?;
                let v = self.calc(format!("select i1 {c}, {t} {b}, {t} {a}"));
                self.write(&ops[0], &v, w, i)?;
            }
            _ => return None,
        }
        Some(false)
    }
}

/// The slot of a vector register: `xmm3`, the upper half of ymm3, or a value of the lifter's.
fn vector_slot(id: usize) -> String {
    match id - XMM {
        k @ 0..16 => format!("xmm{k}"),
        k @ 16..32 => format!("ymm{}_high", k - 16),
        k => format!("vector_{}", k - 32),
    }
}

fn width_of(o: &Operand) -> u32 {
    match o {
        Operand::Reg(r) => r.bits,
        Operand::Mem(m) if m.size > 0 => m.size * 8,
        _ => 64,
    }
}

/// Lifted IR of one function with a count of instructions that could not be lifted.
pub struct Lifted {
    pub ir: String,
    pub unlifted: usize,
    /// mnemonics of the instructions that could not be lifted
    pub unlifted_mnemonics: Vec<String>,
    /// the offset in `%frame` of the stack pointer at the entry: what is above is the caller's
    /// (the return address, the stack arguments)
    pub frame_entry: i64,
}

/// Lift a function to an LLVM IR module (text).
pub fn lift(prog: &Program, f: &Function) -> Result<Lifted, String> {
    lift_with(prog, f, false)
}

/// Like [`lift`]; with `locs` every instruction carries a `!dbg` location whose line is the
/// machine address (offset from the function's lowest block, plus one). LLVM keeps these
/// through its optimizations, which lets the decompiler tie its output back to the disassembly.
pub fn lift_with(prog: &Program, f: &Function, locs: bool) -> Result<Lifted, String> {
    lift_abi(prog, f, locs, &Abi::of(prog.bin.info.format))
}

/// Like [`lift_with`], for a function that takes its arguments the way `abi` says.
pub fn lift_abi(prog: &Program, f: &Function, locs: bool, abi: &Abi) -> Result<Lifted, String> {
    if prog.bin.info.arch == Arch::Jvm {
        return Err("Java bytecode is not lifted to LLVM IR (use `decompile`)".into());
    }
    if prog.bin.info.arch == Arch::Dalvik {
        return Err("Dalvik bytecode is not lifted to LLVM IR (use `decompile`)".into());
    }
    if prog.bin.info.arch == Arch::Wasm {
        return Err("WebAssembly bytecode is not lifted to LLVM IR (use `decompile`)".into());
    }
    if prog.bin.info.arch != Arch::X86_64 {
        return integer::lift(prog, f, locs, abi);
    }
    let heights = stack_heights(f);
    // frame bounds from every stack state seen
    let mut low = 0i64;
    let mut above = ABOVE;
    for (st, i) in with_stack(f, &heights) {
        for o in [st.rsp, st.rbp].into_iter().flatten() {
            low = low.min(o);
        }
        for (_, o, mem) in slots(st, i) {
            low = low.min(o);
            if abi.uses_go_stack() {
                above = above.max(o.saturating_add(i64::from(mem.size)));
            }
        }
    }
    // rsp is 8 past a multiple of 16 on entry: what the function aligns stays aligned
    let low = ((low - 16) & !15) - 8;
    let go_stack = abi.uses_go_stack().then(|| {
        if prog
            .functions
            .get(&f.addr)
            .is_some_and(|original| std::ptr::eq(f, original))
            && let Some(layout) = go_stack::for_callee(prog, f.addr)
        {
            layout
        } else {
            std::sync::Arc::new(go_stack::infer(f, &heights))
        }
    });
    let nstack = go_stack.as_ref().map_or_else(
        || match clobber::named_parameters(prog, f, abi) {
            // those are the ones it does not name
            Some(_) => 0,
            None => stack_params(f, &heights, abi),
        },
        |layout| layout.args.len(),
    );
    let longs = if nstack > 0 && go_stack.is_none() && crate::x87::applies(prog, abi) {
        long_params(f, &heights, abi)
    } else {
        BTreeSet::new()
    };
    // offset from the entry rsp of the first stack parameter
    let first_param = abi.stack_args.map_or(0, |o| o + 8);
    let size = -low + above.max(first_param + 8 * nstack as i64);
    let uses_ymm = f
        .blocks
        .iter()
        .flat_map(|b| &b.insns)
        .any(|i| i.op_str.contains("ymm"));
    let mut lf = Lifter {
        prog,
        f,
        out: String::new(),
        tmp: 0,
        decls: BTreeMap::new(),
        blocks: f.blocks.iter().map(|b| b.start).collect(),
        frame_size: size,
        frame_low: low,
        st: Stack {
            rsp: Some(0),
            ..Stack::default()
        },
        flags: None,
        uses_parity: f.blocks.iter().flat_map(|b| &b.insns).any(|i| {
            let m = i.mnemonic.as_str();
            ["p", "np", "pe", "po"].iter().any(|c| {
                ["j", "set", "cmov"]
                    .iter()
                    .any(|p| m.strip_prefix(p) == Some(c))
            })
        }),
        unlifted: 0,
        unlifted_mn: vec![],
        uses_ymm,
        extra: String::new(),
        locs,
        abi: abi.clone(),
        registers: None,
        base: f.blocks.iter().map(|b| b.start).min().unwrap_or(f.addr),
        cur: None,
        table_index: None,
        kept: clobber::kept(prog, f, abi, 0),
        used: Default::default(),
        slot_vars: BTreeMap::new(),
        read_slots: read_slots(f, &heights),
        outgoing: BTreeMap::new(),
        stack_params: HashMap::from([(f.addr, nstack)]),
        long_params: HashMap::from([(f.addr, longs.clone())]),
        go_stack,
        probes: stack_probes(f),
        pushed: BTreeSet::new(),
        dynamic_rsp: with_stack(f, &heights)
            .any(|(st, i)| st.rsp.is_none() || step(st, i).rsp.is_none()),
        after_prologue: after_prologue(f),
        cleanup: call_cleanup(f),
        canary: canary::reports(prog, f),
        float_sigs: HashMap::new(),
        pointer_sigs: None,
    };
    let fname = lf.func_ref(f.addr);
    let entry_args = lf.entry_args();
    let mut head = String::new();
    // stack parameters are numbered on from the register ones: a5, a6, ...
    let stack_names: Vec<String> = (0..nstack)
        .map(|k| format!("a{}", entry_args.len() + k + 1))
        .collect();
    let float = lf.float_sig(f.addr);
    let ret = lf
        .go_stack
        .as_ref()
        .map_or(float.result.unwrap_or("i64"), |layout| layout.ret_ty());
    let positional = lf.abi.positional();
    // the floating-point parameter in place of the integer register of its position
    let in_place = |k: usize| {
        float
            .params
            .get(k)
            .copied()
            .flatten()
            .filter(|_| positional)
    };
    let mut params: Vec<String> = entry_args
        .iter()
        .map(|r| GPRS[*r])
        .chain(stack_names.iter().map(String::as_str))
        .enumerate()
        .filter(|(k, _)| *k <= entry_args.len() || !longs.contains(&(k - entry_args.len() - 1)))
        .map(|(k, n)| match in_place(k) {
            Some(t) => format!("{t} %arg_xmm{k}"),
            None if k >= entry_args.len() && longs.contains(&(k - entry_args.len())) => {
                format!("{} %arg_{n}", crate::x87::LONG)
            }
            None => format!("i64 %arg_{n}"),
        })
        .collect();
    if !positional {
        params.extend(float.floats().map(|(k, t)| format!("{t} %arg_xmm{k}")));
    }
    if float.variadic {
        params.push("...".into());
    }
    let _ = writeln!(
        head,
        "define {ret} {fname}({}){} {{",
        params.join(", "),
        if locs { " !dbg !1" } else { "" }
    );
    let _ = writeln!(head, "entry:");
    let _ = writeln!(head, "  %frame = alloca [{} x i8], align 16", lf.frame_size);
    if lf.dynamic_rsp {
        let _ = writeln!(head, "  %rsp = alloca i64");
        let _ = writeln!(
            head,
            "  %entry_sp = getelementptr inbounds i8, ptr %frame, i64 {}",
            -lf.frame_low
        );
        let _ = writeln!(head, "  %init_rsp = ptrtoint ptr %entry_sp to i64");
        let _ = writeln!(head, "  store i64 %init_rsp, ptr %rsp");
    }
    for r in GPRS {
        if r != "rsp" {
            let _ = writeln!(head, "  %{r} = alloca i64");
        }
    }
    let returned = crate::x87::results(prog, abi);
    let on_x87 = |i: &Insn| {
        i.mnemonic.starts_with('f')
            || i.flow == Flow::IndirectCall
            || i.target
                .is_some_and(|t| crate::x87::returns(prog, abi, t, &returned))
    };
    if ret == crate::x87::LONG
        || crate::x87::applies(prog, abi) && f.blocks.iter().flat_map(|b| &b.insns).any(on_x87)
        || f.blocks
            .iter()
            .flat_map(|b| &b.insns)
            .any(|i| i.mnemonic.starts_with('f'))
    {
        for k in 0..8 {
            let _ = writeln!(head, "  %st{k} = alloca x86_fp80");
        }
        // the control word `finit` sets: to nearest, every exception masked
        let _ = writeln!(head, "  %fpcw = alloca i16");
        let _ = writeln!(head, "  store i16 895, ptr %fpcw");
        // the condition codes of the last comparison, for `fnstsw`
        let _ = writeln!(head, "  %fpsw = alloca i16");
        let _ = writeln!(head, "  store i16 0, ptr %fpsw");
    }
    if uses_ymm {
        let _ = writeln!(head, "  %vector_0 = alloca i128");
        let _ = writeln!(head, "  %vector_1 = alloca i128");
    }
    for k in 0..16 {
        let _ = writeln!(head, "  %xmm{k} = alloca i128");
        if let Some(t) = float.params.get(k).copied().flatten() {
            let bits = if t == "float" { 32 } else { 64 };
            let _ = writeln!(head, "  %bits_xmm{k} = bitcast {t} %arg_xmm{k} to i{bits}");
            let _ = writeln!(head, "  %init_xmm{k} = zext i{bits} %bits_xmm{k} to i128");
            let _ = writeln!(head, "  store i128 %init_xmm{k}, ptr %xmm{k}");
        } else if lf.abi.live_in.contains(&(XMM + k)) {
            // an argument register holds what the caller passed, not nothing: a comparison of
            // two of them must not be folded away
            lf.decls
                .entry(format!("__bunkai_reg_xmm{k}"))
                .or_insert_with(|| {
                    format!("declare i128 @__bunkai_reg_xmm{k}() memory(none) nounwind willreturn")
                });
            let _ = writeln!(head, "  %init_xmm{k} = call i128 @__bunkai_reg_xmm{k}()");
            let _ = writeln!(head, "  store i128 %init_xmm{k}, ptr %xmm{k}");
        }
        if uses_ymm {
            let _ = writeln!(head, "  %ymm{k}_high = alloca i128");
            if lf.abi.live_in.contains(&(XMM + k)) {
                lf.decls
                    .entry(format!("__bunkai_reg_ymm{k}_high"))
                    .or_insert_with(|| {
                        format!(
                            "declare i128 @__bunkai_reg_ymm{k}_high() memory(none) nounwind willreturn"
                        )
                    });
                let _ = writeln!(
                    head,
                    "  %init_ymm{k}_high = call i128 @__bunkai_reg_ymm{k}_high()"
                );
                let _ = writeln!(head, "  store i128 %init_ymm{k}_high, ptr %ymm{k}_high");
            }
        }
    }
    for fl in ["zf", "sf", "cf", "of", "pf"] {
        let _ = writeln!(head, "  %{fl} = alloca i1");
        let _ = writeln!(head, "  store i1 false, ptr %{fl}");
    }
    for r in GPRS {
        if r == "rsp" {
            continue;
        }
        let position = entry_args.iter().position(|a| GPRS[*a] == r);
        let init = if let Some(k) = position.filter(|&k| in_place(k).is_none()) {
            format!("%arg_{}", GPRS[entry_args[k]])
        } else if r == lf.swift_error() && lf.swift_call(&f.name).throws {
            "0".into()
        } else if r == "rax" && float.variadic {
            // `al` says how many vector registers carry an argument. The function saves them all
            // or none, which only `va_arg` tells apart.
            "0".into()
        } else if position.is_some() || lf.abi.live_in.iter().any(|&a| GPRS.get(a) == Some(&r)) {
            // also the integer register of a position that carries a floating-point parameter
            lf.decls
                .entry(format!("__bunkai_reg_{r}"))
                .or_insert_with(|| {
                    format!("declare i64 @__bunkai_reg_{r}() memory(none) nounwind willreturn")
                });
            let _ = writeln!(head, "  %init_{r} = call i64 @__bunkai_reg_{r}()");
            format!("%init_{r}")
        } else {
            "undef".into()
        };
        let _ = writeln!(head, "  store i64 {init}, ptr %{r}");
    }
    for (k, n) in stack_names.iter().enumerate() {
        let (offset, bits) = lf
            .go_stack
            .as_ref()
            .map_or((first_param + 8 * k as i64, 64), |layout| {
                (layout.args[k].offset, layout.args[k].bits)
            });
        let idx = offset - lf.frame_low;
        if k > 0 && longs.contains(&(k - 1)) {
            continue;
        }
        let _ = writeln!(
            head,
            "  %slot_{n} = getelementptr inbounds i8, ptr %frame, i64 {idx}"
        );
        if longs.contains(&k) {
            let t = crate::x87::LONG;
            let _ = writeln!(head, "  store {t} %arg_{n}, ptr %slot_{n}");
        } else if bits == 64 {
            let _ = writeln!(head, "  store i64 %arg_{n}, ptr %slot_{n}");
        } else {
            let _ = writeln!(head, "  %narrow_{n} = trunc i64 %arg_{n} to i{bits}");
            let _ = writeln!(head, "  store i{bits} %narrow_{n}, ptr %slot_{n}, align 1");
        }
    }
    let first = f
        .blocks
        .iter()
        .find(|b| b.start == f.addr)
        .map(|b| b.start)
        .or(f.blocks.first().map(|b| b.start));
    let Some(first) = first else {
        return Err("function has no code".into());
    };
    let _ = writeln!(head, "  br label {}", Lifter::label(first));

    for (k, b) in f.blocks.iter().enumerate() {
        let _ = writeln!(lf.out, "bb_{:x}:", b.start);
        lf.flags = None;
        lf.cur = None;
        lf.table_index = None;
        lf.outgoing.clear();
        lf.pushed.clear();
        lf.st = heights.get(&b.start).copied().unwrap_or_default();
        if lf.dynamic_rsp
            && let Some(h) = lf.st.rsp
        {
            lf.mirror_rsp(h);
        }
        let n = b.insns.len();
        // fallthrough: the block that starts where this one ends
        let fall = b
            .insns
            .last()
            .map(|l| l.end())
            .filter(|e| lf.blocks.contains(e))
            .or_else(|| {
                f.blocks
                    .get(k + 1)
                    .map(|x| x.start)
                    .filter(|s| b.succs.contains(s))
            });
        let noreturn = b.succs.is_empty();
        for (j, i) in b.insns.iter().enumerate() {
            if lf.insn(i, j + 1 == n, fall, noreturn) && j + 1 < n {
                break; // a terminator in the middle: the rest is dead
            }
        }
        if n == 0 {
            lf.emit("unreachable");
        }
    }
    Ok(lf.finish(
        head,
        "x86_64-unknown-linux-gnu",
        "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
    ))
}

impl Lifter<'_> {
    fn finish(self, head: String, triple: &str, layout: &str) -> Lifted {
        let lf = self;
        let f = lf.f;
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "; lifted by bunkai from {} @ 0x{:x}",
            ident(&f.name),
            f.addr
        );
        let _ = writeln!(ir, "target datalayout = \"{layout}\"");
        let _ = writeln!(ir, "target triple = \"{triple}\"\n");
        for (k, d) in &lf.decls {
            if k.starts_with("g:") {
                let _ = writeln!(ir, "{d}");
            }
        }
        for (k, d) in &lf.decls {
            if !k.starts_with("g:") {
                let _ = writeln!(ir, "{d}");
            }
        }
        ir.push('\n');
        ir.push_str(&head);
        ir.push_str(&lf.out);
        ir.push_str(&lf.extra);
        ir.push_str("}\n");
        if lf.locs {
            ir.push_str(
            "\n!llvm.dbg.cu = !{!0}\n!llvm.module.flags = !{!2}\n\
             !0 = distinct !DICompileUnit(language: DW_LANG_C, file: !3, producer: \"bunkai\", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)\n\
             !1 = distinct !DISubprogram(name: \"f\", scope: !3, file: !3, line: 1, type: !4, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)\n\
             !2 = !{i32 2, !\"Debug Info Version\", i32 3}\n\
             !3 = !DIFile(filename: \"bunkai\", directory: \"/\")\n\
             !4 = !DISubroutineType(types: !5)\n\
             !5 = !{}\n",
        );
            for (k, (id, bits)) in &lf.slot_vars {
                let m = VAR0 + 2 * *id as u64;
                let _ = writeln!(
                    ir,
                    "!{m} = !DILocalVariable(name: \"{k}\", scope: !1, file: !3, line: 1, type: !{})",
                    m + 1
                );
                let _ = writeln!(
                    ir,
                    "!{} = !DIBasicType(name: \"i{bits}\", size: {bits}, encoding: DW_ATE_signed)",
                    m + 1
                );
            }
            for d in &lf.used {
                let _ = writeln!(
                    ir,
                    "!{} = !DILocation(line: {}, column: 1, scope: !1)",
                    LOC0 + d,
                    d + 1
                );
            }
        }
        Lifted {
            ir,
            unlifted: lf.unlifted,
            unlifted_mnemonics: lf.unlifted_mn,
            frame_entry: -lf.frame_low,
        }
    }
}
