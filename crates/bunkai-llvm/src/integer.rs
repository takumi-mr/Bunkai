//! Lower semantics effects from architecture plugins to LLVM IR.

use super::canary::{self, Guard};
use super::{Abi, Flags, Lifted, Lifter, MAX_STACK_ARGS, Stack, ty};
use crate::clobber;
use bunkai_core::lift::{
    Address, AtomicOp, Binary, Compare, CompareKind, Condition, Effect, FloatCompare, FloatOp,
    FloatUnary, Reg, Registers, Semantics, Touches, Unary, Value,
};
use bunkai_core::{Arch, Endian, Flow, Function, Insn, Program};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write;

const NZCV: [&str; 4] = ["nf", "zf", "cf", "vf"];
const MAX_FRAME_OFFSET: i64 = 1024 * 1024;
type StackOffsets = [Option<Place>; 32];
/// What is known of a register while the stack pointer is followed.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// an offset from the stack pointer on entry
    Stack(i64),
    Constant(i64),
    /// an address the code is still putting together: what `adrp` / `auipc` set
    Page(i64),
    /// the address of a variable, which the IR names (see [`Lifter::named`])
    Address(i64),
    /// a sum of two registers: the address of an entry of a table, or a base and an offset
    Sum,
    /// what an entry of a table holds
    Entry,
}
/// Registers holding a known address within a block: what `adrp` / `auipc` set, plus an offset.
type Known = HashMap<u8, i128>;
/// The address of the stack canary in [`Known`], where the loader decides it.
const GUARD: i128 = i128::MIN / 2;

/// The value RISC-V keeps in `gp` for the whole program (`__global_pointer$`): the linker turns
/// accesses to small data near it into `gp`-relative ones (`fld fa1, -0x7f8(gp)`). The startup
/// code sets it (`auipc gp, 0x2; addi gp, gp, 0x7f8` in `load_gp`).
fn global_pointer(prog: &Program) -> Option<u64> {
    *prog
        .artifacts
        .get_or_init_shared("llvm.global_pointer", || {
            let arch = prog.bin.info.arch;
            let plugin = prog.arch_plugin();
            let gp = plugin
                .lift_registers(arch)?
                .names
                .iter()
                .position(|n| *n == "gp")?;
            let sets_gp =
                |i: &Insn| i.mnemonic == "auipc" && i.op_str.trim_start().starts_with("gp");
            prog.functions
                .values()
                .flat_map(|f| &f.blocks)
                .filter(|b| b.insns.iter().any(sets_gp))
                .find_map(|b| {
                    let mut known = Known::new();
                    for sem in plugin.lift_block(arch, &b.insns) {
                        match sem {
                            Some(s) => s
                                .effects
                                .into_iter()
                                .for_each(|e| track_known(&mut known, e)),
                            None => known.clear(),
                        }
                    }
                    u64::try_from(*known.get(&(gp as u8))?).ok()
                })
        })
}

fn known_address(addr: Address, known: &Known) -> Option<u64> {
    let a = match addr {
        Address::Absolute(a) => i128::from(a),
        Address::Base(r, off) => known.get(&r.id)? + i128::from(off),
        _ => return None,
    };
    u64::try_from(a).ok()
}

/// Follows the addresses `adrp x0, page; add x0, x0, #off` / `auipc a5, hi` put in registers.
fn track_known(known: &mut Known, effect: Effect) {
    let value = match effect {
        Effect::Move(_, Value::Imm(n)) => Some(n),
        Effect::Binary {
            op: Binary::Add,
            a: Value::Reg(r),
            b: Value::Imm(k),
            ..
        } => known.get(&r.id).map(|n| n + k),
        _ => None,
    };
    if let (_, Some(d)) = clobber::effect_regs(effect) {
        match value {
            Some(n) if d.bits == 64 || d.bits == 32 => known.insert(d.id, n),
            _ => known.remove(&d.id),
        };
    }
}

fn effective_abi(arch: Arch, abi: &Abi) -> Abi {
    match (arch, abi.name) {
        (Arch::Arm64, "go") => Abi::go_arm64(),
        (Arch::RiscV64, "go") => Abi::go_riscv64(),
        (Arch::Arm64, "sysv" | "win64") => Abi {
            never_returns: abi.never_returns,
            custom_clobbers: abi.custom_clobbers,
            import_floats: abi.import_floats,
            import_longs: abi.import_longs,
            ..Abi::aapcs64()
        },
        (Arch::RiscV32 | Arch::RiscV64, "sysv" | "win64") => Abi {
            never_returns: abi.never_returns,
            custom_clobbers: abi.custom_clobbers,
            import_floats: abi.import_floats,
            import_longs: abi.import_longs,
            ..Abi::riscv()
        },
        _ => abi.clone(),
    }
}

fn mask_imm(n: i128, bits: u32) -> i128 {
    if bits >= 128 {
        n
    } else {
        ((n as u128) & ((1u128 << bits) - 1)) as i128
    }
}

fn slot_bits(id: u8, regs: Registers) -> u32 {
    if id >= regs.vec_base {
        regs.vec_bits
    } else {
        regs.bits
    }
}

fn fp_ty(bits: u32) -> &'static str {
    match bits {
        16 => "half",
        32 => "float",
        64 => "double",
        _ => "fp128",
    }
}

fn place(stack: &StackOffsets, value: Value) -> Option<Place> {
    match value {
        Value::Reg(r) => stack.get(usize::from(r.id)).copied().flatten(),
        Value::Imm(n) => n.try_into().ok().map(Place::Constant),
        _ => None,
    }
}

fn stack_offset(stack: &StackOffsets, value: Value) -> Option<i64> {
    match place(stack, value)? {
        Place::Stack(off) => Some(off),
        _ => None,
    }
}

fn sp_offset(stack: &StackOffsets, regs: Registers) -> Option<i64> {
    match stack[usize::from(regs.sp)]? {
        Place::Stack(off) => Some(off),
        _ => None,
    }
}

fn displaced(stack: &StackOffsets, address: Address) -> Option<i64> {
    if let Address::Base(base, disp) = address {
        stack_offset(stack, Value::Reg(base))?.checked_add(disp)
    } else {
        None
    }
}

fn track(stack: &mut StackOffsets, effect: Effect, regs: Registers) {
    let (dst, place) = match effect {
        Effect::Move(dst, v) if dst.bits == regs.bits && dst.id < regs.vec_base => {
            (dst, place(stack, v))
        }
        Effect::Binary {
            dst: Some(dst),
            op,
            bits,
            a,
            b,
            ..
        } if bits == regs.bits && dst.id < regs.vec_base => {
            use Place::{Address, Constant, Entry, Page, Stack, Sum};
            // a frame too large for one instruction: `lui t0, -1; add sp, sp, t0`
            let sum = match (op, place(stack, a), place(stack, b)) {
                (Binary::Add, Some(Stack(x)), Some(Constant(n)))
                | (Binary::Add, Some(Constant(n)), Some(Stack(x))) => x.checked_add(n).map(Stack),
                (Binary::Sub, Some(Stack(x)), Some(Constant(n))) => x.checked_sub(n).map(Stack),
                (Binary::Add, Some(Constant(x)), Some(Constant(n))) => {
                    x.checked_add(n).map(Constant)
                }
                (Binary::Add, Some(Page(x) | Address(x)), Some(Constant(n)))
                    if matches!(b, Value::Imm(_)) =>
                {
                    x.checked_add(n).map(Address)
                }
                (Binary::Or, Some(Constant(x)), Some(Constant(n))) => Some(Constant(x | n)),
                (Binary::Add, ..) if !matches!(b, Value::Imm(_)) => Some(Sum),
                (_, Some(at @ (Sum | Entry)), _) => Some(at),
                _ => None,
            };
            (dst, sum)
        }
        Effect::Load(dst, Address::Indexed(..) | Address::Extended(..), ..)
            if dst.id < regs.vec_base =>
        {
            (dst, Some(Place::Entry))
        }
        Effect::Load(dst, Address::Base(r, _), ..)
            if dst.id < regs.vec_base && place(stack, Value::Reg(r)) == Some(Place::Sum) =>
        {
            (dst, Some(Place::Entry))
        }
        Effect::Move(dst, _)
        | Effect::Extend(dst, ..)
        | Effect::Unary { dst, .. }
        | Effect::Bitfield { dst, .. }
        | Effect::Extract { dst, .. }
        | Effect::Insert(dst, ..)
        | Effect::Select(dst, ..)
        | Effect::AddWithCarry { dst, .. }
        | Effect::MultiplyAdd(dst, ..)
        | Effect::Load(dst, ..)
        | Effect::FloatBinary { dst, .. }
        | Effect::FloatUnary { dst, .. }
        | Effect::FloatMulAdd { dst, .. }
        | Effect::FloatConvert { dst, .. }
        | Effect::IntToFloat { dst, .. }
        | Effect::FloatToInt { dst, .. }
        | Effect::FloatCompare { dst, .. }
        | Effect::SimdDup { dst, .. }
        | Effect::SimdExtractLane { dst, .. }
        | Effect::SimdInsertLane { dst, .. }
        | Effect::SimdBinary { dst, .. }
        | Effect::SimdFloatBinary { dst, .. }
        | Effect::SimdCountBits { dst, .. }
        | Effect::SimdAddAcross { dst, .. }
        | Effect::AtomicLoad { dst, .. }
        | Effect::AtomicCas {
            expected_dst: dst, ..
        }
        | Effect::Binary { dst: Some(dst), .. }
        | Effect::AtomicStore {
            status: Some(dst), ..
        }
        | Effect::AtomicRmw { dst: Some(dst), .. }
        | Effect::Call { dst: Some(dst), .. } => (dst, None),
        _ => return,
    };
    if dst.id != regs.zero
        && let Some(slot) = stack.get_mut(usize::from(dst.id))
    {
        *slot = place;
    }
}

/// Whether `i` puts the upper part of an address in a register, or a whole one (`adr`).
fn sets_page(i: &Insn) -> bool {
    matches!(i.mnemonic.as_str(), "adrp" | "adr" | "auipc")
}

/// [`track`] for `adrp`, `adr` and `auipc`: the constant is a place, not a number.
fn track_page(stack: &mut StackOffsets, i: &Insn, effect: Effect) {
    if sets_page(i)
        && let Effect::Move(dst, Value::Imm(n)) = effect
        && let Some(slot) = stack.get_mut(usize::from(dst.id))
        && slot.is_some()
    {
        *slot = n.try_into().ok().map(if i.mnemonic == "adr" {
            Place::Address
        } else {
            Place::Page
        });
    }
}

fn track_call(stack: &mut StackOffsets, abi: &Abi) {
    for &r in &abi.clobbered {
        if let Some(slot) = stack.get_mut(r) {
            *slot = None;
        }
    }
}

fn track_instruction(
    stack: &mut StackOffsets,
    i: &Insn,
    sem: Option<&Semantics>,
    abi: &Abi,
    regs: Registers,
) {
    if let Some(sem) = sem {
        for &effect in &sem.effects {
            track(stack, effect, regs);
            track_page(stack, i, effect);
        }
        if matches!(i.flow, Flow::Call | Flow::IndirectCall) {
            track_call(stack, abi);
        }
    } else {
        stack.fill(None);
    }
}

fn stack_entries(
    f: &Function,
    first: u64,
    lowered: &[Vec<Option<Semantics>>],
    abi: &Abi,
    regs: Registers,
    gp: Option<u64>,
) -> HashMap<u64, StackOffsets> {
    let blocks: HashMap<_, _> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(k, b)| (b.start, k))
        .collect();
    let mut initial = [None; 32];
    initial[usize::from(regs.sp)] = Some(Place::Stack(0));
    // the linker reaches the variables around `__global_pointer$` through `gp`
    if let (Some(a), Some(r)) = (gp, regs.names.iter().position(|n| *n == "gp"))
        && let Some(slot) = initial.get_mut(r)
    {
        *slot = i64::try_from(a).ok().map(Place::Page);
    }
    let mut entries = HashMap::from([(first, initial)]);
    let mut pending = VecDeque::from([first]);
    while let Some(addr) = pending.pop_front() {
        let k = blocks[&addr];
        let mut next = entries[&addr];
        let block = &f.blocks[k];
        for (i, sem) in block.insns.iter().zip(&lowered[k]) {
            track_instruction(&mut next, i, sem.as_ref(), abi, regs);
        }
        for &succ in block.succs.iter().filter(|s| blocks.contains_key(s)) {
            match entries.entry(succ) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(next);
                    pending.push_back(succ);
                }
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    let existing = entry.get_mut();
                    let merged =
                        std::array::from_fn(|r| existing[r].filter(|_| existing[r] == next[r]));
                    if merged != *existing {
                        *existing = merged;
                        pending.push_back(succ);
                    }
                }
            }
        }
    }
    entries
}

fn infer_stack_params(
    f: &Function,
    lowered: &[Vec<Option<Semantics>>],
    entries: &HashMap<u64, StackOffsets>,
    abi: &Abi,
    regs: Registers,
) -> usize {
    let Some(first_off) = abi.stack_args else {
        return 0;
    };
    let step = i64::from((regs.bits / 8).max(1));
    let mut entry_written = HashSet::new();
    let mut highest = 0usize;
    let first_addr = f
        .blocks
        .iter()
        .find(|b| b.start == f.addr)
        .or(f.blocks.first())
        .map_or(f.addr, |b| b.start);

    for (block, block_sem) in f.blocks.iter().zip(lowered) {
        let mut stack = entries.get(&block.start).copied().unwrap_or_default();
        let in_entry = block.start == first_addr;
        let mut block_written = entry_written.clone();
        for (i, sem) in block.insns.iter().zip(block_sem) {
            let Some(sem) = sem else {
                stack.fill(None);
                continue;
            };
            for &effect in &sem.effects {
                match effect {
                    Effect::Load(_, addr, ..) | Effect::AtomicLoad { addr, .. } => {
                        if let Some(off) = displaced(&stack, addr)
                            && off >= first_off
                            && !block_written.contains(&off)
                        {
                            let slot = usize::try_from((off - first_off) / step + 1).unwrap_or(0);
                            if (1..=MAX_STACK_ARGS as usize).contains(&slot) {
                                highest = highest.max(slot);
                            }
                        }
                    }
                    Effect::Store(_, addr, _) | Effect::AtomicStore { addr, .. } => {
                        if let Some(off) = displaced(&stack, addr)
                            && off >= first_off
                        {
                            block_written.insert(off);
                            if in_entry {
                                entry_written.insert(off);
                            }
                        }
                    }
                    _ => {}
                }
                track(&mut stack, effect, regs);
            }
            if matches!(i.flow, Flow::Call | Flow::IndirectCall) {
                track_call(&mut stack, abi);
            }
        }
    }
    highest
}

pub(super) fn callee_stack_params(
    prog: &Program,
    f: &Function,
    abi: &Abi,
    regs: Registers,
) -> usize {
    let eff = effective_abi(prog.bin.info.arch, abi);
    if eff.stack_args.is_none() || f.blocks.is_empty() {
        return 0;
    }
    let first = f
        .blocks
        .iter()
        .find(|b| b.start == f.addr)
        .or(f.blocks.first())
        .unwrap()
        .start;
    let plugin = prog.arch_plugin();
    let lowered: Vec<_> = f
        .blocks
        .iter()
        .map(|b| plugin.lift_block(prog.bin.info.arch, &b.insns))
        .collect();
    if f.blocks
        .iter()
        .zip(&lowered)
        .any(|(b, l)| b.insns.len() != l.len())
    {
        return 0;
    }
    let entries = stack_entries(f, first, &lowered, &eff, regs, global_pointer(prog));
    infer_stack_params(f, &lowered, &entries, &eff, regs)
}

/// The argument registers that the first block of `f` stores on the stack: the position of each,
/// and where it goes, from the stack pointer on entry.
pub(crate) fn argument_saves(prog: &Program, f: &Function, abi: &Abi) -> Vec<(usize, i64)> {
    let (arch, plugin) = (prog.bin.info.arch, prog.arch_plugin());
    let (Some(regs), Some(block)) = (
        plugin.lift_registers(arch),
        f.blocks.iter().find(|b| b.start == f.addr),
    ) else {
        return vec![];
    };
    let abi = effective_abi(arch, abi);
    let mut stack = StackOffsets::default();
    if let Some(sp) = stack.get_mut(usize::from(regs.sp)) {
        *sp = Some(Place::Stack(0));
    }
    let mut saves = vec![];
    for (i, sem) in block
        .insns
        .iter()
        .zip(plugin.lift_block(arch, &block.insns))
    {
        for effect in sem.iter().flat_map(|s| &s.effects) {
            if let Effect::Store(Value::Reg(r), at, bits) = *effect
                && bits == regs.bits
                && let Some(k) = abi.args.iter().position(|&a| a == usize::from(r.id))
                && let Some(at) = displaced(&stack, at)
            {
                saves.push((k, at));
            }
        }
        track_instruction(&mut stack, i, sem.as_ref(), &abi, regs);
    }
    saves
}

/// How many integer argument registers the C convention of the program's architecture has.
pub(crate) fn argument_registers(prog: &Program) -> usize {
    effective_abi(prog.bin.info.arch, &Abi::sysv()).args.len()
}

fn infer_read_slots(
    f: &Function,
    lowered: &[Vec<Option<Semantics>>],
    entries: &HashMap<u64, StackOffsets>,
    abi: &Abi,
    regs: Registers,
) -> BTreeSet<i64> {
    let mut read = BTreeSet::new();
    for (block, block_sem) in f.blocks.iter().zip(lowered) {
        let mut stack = entries.get(&block.start).copied().unwrap_or_default();
        for (i, sem) in block.insns.iter().zip(block_sem) {
            let Some(sem) = sem else {
                stack.fill(None);
                continue;
            };
            for &effect in &sem.effects {
                match effect {
                    Effect::Load(_, addr, bits, _) | Effect::AtomicLoad { addr, bits, .. } => {
                        if let Some(off) = displaced(&stack, addr) {
                            let step = i64::from((regs.bits / 8).max(1));
                            let mut cur = 0i64;
                            while cur < i64::from((bits / 8).max(1)) {
                                read.insert(off + cur);
                                cur += step;
                            }
                        }
                    }
                    Effect::Binary {
                        dst: Some(dst),
                        op: op @ (Binary::Add | Binary::Sub),
                        bits,
                        a,
                        b: Value::Imm(n),
                        ..
                    } if bits == regs.bits && dst.id != regs.sp && dst.id != regs.zero => {
                        if let (Some(base), Ok(n)) = (stack_offset(&stack, a), i64::try_from(n)) {
                            let off = if matches!(op, Binary::Add) {
                                base.wrapping_add(n)
                            } else {
                                base.wrapping_sub(n)
                            };
                            read.insert(off);
                        }
                    }
                    _ => {}
                }
                track(&mut stack, effect, regs);
            }
            if matches!(i.flow, Flow::Call | Flow::IndirectCall) {
                track_call(&mut stack, abi);
            }
        }
    }
    read
}

fn frame_bounds(
    f: &Function,
    lowered: &[Vec<Option<Semantics>>],
    entries: &HashMap<u64, StackOffsets>,
    abi: &Abi,
    regs: Registers,
    min_high: i64,
) -> (i64, i64) {
    let (mut low, mut high) = (-16, min_high.max(64));
    for (block, lowered) in f.blocks.iter().zip(lowered) {
        let mut stack = entries.get(&block.start).copied().unwrap_or_default();
        for (i, sem) in block.insns.iter().zip(lowered) {
            let Some(sem) = sem else {
                stack.fill(None);
                continue;
            };
            for &effect in &sem.effects {
                if let Effect::Load(_, address, bits, _)
                | Effect::Store(_, address, bits)
                | Effect::AtomicLoad {
                    addr: address,
                    bits,
                    ..
                }
                | Effect::AtomicStore {
                    addr: address,
                    bits,
                    ..
                }
                | Effect::AtomicRmw {
                    addr: address,
                    bits,
                    ..
                }
                | Effect::AtomicCas {
                    addr: address,
                    bits,
                    ..
                } = effect
                    && let Some(off) = displaced(&stack, address)
                    && (-MAX_FRAME_OFFSET..=MAX_FRAME_OFFSET).contains(&off)
                {
                    low = low.min(off);
                    high = high.max(off + i64::from(bits / 8));
                }
                track(&mut stack, effect, regs);
            }
            // what the function reserves, also where only a callee writes
            if let Some(off) = sp_offset(&stack, regs)
                && (-MAX_FRAME_OFFSET..0).contains(&off)
            {
                low = low.min(off);
            }
            if matches!(i.flow, Flow::Call | Flow::IndirectCall) {
                track_call(&mut stack, abi);
            }
        }
    }
    (low & !15, (high + 15) & !15)
}

fn bin_name(op: Binary) -> &'static str {
    match op {
        Binary::Add => "add",
        Binary::Sub => "sub",
        Binary::Mul => "mul",
        Binary::UDiv => "udiv",
        Binary::SDiv => "sdiv",
        Binary::URem => "urem",
        Binary::SRem => "srem",
        Binary::And => "and",
        Binary::Or => "or",
        Binary::Xor => "xor",
        Binary::Shl => "shl",
        Binary::Shr => "lshr",
        Binary::Sar => "ashr",
        Binary::Ror => "fshr",
        Binary::Rol => "fshl",
        Binary::SMulH | Binary::UMulH | Binary::MulHSU => "mul",
        Binary::Min => "smin",
        Binary::Max => "smax",
        Binary::UMin => "umin",
        Binary::UMax => "umax",
    }
}

fn pred_name(pred: Compare) -> &'static str {
    match pred {
        Compare::Eq => "eq",
        Compare::Ne => "ne",
        Compare::Lt => "slt",
        Compare::Ge => "sge",
        Compare::Le => "sle",
        Compare::Gt => "sgt",
        Compare::Ult => "ult",
        Compare::Uge => "uge",
        Compare::Ule => "ule",
        Compare::Ugt => "ugt",
    }
}

/// Does an AArch64 condition hold for these N, Z, C and V (bit 3 down to bit 0)?
fn nzcv_holds(code: u8, nzcv: u8) -> bool {
    let [n, z, c, v] = [8, 4, 2, 1].map(|b| nzcv & b != 0);
    let holds = match code / 2 {
        0 => z,
        1 => c,
        2 => n,
        3 => v,
        4 => c && !z,
        5 => n == v,
        6 => n == v && !z,
        _ => return true,
    };
    holds == code.is_multiple_of(2)
}

impl Lifter<'_> {
    fn resize(&mut self, v: String, src: u32, dst: u32, signed: bool) -> String {
        let op = if dst < src {
            "trunc"
        } else if signed {
            "sext"
        } else {
            "zext"
        };
        if dst == src {
            v
        } else {
            self.calc(format!("{op} i{src} {v} to i{dst}"))
        }
    }

    fn int_value(&mut self, v: Value, bits: u32, regs: Registers) -> String {
        match v {
            Value::Imm(n) => mask_imm(n, bits).to_string(),
            Value::Reg(r) if r.id == regs.zero => "0".into(),
            Value::Reg(r) => {
                let sb = slot_bits(r.id, regs);
                let raw = self.calc(format!(
                    "load i{sb}, ptr %{}",
                    regs.names[usize::from(r.id)]
                ));
                let narrowed = self.resize(raw, sb, r.bits, false);
                self.resize(narrowed, r.bits, bits, false)
            }
            Value::Shift(r, op, amount) => {
                let v = self.int_value(Value::Reg(r), r.bits, regs);
                let shifted = if matches!(op, Binary::Ror | Binary::Rol) {
                    let f = if matches!(op, Binary::Rol) {
                        "fshl"
                    } else {
                        "fshr"
                    };
                    let it = ty(r.bits);
                    self.decls
                        .entry(format!("llvm.{f}.{it}"))
                        .or_insert_with(|| {
                            format!("declare {it} @llvm.{f}.{it}({it}, {it}, {it})")
                        });
                    self.calc(format!(
                        "call {it} @llvm.{f}.{it}({it} {v}, {it} {v}, {it} {amount})"
                    ))
                } else {
                    self.calc(format!("{} i{} {v}, {amount}", bin_name(op), r.bits))
                };
                self.resize(shifted, r.bits, bits, false)
            }
            Value::Extend(r, width, signed, shift) => {
                let v = self.int_value(Value::Reg(r), width, regs);
                let ext = self.resize(v, width, bits, signed);
                if shift > 0 {
                    self.calc(format!("shl i{bits} {ext}, {shift}"))
                } else {
                    ext
                }
            }
        }
    }

    /// Whether the address `a` is that of a variable or a function, which the IR refers to by name
    /// as it does on x86-64. The code between functions (tables, landing pads) stays a number.
    fn named(&self, a: i64) -> bool {
        let a = a as u64;
        self.prog.functions.contains_key(&a)
            || self
                .prog
                .bin
                .section_at(a)
                .is_some_and(|s| !s.exec && s.addr != 0)
    }

    /// The address a register is set to by `add x0, x0, #off` after `adrp x0, page`, by name.
    fn address_of(
        &mut self,
        effect: Effect,
        stack: &StackOffsets,
        regs: Registers,
    ) -> Option<(Reg, String)> {
        let Effect::Binary {
            dst: Some(dst),
            op: Binary::Add,
            bits,
            a: Value::Reg(a),
            b: Value::Imm(n),
            flags: false,
            ..
        } = effect
        else {
            return None;
        };
        if bits != regs.bits || dst.bits != bits {
            return None;
        }
        let from = place(stack, Value::Reg(a))?;
        let n = n.try_into().ok()?;
        let to = match from {
            Place::Page(p) | Place::Address(p) => p.checked_add(n)?,
            Place::Constant(p) if self.upper_part(p) => {
                p.checked_add(n).filter(|&a| self.is_fixed(a))?
            }
            _ => return None,
        };
        // `x1 = x0 + 8` where `x0` is a variable: a part of it
        if matches!(from, Place::Address(_)) && !self.prog.labels.contains_key(&(to as u64)) {
            return None;
        }
        self.named(to).then(|| (dst, self.name_address(to, regs)))
    }

    /// Whether `lui` can have set a register to `p`, the upper part of an address in a program
    /// that is always loaded at one address.
    fn upper_part(&self, p: i64) -> bool {
        matches!(self.prog.bin.info.arch, Arch::RiscV32 | Arch::RiscV64) && p != 0 && p & 0xfff == 0
    }

    fn name_address(&mut self, a: i64, regs: Registers) -> String {
        let g = self.global(a as u64);
        self.calc(format!("ptrtoint ptr {g} to i{}", regs.bits))
    }

    fn fp_value(&mut self, v: Value, bits: u32, regs: Registers) -> String {
        let iv = self.int_value(v, bits, regs);
        let ft = fp_ty(bits);
        self.calc(format!("bitcast i{bits} {iv} to {ft}"))
    }

    fn int_write(&mut self, reg: Reg, v: String, bits: u32, signed: bool, regs: Registers) {
        if reg.id == regs.zero {
            return;
        }
        let sb = slot_bits(reg.id, regs);
        let v = self.resize(v, bits, reg.bits, signed);
        let v = self.resize(v, reg.bits, sb, false);
        self.emit(format!(
            "store i{sb} {v}, ptr %{}",
            regs.names[usize::from(reg.id)]
        ));
    }

    fn int_address(
        &mut self,
        addr: Address,
        stack: &StackOffsets,
        regs: Registers,
    ) -> (String, Option<i64>) {
        if let Some(off) = displaced(stack, addr)
            && (self.frame_low..self.frame_low + self.frame_size).contains(&off)
        {
            return (self.stack_ptr(off), Some(off));
        }
        if let Address::Base(r, off) = addr
            && let Some(at @ (Place::Page(a) | Place::Address(a))) = place(stack, Value::Reg(r))
            && let Some(a) = a.checked_add(off)
            // what follows a named variable is a part of it, unless it has a name of its own
            && (off == 0
                || matches!(at, Place::Page(_))
                || self.prog.labels.contains_key(&(a as u64)))
            && self.named(a)
        {
            return (self.global(a as u64), None);
        }
        if let Address::Base(r, off) = addr
            && let Some(Place::Constant(p)) = place(stack, Value::Reg(r))
            && self.upper_part(p)
            && let Some(a) = p.checked_add(off).filter(|&a| self.is_fixed(a))
        {
            return (self.global(a as u64), None);
        }
        let bits = regs.bits;
        let (base, disp) = match addr {
            Address::Absolute(a) => return (self.global(a), None),
            Address::Base(r, off) => (r, mask_imm(i128::from(off), bits).to_string()),
            Address::Indexed(r, index, shift) => {
                let v = self.int_value(Value::Shift(index, Binary::Shl, shift), bits, regs);
                (r, v)
            }
            Address::Extended(r, index, width, signed, shift) => {
                let v = self.int_value(Value::Extend(index, width, signed, shift), bits, regs);
                (r, v)
            }
        };
        let base = self.int_value(Value::Reg(base), bits, regs);
        let addr = if disp == "0" {
            base
        } else {
            self.calc(format!("add i{bits} {base}, {disp}"))
        };
        (self.calc(format!("inttoptr i{bits} {addr} to ptr")), None)
    }

    fn nzcv(&mut self, op: Binary, bits: u32, a: &str, b: &str, r: &str, carry: Option<&str>) {
        let n = self.calc(format!("icmp slt i{bits} {r}, 0"));
        let z = self.calc(format!("icmp eq i{bits} {r}, 0"));
        let (c, v) = match op {
            Binary::Add => self.add_flag_values(&ty(bits), a, b, r, carry),
            Binary::Sub => {
                let c = self.calc(format!("icmp uge i{bits} {a}, {b}"));
                let ab = self.calc(format!("xor i{bits} {a}, {b}"));
                let ar = self.calc(format!("xor i{bits} {a}, {r}"));
                let mask = self.calc(format!("and i{bits} {ab}, {ar}"));
                (c, self.calc(format!("icmp slt i{bits} {mask}, 0")))
            }
            _ => ("false".into(), "false".into()),
        };
        for (flag, val) in NZCV.into_iter().zip([n, z, c, v]) {
            self.emit(format!("store i1 {val}, ptr %{flag}"));
        }
        self.flags = if matches!(op, Binary::Sub) {
            Some(Flags::Sub {
                ty: ty(bits),
                a: a.into(),
                b: b.into(),
                r: r.into(),
            })
        } else {
            None
        };
    }

    fn float_flags(&mut self, bits: u32, a: Value, b: Value, regs: Registers) {
        let ft = fp_ty(bits);
        let fa = self.fp_value(a, bits, regs);
        let fb = self.fp_value(b, bits, regs);
        for (flag, p) in NZCV.into_iter().zip(["olt", "oeq", "uge", "uno"]) {
            let v = self.calc(format!("fcmp {p} {ft} {fa}, {fb}"));
            self.emit(format!("store i1 {v}, ptr %{flag}"));
        }
        self.flags = Some(Flags::FCmp {
            ty: ft.into(),
            a: fa,
            b: fb,
        });
    }

    fn unknown_nzcv(&mut self, at: u64) {
        // LLVM may choose an arbitrary branch for undef/poison. An opaque value
        // keeps both outcomes possible when the flags come from outside the model.
        self.flags = None;
        self.decls.entry("__bunkai_unknown_nzcv".into()).or_insert_with(|| {
            "declare i8 @__bunkai_unknown_nzcv(i64) memory(inaccessiblemem: read) nounwind willreturn".into()
        });
        let flags = self.calc(format!("call i8 @__bunkai_unknown_nzcv(i64 {at})"));
        for (bit, flag) in NZCV.into_iter().enumerate() {
            let shifted = self.calc(format!("lshr i8 {flags}, {bit}"));
            let value = self.calc(format!("trunc i8 {shifted} to i1"));
            self.emit(format!("store i1 {value}, ptr %{flag}"));
        }
    }

    /// An AArch64 condition from the comparison that set the flags, if that is known.
    fn compared(&mut self, flags: &Flags, code: u8) -> Option<String> {
        const INT: [&str; 14] = [
            "eq", "ne", "uge", "ult", "", "", "", "", "ugt", "ule", "sge", "slt", "sgt", "sle",
        ];
        const FLOAT: [&str; 14] = [
            "oeq", "une", "uge", "olt", "olt", "uge", "uno", "ord", "ugt", "ole", "oge", "ult",
            "ogt", "ule",
        ];
        let k = usize::from(code);
        Some(match flags {
            Flags::Sub { ty, a, b, .. } if !INT[k].is_empty() => {
                self.calc(format!("icmp {} {ty} {a}, {b}", INT[k]))
            }
            // N of a difference
            Flags::Sub { ty, r, .. } if k / 2 == 2 => {
                let p = if k == 4 { "slt" } else { "sge" };
                self.calc(format!("icmp {p} {ty} {r}, 0"))
            }
            Flags::FCmp { ty, a, b } => self.calc(format!("fcmp {} {ty} {a}, {b}", FLOAT[k])),
            Flags::Cond { cond, inner, nzcv } => {
                let c = self.compared(inner, code)?;
                self.calc(format!(
                    "select i1 {cond}, i1 {c}, i1 {}",
                    nzcv_holds(code, *nzcv)
                ))
            }
            _ => return None,
        })
    }

    fn int_condition(&mut self, cond: Condition, regs: Registers) -> String {
        match cond {
            Condition::Compare(pred, bits, a, b) => {
                let a = self.int_value(a, bits, regs);
                let b = self.int_value(b, bits, regs);
                self.calc(format!("icmp {} i{bits} {a}, {b}", pred_name(pred)))
            }
            Condition::Bit(r, bit, set) => {
                let bits = r.bits;
                let v = self.int_value(Value::Reg(r), bits, regs);
                let masked = self.calc(format!("and i{bits} {v}, {}", 1u64 << bit));
                self.calc(format!(
                    "icmp {} i{bits} {masked}, 0",
                    if set { "ne" } else { "eq" }
                ))
            }
            Condition::Nzcv(code) => {
                if code >= 14 {
                    return "true".into();
                }
                if let Some(flags) = self.flags.clone()
                    && let Some(c) = self.compared(&flags, code)
                {
                    return c;
                }
                let mut load = |flag: &str| self.calc(format!("load i1, ptr %{flag}"));
                let cond = match code / 2 {
                    0 => load("zf"),
                    1 => load("cf"),
                    2 => load("nf"),
                    3 => load("vf"),
                    4 => {
                        let c = load("cf");
                        let z = load("zf");
                        let nz = self.calc(format!("xor i1 {z}, true"));
                        self.calc(format!("and i1 {c}, {nz}"))
                    }
                    k => {
                        let n = load("nf");
                        let v = load("vf");
                        let eq = self.calc(format!("icmp eq i1 {n}, {v}"));
                        if k == 5 {
                            eq
                        } else {
                            let z = self.calc("load i1, ptr %zf");
                            let nz = self.calc(format!("xor i1 {z}, true"));
                            self.calc(format!("and i1 {eq}, {nz}"))
                        }
                    }
                };
                if code % 2 == 0 {
                    cond
                } else {
                    self.calc(format!("xor i1 {cond}, true"))
                }
            }
        }
    }

    fn unary_ir(&mut self, op: Unary, bits: u32, src: &str) -> String {
        let it = ty(bits);
        match op {
            Unary::Not => self.calc(format!("xor {it} {src}, -1")),
            Unary::Clz => {
                self.decls
                    .entry(format!("llvm.ctlz.{it}"))
                    .or_insert_with(|| format!("declare {it} @llvm.ctlz.{it}({it}, i1)"));
                self.calc(format!("call {it} @llvm.ctlz.{it}({it} {src}, i1 false)"))
            }
            Unary::Ctz => {
                self.decls
                    .entry(format!("llvm.cttz.{it}"))
                    .or_insert_with(|| format!("declare {it} @llvm.cttz.{it}({it}, i1)"));
                self.calc(format!("call {it} @llvm.cttz.{it}({it} {src}, i1 false)"))
            }
            Unary::Cls => {
                let shifted = self.calc(format!("ashr {it} {src}, {}", bits - 1));
                let x = self.calc(format!("xor {it} {src}, {shifted}"));
                self.decls
                    .entry(format!("llvm.ctlz.{it}"))
                    .or_insert_with(|| format!("declare {it} @llvm.ctlz.{it}({it}, i1)"));
                let c = self.calc(format!("call {it} @llvm.ctlz.{it}({it} {x}, i1 false)"));
                self.calc(format!("sub {it} {c}, 1"))
            }
            Unary::Popcnt => {
                self.decls
                    .entry(format!("llvm.ctpop.{it}"))
                    .or_insert_with(|| format!("declare {it} @llvm.ctpop.{it}({it})"));
                self.calc(format!("call {it} @llvm.ctpop.{it}({it} {src})"))
            }
            Unary::Bswap if bits >= 16 => {
                self.decls
                    .entry(format!("llvm.bswap.{it}"))
                    .or_insert_with(|| format!("declare {it} @llvm.bswap.{it}({it})"));
                self.calc(format!("call {it} @llvm.bswap.{it}({it} {src})"))
            }
            Unary::Bswap => src.to_string(),
            Unary::BitReverse => {
                self.decls
                    .entry(format!("llvm.bitreverse.{it}"))
                    .or_insert_with(|| format!("declare {it} @llvm.bitreverse.{it}({it})"));
                self.calc(format!("call {it} @llvm.bitreverse.{it}({it} {src})"))
            }
            Unary::Rev16 => {
                let mut acc: Option<String> = None;
                for half in 0..bits / 16 {
                    let sh = half * 16;
                    let part = if sh == 0 {
                        src.to_string()
                    } else {
                        self.calc(format!("lshr {it} {src}, {sh}"))
                    };
                    let h = self.calc(format!("trunc {it} {part} to i16"));
                    self.decls
                        .entry("llvm.bswap.i16".into())
                        .or_insert_with(|| "declare i16 @llvm.bswap.i16(i16)".into());
                    let sw = self.calc(format!("call i16 @llvm.bswap.i16(i16 {h})"));
                    let ext = self.calc(format!("zext i16 {sw} to {it}"));
                    let pos = if sh == 0 {
                        ext
                    } else {
                        self.calc(format!("shl {it} {ext}, {sh}"))
                    };
                    acc = Some(match acc {
                        None => pos,
                        Some(a) => self.calc(format!("or {it} {a}, {pos}")),
                    });
                }
                acc.unwrap_or_else(|| src.to_string())
            }
            Unary::Rev32 if bits == 64 => {
                let lo = self.calc(format!("trunc i64 {src} to i32"));
                let hi_s = self.calc(format!("lshr i64 {src}, 32"));
                let hi = self.calc(format!("trunc i64 {hi_s} to i32"));
                self.decls
                    .entry("llvm.bswap.i32".into())
                    .or_insert_with(|| "declare i32 @llvm.bswap.i32(i32)".into());
                let lo_sw = self.calc(format!("call i32 @llvm.bswap.i32(i32 {lo})"));
                let hi_sw = self.calc(format!("call i32 @llvm.bswap.i32(i32 {hi})"));
                let lo_64 = self.calc(format!("zext i32 {lo_sw} to i64"));
                let hi_64 = self.calc(format!("zext i32 {hi_sw} to i64"));
                let hi_sh = self.calc(format!("shl i64 {hi_64}, 32"));
                self.calc(format!("or i64 {hi_sh}, {lo_64}"))
            }
            Unary::Rev32 => self.unary_ir(Unary::Bswap, bits, src),
            Unary::OrcB => {
                let mut acc: Option<String> = None;
                for byte in 0..bits / 8 {
                    let sh = byte * 8;
                    let part = if sh == 0 {
                        src.to_string()
                    } else {
                        self.calc(format!("lshr {it} {src}, {sh}"))
                    };
                    let b = self.calc(format!("trunc {it} {part} to i8"));
                    let nz = self.calc(format!("icmp ne i8 {b}, 0"));
                    let ff = self.calc(format!("select i1 {nz}, {it} 255, {it} 0"));
                    let pos = if sh == 0 {
                        ff
                    } else {
                        self.calc(format!("shl {it} {ff}, {sh}"))
                    };
                    acc = Some(match acc {
                        None => pos,
                        Some(a) => self.calc(format!("or {it} {a}, {pos}")),
                    });
                }
                acc.unwrap_or_else(|| "0".into())
            }
        }
    }

    fn bin_ir(&mut self, op: Binary, bits: u32, a: &str, mut b: String) -> String {
        let it = ty(bits);
        match op {
            Binary::Ror | Binary::Rol => {
                b = self.calc(format!("and {it} {b}, {}", bits - 1));
                let f = if matches!(op, Binary::Rol) {
                    "fshl"
                } else {
                    "fshr"
                };
                self.decls
                    .entry(format!("llvm.{f}.{it}"))
                    .or_insert_with(|| format!("declare {it} @llvm.{f}.{it}({it}, {it}, {it})"));
                self.calc(format!(
                    "call {it} @llvm.{f}.{it}({it} {a}, {it} {a}, {it} {b})"
                ))
            }
            Binary::SMulH | Binary::UMulH | Binary::MulHSU => {
                let wide = ty(bits * 2);
                let ext_a = if matches!(op, Binary::UMulH) {
                    "zext"
                } else {
                    "sext"
                };
                let ext_b = if matches!(op, Binary::SMulH) {
                    "sext"
                } else {
                    "zext"
                };
                let wa = self.calc(format!("{ext_a} {it} {a} to {wide}"));
                let wb = self.calc(format!("{ext_b} {it} {b} to {wide}"));
                let prod = self.calc(format!("mul {wide} {wa}, {wb}"));
                let hi = self.calc(format!("lshr {wide} {prod}, {bits}"));
                self.calc(format!("trunc {wide} {hi} to {it}"))
            }
            Binary::Min | Binary::Max | Binary::UMin | Binary::UMax => {
                let f = bin_name(op);
                self.decls
                    .entry(format!("llvm.{f}.{it}"))
                    .or_insert_with(|| format!("declare {it} @llvm.{f}.{it}({it}, {it})"));
                self.calc(format!("call {it} @llvm.{f}.{it}({it} {a}, {it} {b})"))
            }
            Binary::UDiv | Binary::URem | Binary::SDiv | Binary::SRem => {
                // Guard division by zero or leave direct? Direct sdiv/udiv matches C `/` and `%`.
                self.calc(format!("{} {it} {a}, {b}", bin_name(op)))
            }
            _ => {
                if matches!(op, Binary::Shl | Binary::Shr | Binary::Sar) {
                    b = self.calc(format!("and {it} {b}, {}", bits - 1));
                }
                self.calc(format!("{} {it} {a}, {b}", bin_name(op)))
            }
        }
    }

    fn float_unary_ir(&mut self, op: FloatUnary, bits: u32, fval: &str) -> String {
        let ft = fp_ty(bits);
        match op {
            FloatUnary::Neg => self.calc(format!("fneg {ft} {fval}")),
            op => {
                let intr = match op {
                    FloatUnary::Abs => "fabs",
                    FloatUnary::Sqrt => "sqrt",
                    FloatUnary::RintN => "rint",
                    FloatUnary::RintZ => "trunc",
                    FloatUnary::RintM => "floor",
                    FloatUnary::RintP => "ceil",
                    FloatUnary::RintA => "round",
                    FloatUnary::Neg => unreachable!(),
                };
                let key = format!("llvm.{intr}.{ft}");
                self.decls
                    .entry(key.clone())
                    .or_insert_with(|| format!("declare {ft} @{key}({ft})"));
                self.calc(format!("call {ft} @{key}({ft} {fval})"))
            }
        }
    }

    fn float_bin_ir(&mut self, op: FloatOp, bits: u32, a: &str, b: &str) -> String {
        let ft = fp_ty(bits);
        match op {
            FloatOp::Add => self.calc(format!("fadd {ft} {a}, {b}")),
            FloatOp::Sub => self.calc(format!("fsub {ft} {a}, {b}")),
            FloatOp::Mul => self.calc(format!("fmul {ft} {a}, {b}")),
            FloatOp::Div => self.calc(format!("fdiv {ft} {a}, {b}")),
            FloatOp::Min | FloatOp::Max => {
                let intr = if matches!(op, FloatOp::Min) {
                    "minnum"
                } else {
                    "maxnum"
                };
                let key = format!("llvm.{intr}.{ft}");
                self.decls
                    .entry(key.clone())
                    .or_insert_with(|| format!("declare {ft} @{key}({ft}, {ft})"));
                self.calc(format!("call {ft} @{key}({ft} {a}, {ft} {b})"))
            }
            FloatOp::CopySign | FloatOp::CopySignNeg | FloatOp::CopySignXor => {
                let sign = match op {
                    FloatOp::CopySign => b.to_string(),
                    FloatOp::CopySignNeg => self.calc(format!("fneg {ft} {b}")),
                    FloatOp::CopySignXor => {
                        let ia = self.calc(format!("bitcast {ft} {a} to i{bits}"));
                        let ib = self.calc(format!("bitcast {ft} {b} to i{bits}"));
                        let msb = 1u64 << (bits - 1);
                        let s = self.calc(format!("xor i{bits} {ia}, {ib}"));
                        let masked = self.calc(format!("and i{bits} {s}, {msb}"));
                        let a_abs = self.calc(format!("and i{bits} {ia}, {}", msb - 1));
                        let combined = self.calc(format!("or i{bits} {a_abs}, {masked}"));
                        return self.calc(format!("bitcast i{bits} {combined} to {ft}"));
                    }
                    _ => unreachable!(),
                };
                let key = format!("llvm.copysign.{ft}");
                self.decls
                    .entry(key.clone())
                    .or_insert_with(|| format!("declare {ft} @{key}({ft}, {ft})"));
                self.calc(format!("call {ft} @{key}({ft} {a}, {ft} {sign})"))
            }
        }
    }

    fn simd_get_lane(&mut self, src: Reg, lane_bits: u32, lane: u32, regs: Registers) -> String {
        let sb = slot_bits(src.id, regs);
        let vec = self.int_value(
            Value::Reg(Reg {
                id: src.id,
                bits: sb,
            }),
            sb,
            regs,
        );
        let shift = lane * lane_bits;
        let shifted = if shift == 0 {
            vec
        } else {
            self.calc(format!("lshr i{sb} {vec}, {shift}"))
        };
        if lane_bits == sb {
            shifted
        } else {
            self.calc(format!("trunc i{sb} {shifted} to i{lane_bits}"))
        }
    }

    /// The value a load reads from read-only data: one of the constants a compiler keeps in
    /// `.rodata` (`fld fa5, 0x7e0(a5)` reading `1.0`). A general register only gets one when
    /// nothing names the address (a named one is a `const` variable).
    fn read_only(&self, addr: Address, known: &Known, bits: u32, float: bool) -> Option<String> {
        let a = known_address(addr, known)?;
        if self.prog.bin.info.endian != Endian::Little
            || !matches!(bits, 8 | 16 | 32 | 64 | 128)
            || !float && self.prog.labels.contains_key(&a)
        {
            return None;
        }
        let s = self.prog.bin.section_at(a)?;
        if s.write || s.exec || !s.contains(a + u64::from(bits / 8) - 1) {
            return None;
        }
        let bytes = self.prog.bin.read(a, (bits / 8) as usize)?;
        let mut wide = [0u8; 16];
        wide[..bytes.len()].copy_from_slice(bytes);
        // as a signed constant of the width
        let shift = 128 - bits;
        Some(((i128::from_le_bytes(wide) << shift) >> shift).to_string())
    }

    /// Whether `addr` is the stack canary, or the slot of the GOT with its address.
    fn guard_at(&self, addr: Address, known: &Known) -> Option<Guard> {
        let a = match addr {
            Address::Absolute(a) => i128::from(a),
            Address::Base(r, off) => known.get(&r.id)? + i128::from(off),
            _ => return None,
        };
        if a == GUARD {
            Some(Guard::Variable)
        } else {
            self.guard(a)
        }
    }

    fn effect(&mut self, effect: Effect, stack: &StackOffsets, known: &Known, regs: Registers) {
        match effect {
            Effect::Move(dst, v) => {
                let v = self.int_value(v, dst.bits, regs);
                self.int_write(dst, v, dst.bits, false, regs);
            }
            Effect::Extend(dst, v, width, signed) => {
                let v = self.int_value(v, width, regs);
                self.int_write(dst, v, width, signed, regs);
            }
            Effect::Unary {
                dst,
                op,
                bits,
                src,
                signed,
            } => {
                let v = self.int_value(src, bits, regs);
                let r = self.unary_ir(op, bits, &v);
                self.int_write(dst, r, bits, signed, regs);
            }
            Effect::Binary {
                dst,
                op,
                bits,
                a,
                b,
                flags,
                signed,
            } => {
                let (a, b) = if matches!((a, b), (Value::Reg(a), Value::Reg(b)) if a == b)
                    && matches!(op, Binary::Xor | Binary::Sub)
                {
                    ("0".into(), "0".into())
                } else {
                    (self.int_value(a, bits, regs), self.int_value(b, bits, regs))
                };
                let r = self.bin_ir(op, bits, &a, b.clone());
                if flags {
                    self.nzcv(op, bits, &a, &b, &r, None);
                }
                if let Some(dst) = dst {
                    self.int_write(dst, r, bits, signed, regs);
                }
            }
            Effect::AddWithCarry { dst, a, b, flags } => {
                let bits = dst.bits;
                let a = self.int_value(a, bits, regs);
                let b = self.int_value(b, bits, regs);
                let (r, carry) = self.add_with_carry(&ty(bits), &a, &b);
                if flags {
                    self.nzcv(Binary::Add, bits, &a, &b, &r, Some(&carry));
                }
                self.int_write(dst, r, bits, false, regs);
            }
            Effect::MultiplyAdd(dst, a, b, c, sub) => {
                let bits = dst.bits;
                let a = self.int_value(a, bits, regs);
                let b = self.int_value(b, bits, regs);
                let c = self.int_value(c, bits, regs);
                let product = self.calc(format!("mul i{bits} {a}, {b}"));
                let r = self.calc(format!(
                    "{} i{bits} {c}, {product}",
                    if sub { "sub" } else { "add" }
                ));
                self.int_write(dst, r, bits, false, regs);
            }
            Effect::Bitfield {
                dst,
                src,
                src_lsb,
                dst_lsb,
                width,
                signed,
                keep_dst,
            } => {
                let bits = dst.bits;
                let width = width.min(bits);
                let it = ty(bits);
                let s = self.int_value(src, bits, regs);
                let shifted = if src_lsb == 0 {
                    s
                } else {
                    self.calc(format!("lshr {it} {s}, {src_lsb}"))
                };
                let mask: u128 = if width >= 128 {
                    u128::MAX
                } else {
                    (1u128 << width) - 1
                };
                let extracted = if width == bits {
                    shifted
                } else {
                    self.calc(format!("and {it} {shifted}, {mask}"))
                };
                let placed = if keep_dst {
                    let old = self.int_value(Value::Reg(dst), bits, regs);
                    let dst_mask = !mask_imm((mask << dst_lsb) as i128, bits);
                    let cleared = self.calc(format!("and {it} {old}, {dst_mask}"));
                    let ins = if dst_lsb == 0 {
                        extracted
                    } else {
                        self.calc(format!("shl {it} {extracted}, {dst_lsb}"))
                    };
                    self.calc(format!("or {it} {cleared}, {ins}"))
                } else if signed && width < bits {
                    let w = self.calc(format!("trunc {it} {extracted} to i{width}"));
                    let se = self.calc(format!("sext i{width} {w} to {it}"));
                    if dst_lsb == 0 {
                        se
                    } else {
                        self.calc(format!("shl {it} {se}, {dst_lsb}"))
                    }
                } else if dst_lsb == 0 {
                    extracted
                } else {
                    self.calc(format!("shl {it} {extracted}, {dst_lsb}"))
                };
                self.int_write(dst, placed, bits, false, regs);
            }
            Effect::Extract { dst, hi, lo, lsb } => {
                let bits = dst.bits;
                let it = ty(bits);
                let hv = self.int_value(hi, bits, regs);
                let lv = self.int_value(lo, bits, regs);
                self.decls
                    .entry(format!("llvm.fshr.{it}"))
                    .or_insert_with(|| format!("declare {it} @llvm.fshr.{it}({it}, {it}, {it})"));
                let r = self.calc(format!(
                    "call {it} @llvm.fshr.{it}({it} {hv}, {it} {lv}, {it} {lsb})"
                ));
                self.int_write(dst, r, bits, false, regs);
            }
            Effect::Insert(dst, imm, shift) => {
                let bits = dst.bits;
                let old = self.int_value(Value::Reg(dst), bits, regs);
                let mask = (1i128 << bits) - 1 - (65535i128 << shift);
                let masked = self.calc(format!("and i{bits} {old}, {mask}"));
                let v = self.calc(format!("or i{bits} {masked}, {}", u64::from(imm) << shift));
                self.int_write(dst, v, bits, false, regs);
            }
            Effect::Select(dst, cond, a, b) => {
                let bits = dst.bits;
                let c = self.int_condition(cond, regs);
                let constant = matches!((a, b), (Value::Imm(_), Value::Imm(_)));
                if dst.id >= regs.vec_base && !constant {
                    let ft = fp_ty(bits);
                    let fa = self.fp_value(a, bits, regs);
                    let fb = self.fp_value(b, bits, regs);
                    let fv = self.calc(format!("select i1 {c}, {ft} {fa}, {ft} {fb}"));
                    let iv = self.calc(format!("bitcast {ft} {fv} to i{bits}"));
                    self.int_write(dst, iv, bits, false, regs);
                } else {
                    let a = self.int_value(a, bits, regs);
                    let b = self.int_value(b, bits, regs);
                    let v = self.calc(format!("select i1 {c}, i{bits} {a}, i{bits} {b}"));
                    self.int_write(dst, v, bits, false, regs);
                }
            }
            Effect::Load(dst, addr, bits, signed) => {
                if let Some(c) = self.read_only(addr, known, bits, dst.id >= regs.vec_base) {
                    self.int_write(dst, c, bits, signed, regs);
                    return;
                }
                if self.guard_at(addr, known) == Some(Guard::Variable) {
                    self.int_write(dst, "undef".into(), bits, signed, regs);
                    return;
                }
                if bits == 64
                    && let Some(a) = known_address(addr, known)
                    && let Some(v) = self.got_value(a)
                {
                    self.int_write(dst, v, bits, signed, regs);
                    return;
                }
                let (ptr, _) = self.int_address(addr, stack, regs);
                let value = self.calc(format!("load i{bits}, ptr {ptr}, align 1"));
                self.int_write(dst, value, bits, signed, regs);
            }
            Effect::Store(value, addr, bits) => {
                let v = self.int_value(value, bits, regs);
                let (ptr, slot) = self.int_address(addr, stack, regs);
                self.emit(format!("store i{bits} {v}, ptr {ptr}, align 1"));
                if let Some(off) = slot {
                    self.outgoing.insert(off, bits);
                    if self.locs {
                        let key = format!(
                            "{}{sign}0x{:x}",
                            regs.names[usize::from(regs.sp)],
                            off.unsigned_abs(),
                            sign = if off < 0 { '-' } else { '+' }
                        );
                        self.slot_value(&key, bits, &v);
                    }
                }
            }
            Effect::FloatBinary {
                dst,
                op,
                bits,
                a,
                b,
            } => {
                let fa = self.fp_value(a, bits, regs);
                let fb = self.fp_value(b, bits, regs);
                let res = self.float_bin_ir(op, bits, &fa, &fb);
                let iv = self.calc(format!("bitcast {} {res} to i{bits}", fp_ty(bits)));
                self.int_write(dst, iv, bits, false, regs);
            }
            Effect::FloatUnary { dst, op, bits, src } => {
                let fv = self.fp_value(src, bits, regs);
                let res = self.float_unary_ir(op, bits, &fv);
                let iv = self.calc(format!("bitcast {} {res} to i{bits}", fp_ty(bits)));
                self.int_write(dst, iv, bits, false, regs);
            }
            Effect::FloatMulAdd {
                dst,
                bits,
                a,
                b,
                addend,
                neg_mul,
                neg_acc,
            } => {
                let ft = fp_ty(bits);
                let mut fa = self.fp_value(a, bits, regs);
                let fb = self.fp_value(b, bits, regs);
                let mut fc = self.fp_value(addend, bits, regs);
                if neg_mul {
                    fa = self.calc(format!("fneg {ft} {fa}"));
                }
                if neg_acc {
                    fc = self.calc(format!("fneg {ft} {fc}"));
                }
                let key = format!("llvm.fma.{ft}");
                self.decls
                    .entry(key.clone())
                    .or_insert_with(|| format!("declare {ft} @{key}({ft}, {ft}, {ft})"));
                let res = self.calc(format!("call {ft} @{key}({ft} {fa}, {ft} {fb}, {ft} {fc})"));
                let iv = self.calc(format!("bitcast {ft} {res} to i{bits}"));
                self.int_write(dst, iv, bits, false, regs);
            }
            Effect::FloatConvert {
                dst,
                src,
                src_bits,
                dst_bits,
            } => {
                let fv = self.fp_value(src, src_bits, regs);
                let op = if dst_bits > src_bits {
                    "fpext"
                } else {
                    "fptrunc"
                };
                let (sft, dft) = (fp_ty(src_bits), fp_ty(dst_bits));
                let res = self.calc(format!("{op} {sft} {fv} to {dft}"));
                let iv = self.calc(format!("bitcast {dft} {res} to i{dst_bits}"));
                self.int_write(dst, iv, dst_bits, false, regs);
            }
            Effect::IntToFloat {
                dst,
                src,
                src_bits,
                dst_bits,
                signed,
            } => {
                let iv = self.int_value(src, src_bits, regs);
                let op = if signed { "sitofp" } else { "uitofp" };
                let dft = fp_ty(dst_bits);
                let res = self.calc(format!("{op} i{src_bits} {iv} to {dft}"));
                let out = self.calc(format!("bitcast {dft} {res} to i{dst_bits}"));
                self.int_write(dst, out, dst_bits, false, regs);
            }
            Effect::FloatToInt {
                dst,
                src,
                src_bits,
                dst_bits,
                signed,
            } => {
                let fv = self.fp_value(src, src_bits, regs);
                let op = if signed { "fptosi" } else { "fptoui" };
                let sft = fp_ty(src_bits);
                let iv = self.calc(format!("{op} {sft} {fv} to i{dst_bits}"));
                // On RV64, 32-bit `fcvt.w.*` and `fcvt.wu.*` sign-extend into 64 bits.
                let sext_to_reg = self.prog.bin.info.arch == Arch::RiscV64 && dst_bits == 32;
                self.int_write(dst, iv, dst_bits, sext_to_reg, regs);
            }
            Effect::FloatCompare {
                dst,
                pred,
                bits,
                a,
                b,
            } => {
                let fa = self.fp_value(a, bits, regs);
                let fb = self.fp_value(b, bits, regs);
                let p = match pred {
                    FloatCompare::Eq => "oeq",
                    FloatCompare::Lt => "olt",
                    FloatCompare::Le => "ole",
                };
                let c = self.calc(format!("fcmp {p} {} {fa}, {fb}", fp_ty(bits)));
                self.int_write(dst, c, 1, false, regs);
            }
            Effect::FloatCmpFlags { bits, a, b } => self.float_flags(bits, a, b, regs),
            Effect::SimdDup {
                dst,
                lane_bits,
                lanes,
                src,
            } => {
                let val = self.int_value(src, lane_bits, regs);
                let total = dst.bits;
                let ext = self.resize(val, lane_bits, total, false);
                let mut acc = ext.clone();
                for lane in 1..lanes {
                    let s = self.calc(format!("shl i{total} {ext}, {}", lane * lane_bits));
                    acc = self.calc(format!("or i{total} {acc}, {s}"));
                }
                self.int_write(dst, acc, total, false, regs);
            }
            Effect::SimdExtractLane {
                dst,
                src,
                lane_bits,
                lane,
                signed,
            } => {
                let v = self.simd_get_lane(src, lane_bits, lane, regs);
                self.int_write(dst, v, lane_bits, signed, regs);
            }
            Effect::SimdInsertLane {
                dst,
                lane_bits,
                lane,
                src,
            } => {
                let sb = slot_bits(dst.id, regs);
                let old = self.int_value(
                    Value::Reg(Reg {
                        id: dst.id,
                        bits: sb,
                    }),
                    sb,
                    regs,
                );
                let v = self.int_value(src, lane_bits, regs);
                let lane_mask = if lane_bits >= 64 {
                    u64::MAX as u128
                } else {
                    (1u128 << lane_bits) - 1
                };
                let clear = !mask_imm((lane_mask << (lane * lane_bits)) as i128, sb);
                let kept = self.calc(format!("and i{sb} {old}, {clear}"));
                let ext = self.resize(v, lane_bits, sb, false);
                let shift = lane * lane_bits;
                let placed = if shift == 0 {
                    ext
                } else {
                    self.calc(format!("shl i{sb} {ext}, {shift}"))
                };
                let next = self.calc(format!("or i{sb} {kept}, {placed}"));
                self.int_write(
                    Reg {
                        id: dst.id,
                        bits: sb,
                    },
                    next,
                    sb,
                    false,
                    regs,
                );
            }
            Effect::SimdBinary {
                dst,
                op,
                lane_bits,
                lanes,
                a,
                b,
            } => {
                let total = dst.bits;
                let Value::Reg(br) = b else { return };
                let mut acc: Option<String> = None;
                for lane in 0..lanes {
                    let la = self.simd_get_lane(a, lane_bits, lane, regs);
                    let lb = self.simd_get_lane(br, lane_bits, lane, regs);
                    let lr = self.bin_ir(op, lane_bits, &la, lb);
                    let ext = self.resize(lr, lane_bits, total, false);
                    let shift = lane * lane_bits;
                    let pos = if shift == 0 {
                        ext
                    } else {
                        self.calc(format!("shl i{total} {ext}, {shift}"))
                    };
                    acc = Some(match acc {
                        None => pos,
                        Some(p) => self.calc(format!("or i{total} {p}, {pos}")),
                    });
                }
                if let Some(res) = acc {
                    self.int_write(dst, res, total, false, regs);
                }
            }
            Effect::SimdFloatBinary {
                dst,
                op,
                lane_bits,
                lanes,
                a,
                b,
            } => {
                let total = dst.bits;
                let ft = fp_ty(lane_bits);
                let mut acc: Option<String> = None;
                for lane in 0..lanes {
                    let ia = self.simd_get_lane(a, lane_bits, lane, regs);
                    let ib = self.simd_get_lane(b, lane_bits, lane, regs);
                    let fa = self.calc(format!("bitcast i{lane_bits} {ia} to {ft}"));
                    let fb = self.calc(format!("bitcast i{lane_bits} {ib} to {ft}"));
                    let fr = self.float_bin_ir(op, lane_bits, &fa, &fb);
                    let ir = self.calc(format!("bitcast {ft} {fr} to i{lane_bits}"));
                    let ext = self.resize(ir, lane_bits, total, false);
                    let shift = lane * lane_bits;
                    let pos = if shift == 0 {
                        ext
                    } else {
                        self.calc(format!("shl i{total} {ext}, {shift}"))
                    };
                    acc = Some(match acc {
                        None => pos,
                        Some(p) => self.calc(format!("or i{total} {p}, {pos}")),
                    });
                }
                if let Some(res) = acc {
                    self.int_write(dst, res, total, false, regs);
                }
            }
            Effect::SimdCountBits { dst, lanes, src } => {
                let total = dst.bits;
                self.decls
                    .entry("llvm.ctpop.i8".into())
                    .or_insert_with(|| "declare i8 @llvm.ctpop.i8(i8)".into());
                let mut acc: Option<String> = None;
                for lane in 0..lanes {
                    let b = self.simd_get_lane(src, 8, lane, regs);
                    let c = self.calc(format!("call i8 @llvm.ctpop.i8(i8 {b})"));
                    let ext = self.resize(c, 8, total, false);
                    let shift = lane * 8;
                    let pos = if shift == 0 {
                        ext
                    } else {
                        self.calc(format!("shl i{total} {ext}, {shift}"))
                    };
                    acc = Some(match acc {
                        None => pos,
                        Some(p) => self.calc(format!("or i{total} {p}, {pos}")),
                    });
                }
                if let Some(res) = acc {
                    self.int_write(dst, res, total, false, regs);
                }
            }
            Effect::SimdAddAcross {
                dst,
                lane_bits,
                lanes,
                src,
                widen_bits,
            } => {
                let wt = ty(widen_bits);
                let mut sum = self.simd_get_lane(src, lane_bits, 0, regs);
                sum = self.resize(sum, lane_bits, widen_bits, false);
                for lane in 1..lanes {
                    let v = self.simd_get_lane(src, lane_bits, lane, regs);
                    let v = self.resize(v, lane_bits, widen_bits, false);
                    sum = self.calc(format!("add {wt} {sum}, {v}"));
                }
                self.int_write(dst, sum, widen_bits, false, regs);
            }
            Effect::AtomicLoad {
                dst,
                addr,
                bits,
                signed,
            } => {
                let (ptr, _) = self.int_address(addr, stack, regs);
                let align = (bits / 8).max(1);
                let val = self.calc(format!(
                    "load atomic i{bits}, ptr {ptr} seq_cst, align {align}"
                ));
                self.int_write(dst, val, bits, signed, regs);
            }
            Effect::AtomicStore {
                status,
                val,
                addr,
                bits,
            } => {
                let v = self.int_value(val, bits, regs);
                let (ptr, _) = self.int_address(addr, stack, regs);
                let align = (bits / 8).max(1);
                self.emit(format!(
                    "store atomic i{bits} {v}, ptr {ptr} seq_cst, align {align}"
                ));
                if let Some(st) = status {
                    self.int_write(st, "0".into(), st.bits, false, regs);
                }
            }
            Effect::AtomicRmw {
                dst,
                op,
                val,
                addr,
                bits,
                signed,
            } => {
                let mut iv = self.int_value(val, bits, regs);
                let (ptr, _) = self.int_address(addr, stack, regs);
                let align = (bits / 8).max(1);
                let op_name = match op {
                    AtomicOp::Xchg => "xchg",
                    AtomicOp::Add => "add",
                    AtomicOp::Sub => "sub",
                    AtomicOp::And => "and",
                    AtomicOp::Nand => "nand",
                    AtomicOp::AndNot => {
                        iv = self.calc(format!("xor i{bits} {iv}, -1"));
                        "and"
                    }
                    AtomicOp::Or => "or",
                    AtomicOp::Xor => "xor",
                    AtomicOp::Max => "max",
                    AtomicOp::Min => "min",
                    AtomicOp::UMax => "umax",
                    AtomicOp::UMin => "umin",
                };
                let old = self.calc(format!(
                    "atomicrmw {op_name} ptr {ptr}, i{bits} {iv} seq_cst, align {align}"
                ));
                if let Some(d) = dst {
                    self.int_write(d, old, bits, signed, regs);
                }
            }
            Effect::AtomicCas {
                expected_dst,
                desired,
                addr,
                bits,
            } => {
                let exp = self.int_value(Value::Reg(expected_dst), bits, regs);
                let des = self.int_value(desired, bits, regs);
                let (ptr, _) = self.int_address(addr, stack, regs);
                let align = (bits / 8).max(1);
                let pair = self.calc(format!(
                    "cmpxchg ptr {ptr}, i{bits} {exp}, i{bits} {des} seq_cst seq_cst, align {align}"
                ));
                let old = self.calc(format!("extractvalue {{ i{bits}, i1 }} {pair}, 0"));
                self.int_write(expected_dst, old, bits, false, regs);
            }
            Effect::Fence => {
                self.emit("fence seq_cst");
            }
            Effect::CondCompare {
                cond,
                kind,
                bits,
                a,
                b,
                nzcv,
            } => {
                let cond = self.int_condition(cond, regs);
                match kind {
                    CompareKind::Float => self.float_flags(bits, a, b, regs),
                    kind => {
                        let op = if matches!(kind, CompareKind::Sub) {
                            Binary::Sub
                        } else {
                            Binary::Add
                        };
                        let (a, b) = (self.int_value(a, bits, regs), self.int_value(b, bits, regs));
                        let r = self.bin_ir(op, bits, &a, b.clone());
                        self.nzcv(op, bits, &a, &b, &r, None);
                    }
                }
                for (k, flag) in NZCV.into_iter().enumerate() {
                    let v = self.calc(format!("load i1, ptr %{flag}"));
                    let v = self.calc(format!(
                        "select i1 {cond}, i1 {v}, i1 {}",
                        nzcv & (8 >> k) != 0
                    ));
                    self.emit(format!("store i1 {v}, ptr %{flag}"));
                }
                self.flags = self.flags.take().map(|inner| Flags::Cond {
                    cond,
                    inner: Box::new(inner),
                    nzcv,
                });
            }
            Effect::Call {
                dst,
                name,
                args,
                touches,
            } => {
                let name = name.as_str();
                let args: Vec<_> = args
                    .into_iter()
                    .flatten()
                    .map(|v| {
                        let bits = match v {
                            Value::Reg(r) | Value::Shift(r, ..) | Value::Extend(r, ..) => r.bits,
                            Value::Imm(_) => 32,
                        };
                        format!("i{bits} {}", self.int_value(v, bits, regs))
                    })
                    .collect();
                let ret = dst.map_or("void".into(), |d| ty(d.bits));
                let types: Vec<_> = args.iter().filter_map(|a| a.split(' ').next()).collect();
                let effects = match touches {
                    Touches::Nothing => "memory(none) nounwind willreturn",
                    Touches::Processor => "memory(inaccessiblemem: readwrite) nounwind willreturn",
                    Touches::Memory => "nounwind willreturn",
                };
                let declared = format!("declare {ret} @{name}({}) {effects}", types.join(", "));
                self.decls.entry(name.into()).or_insert(declared);
                let call = format!("call {ret} @{name}({})", args.join(", "));
                match dst {
                    Some(d) => {
                        let v = self.calc(call);
                        self.int_write(d, v, d.bits, false, regs);
                    }
                    None => self.emit(call),
                }
            }
        }
    }

    fn edge(&mut self, addr: u64) -> String {
        if self.blocks.contains(&addr) {
            Self::label(addr)
        } else {
            self.tail_block(addr)
        }
    }

    fn indirect(&mut self, address: Address, regs: Registers) -> String {
        // JALR of RISC-V clears bit zero, which is clear already: code has an even address
        self.int_address(address, &[None; 32], regs).0
    }

    /// Whether an indirect jump to `address` leaves the function for the one a pointer leads to:
    /// the frame is gone, and no index chose the destination (a `switch` whose table was not
    /// found). See `tail_call_through_pointer` for x86-64.
    fn tail_call_through(address: Address, stack: &StackOffsets, regs: Registers) -> bool {
        sp_offset(stack, regs) == Some(0)
            && matches!(address, Address::Base(r, _)
                if !matches!(place(stack, Value::Reg(r)), Some(Place::Sum | Place::Entry)))
    }

    /// Is the register that `address` jumps to a copy of the return address? The tail that sets
    /// `errno` in the C library for RISC-V keeps it in `t0` (`mv t0, ra; ..; jr t0`).
    fn returns_through(&self, address: Address, regs: Registers) -> bool {
        let Address::Base(r, _) = address else {
            return false;
        };
        let Some(ra) = regs.names.iter().position(|n| *n == "ra") else {
            return false;
        };
        let name = regs.names[usize::from(r.id)];
        let mut copied = false;
        usize::from(r.id) != ra
            && self.f.insns().all(|i| {
                let first = i.op_str.split(',').next().unwrap_or("").trim();
                let copy = first == name
                    && i.op_str.contains(',')
                    && matches!(i.mnemonic.as_str(), "mv" | "c.mv")
                    && i.op_str.ends_with(", ra");
                copied |= copy;
                // the names of what is only read are here too (`sd t0, 8(sp)`)
                copy || !matches!(i.flow, Flow::Call | Flow::IndirectCall)
                    && (first != "ra" && first != name || i.flow != Flow::Seq)
            })
            && copied
    }

    #[allow(clippy::too_many_arguments)]
    fn instruction(
        &mut self,
        i: &Insn,
        sem: Option<&Semantics>,
        fall: Option<u64>,
        last_noreturn: bool,
        stack: &mut StackOffsets,
        known: &mut Known,
        regs: Registers,
    ) -> bool {
        self.cur = Some(i.addr);
        // the index register of a jump table, as it is where the table reads it
        if let Some((id, bits)) = self
            .f
            .jump_tables
            .values()
            .find(|t| t.index_at == i.addr)
            .and_then(|t| t.index_reg)
        {
            let v = self.int_value(Value::Reg(Reg { id, bits }), 64, regs);
            self.table_index = Some(v);
        }
        if let Some(c) = crate::syscall::convention(self.prog, i) {
            self.syscall(c);
            // the registers it writes hold something else now
            for w in c.writes() {
                if let Some(r) = regs.names.iter().position(|n| *n == w) {
                    if let Some(slot) = stack.get_mut(r) {
                        *slot = None;
                    }
                    known.remove(&(r as u8));
                }
            }
            return false;
        }
        let Some(sem) = sem else {
            self.unlifted(i);
            if self.prog.bin.info.arch == Arch::Arm64 {
                self.unknown_nzcv(i.addr);
            }
            stack.fill(None);
            return false;
        };
        for &effect in &sem.effects {
            // the address of the stack canary, from the GOT
            let guard = match effect {
                Effect::Load(dst, addr, ..) if self.guard_at(addr, known) == Some(Guard::Slot) => {
                    Some(dst)
                }
                _ => None,
            };
            let whole = match effect {
                Effect::Move(dst, Value::Imm(n)) if i.mnemonic == "adr" => i64::try_from(n)
                    .ok()
                    .filter(|&a| self.named(a))
                    .map(|a| (dst, self.name_address(a, regs))),
                effect => self.address_of(effect, stack, regs),
            };
            if let Some((dst, v)) = whole {
                self.int_write(dst, v, regs.bits, false, regs);
            } else {
                self.effect(effect, stack, known, regs);
            }
            track(stack, effect, regs);
            track_page(stack, i, effect);
            track_known(known, effect);
            if let Some(dst) = guard {
                known.insert(dst.id, GUARD);
            }
        }
        match i.flow {
            Flow::Seq => false,
            Flow::Ret => {
                self.ret();
                true
            }
            Flow::Halt => {
                self.emit("unreachable");
                true
            }
            Flow::Jump if let Some(target) = i.target => {
                self.st.rsp = sp_offset(stack, regs);
                let to = self.edge(target);
                self.emit(format!("br label {to}"));
                true
            }
            Flow::CondJump if let (Some(target), Some(cond)) = (i.target, sem.condition) => {
                let cond = self.int_condition(cond, regs);
                self.st.rsp = sp_offset(stack, regs);
                let yes = self.edge(target);
                let no = fall.map_or_else(|| self.dead_block(i.end()), Self::label);
                self.branch(&cond, (Some(target), &yes), (fall, &no));
                true
            }
            Flow::Call | Flow::IndirectCall => {
                // the function of a TLS descriptor takes it in x0, and changes nothing else
                if i.flow == Flow::IndirectCall
                    && self.prog.bin.info.arch == Arch::Arm64
                    && let Some(slot) = known.get(&0).and_then(|&a| u64::try_from(a).ok())
                    && let Some(v) = self.described(slot)
                {
                    self.int_write(Reg { id: 0, bits: 64 }, v, 64, false, regs);
                    known.remove(&0);
                    return false;
                }
                self.st.rsp = sp_offset(stack, regs);
                let target = i.target.filter(|_| i.flow == Flow::Call);
                let callee = if let Some(target) = target {
                    self.func_ref(target)
                } else if let Some(address) = sem.indirect {
                    self.indirect(address, regs)
                } else {
                    self.unlifted(i);
                    return false;
                };
                self.call(callee, target, None, false);
                track_call(stack, &self.abi);
                // `gp` stays
                known.retain(|&r, _| regs.names[usize::from(r)] == "gp");
                if self.prog.bin.info.arch == Arch::Arm64 {
                    self.unknown_nzcv(i.addr);
                }
                let never = target.is_some_and(|t| (self.abi.never_returns)(&self.name_of(t)));
                if never || last_noreturn {
                    self.emit("unreachable");
                }
                never || last_noreturn
            }
            Flow::IndirectJump
                if let (Some(t), Some(index)) =
                    (self.f.jump_tables.get(&i.addr), self.table_index.take()) =>
            {
                // a `switch`: the destinations by index, anything else cannot happen
                self.st.rsp = sp_offset(stack, regs);
                let dead = self.dead_block(i.addr);
                let cases: Vec<String> = t
                    .entries
                    .iter()
                    .enumerate()
                    .map(|(k, &e)| format!("i64 {k}, label {}", self.edge(e)))
                    .collect();
                self.emit(format!(
                    "switch i64 {index}, label {dead} [ {} ]",
                    cases.join(" ")
                ));
                true
            }
            Flow::IndirectJump
                if let Some(address) = sem.indirect
                    && self.returns_through(address, regs) =>
            {
                self.ret();
                true
            }
            Flow::IndirectJump
                if let Some(address) = sem.indirect
                    && Self::tail_call_through(address, stack, regs) =>
            {
                self.st.rsp = Some(0);
                let callee = self.indirect(address, regs);
                self.call(callee, None, None, true);
                self.ret();
                true
            }
            Flow::IndirectJump if let Some(address) = sem.indirect => {
                let dest = self.indirect(address, regs);
                self.decls.insert(
                    "__bunkai_indirect_jump".into(),
                    "declare void @__bunkai_indirect_jump(ptr)".into(),
                );
                self.emit(format!("call void @__bunkai_indirect_jump(ptr {dest})"));
                self.emit("unreachable");
                true
            }
            _ => {
                self.unlifted(i);
                false
            }
        }
    }
}

pub(super) fn lift(prog: &Program, f: &Function, locs: bool, abi: &Abi) -> Result<Lifted, String> {
    let arch = prog.bin.info.arch;
    let plugin = prog.arch_plugin();
    let regs = plugin
        .lift_registers(arch)
        .ok_or_else(|| format!("lifting {arch} is not supported"))?;
    let eff_abi = effective_abi(arch, abi);
    let big = prog.bin.info.endian == Endian::Big;
    let (triple, layout) = match (arch, big) {
        (Arch::Arm64, false) => (
            "aarch64-unknown-linux-gnu",
            "e-p:64:64-i64:64-i128:128-n32:64-S128",
        ),
        (Arch::Arm64, true) => (
            "aarch64_be-unknown-linux-gnu",
            "E-p:64:64-i64:64-i128:128-n32:64-S128",
        ),
        (Arch::RiscV32, _) => ("riscv32-unknown-linux-gnu", "e-p:32:32-i64:64-n32-S128"),
        (Arch::RiscV64, _) => (
            "riscv64-unknown-linux-gnu",
            "e-p:64:64-i64:64-i128:128-n32:64-S128",
        ),
        _ => return Err(format!("no LLVM target for {arch}")),
    };
    let first = f
        .blocks
        .iter()
        .find(|b| b.start == f.addr)
        .or(f.blocks.first())
        .ok_or("function has no code")?
        .start;
    let lowered: Vec<_> = f
        .blocks
        .iter()
        .map(|b| plugin.lift_block(arch, &b.insns))
        .collect();
    if f.blocks
        .iter()
        .zip(&lowered)
        .any(|(b, l)| b.insns.len() != l.len())
    {
        return Err("architecture plugin returned a truncated lift block".into());
    }
    let entries = stack_entries(f, first, &lowered, &eff_abi, regs, global_pointer(prog));
    let variadic = clobber::named_parameters(prog, f, &eff_abi).is_some();
    let n_stack_params = match variadic {
        true => 0,
        false => infer_stack_params(f, &lowered, &entries, &eff_abi, regs),
    };
    let step = i64::from((regs.bits / 8).max(1));
    let min_high = eff_abi
        .stack_args
        .map_or(64, |first| first + step * n_stack_params as i64);
    let (low, high) = frame_bounds(f, &lowered, &entries, &eff_abi, regs, min_high);
    let read_slots = infer_read_slots(f, &lowered, &entries, &eff_abi, regs);
    let gp = matches!(arch, Arch::RiscV32 | Arch::RiscV64).then(|| global_pointer(prog));
    let gp_reg = regs.names.iter().position(|n| *n == "gp");
    let mut lf = Lifter {
        prog,
        f,
        frame_size: high - low,
        frame_low: low,
        locs,
        abi: eff_abi.clone(),
        registers: Some(regs),
        blocks: f.blocks.iter().map(|b| b.start).collect(),
        base: f.blocks.iter().map(|b| b.start).min().unwrap_or(first),
        st: Stack::default(),
        probes: Default::default(),
        pushed: Default::default(),
        dynamic_rsp: false,
        after_prologue: 0,
        cleanup: Default::default(),
        canary: canary::reports(prog, f),
        float_sigs: Default::default(),
        pointer_sigs: None,
        out: String::new(),
        tmp: 0,
        decls: Default::default(),
        flags: None,
        uses_parity: false,
        unlifted: 0,
        unlifted_mn: Vec::new(),
        uses_ymm: false,
        extra: String::new(),
        cur: None,
        table_index: None,
        kept: Default::default(),
        used: Default::default(),
        slot_vars: Default::default(),
        read_slots,
        outgoing: Default::default(),
        stack_params: Default::default(),
        long_params: Default::default(),
        go_stack: None,
    };
    lf.kept = clobber::kept(prog, f, &lf.abi, usize::from(regs.args[0]));
    let word = lf.word();
    let entry_args = lf.entry_args();
    let stack_names: Vec<String> = (0..n_stack_params)
        .map(|k| format!("a{}", entry_args.len() + 1 + k))
        .collect();
    // `double` / `float` parameters come after the others (see `clobber::float_sig`)
    let float = lf.float_sig(f.addr);
    let float_param = |r: usize| {
        let k = eff_abi.float_args.iter().position(|&a| a == r)?;
        float.params.get(k).copied().flatten()
    };
    let params = entry_args
        .iter()
        .map(|&r| regs.names[r])
        .chain(stack_names.iter().map(String::as_str))
        .map(|n| format!("{word} %arg_{n}"))
        .chain(
            eff_abi
                .float_args
                .iter()
                .zip(&float.params)
                .filter_map(|(&r, t)| Some(format!("{} %arg_{}", (*t)?, regs.names[r]))),
        )
        .chain(float.variadic.then(|| "...".to_string()))
        .collect::<Vec<_>>()
        .join(", ");
    let name = lf.func_ref(f.addr);
    let dbg = if locs { " !dbg !1" } else { "" };
    let ret = float.result.map_or(word.clone(), str::to_owned);
    let mut head = format!("define {ret} {name}({params}){dbg} {{\nentry:\n");
    let _ = writeln!(head, "  %frame = alloca [{} x i8], align 16", lf.frame_size);
    let _ = writeln!(
        head,
        "  %sp_entry = getelementptr i8, ptr %frame, i64 {}",
        -low
    );
    let _ = writeln!(head, "  %sp_bits = ptrtoint ptr %sp_entry to {word}");
    for (r, rname) in regs.names.iter().enumerate() {
        let id = r as u8;
        if id == regs.zero {
            continue;
        }
        let sb = slot_bits(id, regs);
        let st = ty(sb);
        let _ = writeln!(head, "  %{rname} = alloca {st}");
        if let Some(t) = float_param(r) {
            let bits = if t == "float" { 32 } else { 64 };
            let _ = writeln!(
                head,
                "  %bits_{rname} = bitcast {t} %arg_{rname} to i{bits}"
            );
            if sb > bits {
                let _ = writeln!(head, "  %init_{rname} = zext i{bits} %bits_{rname} to {st}");
                let _ = writeln!(head, "  store {st} %init_{rname}, ptr %{rname}");
            } else {
                let _ = writeln!(head, "  store {st} %bits_{rname}, ptr %{rname}");
            }
        } else if entry_args.contains(&r) {
            let _ = writeln!(head, "  store {st} %arg_{rname}, ptr %{rname}");
        } else if *rname == lf.swift_error() && lf.swift_call(&f.name).throws {
            let _ = writeln!(head, "  store {st} 0, ptr %{rname}");
        } else if let (Some(Some(a)), "gp") = (gp, *rname) {
            let _ = writeln!(head, "  store {st} {a}, ptr %{rname}");
        } else if *rname == "tp" && regs.bits == 64 {
            lf.decls
                .entry("__builtin_thread_pointer".into())
                .or_insert_with(|| crate::lift::got::THREAD_POINTER.into());
            let _ = writeln!(head, "  %init_tp = call i64 @__builtin_thread_pointer()");
            let _ = writeln!(head, "  store {st} %init_tp, ptr %tp");
        } else if eff_abi.live_in.contains(&r) || gp.is_some() && *rname == "gp" || *rname == "tp" {
            // without `__global_pointer$`, what `gp` holds is still something: a load relative to
            // it must not read from `undef`
            let rt = ty(regs.bits);
            lf.decls
                .entry(format!("__bunkai_reg_{rname}"))
                .or_insert_with(|| {
                    format!("declare {rt} @__bunkai_reg_{rname}() memory(none) nounwind willreturn")
                });
            let _ = writeln!(head, "  %init_{rname} = call {rt} @__bunkai_reg_{rname}()");
            if sb > regs.bits {
                let _ = writeln!(head, "  %init_{rname}_w = zext {rt} %init_{rname} to {st}");
                let _ = writeln!(head, "  store {st} %init_{rname}_w, ptr %{rname}");
            } else {
                let _ = writeln!(head, "  store {st} %init_{rname}, ptr %{rname}");
            }
        } else if id == regs.sp {
            let _ = writeln!(head, "  store {st} %sp_bits, ptr %{rname}");
        } else {
            let _ = writeln!(head, "  store {st} undef, ptr %{rname}");
        }
    }
    if let Some(first_off) = eff_abi.stack_args {
        for (k, sname) in stack_names.iter().enumerate() {
            let off = first_off + step * k as i64;
            let _ = writeln!(
                head,
                "  %arg_{sname}_p = getelementptr inbounds i8, ptr %frame, i64 {}",
                off - low
            );
            let _ = writeln!(
                head,
                "  store {word} %arg_{sname}, ptr %arg_{sname}_p, align 1"
            );
        }
    }
    if arch == Arch::Arm64 {
        for flag in NZCV {
            let _ = writeln!(head, "  %{flag} = alloca i1");
        }
        lf.unknown_nzcv(first);
        head.push_str(&std::mem::take(&mut lf.out));
    }
    let _ = writeln!(head, "  br label {}", Lifter::label(first));
    for (block, lowered) in f.blocks.iter().zip(lowered) {
        let _ = writeln!(lf.out, "bb_{:x}:", block.start);
        lf.flags = None;
        lf.cur = None;
        let mut stack = entries.get(&block.start).copied().unwrap_or_default();
        let mut known = Known::new();
        if let (Some(Some(a)), Some(r)) = (gp, gp_reg) {
            known.insert(r as u8, i128::from(a));
        }
        let fall = block
            .insns
            .last()
            .map(Insn::end)
            .filter(|end| lf.blocks.contains(end));
        let mut ended = false;
        for (k, (i, sem)) in block.insns.iter().zip(&lowered).enumerate() {
            let last_noreturn = k + 1 == lowered.len() && block.succs.is_empty() && fall.is_none();
            let (stack, known) = (&mut stack, &mut known);
            if lf.instruction(i, sem.as_ref(), fall, last_noreturn, stack, known, regs) {
                ended = true;
                break;
            }
        }
        if !ended {
            if let Some(fall) = fall {
                lf.emit(format!("br label {}", Lifter::label(fall)));
            } else {
                lf.emit("unreachable");
            }
        }
    }
    Ok(lf.finish(head, triple, layout))
}
