//! Lower integer effects from an architecture plugin to LLVM IR.

use super::{Abi, Flags, Lifted, Lifter, Stack, ty};
use crate::clobber;
use bunkai_core::lift::{
    Address, Binary, Compare, Condition, Effect, Reg, Registers, Semantics, Value,
};
use bunkai_core::{Arch, Endian, Flow, Function, Insn, Program};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write;

const NZCV: [&str; 4] = ["nf", "zf", "cf", "vf"];
const MAX_FRAME_OFFSET: i64 = 1024 * 1024;
type StackOffsets = [Option<i64>; 32];

fn stack_offset(stack: &StackOffsets, value: Value) -> Option<i64> {
    match value {
        Value::Reg(r) => stack.get(usize::from(r.id)).copied().flatten(),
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
    let (dst, off) = match effect {
        Effect::Move(dst, v) if dst.bits == regs.bits => (dst, stack_offset(stack, v)),
        Effect::Binary {
            dst: Some(dst),
            op: op @ (Binary::Add | Binary::Sub),
            bits,
            a,
            b: Value::Imm(n),
            ..
        } if bits == regs.bits => {
            let off = stack_offset(stack, a).and_then(|off| {
                let n: i64 = n.try_into().ok()?;
                if matches!(op, Binary::Add) {
                    off.checked_add(n)
                } else {
                    off.checked_sub(n)
                }
            });
            (dst, off)
        }
        Effect::Move(dst, _)
        | Effect::Extend(dst, ..)
        | Effect::Insert(dst, ..)
        | Effect::Select(dst, ..)
        | Effect::MultiplyAdd(dst, ..)
        | Effect::Load(dst, ..)
        | Effect::Binary { dst: Some(dst), .. } => (dst, None),
        _ => return,
    };
    if dst.id != regs.zero {
        stack[usize::from(dst.id)] = off;
    }
}

fn track_call(stack: &mut StackOffsets, regs: Registers) {
    for &r in regs.clobbered {
        stack[usize::from(r)] = None;
    }
}

fn track_instruction(stack: &mut StackOffsets, i: &Insn, sem: Option<&Semantics>, regs: Registers) {
    if let Some(sem) = sem {
        for &effect in &sem.effects {
            track(stack, effect, regs);
        }
        if matches!(i.flow, Flow::Call | Flow::IndirectCall) {
            track_call(stack, regs);
        }
    } else {
        stack.fill(None);
    }
}

fn stack_entries(
    f: &Function,
    first: u64,
    lowered: &[Vec<Option<Semantics>>],
    regs: Registers,
) -> HashMap<u64, StackOffsets> {
    let blocks: HashMap<_, _> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(k, b)| (b.start, k))
        .collect();
    let mut initial = [None; 32];
    initial[usize::from(regs.sp)] = Some(0);
    let mut entries = HashMap::from([(first, initial)]);
    let mut pending = VecDeque::from([first]);
    while let Some(addr) = pending.pop_front() {
        let k = blocks[&addr];
        let mut next = entries[&addr];
        let block = &f.blocks[k];
        for (i, sem) in block.insns.iter().zip(&lowered[k]) {
            track_instruction(&mut next, i, sem.as_ref(), regs);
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

fn frame_bounds(
    f: &Function,
    lowered: &[Vec<Option<Semantics>>],
    entries: &HashMap<u64, StackOffsets>,
    regs: Registers,
) -> (i64, i64) {
    let (mut low, mut high) = (-16, 64);
    for (block, lowered) in f.blocks.iter().zip(lowered) {
        let mut stack = entries.get(&block.start).copied().unwrap_or_default();
        for (i, sem) in block.insns.iter().zip(lowered) {
            let Some(sem) = sem else {
                stack.fill(None);
                continue;
            };
            for &effect in &sem.effects {
                if let Effect::Load(_, address, bits, _) | Effect::Store(_, address, bits) = effect
                    && let Some(off) = displaced(&stack, address)
                    && (-MAX_FRAME_OFFSET..=MAX_FRAME_OFFSET).contains(&off)
                {
                    low = low.min(off);
                    high = high.max(off + i64::from(bits / 8));
                }
                track(&mut stack, effect, regs);
            }
            if matches!(i.flow, Flow::Call | Flow::IndirectCall) {
                track_call(&mut stack, regs);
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
        Binary::And => "and",
        Binary::Or => "or",
        Binary::Xor => "xor",
        Binary::Shl => "shl",
        Binary::Shr => "lshr",
        Binary::Sar => "ashr",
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
            Value::Imm(n) => (n & ((1i128 << bits) - 1)).to_string(),
            Value::Reg(r) if r.id == regs.zero => "0".into(),
            Value::Reg(r) => {
                let word = regs.bits;
                let raw = self.calc(format!(
                    "load i{word}, ptr %{}",
                    regs.names[usize::from(r.id)]
                ));
                let narrowed = self.resize(raw, word, r.bits, false);
                self.resize(narrowed, r.bits, bits, false)
            }
            Value::Shift(r, op, amount) => {
                let v = self.int_value(Value::Reg(r), r.bits, regs);
                let shifted = self.calc(format!("{} i{} {v}, {amount}", bin_name(op), r.bits));
                self.resize(shifted, r.bits, bits, false)
            }
        }
    }

    fn int_write(&mut self, reg: Reg, v: String, bits: u32, signed: bool, regs: Registers) {
        if reg.id == regs.zero {
            return;
        }
        let word = regs.bits;
        let v = self.resize(v, bits, reg.bits, signed);
        let v = self.resize(v, reg.bits, word, false);
        self.emit(format!(
            "store i{word} {v}, ptr %{}",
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
        let bits = regs.bits;
        let (base, disp) = match addr {
            Address::Absolute(a) => return (self.global(a), None),
            Address::Base(r, off) => (r, (off as i128 & ((1i128 << bits) - 1)).to_string()),
            Address::Indexed(r, index, shift) => {
                let v = self.int_value(Value::Shift(index, Binary::Shl, shift), bits, regs);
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

    fn nzcv(&mut self, op: Binary, bits: u32, a: &str, b: &str, r: &str) {
        let n = self.calc(format!("icmp slt i{bits} {r}, 0"));
        let z = self.calc(format!("icmp eq i{bits} {r}, 0"));
        let (c, v) = match op {
            Binary::Add | Binary::Sub => {
                let c = if matches!(op, Binary::Add) {
                    self.calc(format!("icmp ult i{bits} {r}, {a}"))
                } else {
                    self.calc(format!("icmp uge i{bits} {a}, {b}"))
                };
                let ab = self.calc(format!("xor i{bits} {a}, {b}"));
                let signs = if matches!(op, Binary::Add) {
                    self.calc(format!("xor i{bits} {ab}, -1"))
                } else {
                    ab
                };
                let ar = self.calc(format!("xor i{bits} {a}, {r}"));
                let mask = self.calc(format!("and i{bits} {signs}, {ar}"));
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
                let pred = [
                    "eq", "ne", "uge", "ult", "", "", "", "", "ugt", "ule", "sge", "slt", "sgt",
                    "sle",
                ];
                if code >= 14 {
                    return "true".into();
                }
                if let Some(Flags::Sub { ty, a, b, .. }) = self.flags.clone()
                    && !pred[usize::from(code)].is_empty()
                {
                    return self.calc(format!("icmp {} {ty} {a}, {b}", pred[usize::from(code)]));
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

    fn effect(&mut self, effect: Effect, stack: &StackOffsets, regs: Registers) {
        match effect {
            Effect::Move(dst, v) => {
                let v = self.int_value(v, dst.bits, regs);
                self.int_write(dst, v, dst.bits, false, regs);
            }
            Effect::Extend(dst, v, width, signed) => {
                let v = self.int_value(v, width, regs);
                self.int_write(dst, v, width, signed, regs);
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
                let (a, mut b) = if matches!((a, b), (Value::Reg(a), Value::Reg(b)) if a == b)
                    && matches!(op, Binary::Xor | Binary::Sub)
                {
                    ("0".into(), "0".into())
                } else {
                    (self.int_value(a, bits, regs), self.int_value(b, bits, regs))
                };
                if matches!(op, Binary::Shl | Binary::Shr | Binary::Sar) {
                    b = self.calc(format!("and i{bits} {b}, {}", bits - 1));
                }
                let r = self.calc(format!("{} i{bits} {a}, {b}", bin_name(op)));
                if flags {
                    self.nzcv(op, bits, &a, &b, &r);
                }
                if let Some(dst) = dst {
                    self.int_write(dst, r, bits, signed, regs);
                }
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
                let a = self.int_value(a, bits, regs);
                let b = self.int_value(b, bits, regs);
                let v = self.calc(format!("select i1 {c}, i{bits} {a}, i{bits} {b}"));
                self.int_write(dst, v, bits, false, regs);
            }
            Effect::Load(dst, addr, bits, signed) => {
                let (ptr, _) = self.int_address(addr, stack, regs);
                let value = self.calc(format!("load i{bits}, ptr {ptr}, align 1"));
                self.int_write(dst, value, bits, signed, regs);
            }
            Effect::Store(value, addr, bits) => {
                let v = self.int_value(value, bits, regs);
                let (ptr, slot) = self.int_address(addr, stack, regs);
                self.emit(format!("store i{bits} {v}, ptr {ptr}, align 1"));
                if self.locs
                    && let Some(off) = slot
                {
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
    }

    fn edge(&mut self, addr: u64) -> String {
        if self.blocks.contains(&addr) {
            Self::label(addr)
        } else {
            self.tail_block(addr)
        }
    }

    fn indirect(&mut self, address: Address, regs: Registers) -> String {
        let bits = regs.bits;
        let (ptr, _) = self.int_address(address, &[None; 32], regs);
        if self.prog.bin.info.arch == Arch::Arm64 {
            return ptr;
        }
        // JALR always clears bit zero, including on implementations with compressed instructions.
        let raw = self.calc(format!("ptrtoint ptr {ptr} to i{bits}"));
        let aligned = self.calc(format!("and i{bits} {raw}, -2"));
        self.calc(format!("inttoptr i{bits} {aligned} to ptr"))
    }

    fn instruction(
        &mut self,
        i: &Insn,
        sem: Option<&Semantics>,
        fall: Option<u64>,
        last_noreturn: bool,
        stack: &mut StackOffsets,
        regs: Registers,
    ) -> bool {
        self.cur = Some(i.addr);
        let Some(sem) = sem else {
            self.unlifted(i);
            if self.prog.bin.info.arch == Arch::Arm64 {
                self.unknown_nzcv(i.addr);
            }
            stack.fill(None);
            return false;
        };
        for &effect in &sem.effects {
            self.effect(effect, stack, regs);
            track(stack, effect, regs);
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
                let to = self.edge(target);
                self.emit(format!("br label {to}"));
                true
            }
            Flow::CondJump if let (Some(target), Some(cond)) = (i.target, sem.condition) => {
                let cond = self.int_condition(cond, regs);
                let yes = self.edge(target);
                let no = fall.map_or_else(|| self.dead_block(i.end()), Self::label);
                self.emit(format!("br i1 {cond}, label {yes}, label {no}"));
                true
            }
            Flow::Call | Flow::IndirectCall => {
                let callee = if let Some(target) = i.target {
                    self.func_ref(target)
                } else if let Some(address) = sem.indirect {
                    self.indirect(address, regs)
                } else {
                    self.unlifted(i);
                    return false;
                };
                self.call(callee, None, false);
                track_call(stack, regs);
                if self.prog.bin.info.arch == Arch::Arm64 {
                    self.unknown_nzcv(i.addr);
                }
                let never = i
                    .target
                    .is_some_and(|t| (self.abi.never_returns)(&self.name_of(t)));
                if never || last_noreturn {
                    self.emit("unreachable");
                }
                never || last_noreturn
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
    let entries = stack_entries(f, first, &lowered, regs);
    let (low, high) = frame_bounds(f, &lowered, &entries, regs);
    let mut lf = Lifter {
        prog,
        f,
        frame_size: high - low,
        frame_low: low,
        locs,
        abi: Abi {
            name: if arch == Arch::Arm64 {
                "aapcs64"
            } else {
                "riscv"
            },
            args: regs.args.iter().map(|&r| usize::from(r)).collect(),
            clobbered: regs.clobbered.iter().map(|&r| usize::from(r)).collect(),
            results: vec![],
            never_returns: abi.never_returns,
            stack_args: None,
            live_in: vec![],
            custom_clobbers: abi.custom_clobbers,
        },
        registers: Some(regs),
        blocks: f.blocks.iter().map(|b| b.start).collect(),
        base: f.blocks.iter().map(|b| b.start).min().unwrap_or(first),
        st: Stack {
            rsp: None,
            rbp: None,
        },
        out: String::new(),
        tmp: 0,
        decls: Default::default(),
        flags: None,
        unlifted: 0,
        unlifted_mn: Vec::new(),
        extra: String::new(),
        cur: None,
        kept: Default::default(),
        used: Default::default(),
        slot_vars: Default::default(),
        read_slots: Default::default(),
        outgoing: Default::default(),
        stack_params: Default::default(),
        go_stack: None,
    };
    lf.kept = clobber::kept(prog, f, &lf.abi, usize::from(regs.args[0]));
    let word = lf.word();
    let params = regs
        .args
        .iter()
        .map(|&r| format!("{word} %arg_{}", regs.names[usize::from(r)]))
        .collect::<Vec<_>>()
        .join(", ");
    let name = lf.func_ref(f.addr);
    let dbg = if locs { " !dbg !1" } else { "" };
    let mut head = format!("define {word} {name}({params}){dbg} {{\nentry:\n");
    let _ = writeln!(head, "  %frame = alloca [{} x i8], align 16", lf.frame_size);
    let _ = writeln!(
        head,
        "  %sp_entry = getelementptr i8, ptr %frame, i64 {}",
        -low
    );
    let _ = writeln!(head, "  %sp_bits = ptrtoint ptr %sp_entry to {word}");
    for (r, name) in regs.names.iter().enumerate() {
        let id = r as u8;
        if id == regs.zero {
            continue;
        }
        let _ = writeln!(head, "  %{name} = alloca {word}");
        if regs.args.contains(&id) {
            let _ = writeln!(head, "  store {word} %arg_{name}, ptr %{name}");
        } else if id == regs.sp {
            let _ = writeln!(head, "  store {word} %sp_bits, ptr %{name}");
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
        let fall = block
            .insns
            .last()
            .map(Insn::end)
            .filter(|end| lf.blocks.contains(end));
        let mut ended = false;
        for (k, (i, sem)) in block.insns.iter().zip(&lowered).enumerate() {
            let last_noreturn = k + 1 == lowered.len() && block.succs.is_empty() && fall.is_none();
            if lf.instruction(i, sem.as_ref(), fall, last_noreturn, &mut stack, regs) {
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
