use crate::disasm::{Insn, hex_or_dec};
use crate::lift::{
    Address, AtomicOp, Binary, CompareKind, Condition, Effect, FloatOp, FloatUnary, Name, Reg,
    Registers, Semantics, Touches, Unary, Value,
};

pub(super) const REGISTERS: Registers = Registers {
    bits: 64,
    names: &[
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
        "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26",
        "x27", "x28", "x29", "x30", "sp", "xzr", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
        "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20",
        "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", "scratch0",
        "scratch1", "scratch2",
    ],
    sp: 31,
    zero: 32,
    scratch: SCRATCH,
    vec_base: 33,
    vec_bits: 128,
    args: &[0, 1, 2, 3, 4, 5, 6, 7],
    fp_args: &[33, 34, 35, 36, 37, 38, 39, 40],
    // GPRs precede SIMD registers so tests reading `store i64 undef, ptr %x*` see them first.
    clobbered: &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 30, 33, 34, 35, 36, 37,
        38, 39, 40, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64,
    ],
};

const VEC_BASE: u8 = 33;
const SCRATCH: u8 = VEC_BASE + 32;

/// A register for a value an instruction needs on the way (see [`Registers::scratch`]).
fn tmp(k: u8, bits: u32) -> Reg {
    Reg {
        id: SCRATCH + k,
        bits,
    }
}

/// `!v`, computed into a scratch register unless it is a constant.
fn complement(effects: &mut Vec<Effect>, v: Value, bits: u32) -> Value {
    match v {
        Value::Imm(n) => Value::Imm(!n),
        src => {
            let dst = tmp(0, bits);
            effects.push(Effect::Unary {
                dst,
                op: Unary::Not,
                bits,
                src,
                signed: false,
            });
            Value::Reg(dst)
        }
    }
}

fn call(
    dst: Option<Reg>,
    name: &str,
    args: [Option<Value>; 3],
    touches: Touches,
) -> Option<Effect> {
    Some(Effect::Call {
        dst,
        name: Name::new(name)?,
        args,
        touches,
    })
}

/// `a + n` sets the flags `a - -n` does, and only a subtraction reads as a comparison.
fn add_as_sub(op: Binary, b: Value) -> (Binary, Value) {
    match (op, b) {
        (Binary::Add, Value::Imm(n)) if n > 0 => (Binary::Sub, Value::Imm(-n)),
        same => same,
    }
}

fn fp_reg_index(prefix: u8, rest: &str) -> Option<(u8, u32)> {
    let bits = match prefix {
        b'b' => 8,
        b'h' => 16,
        b's' => 32,
        b'd' => 64,
        b'q' => 128,
        _ => return None,
    };
    let n: u8 = rest.parse().ok()?;
    if n > 31 {
        return None;
    }
    Some((VEC_BASE + n, bits))
}

fn reg(s: &str) -> Option<Reg> {
    let (id, bits) = match s {
        "sp" => (31, 64),
        "wsp" => (31, 32),
        "xzr" => (32, 64),
        "wzr" => (32, 32),
        "fp" => (29, 64),
        "lr" => (30, 64),
        _ => {
            let first = *s.as_bytes().first()?;
            if let Some(fp) = fp_reg_index(first, &s[1..]) {
                fp
            } else {
                let bits = match first {
                    b'x' => 64,
                    b'w' => 32,
                    _ => return None,
                };
                let id: u8 = s[1..].parse().ok()?;
                if id > 30 {
                    return None;
                }
                (id, bits)
            }
        }
    };
    Some(Reg { id, bits })
}

fn vec_reg(s: &str) -> Option<(Reg, u32, u32)> {
    let s = s.trim();
    let (r, spec) = s.strip_prefix('v')?.split_once('.')?;
    let n: u8 = r.parse().ok()?;
    if n > 31 || spec.len() < 2 {
        return None;
    }
    let lane_bits = match *spec.as_bytes().last()? {
        b'b' => 8,
        b'h' => 16,
        b's' => 32,
        b'd' => 64,
        b'q' => 128,
        _ => return None,
    };
    let lanes: u32 = spec[..spec.len() - 1].parse().ok()?;
    let total = lane_bits * lanes;
    if total != 64 && total != 128 {
        return None;
    }
    Some((
        Reg {
            id: VEC_BASE + n,
            bits: total,
        },
        lane_bits,
        lanes,
    ))
}

fn vec_lane(s: &str) -> Option<(Reg, u32, u32)> {
    let s = s.trim();
    let (r, rest) = s.strip_prefix('v')?.split_once('.')?;
    let n: u8 = r.parse().ok()?;
    if n > 31 {
        return None;
    }
    let (elem, bracket) = rest.split_once('[')?;
    let lane_bits = match elem {
        "b" => 8,
        "h" => 16,
        "s" => 32,
        "d" => 64,
        _ => return None,
    };
    let lane: u32 = hex_or_dec(bracket.strip_suffix(']')?)?.try_into().ok()?;
    Some((
        Reg {
            id: VEC_BASE + n,
            bits: 128,
        },
        lane_bits,
        lane,
    ))
}

fn value(s: &str) -> Option<Value> {
    reg(s)
        .map(Value::Reg)
        .or_else(|| hex_or_dec(s).map(Value::Imm))
}

fn fp_imm(s: &str, bits: u32) -> Option<i128> {
    let s = s.trim().strip_prefix('#').unwrap_or(s).trim();
    if let Some(n) = hex_or_dec(s) {
        return Some(n);
    }
    let f: f64 = s.parse().ok()?;
    Some(match bits {
        32 => i128::from((f as f32).to_bits()),
        64 => i128::from(f.to_bits()),
        _ => return None,
    })
}

fn float_value(s: &str, bits: u32) -> Option<Value> {
    if let Some(r) = reg(s) {
        return Some(Value::Reg(r));
    }
    fp_imm(s, bits).map(Value::Imm)
}

fn shift(s: &str) -> Option<(Binary, u32)> {
    let (op, amount) = s.split_once(' ')?;
    let op = match op {
        "lsl" => Binary::Shl,
        "lsr" => Binary::Shr,
        "asr" => Binary::Sar,
        "ror" => Binary::Ror,
        _ => return None,
    };
    Some((op, hex_or_dec(amount)?.try_into().ok()?))
}

fn extend_spec(s: &str) -> Option<(u32, bool, u32)> {
    let mut parts = s.split_whitespace();
    let kind = parts.next()?;
    let (width, signed) = match kind {
        "uxtb" => (8, false),
        "uxth" => (16, false),
        "uxtw" => (32, false),
        "uxtx" => (64, false),
        "sxtb" => (8, true),
        "sxth" => (16, true),
        "sxtw" => (32, true),
        "sxtx" => (64, true),
        _ => return None,
    };
    let shift = match parts.next() {
        Some(amt) => hex_or_dec(amt)?.try_into().ok()?,
        None => 0,
    };
    if parts.next().is_some() || shift > 4 {
        return None;
    }
    Some((width, signed, shift))
}

fn shifted(s: &str, modifier: Option<&&str>) -> Option<Value> {
    let v = value(s)?;
    let Some(modifier) = modifier else {
        return Some(v);
    };
    if let Some((op, amount)) = shift(modifier) {
        return match (v, op) {
            (Value::Imm(n), Binary::Shl) => Some(Value::Imm(n.checked_shl(amount)?)),
            (Value::Reg(r), _) if amount < r.bits => Some(Value::Shift(r, op, amount)),
            _ => None,
        };
    }
    if let (Value::Reg(r), Some((w, signed, amount))) = (v, extend_spec(modifier)) {
        return Some(Value::Extend(r, w, signed, amount));
    }
    None
}

fn cond_code(s: &str) -> Option<u8> {
    Some(match s {
        "eq" => 0,
        "ne" => 1,
        "hs" | "cs" => 2,
        "lo" | "cc" => 3,
        "mi" => 4,
        "pl" => 5,
        "vs" => 6,
        "vc" => 7,
        "hi" => 8,
        "ls" => 9,
        "ge" => 10,
        "lt" => 11,
        "gt" => 12,
        "le" => 13,
        "al" | "nv" => 14,
        _ => return None,
    })
}

fn cc(s: &str) -> Option<Condition> {
    Some(Condition::Nzcv(cond_code(s)?))
}

fn bin(dst: Option<Reg>, op: Binary, bits: u32, a: Value, b: Value, flags: bool) -> Effect {
    Effect::Binary {
        dst,
        op,
        bits,
        a,
        b,
        flags,
        signed: false,
    }
}

fn parse_bracket_addr(addr: &str, pair: bool) -> Option<(Address, Vec<Effect>, Option<Effect>)> {
    let (inside, suffix) = addr.split_once(']')?;
    let parts: Vec<_> = inside.split(',').map(str::trim).collect();
    let base = reg(parts.first()?)?;
    let offset = match parts.get(1) {
        Some(s) => hex_or_dec(s).and_then(|n| n.try_into().ok()),
        None => Some(0),
    };
    let mut pre = Vec::new();
    let mut post = None;
    let address = match (suffix.trim(), offset) {
        ("!", Some(n)) if parts.len() <= 2 => {
            pre.push(bin(
                Some(base),
                Binary::Add,
                64,
                Value::Reg(base),
                Value::Imm(n.into()),
                false,
            ));
            Address::Base(base, 0)
        }
        ("", Some(n)) if parts.len() <= 2 => Address::Base(base, n),
        ("", None) if !pair => {
            let index = reg(parts.get(1)?)?;
            let modifier = parts.get(2).copied();
            if let Some(m) = modifier
                && let Some((w, signed, scale)) = extend_spec(m)
            {
                if parts.len() > 3 || scale >= 64 {
                    return None;
                }
                return Some((Address::Extended(base, index, w, signed, scale), pre, post));
            }
            let scale = if let Some(m) = modifier {
                let (Binary::Shl, scale) = shift(m)? else {
                    return None;
                };
                scale
            } else {
                0
            };
            if index.bits != 64 || parts.len() > 3 || scale >= 64 {
                return None;
            }
            Address::Indexed(base, index, scale)
        }
        (post_str, Some(0)) if parts.len() == 1 => {
            let n = hex_or_dec(post_str.strip_prefix(',')?.trim())?;
            post = Some(bin(
                Some(base),
                Binary::Add,
                64,
                Value::Reg(base),
                Value::Imm(n),
                false,
            ));
            Address::Base(base, 0)
        }
        _ => return None,
    };
    Some((address, pre, post))
}

fn memory(i: &Insn, load: bool, pair: bool, access: Option<(u32, bool)>) -> Option<Vec<Effect>> {
    let (operands, addr) = if let Some((prefix, rest)) = i.op_str.split_once('[') {
        (prefix.trim_end().trim_end_matches(','), Some(rest))
    } else {
        (i.op_str.split_once(',')?.0, None)
    };
    let regs: Vec<_> = operands
        .split(',')
        .map(|s| reg(s.trim()))
        .collect::<Option<_>>()?;
    let [first, rest @ ..] = regs.as_slice() else {
        return None;
    };
    if rest.len() != usize::from(pair) {
        return None;
    }
    let (bits, signed) = access.unwrap_or((first.bits, false));
    let (address, mut effects, update_after) = match addr {
        Some(addr) => parse_bracket_addr(addr, pair)?,
        None if load && !pair => (
            Address::Absolute(i.mem_ref.or_else(|| {
                i.op_str
                    .split_once(',')
                    .and_then(|(_, s)| hex_or_dec(s))
                    .map(|n| n as u64)
            })?),
            Vec::new(),
            None,
        ),
        None => return None,
    };
    let mut overlap = None;
    for (j, r) in regs.into_iter().enumerate() {
        let addr = if j == 0 {
            address
        } else {
            let Address::Base(base, n) = address else {
                return None;
            };
            Address::Base(base, n.checked_add(i64::from(bits / 8))?)
        };
        // a paired load computes both addresses before it changes a register
        if pair && load && j == 0 && matches!(addr, Address::Base(base, _) if r.id == base.id) {
            let first = tmp(0, r.bits);
            effects.push(Effect::Load(first, addr, bits, signed));
            overlap = Some(Effect::Move(r, Value::Reg(first)));
            continue;
        }
        effects.push(if load {
            Effect::Load(r, addr, bits, signed)
        } else {
            Effect::Store(Value::Reg(r), addr, bits)
        });
    }
    effects.extend(overlap);
    effects.extend(update_after);
    Some(effects)
}

fn strip_atomic_suffix(mut m: &str) -> Option<(&str, u32, bool)> {
    // Handles LSE / exclusive / acquire-release variants (`ldaddal`, `ldclrb`, `stlrh`, `casal`, ...).
    let (bits, signed) = if let Some(rest) = m.strip_suffix('b') {
        m = rest;
        (8, false)
    } else if let Some(rest) = m.strip_suffix('h') {
        m = rest;
        (16, false)
    } else {
        (0, false)
    };
    m = m
        .strip_suffix("al")
        .or_else(|| m.strip_suffix('a'))
        .or_else(|| m.strip_suffix('l'))
        .unwrap_or(m);
    Some((m, bits, signed))
}

fn broadcast_byte_pattern(lane_bits: u32, lanes: u32, imm: u64, lsl: u32) -> Option<i128> {
    let val = imm.checked_shl(lsl)?;
    let mut out = 0u128;
    for lane in 0..lanes {
        out |= u128::from(val) << (lane * lane_bits);
    }
    Some(out as i128)
}

/// The bits of 2^n.
fn power_of_two(n: i32, bits: u32) -> Option<i128> {
    match bits {
        32 => Some(i128::from(2f32.powi(n).to_bits())),
        64 => Some(i128::from(2f64.powi(n).to_bits())),
        _ => None,
    }
}

/// `mov v0.s[1], w0` / `mov v0.s[1], v1.s[2]`
fn insert_lane(
    effects: &mut Vec<Effect>,
    (dst, lane_bits, lane): (Reg, u32, u32),
    src: &str,
) -> Option<Effect> {
    let src = match vec_lane(src) {
        Some((from, bits, lane)) => {
            let t = tmp(0, bits);
            effects.push(Effect::SimdExtractLane {
                dst: t,
                src: from,
                lane_bits: bits,
                lane,
                signed: false,
            });
            Value::Reg(t)
        }
        None => value(src)?,
    };
    Some(Effect::SimdInsertLane {
        dst,
        lane_bits,
        lane,
        src,
    })
}

/// The immediate of `movi v0.4s, #0x80, lsl #24`, repeated over the register.
fn modified_immediate(ops: &[&str], lane_bits: u32, lanes: u32, k: usize) -> Option<i128> {
    let imm = u64::try_from(hex_or_dec(ops.get(k)?)?).ok()?;
    let imm = match ops.get(k + 1) {
        None => imm,
        // shifts ones in
        Some(s) if s.starts_with("msl") => {
            let n: u32 = hex_or_dec(&s[3..])?.try_into().ok()?;
            imm.checked_shl(n)? | ((1u64.checked_shl(n)?) - 1)
        }
        Some(s) => {
            let (Binary::Shl, n) = shift(s)? else {
                return None;
            };
            imm.checked_shl(n)?
        }
    };
    broadcast_byte_pattern(lane_bits, lanes, imm, 0)
}

/// The system registers user code reads and writes, as the functions that stand for them.
fn system_register(i: &str) -> Option<&'static str> {
    Some(match i {
        "fpcr" => "fpcr",
        "fpsr" => "fpsr",
        "ctr_el0" => "ctr_el0",
        "dczid_el0" => "dczid_el0",
        "cntvct_el0" => "cntvct_el0",
        "cntfrq_el0" => "cntfrq_el0",
        "midr_el1" => "midr_el1",
        "tpidr2_el0" => "tpidr2_el0",
        "id_aa64pfr0_el1" => "id_aa64pfr0_el1",
        "id_aa64pfr1_el1" => "id_aa64pfr1_el1",
        "id_aa64isar0_el1" => "id_aa64isar0_el1",
        "id_aa64isar1_el1" => "id_aa64isar1_el1",
        "id_aa64isar2_el1" => "id_aa64isar2_el1",
        "id_aa64mmfr0_el1" => "id_aa64mmfr0_el1",
        "id_aa64mmfr1_el1" => "id_aa64mmfr1_el1",
        "id_aa64mmfr2_el1" => "id_aa64mmfr2_el1",
        "id_aa64zfr0_el1" => "id_aa64zfr0_el1",
        "rndr" => "rndr",
        _ => return None,
    })
}

pub(super) fn lower(i: &Insn) -> Option<Semantics> {
    let m = i.mnemonic.as_str();
    let ops: Vec<_> = i.op_str.split(',').map(str::trim).collect();
    let r = |k: usize| reg(ops.get(k)?);
    let num = |k: usize| hex_or_dec(ops.get(k)?);
    let v = |k: usize| value(ops.get(k)?);
    let mut sem = Semantics::effects(Vec::new());
    let effect = match m {
        "nop" | "bti" | "b" | "bl" | "ret" | "retaa" | "retab" | "brk" | "udf" | "clrex"
        | "hint" | "yield" | "wfe" | "wfi" | "sev" | "sevl" | "csdb" | "sb" | "ssbb" | "pssbb"
        | "prfm" | "prfum" | "paciasp" | "autiasp" | "paciaz" | "autiaz" | "pacibsp"
        | "autibsp" | "xpaclri" | "pacia1716" | "autia1716" | "chkfeat" => {
            return Some(sem);
        }
        "dmb" | "dsb" | "isb" => Effect::Fence,
        "br" | "blr" => {
            sem.indirect = Some(Address::Base(r(0)?, 0));
            return Some(sem);
        }
        "cbz" | "cbnz" => {
            use crate::lift::Compare::{Eq, Ne};
            let r = r(0)?;
            sem.condition = Some(Condition::Compare(
                if m == "cbz" { Eq } else { Ne },
                r.bits,
                Value::Reg(r),
                Value::Imm(0),
            ));
            return Some(sem);
        }
        "tbz" | "tbnz" => {
            let r = r(0)?;
            let bit: u32 = num(1)?.try_into().ok()?;
            if bit >= r.bits {
                return None;
            }
            sem.condition = Some(Condition::Bit(r, bit, m == "tbnz"));
            return Some(sem);
        }
        m if m.starts_with("b.") => {
            sem.condition = Some(cc(&m[2..])?);
            return Some(sem);
        }
        "adr" | "adrp" => Effect::Move(r(0)?, Value::Imm(i128::from(i.mem_ref?))),
        "mov" => {
            if let (Some((d, _, _)), Some((s, _, _))) =
                (vec_reg(ops.first()?), ops.get(1).and_then(|o| vec_reg(o)))
            {
                Effect::Move(d, Value::Reg(s))
            } else if let Some((d, lane_bits, lane)) = vec_lane(ops.first()?) {
                insert_lane(&mut sem.effects, (d, lane_bits, lane), ops.get(1)?)?
            } else if let Some((sr, lane_bits, lane)) = ops.get(1).and_then(|o| vec_lane(o)) {
                Effect::SimdExtractLane {
                    dst: r(0)?,
                    src: sr,
                    lane_bits,
                    lane,
                    signed: false,
                }
            } else {
                Effect::Move(r(0)?, v(1)?)
            }
        }
        "movi" | "mvni" => {
            let (dst, lane_bits, lanes) = if let Some(vr) = vec_reg(ops.first()?) {
                vr
            } else {
                let dr = r(0)?;
                if dr.id < VEC_BASE {
                    return None;
                }
                (dr, dr.bits, 1)
            };
            let pat = modified_immediate(&ops, lane_bits, lanes, 1)?;
            let val = if m == "mvni" { !pat } else { pat };
            Effect::Move(dst, Value::Imm(val))
        }
        "movz" | "movn" => {
            let Value::Imm(n) = shifted(ops.get(1)?, ops.get(2))? else {
                return None;
            };
            Effect::Move(r(0)?, Value::Imm(if m == "movn" { !n } else { n }))
        }
        "movk" => {
            let amount = match ops.get(2) {
                Some(s) => {
                    let (Binary::Shl, n) = shift(s)? else {
                        return None;
                    };
                    n
                }
                None => 0,
            };
            let r = r(0)?;
            if amount + 16 > r.bits {
                return None;
            }
            Effect::Insert(r, num(1)?.try_into().ok()?, amount)
        }
        "mvn" => {
            if let (Some((d, _, _)), Some((s, _, _))) =
                (vec_reg(ops.first()?), ops.get(1).and_then(|o| vec_reg(o)))
            {
                Effect::Unary {
                    dst: d,
                    op: Unary::Not,
                    bits: d.bits,
                    src: Value::Reg(s),
                    signed: false,
                }
            } else {
                let dst = r(0)?;
                let src = shifted(ops.get(1)?, ops.get(2))?;
                Effect::Unary {
                    dst,
                    op: Unary::Not,
                    bits: dst.bits,
                    src,
                    signed: false,
                }
            }
        }
        "not" if ops.len() == 2 && vec_reg(ops.first()?).is_some() => {
            let (d, _, _) = vec_reg(ops.first()?)?;
            let (s, _, _) = vec_reg(ops.get(1)?)?;
            Effect::Unary {
                dst: d,
                op: Unary::Not,
                bits: d.bits,
                src: Value::Reg(s),
                signed: false,
            }
        }
        "sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" => {
            let bits = match m.as_bytes()[3] {
                b'b' => 8,
                b'h' => 16,
                _ => 32,
            };
            Effect::Extend(r(0)?, v(1)?, bits, m.starts_with('s'))
        }
        "ubfx" | "sbfx" | "bfxil" => {
            let dst = r(0)?;
            let src = v(1)?;
            let lsb: u32 = num(2)?.try_into().ok()?;
            let width: u32 = num(3)?.try_into().ok()?;
            Effect::Bitfield {
                dst,
                src,
                src_lsb: lsb,
                dst_lsb: 0,
                width,
                signed: m == "sbfx",
                keep_dst: m == "bfxil",
            }
        }
        "ubfiz" | "sbfiz" | "bfi" => {
            let dst = r(0)?;
            let src = v(1)?;
            let lsb: u32 = num(2)?.try_into().ok()?;
            let width: u32 = num(3)?.try_into().ok()?;
            Effect::Bitfield {
                dst,
                src,
                src_lsb: 0,
                dst_lsb: lsb,
                width,
                signed: m == "sbfiz",
                keep_dst: m == "bfi",
            }
        }
        "bfc" => {
            let dst = r(0)?;
            let lsb: u32 = num(1)?.try_into().ok()?;
            let width: u32 = num(2)?.try_into().ok()?;
            Effect::Bitfield {
                dst,
                src: Value::Imm(0),
                src_lsb: 0,
                dst_lsb: lsb,
                width,
                signed: false,
                keep_dst: true,
            }
        }
        "ubfm" | "sbfm" | "bfm" => {
            let dst = r(0)?;
            let immr: u32 = num(2)?.try_into().ok()?;
            let imms: u32 = num(3)?.try_into().ok()?;
            let (src_lsb, dst_lsb, width) = if imms >= immr {
                (immr, 0, imms - immr + 1)
            } else {
                (0, dst.bits - immr, imms + 1)
            };
            Effect::Bitfield {
                dst,
                src: v(1)?,
                src_lsb,
                dst_lsb,
                width,
                signed: m == "sbfm",
                keep_dst: m == "bfm",
            }
        }
        "extr" => Effect::Extract {
            dst: r(0)?,
            hi: v(1)?,
            lo: v(2)?,
            lsb: num(3)?.try_into().ok()?,
        },
        "clz" | "cls" | "rbit" | "rev" | "rev64" | "rev16" | "rev32" => {
            let dst = r(0)?;
            let op = match m {
                "clz" => Unary::Clz,
                "cls" => Unary::Cls,
                "rbit" => Unary::BitReverse,
                "rev16" => Unary::Rev16,
                "rev32" => Unary::Rev32,
                _ => Unary::Bswap,
            };
            Effect::Unary {
                dst,
                op,
                bits: dst.bits,
                src: v(1)?,
                signed: false,
            }
        }
        "neg" | "negs" => {
            let dst = r(0)?;
            bin(
                Some(dst),
                Binary::Sub,
                dst.bits,
                Value::Imm(0),
                shifted(ops.get(1)?, ops.get(2))?,
                m == "negs",
            )
        }
        "cmp" | "cmn" | "tst" => {
            let op = match m {
                "cmp" => Binary::Sub,
                "cmn" => Binary::Add,
                _ => Binary::And,
            };
            let (op, b) = add_as_sub(op, shifted(ops.get(1)?, ops.get(2))?);
            bin(None, op, r(0)?.bits, v(0)?, b, true)
        }
        "add" | "adds" | "sub" | "subs" | "and" | "ands" | "orr" | "eor" | "bic" | "bics"
        | "orn" | "eon" | "mul" | "lsl" | "lsr" | "asr" | "ror" | "udiv" | "sdiv" | "smulh"
        | "umulh" => {
            if let Some((d, lane_bits, lanes)) = vec_reg(ops.first()?)
                && matches!(m, "bic" | "orr" | "orn")
                && let (a, b) = match ops.get(2).and_then(|o| vec_reg(o)) {
                    Some((b, ..)) => (vec_reg(ops.get(1)?)?.0, Value::Reg(b)),
                    // (the other operand is the destination)
                    None => {
                        let n = modified_immediate(&ops, lane_bits, lanes, 1)?;
                        (d, Value::Imm(n))
                    }
                }
            {
                let b = if m == "orr" {
                    b
                } else {
                    complement(&mut sem.effects, b, d.bits)
                };
                let op = if m == "bic" { Binary::And } else { Binary::Or };
                bin(Some(d), op, d.bits, Value::Reg(a), b, false)
            } else if let (Some((d, lb, lanes)), Some((a, _, _))) =
                (vec_reg(ops.first()?), ops.get(1).and_then(|o| vec_reg(o)))
            {
                let op = match m {
                    "add" => Binary::Add,
                    "sub" => Binary::Sub,
                    "mul" => Binary::Mul,
                    "and" => Binary::And,
                    "orr" => Binary::Or,
                    "eor" => Binary::Xor,
                    "shl" => Binary::Shl,
                    "ushr" => Binary::Shr,
                    "sshr" => Binary::Sar,
                    _ => return None,
                };
                if let Some((b, _, _)) = ops.get(2).and_then(|o| vec_reg(o)) {
                    if matches!(op, Binary::And | Binary::Or | Binary::Xor) {
                        Effect::Binary {
                            dst: Some(d),
                            op,
                            bits: d.bits,
                            a: Value::Reg(a),
                            b: Value::Reg(b),
                            flags: false,
                            signed: false,
                        }
                    } else {
                        Effect::SimdBinary {
                            dst: d,
                            op,
                            lane_bits: lb,
                            lanes,
                            a,
                            b: Value::Reg(b),
                        }
                    }
                } else {
                    return None;
                }
            } else if m == "ror" && num(2).is_some() {
                let dst = r(0)?;
                let src = v(1)?;
                Effect::Extract {
                    dst,
                    hi: src,
                    lo: src,
                    lsb: num(2)?.try_into().ok()?,
                }
            } else {
                let dst = r(0)?;
                let rhs = shifted(ops.get(2)?, ops.get(3))?;
                if matches!(m, "bic" | "bics" | "orn" | "eon") {
                    let op = match m {
                        "bic" | "bics" => Binary::And,
                        "orn" => Binary::Or,
                        _ => Binary::Xor,
                    };
                    let inv = complement(&mut sem.effects, rhs, dst.bits);
                    bin(Some(dst), op, dst.bits, v(1)?, inv, m == "bics")
                } else {
                    let op = match m {
                        "add" | "adds" => Binary::Add,
                        "sub" | "subs" => Binary::Sub,
                        "and" | "ands" => Binary::And,
                        "orr" => Binary::Or,
                        "eor" => Binary::Xor,
                        "mul" => Binary::Mul,
                        "lsl" => Binary::Shl,
                        "lsr" => Binary::Shr,
                        "asr" => Binary::Sar,
                        "ror" => Binary::Ror,
                        "udiv" => Binary::UDiv,
                        "sdiv" => Binary::SDiv,
                        "smulh" => Binary::SMulH,
                        "umulh" => Binary::UMulH,
                        _ => return None,
                    };
                    let flags = matches!(m, "adds" | "subs" | "ands");
                    let (op, rhs) = if flags {
                        add_as_sub(op, rhs)
                    } else {
                        (op, rhs)
                    };
                    bin(Some(dst), op, dst.bits, v(1)?, rhs, flags)
                }
            }
        }
        "adc" | "adcs" => Effect::AddWithCarry {
            dst: r(0)?,
            a: v(1)?,
            b: v(2)?,
            flags: m == "adcs",
        },
        "sbc" | "sbcs" | "ngc" | "ngcs" => {
            let dst = r(0)?;
            let negate = m.starts_with("ngc");
            let b = if negate { v(1)? } else { v(2)? };
            // a - b - !carry
            Effect::AddWithCarry {
                dst,
                a: if negate { Value::Imm(0) } else { v(1)? },
                b: complement(&mut sem.effects, b, dst.bits),
                flags: m.ends_with('s'),
            }
        }
        "ccmp" | "ccmn" | "fccmp" | "fccmpe" => {
            let a = r(0)?;
            let (kind, b) = match m {
                "ccmp" => (CompareKind::Sub, v(1)?),
                "ccmn" => match add_as_sub(Binary::Add, v(1)?) {
                    (Binary::Sub, b) => (CompareKind::Sub, b),
                    (_, b) => (CompareKind::Add, b),
                },
                _ => (CompareKind::Float, v(1)?),
            };
            Effect::CondCompare {
                cond: cc(ops.get(3)?)?,
                kind,
                bits: a.bits,
                a: Value::Reg(a),
                b,
                nzcv: num(2)?.try_into().ok()?,
            }
        }
        "madd" | "msub" => Effect::MultiplyAdd(r(0)?, v(1)?, v(2)?, v(3)?, m == "msub"),
        "mneg" => Effect::MultiplyAdd(r(0)?, v(1)?, v(2)?, Value::Imm(0), true),
        "smull" | "umull" => {
            let signed = m == "smull";
            let (a, b) = (r(1)?, r(2)?);
            bin(
                Some(r(0)?),
                Binary::Mul,
                64,
                Value::Extend(a, 32, signed, 0),
                Value::Extend(b, 32, signed, 0),
                false,
            )
        }
        "smnegl" | "umnegl" => {
            let signed = m == "smnegl";
            let (a, b) = (r(1)?, r(2)?);
            Effect::MultiplyAdd(
                r(0)?,
                Value::Extend(a, 32, signed, 0),
                Value::Extend(b, 32, signed, 0),
                Value::Imm(0),
                true,
            )
        }
        "smaddl" | "smsubl" | "umaddl" | "umsubl" => {
            let signed = m.starts_with('s');
            let (a, b) = (r(1)?, r(2)?);
            Effect::MultiplyAdd(
                r(0)?,
                Value::Extend(a, 32, signed, 0),
                Value::Extend(b, 32, signed, 0),
                v(3)?,
                m.contains("sub"),
            )
        }
        "csel" | "fcsel" => Effect::Select(r(0)?, cc(ops.get(3)?)?, v(1)?, v(2)?),
        "csinc" | "csinv" | "csneg" | "cinc" | "cinv" | "cneg" => {
            let dst = r(0)?;
            // `cinc x0, x1, eq` is `csinc x0, x1, x1, ne`
            let short = !m.starts_with("cs");
            let (a, b) = (v(1)?, if short { v(1)? } else { v(2)? });
            let cond = cc(ops.get(if short { 2 } else { 3 })?)?;
            let t = tmp(0, dst.bits);
            sem.effects.push(match &m[m.len() - 3..] {
                "inc" => bin(Some(t), Binary::Add, dst.bits, b, Value::Imm(1), false),
                "neg" => bin(Some(t), Binary::Sub, dst.bits, Value::Imm(0), b, false),
                _ => Effect::Unary {
                    dst: t,
                    op: Unary::Not,
                    bits: dst.bits,
                    src: b,
                    signed: false,
                },
            });
            if short {
                Effect::Select(dst, cond, Value::Reg(t), a)
            } else {
                Effect::Select(dst, cond, a, Value::Reg(t))
            }
        }
        // ---- System registers, caches and memory tags
        "mrs" => {
            let dst = r(0)?;
            match *ops.get(1)? {
                "tpidr_el0" | "tpidrro_el0" => call(
                    Some(dst),
                    "__builtin_thread_pointer",
                    [None; 3],
                    Touches::Nothing,
                )?,
                name => call(
                    Some(dst),
                    &format!("__read_{}", system_register(name)?),
                    [None; 3],
                    Touches::Processor,
                )?,
            }
        }
        "msr" => call(
            None,
            &format!("__write_{}", system_register(ops.first()?)?),
            [Some(v(1)?), None, None],
            Touches::Processor,
        )?,
        "dc" | "ic" => {
            let op = *ops.first()?;
            if !matches!(
                op,
                "zva" | "gva" | "gzva" | "cvac" | "cvau" | "cvap" | "civac" | "ivau"
            ) {
                return None;
            }
            call(
                None,
                &format!("__{m}_{op}"),
                [Some(v(1)?), None, None],
                Touches::Memory,
            )?
        }
        "irg" | "gmi" => call(
            Some(r(0)?),
            if m == "irg" {
                "__arm_mte_create_random_tag"
            } else {
                "__arm_mte_exclude_tag"
            },
            [
                Some(v(1)?),
                Some(if ops.len() > 2 {
                    v(2)?
                } else {
                    Value::Reg(Reg {
                        id: REGISTERS.zero,
                        bits: 64,
                    })
                }),
                None,
            ],
            Touches::Processor,
        )?,
        "ldg" | "stg" | "st2g" | "stzg" | "stz2g" => {
            let (addr, pre, post) = parse_bracket_addr(i.op_str.split_once('[')?.1, false)?;
            let Address::Base(base, off) = addr else {
                return None;
            };
            sem.effects.extend(pre);
            let at = tmp(0, 64);
            sem.effects.push(bin(
                Some(at),
                Binary::Add,
                64,
                Value::Reg(base),
                Value::Imm(off.into()),
                false,
            ));
            let (name, dst, tagged) = match m {
                "ldg" => ("__arm_mte_get_tag", Some(r(0)?), None),
                "stg" => ("__arm_mte_set_tag", None, Some(v(0)?)),
                "st2g" => ("__arm_mte_set_tag_2", None, Some(v(0)?)),
                "stzg" => ("__arm_mte_set_tag_zero", None, Some(v(0)?)),
                _ => ("__arm_mte_set_tag_zero_2", None, Some(v(0)?)),
            };
            let old = dst.map(Value::Reg);
            sem.effects.push(call(
                dst,
                name,
                [Some(Value::Reg(at)), tagged.or(old), None],
                Touches::Memory,
            )?);
            sem.effects.extend(post);
            return Some(sem);
        }
        "cset" | "csetm" => Effect::Select(
            r(0)?,
            cc(ops.get(1)?)?,
            Value::Imm(if m == "cset" { 1 } else { -1 }),
            Value::Imm(0),
        ),
        // ---- Floating-point
        "fmov" => {
            if let Some(lane) = vec_lane(ops.first()?) {
                insert_lane(&mut sem.effects, lane, ops.get(1)?)?
            } else if let Some((src, lane_bits, lane)) = vec_lane(ops.get(1)?) {
                Effect::SimdExtractLane {
                    dst: r(0)?,
                    src,
                    lane_bits,
                    lane,
                    signed: false,
                }
            } else if let Some((dst, lane_bits, lanes)) = vec_reg(ops.first()?) {
                let one = u64::try_from(fp_imm(ops.get(1)?, lane_bits)?).ok()?;
                let n = broadcast_byte_pattern(lane_bits, lanes, one, 0)?;
                Effect::Move(dst, Value::Imm(n))
            } else {
                let dst = r(0)?;
                Effect::Move(dst, float_value(ops.get(1)?, dst.bits)?)
            }
        }
        "fadd" | "fsub" | "fmul" | "fdiv" | "fmin" | "fmax" | "fminnm" | "fmaxnm" | "fnmul" => {
            if let (Some((d, lb, lanes)), Some((a, _, _)), Some((b, _, _))) = (
                vec_reg(ops.first()?),
                ops.get(1).and_then(|o| vec_reg(o)),
                ops.get(2).and_then(|o| vec_reg(o)),
            ) {
                let op = match m {
                    "fadd" => FloatOp::Add,
                    "fsub" => FloatOp::Sub,
                    "fmul" => FloatOp::Mul,
                    "fdiv" => FloatOp::Div,
                    "fmin" | "fminnm" => FloatOp::Min,
                    "fmax" | "fmaxnm" => FloatOp::Max,
                    _ => return None,
                };
                Effect::SimdFloatBinary {
                    dst: d,
                    op,
                    lane_bits: lb,
                    lanes,
                    a,
                    b,
                }
            } else {
                let dst = r(0)?;
                let op = match m {
                    "fadd" => FloatOp::Add,
                    "fsub" => FloatOp::Sub,
                    "fmul" | "fnmul" => FloatOp::Mul,
                    "fdiv" => FloatOp::Div,
                    "fmin" | "fminnm" => FloatOp::Min,
                    _ => FloatOp::Max,
                };
                let (a, b) = (
                    float_value(ops.get(1)?, dst.bits)?,
                    float_value(ops.get(2)?, dst.bits)?,
                );
                if m == "fnmul" {
                    sem.effects.push(Effect::FloatBinary {
                        dst,
                        op,
                        bits: dst.bits,
                        a,
                        b,
                    });
                    Effect::FloatUnary {
                        dst,
                        op: FloatUnary::Neg,
                        bits: dst.bits,
                        src: Value::Reg(dst),
                    }
                } else {
                    Effect::FloatBinary {
                        dst,
                        op,
                        bits: dst.bits,
                        a,
                        b,
                    }
                }
            }
        }
        "fneg" | "fabs" | "fsqrt" | "frintn" | "frintz" | "frintm" | "frintp" | "frinta"
        | "frinti" | "frintx" => {
            let dst = r(0)?;
            let op = match m {
                "fneg" => FloatUnary::Neg,
                "fabs" => FloatUnary::Abs,
                "fsqrt" => FloatUnary::Sqrt,
                "frintz" => FloatUnary::RintZ,
                "frintm" => FloatUnary::RintM,
                "frintp" => FloatUnary::RintP,
                "frinta" => FloatUnary::RintA,
                _ => FloatUnary::RintN,
            };
            Effect::FloatUnary {
                dst,
                op,
                bits: dst.bits,
                src: v(1)?,
            }
        }
        "fmadd" | "fmsub" | "fnmadd" | "fnmsub" => {
            let dst = r(0)?;
            Effect::FloatMulAdd {
                dst,
                bits: dst.bits,
                a: v(1)?,
                b: v(2)?,
                addend: v(3)?,
                neg_mul: matches!(m, "fmsub" | "fnmadd"),
                neg_acc: matches!(m, "fnmadd" | "fnmsub"),
            }
        }
        "fcvt" => {
            let (dst, src) = (r(0)?, r(1)?);
            Effect::FloatConvert {
                dst,
                src: Value::Reg(src),
                src_bits: src.bits,
                dst_bits: dst.bits,
            }
        }
        "scvtf" | "ucvtf" => {
            let (dst, src) = (r(0)?, r(1)?);
            let convert = Effect::IntToFloat {
                dst,
                src: Value::Reg(src),
                src_bits: src.bits,
                dst_bits: dst.bits,
                signed: m == "scvtf",
            };
            match ops.get(2) {
                None => convert,
                // a fixed-point number with this many fraction bits
                Some(_) => {
                    sem.effects.push(convert);
                    let n: i32 = num(2)?.try_into().ok()?;
                    Effect::FloatBinary {
                        dst,
                        op: FloatOp::Mul,
                        bits: dst.bits,
                        a: Value::Reg(dst),
                        b: Value::Imm(power_of_two(-n, dst.bits)?),
                    }
                }
            }
        }
        "fcvtzs" | "fcvtzu" | "fcvtas" | "fcvtau" | "fcvtms" | "fcvtmu" | "fcvtps" | "fcvtpu"
        | "fcvtns" | "fcvtnu" => {
            let (dst, src) = (r(0)?, r(1)?);
            let t = tmp(0, src.bits);
            let round = match m.as_bytes()[4] {
                b'a' => Some(FloatUnary::RintA),
                b'm' => Some(FloatUnary::RintM),
                b'p' => Some(FloatUnary::RintP),
                b'n' => Some(FloatUnary::RintN),
                _ => None,
            };
            let mut value = src;
            if ops.len() > 2 {
                sem.effects.push(Effect::FloatBinary {
                    dst: t,
                    op: FloatOp::Mul,
                    bits: src.bits,
                    a: Value::Reg(src),
                    b: Value::Imm(power_of_two(num(2)?.try_into().ok()?, src.bits)?),
                });
                value = t;
            }
            if let Some(op) = round {
                sem.effects.push(Effect::FloatUnary {
                    dst: t,
                    op,
                    bits: src.bits,
                    src: Value::Reg(value),
                });
                value = t;
            }
            Effect::FloatToInt {
                dst,
                src: Value::Reg(value),
                src_bits: src.bits,
                dst_bits: dst.bits,
                signed: m.ends_with('s'),
            }
        }
        "fcmp" | "fcmpe" => {
            let a = r(0)?;
            let b = float_value(ops.get(1)?, a.bits)?;
            Effect::FloatCmpFlags {
                bits: a.bits,
                a: Value::Reg(a),
                b,
            }
        }
        // ---- NEON SIMD
        "dup" => {
            let (dst, lane_bits, lanes) = vec_reg(ops.first()?)?;
            let src = if let Some((sr, slb, slane)) = ops.get(1).and_then(|o| vec_lane(o)) {
                let scratch = tmp(0, slb);
                sem.effects.push(Effect::SimdExtractLane {
                    dst: scratch,
                    src: sr,
                    lane_bits: slb,
                    lane: slane,
                    signed: false,
                });
                Value::Reg(scratch)
            } else {
                v(1)?
            };
            Effect::SimdDup {
                dst,
                lane_bits,
                lanes,
                src,
            }
        }
        // bits of `n` where a mask is set, and those of `m` where it is not
        "bsl" | "bit" | "bif" => {
            let [(d, ..), (n, ..), (k, ..)] = [
                vec_reg(ops.first()?)?,
                vec_reg(ops.get(1)?)?,
                vec_reg(ops.get(2)?)?,
            ];
            let (mask, set, clear) = match m {
                "bsl" => (d, n, k),
                "bit" => (k, n, d),
                _ => (k, d, n),
            };
            let bits = d.bits;
            let [mask, set, clear] = [mask, set, clear].map(Value::Reg);
            let inverse = complement(&mut sem.effects, mask, bits);
            let (yes, no) = (tmp(1, bits), tmp(2, bits));
            sem.effects
                .push(bin(Some(yes), Binary::And, bits, set, mask, false));
            sem.effects
                .push(bin(Some(no), Binary::And, bits, clear, inverse, false));
            bin(
                Some(d),
                Binary::Or,
                bits,
                Value::Reg(yes),
                Value::Reg(no),
                false,
            )
        }
        "ins" => insert_lane(&mut sem.effects, vec_lane(ops.first()?)?, ops.get(1)?)?,
        "umov" | "smov" => {
            let (src, lane_bits, lane) = vec_lane(ops.get(1)?)?;
            Effect::SimdExtractLane {
                dst: r(0)?,
                src,
                lane_bits,
                lane,
                signed: m == "smov",
            }
        }
        "cnt" => {
            let (dst, lb, lanes) = vec_reg(ops.first()?)?;
            let (src, slb, _) = vec_reg(ops.get(1)?)?;
            if lb != 8 || slb != 8 {
                return None;
            }
            Effect::SimdCountBits { dst, lanes, src }
        }
        "addv" | "uaddlv" => {
            let dst = r(0)?;
            let (src, lane_bits, lanes) = vec_reg(ops.get(1)?)?;
            Effect::SimdAddAcross {
                dst,
                lane_bits,
                lanes,
                src,
                widen_bits: dst.bits,
            }
        }
        "ld1" | "st1" => {
            let clean = i.op_str.replace(['{', '}'], "");
            let (left, addr_part) = clean.split_once('[')?;
            let vec_op = left.trim_end().trim_end_matches(',').trim();
            if vec_op.contains(',') {
                return None;
            }
            let (vr, _, _) = vec_reg(vec_op)?;
            let (addr, pre, post) = parse_bracket_addr(addr_part, false)?;
            sem.effects.extend(pre);
            sem.effects.push(if m == "ld1" {
                Effect::Load(vr, addr, vr.bits, false)
            } else {
                Effect::Store(Value::Reg(vr), addr, vr.bits)
            });
            sem.effects.extend(post);
            return Some(sem);
        }
        // ---- Loads & Stores (integer + scalar FP/SIMD)
        "ldr" | "ldur" | "str" | "stur" | "ldp" | "stp" | "ldrb" | "ldurb" | "strb" | "sturb"
        | "ldrh" | "ldurh" | "strh" | "sturh" | "ldrsb" | "ldursb" | "ldrsh" | "ldursh"
        | "ldrsw" | "ldursw" | "ldpsw" => {
            let access = match m.as_bytes().last()? {
                b'b' => Some((8, m.ends_with("sb"))),
                b'h' => Some((16, m.ends_with("sh"))),
                b'w' => Some((32, true)),
                _ => None,
            };
            sem.effects = memory(
                i,
                m.starts_with("ld"),
                matches!(m, "ldp" | "stp" | "ldpsw"),
                access,
            )?;
            return Some(sem);
        }
        // ---- Atomics & Acquire/Release
        _ => {
            let (base, bits_override, signed) = strip_atomic_suffix(m)?;
            let (_, addr_str) = i.op_str.split_once('[')?;
            let (addr, pre, post) = parse_bracket_addr(addr_str, false)?;
            if !pre.is_empty() || post.is_some() {
                return None;
            }
            // the value of a pair of registers, in one of 128 bits
            let pair = |effects: &mut Vec<Effect>, t: Reg, lo: Reg, hi: Reg| {
                effects.push(Effect::Move(t, Value::Imm(0)));
                for (lane, r) in [lo, hi].into_iter().enumerate() {
                    effects.push(Effect::SimdInsertLane {
                        dst: t,
                        lane_bits: r.bits,
                        lane: lane as u32,
                        src: Value::Reg(r),
                    });
                }
            };
            let halves = |t: Reg, lo: Reg, hi: Reg| {
                [(0, lo), (1, hi)].map(|(lane, dst)| Effect::SimdExtractLane {
                    dst,
                    src: t,
                    lane_bits: dst.bits,
                    lane,
                    signed: false,
                })
            };
            match base {
                "ldxp" | "ldaxp" => {
                    let (lo, hi) = (r(0)?, r(1)?);
                    let t = tmp(0, 2 * lo.bits);
                    sem.effects.push(Effect::AtomicLoad {
                        dst: t,
                        addr,
                        bits: t.bits,
                        signed: false,
                    });
                    sem.effects.extend(halves(t, lo, hi));
                    return Some(sem);
                }
                "stxp" | "stlxp" => {
                    let (lo, hi) = (r(1)?, r(2)?);
                    let t = tmp(0, 2 * lo.bits);
                    pair(&mut sem.effects, t, lo, hi);
                    Effect::AtomicStore {
                        status: Some(r(0)?),
                        val: Value::Reg(t),
                        addr,
                        bits: t.bits,
                    }
                }
                "casp" => {
                    let (lo, hi) = (r(0)?, r(1)?);
                    let (old, new) = (tmp(0, 2 * lo.bits), tmp(1, 2 * lo.bits));
                    pair(&mut sem.effects, old, lo, hi);
                    pair(&mut sem.effects, new, r(2)?, r(3)?);
                    sem.effects.push(Effect::AtomicCas {
                        expected_dst: old,
                        desired: Value::Reg(new),
                        addr,
                        bits: old.bits,
                    });
                    sem.effects.extend(halves(old, lo, hi));
                    return Some(sem);
                }
                "ldar" | "ldlar" | "ldapr" | "ldxr" | "ldaxr" => {
                    let dst = r(0)?;
                    let bits = if bits_override != 0 {
                        bits_override
                    } else {
                        dst.bits
                    };
                    Effect::AtomicLoad {
                        dst,
                        addr,
                        bits,
                        signed,
                    }
                }
                "stlr" | "stllr" => {
                    let val = r(0)?;
                    let bits = if bits_override != 0 {
                        bits_override
                    } else {
                        val.bits
                    };
                    Effect::AtomicStore {
                        status: None,
                        val: Value::Reg(val),
                        addr,
                        bits,
                    }
                }
                "stxr" | "stlxr" => {
                    let status = r(0)?;
                    let val = r(1)?;
                    let bits = if bits_override != 0 {
                        bits_override
                    } else {
                        val.bits
                    };
                    Effect::AtomicStore {
                        status: Some(status),
                        val: Value::Reg(val),
                        addr,
                        bits,
                    }
                }
                "cas" => {
                    let expected_dst = r(0)?;
                    let desired = v(1)?;
                    let bits = if bits_override != 0 {
                        bits_override
                    } else {
                        expected_dst.bits
                    };
                    Effect::AtomicCas {
                        expected_dst,
                        desired,
                        addr,
                        bits,
                    }
                }
                "swp" | "ldadd" | "ldclr" | "ldeor" | "ldset" | "ldsmax" | "ldsmin" | "ldumax"
                | "ldumin" | "stadd" | "stclr" | "steor" | "stset" | "stsmax" | "stsmin"
                | "stumax" | "stumin" => {
                    let is_st = base.starts_with("st");
                    let val = r(0)?;
                    let dst = if is_st { None } else { Some(r(1)?) };
                    let bits = if bits_override != 0 {
                        bits_override
                    } else {
                        dst.map_or(val.bits, |d| d.bits)
                    };
                    let op = match &base[2..] {
                        "p" => AtomicOp::Xchg,
                        "add" => AtomicOp::Add,
                        "clr" => AtomicOp::AndNot,
                        "eor" => AtomicOp::Xor,
                        "set" => AtomicOp::Or,
                        "smax" => AtomicOp::Max,
                        "smin" => AtomicOp::Min,
                        "umax" => AtomicOp::UMax,
                        "umin" => AtomicOp::UMin,
                        _ => return None,
                    };
                    Effect::AtomicRmw {
                        dst,
                        op,
                        val: Value::Reg(val),
                        addr,
                        bits,
                        signed: base.contains("smax") || base.contains("smin"),
                    }
                }
                _ => return None,
            }
        }
    };
    sem.effects.push(effect);
    Some(sem)
}
