use crate::disasm::{Insn, hex_or_dec};
use crate::lift::{
    Address, AtomicOp, Binary, Condition, Effect, FloatOp, FloatUnary, Reg, Registers, Semantics,
    Unary, Value,
};

pub(super) const REGISTERS: Registers = Registers {
    bits: 64,
    names: &[
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
        "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26",
        "x27", "x28", "x29", "x30", "sp", "xzr", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
        "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20",
        "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
    ],
    sp: 31,
    zero: 32,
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
    for (j, r) in regs.into_iter().enumerate() {
        let addr = if j == 0 {
            address
        } else {
            let Address::Base(base, n) = address else {
                return None;
            };
            Address::Base(base, n.checked_add(i64::from(bits / 8))?)
        };
        // A paired load computes both addresses before modifying either register.
        if pair && load && matches!(addr, Address::Base(base, _) if r.id == base.id) {
            return None;
        }
        effects.push(if load {
            Effect::Load(r, addr, bits, signed)
        } else {
            Effect::Store(Value::Reg(r), addr, bits)
        });
    }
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

pub(super) fn lower(i: &Insn) -> Option<Semantics> {
    let m = i.mnemonic.as_str();
    let ops: Vec<_> = i.op_str.split(',').map(str::trim).collect();
    let r = |k: usize| reg(ops.get(k)?);
    let num = |k: usize| hex_or_dec(ops.get(k)?);
    let v = |k: usize| value(ops.get(k)?);
    let mut sem = Semantics::effects(Vec::new());
    let effect = match m {
        "nop" | "bti" | "b" | "bl" | "ret" | "retaa" | "retab" | "brk" | "udf" | "clrex"
        | "hint" | "paciasp" | "autiasp" | "paciaz" | "autiaz" | "pacibsp" | "autibsp" => {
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
                if ops.get(1).and_then(|o| vec_lane(o)).is_some() {
                    return None;
                }
                Effect::SimdInsertLane {
                    dst: d,
                    lane_bits,
                    lane,
                    src: v(1)?,
                }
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
            let imm = u64::try_from(num(1)?).ok()?;
            let lsl = match ops.get(2) {
                Some(s) => {
                    let (Binary::Shl, amt) = shift(s)? else {
                        return None;
                    };
                    amt
                }
                None => 0,
            };
            let (dst, lane_bits, lanes) = if let Some(vr) = vec_reg(ops.first()?) {
                vr
            } else {
                let dr = r(0)?;
                if dr.id < VEC_BASE {
                    return None;
                }
                (dr, dr.bits, 1)
            };
            let pat = broadcast_byte_pattern(lane_bits, lanes, imm, lsl)?;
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
            bin(
                None,
                op,
                r(0)?.bits,
                v(0)?,
                shifted(ops.get(1)?, ops.get(2))?,
                true,
            )
        }
        "add" | "adds" | "sub" | "subs" | "and" | "ands" | "orr" | "eor" | "bic" | "bics"
        | "orn" | "eon" | "mul" | "lsl" | "lsr" | "asr" | "ror" | "udiv" | "sdiv" | "smulh"
        | "umulh" => {
            if let (Some((d, lb, lanes)), Some((a, _, _))) =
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
                    // `bic` / `orn` / `eon` complement `rhs`; materialize into `dst` if `dst != rn`.
                    // When `dst == rn`, compute complement in place via `Binary(Xor, rhs, -1)`? Not safe if `dst == rn`!
                    // Handle via temp negation only when rhs is Value::Imm or `dst != rn`; wait: `dst` can safely hold `~rhs` only if `v(1)` isn't `dst`, or if `Value::Imm(k)`.
                    let inv = match rhs {
                        Value::Imm(k) => Value::Imm(!k),
                        other => {
                            if matches!(v(1)?, Value::Reg(rn) if rn.id == dst.id)
                                || matches!(other, Value::Reg(rm) if rm.id == dst.id)
                            {
                                // Use a scratch register id? Keep it simple: only invert non-aliasing registers cleanly using an un-clobbered temp slot is unsafe; fallback.
                                return None;
                            }
                            sem.effects.push(Effect::Unary {
                                dst,
                                op: Unary::Not,
                                bits: dst.bits,
                                src: other,
                                signed: false,
                            });
                            Value::Reg(dst)
                        }
                    };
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
                    bin(
                        Some(dst),
                        op,
                        dst.bits,
                        v(1)?,
                        rhs,
                        matches!(m, "adds" | "subs" | "ands"),
                    )
                }
            }
        }
        "adc" | "adcs" => Effect::AddWithCarry {
            dst: r(0)?,
            a: v(1)?,
            b: v(2)?,
            flags: m == "adcs",
        },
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
        "cset" | "csetm" => Effect::Select(
            r(0)?,
            cc(ops.get(1)?)?,
            Value::Imm(if m == "cset" { 1 } else { -1 }),
            Value::Imm(0),
        ),
        // ---- Floating-point
        "fmov" => {
            let dst = r(0)?;
            let src = float_value(ops.get(1)?, dst.bits)?;
            Effect::Move(dst, src)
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
        "scvtf" | "ucvtf" if ops.len() == 2 => {
            let (dst, src) = (r(0)?, r(1)?);
            Effect::IntToFloat {
                dst,
                src: Value::Reg(src),
                src_bits: src.bits,
                dst_bits: dst.bits,
                signed: m == "scvtf",
            }
        }
        "fcvtzs" | "fcvtzu" | "fcvtas" | "fcvtau" | "fcvtms" | "fcvtmu" | "fcvtps" | "fcvtpu"
        | "fcvtns" | "fcvtnu"
            if ops.len() == 2 =>
        {
            let (dst, src) = (r(0)?, r(1)?);
            Effect::FloatToInt {
                dst,
                src: Value::Reg(src),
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
                let scratch = Reg {
                    id: if dst.id == sr.id { return None } else { dst.id },
                    bits: slb,
                };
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
        "ins" => {
            let (dst, lane_bits, lane) = vec_lane(ops.first()?)?;
            if ops.get(1).and_then(|o| vec_lane(o)).is_some() {
                return None;
            }
            Effect::SimdInsertLane {
                dst,
                lane_bits,
                lane,
                src: v(1)?,
            }
        }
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
            match base {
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
