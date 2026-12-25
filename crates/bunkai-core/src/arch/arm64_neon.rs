//! Packed NEON operations. Two lanes of integers or floating-point numbers are written out by the
//! callers in `arm64_lift.rs`; what works on more lanes is a call of a pure function with the name
//! of the ACLE intrinsic (`vceqq_u8`), as for x86 (ADR-0071). `bunkai-decomp` defines them.
//!
//! The forms on the high halves (`umull2`), by element (`mul v0.4s, v1.4s, v2.s[1]`) and the
//! structure loads are made of the plain operations.

use super::{
    Address, Binary, Effect, FloatOp, FloatUnary, Name, Reg, Touches, VEC_BASE, Value, bin,
    hex_or_dec, parse_bracket_addr, tmp, value, vec_lane, vec_reg,
};
use crate::lift::{Compare, Condition};

/// (mnemonic, intrinsic, type of the lanes): two operands and a result of the same lanes.
const SAME: &[(&str, &str, char)] = &[
    ("add", "add", 'u'),
    ("sub", "sub", 'u'),
    ("mul", "mul", 'u'),
    ("smax", "max", 's'),
    ("umax", "max", 'u'),
    ("smin", "min", 's'),
    ("umin", "min", 'u'),
    ("sabd", "abd", 's'),
    ("uabd", "abd", 'u'),
    ("shadd", "hadd", 's'),
    ("uhadd", "hadd", 'u'),
    ("srhadd", "rhadd", 's'),
    ("urhadd", "rhadd", 'u'),
    ("sqadd", "qadd", 's'),
    ("uqadd", "qadd", 'u'),
    ("sqsub", "qsub", 's'),
    ("uqsub", "qsub", 'u'),
    ("sshl", "shl", 's'),
    ("ushl", "shl", 'u'),
    ("cmeq", "ceq", 'u'),
    ("cmgt", "cgt", 's'),
    ("cmhi", "cgt", 'u'),
    ("cmge", "cge", 's'),
    ("cmhs", "cge", 'u'),
    ("cmlt", "clt", 's'),
    ("cmle", "cle", 's'),
    ("cmtst", "tst", 'u'),
    ("addp", "padd", 'u'),
    ("smaxp", "pmax", 's'),
    ("umaxp", "pmax", 'u'),
    ("sminp", "pmin", 's'),
    ("uminp", "pmin", 'u'),
    ("zip1", "zip1", 'u'),
    ("zip2", "zip2", 'u'),
    ("uzp1", "uzp1", 'u'),
    ("uzp2", "uzp2", 'u'),
    ("trn1", "trn1", 'u'),
    ("trn2", "trn2", 'u'),
    ("fadd", "add", 'f'),
    ("fsub", "sub", 'f'),
    ("fmul", "mul", 'f'),
    ("fdiv", "div", 'f'),
    ("fmax", "max", 'f'),
    ("fmin", "min", 'f'),
    ("fmaxnm", "maxnm", 'f'),
    ("fminnm", "minnm", 'f'),
    ("fabd", "abd", 'f'),
    ("fcmeq", "ceq", 'f'),
    ("fcmgt", "cgt", 'f'),
    ("fcmge", "cge", 'f'),
    ("fcmlt", "clt", 'f'),
    ("fcmle", "cle", 'f'),
    ("faddp", "padd", 'f'),
    ("fmaxp", "pmax", 'f'),
    ("fminp", "pmin", 'f'),
];

/// The destination is the first operand too.
const ACCUMULATE: &[(&str, &str, char)] = &[
    ("mla", "mla", 'u'),
    ("mls", "mls", 'u'),
    ("saba", "aba", 's'),
    ("uaba", "aba", 'u'),
    ("fmla", "fma", 'f'),
    ("fmls", "fms", 'f'),
];

/// The result has lanes twice as wide as those of the operands, which are halves of a register.
const LONG: &[(&str, &str, char)] = &[
    ("smull", "mull", 's'),
    ("umull", "mull", 'u'),
    ("pmull", "mull", 'p'),
    ("saddl", "addl", 's'),
    ("uaddl", "addl", 'u'),
    ("ssubl", "subl", 's'),
    ("usubl", "subl", 'u'),
    ("sabdl", "abdl", 's'),
    ("uabdl", "abdl", 'u'),
];

const LONG_ACCUMULATE: &[(&str, &str, char)] = &[
    ("smlal", "mlal", 's'),
    ("umlal", "mlal", 'u'),
    ("smlsl", "mlsl", 's'),
    ("umlsl", "mlsl", 'u'),
    ("sabal", "abal", 's'),
    ("uabal", "abal", 'u'),
];

/// The first operand is as wide as the result.
const WIDE: &[(&str, &str, char)] = &[
    ("saddw", "addw", 's'),
    ("uaddw", "addw", 'u'),
    ("ssubw", "subw", 's'),
    ("usubw", "subw", 'u'),
];

/// The result has lanes half as wide; the type is that of the operand.
const NARROW: &[(&str, &str, char)] = &[
    ("xtn", "movn", 'u'),
    ("sqxtn", "qmovn", 's'),
    ("uqxtn", "qmovn", 'u'),
    ("sqxtun", "qmovun", 's'),
    ("shrn", "shrn_n", 'u'),
    ("rshrn", "rshrn_n", 'u'),
    ("sqshrn", "qshrn_n", 's'),
    ("uqshrn", "qshrn_n", 'u'),
    ("sqshrun", "qshrun_n", 's'),
    ("addhn", "addhn", 'u'),
    ("subhn", "subhn", 'u'),
];

const ONE: &[(&str, &str, char)] = &[
    ("abs", "abs", 's'),
    ("neg", "neg", 's'),
    ("cnt", "cnt", 'u'),
    ("cls", "cls", 's'),
    ("clz", "clz", 'u'),
    ("rbit", "rbit", 'u'),
    ("rev16", "rev16", 'u'),
    ("rev32", "rev32", 'u'),
    ("rev64", "rev64", 'u'),
    ("fabs", "abs", 'f'),
    ("fneg", "neg", 'f'),
    ("fsqrt", "sqrt", 'f'),
    ("frintn", "rndn", 'f'),
    ("frinta", "rnda", 'f'),
    ("frintm", "rndm", 'f'),
    ("frintp", "rndp", 'f'),
    ("frintz", "rnd", 'f'),
    ("frintx", "rndx", 'f'),
    ("frinti", "rndi", 'f'),
];

/// An immediate after the operand.
const SHIFT: &[(&str, &str, char)] = &[
    ("shl", "shl_n", 'u'),
    ("sshr", "shr_n", 's'),
    ("ushr", "shr_n", 'u'),
    ("srshr", "rshr_n", 's'),
    ("urshr", "rshr_n", 'u'),
];

const SHIFT_ACCUMULATE: &[(&str, &str, char)] = &[
    ("ssra", "sra_n", 's'),
    ("usra", "sra_n", 'u'),
    ("sli", "sli_n", 'u'),
    ("sri", "sri_n", 'u'),
];

const ACROSS: &[(&str, &str, char)] = &[
    ("addv", "addv", 'u'),
    ("saddlv", "addlv", 's'),
    ("uaddlv", "addlv", 'u'),
    ("smaxv", "maxv", 's'),
    ("umaxv", "maxv", 'u'),
    ("sminv", "minv", 's'),
    ("uminv", "minv", 'u'),
    ("fmaxv", "maxv", 'f'),
    ("fminv", "minv", 'f'),
    ("fmaxnmv", "maxnmv", 'f'),
    ("fminnmv", "minnmv", 'f'),
];

fn find(table: &[(&str, &'static str, char)], m: &str) -> Option<(&'static str, char)> {
    table.iter().find(|t| t.0 == m).map(|t| (t.1, t.2))
}

/// `vceqq_u8`: the operation, `q` for operands of 128 bits, and the type of their lanes.
fn call(dst: Reg, op: &str, wide: bool, lanes: (char, u32), args: [Option<Value>; 3]) -> Effect {
    let q = if wide { "q" } else { "" };
    let (op, n) = op.strip_suffix("_n").map_or((op, ""), |op| (op, "_n"));
    let (t, bits) = lanes;
    super::call(
        Some(dst),
        &format!("v{op}{q}{n}_{t}{bits}"),
        args,
        Touches::Nothing,
    )
    .unwrap_or(Effect::Fence)
}

/// An operand: a register, or one lane of it repeated.
fn operand(out: &mut Vec<Effect>, s: &str, lanes: (u32, u32), k: u8) -> Option<Reg> {
    if let Some((r, ..)) = vec_reg(s) {
        return Some(r);
    }
    let (lane_bits, lanes) = lanes;
    let dst = tmp(k, lane_bits * lanes);
    if let Some((src, bits, lane)) = vec_lane(s) {
        let one = tmp(k, bits);
        out.push(Effect::SimdExtractLane {
            dst: one,
            src,
            lane_bits: bits,
            lane,
            signed: false,
        });
        repeat(out, dst, (lane_bits, lanes), Value::Reg(one));
        return Some(dst);
    }
    // `cmeq v0.4s, v1.4s, #0`
    if hex_or_dec(s) == Some(0) || s.trim_start_matches('#').parse() == Ok(0.0) {
        out.push(Effect::Move(dst, Value::Imm(0)));
        return Some(dst);
    }
    None
}

/// `dup`
pub(super) fn repeat(out: &mut Vec<Effect>, dst: Reg, (lane_bits, lanes): (u32, u32), src: Value) {
    out.push(if lanes <= 2 {
        Effect::SimdDup {
            dst,
            lane_bits,
            lanes,
            src,
        }
    } else {
        let src = match src {
            Value::Reg(r) => Value::Reg(Reg {
                bits: lane_bits,
                ..r
            }),
            v => v,
        };
        call(
            dst,
            "dup_n",
            dst.bits == 128,
            ('u', lane_bits),
            [Some(src), None, None],
        )
    });
}

/// The high half of a register, or the low one.
fn half(out: &mut Vec<Effect>, r: Reg, high: bool, k: u8) -> Reg {
    if !high {
        return Reg { bits: 64, ..r };
    }
    let dst = tmp(k, 64);
    out.push(Effect::SimdExtractLane {
        dst,
        src: r,
        lane_bits: 64,
        lane: 1,
        signed: false,
    });
    dst
}

/// AES, SHA-1 and SHA-256: (mnemonic, intrinsic, is the destination the first operand too?).
const CRYPTO: &[(&str, &str, bool)] = &[
    ("aese", "vaeseq_u8", true),
    ("aesd", "vaesdq_u8", true),
    ("aesmc", "vaesmcq_u8", false),
    ("aesimc", "vaesimcq_u8", false),
    ("sha256h", "vsha256hq_u32", true),
    ("sha256h2", "vsha256h2q_u32", true),
    ("sha256su0", "vsha256su0q_u32", true),
    ("sha256su1", "vsha256su1q_u32", true),
    ("sha1c", "vsha1cq_u32", true),
    ("sha1m", "vsha1mq_u32", true),
    ("sha1p", "vsha1pq_u32", true),
    ("sha1h", "vsha1h_u32", false),
    ("sha1su0", "vsha1su0q_u32", true),
    ("sha1su1", "vsha1su1q_u32", true),
];

fn crypto(m: &str, ops: &[&str]) -> Option<Vec<Effect>> {
    let &(_, name, first) = CRYPTO.iter().find(|c| c.0 == m)?;
    let regs: Vec<Reg> = ops
        .iter()
        .map(|s| vec_reg(s).map(|r| r.0).or_else(|| super::reg(s)))
        .collect::<Option<_>>()?;
    let mut args = [None; 3];
    for (arg, r) in args.iter_mut().zip(&regs[usize::from(!first)..]) {
        *arg = Some(Value::Reg(*r));
    }
    Some(vec![Effect::Call {
        dst: Some(*regs.first()?),
        name: Name::new(name)?,
        args,
        touches: Touches::Nothing,
    }])
}

pub(super) fn lower(m: &str, op_str: &str) -> Option<Vec<Effect>> {
    let mut out = Vec::new();
    if op_str.starts_with('{') || op_str.contains("{") {
        return structure(m, op_str);
    }
    let ops: Vec<&str> = op_str.split(',').map(str::trim).collect();
    if let Some(effects) = crypto(m, &ops) {
        return Some(effects);
    }
    let first = ops.first()?;
    let num = |k: usize| hex_or_dec(ops.get(k)?);
    let Some((dst, lane_bits, lanes)) = vec_reg(first) else {
        return scalar(m, &ops);
    };
    let wide = dst.bits == 128;
    let reg = |r: Reg| Some(Value::Reg(r));
    let same = (lane_bits, lanes);

    if let Some((op, t)) = find(SAME, m) {
        // these are written out (see `lower`)
        if lanes <= 2 && matches!(op, "add" | "sub" | "mul" | "div") {
            if vec_reg(ops.get(2)?).is_some() {
                return None;
            }
            let b = operand(&mut out, ops.get(2)?, same, 0)?;
            let a = vec_reg(ops.get(1)?)?.0;
            out.push(two_lanes(op, t, dst, same, a, b)?);
            return Some(out);
        }
        let a = operand(&mut out, ops.get(1)?, same, 0)?;
        let b = operand(&mut out, ops.get(2)?, same, 1)?;
        out.push(call(dst, op, wide, (t, lane_bits), [reg(a), reg(b), None]));
        return Some(out);
    }
    if let Some((op, t)) = find(ACCUMULATE, m) {
        let a = vec_reg(ops.get(1)?)?.0;
        let b = operand(&mut out, ops.get(2)?, same, 1)?;
        let args = [reg(dst), reg(a), reg(b)];
        out.push(call(dst, op, wide, (t, lane_bits), args));
        return Some(out);
    }
    if let Some((op, t)) = find(ONE, m) {
        let a = vec_reg(ops.get(1)?)?.0;
        out.push(call(dst, op, wide, (t, lane_bits), [reg(a), None, None]));
        return Some(out);
    }
    if let Some((op, t)) = find(SHIFT, m) {
        let a = vec_reg(ops.get(1)?)?.0;
        let n = Some(Value::Imm(num(2)?));
        out.push(call(dst, op, wide, (t, lane_bits), [reg(a), n, None]));
        return Some(out);
    }
    if let Some((op, t)) = find(SHIFT_ACCUMULATE, m) {
        let a = vec_reg(ops.get(1)?)?.0;
        let args = [reg(dst), reg(a), Some(Value::Imm(num(2)?))];
        out.push(call(dst, op, wide, (t, lane_bits), args));
        return Some(out);
    }
    match m {
        "saddlp" | "uaddlp" | "sadalp" | "uadalp" => {
            let (a, bits, _) = vec_reg(ops.get(1)?)?;
            let t = (m.chars().next()?, bits);
            out.push(if m.ends_with("dlp") {
                call(dst, "paddl", wide, t, [reg(a), None, None])
            } else {
                call(dst, "padal", wide, t, [reg(dst), reg(a), None])
            });
            return Some(out);
        }
        "scvtf" | "ucvtf" | "fcvtzs" | "fcvtzu" | "fcvtns" | "fcvtnu" | "fcvtas" | "fcvtau"
        | "fcvtms" | "fcvtmu" | "fcvtps" | "fcvtpu"
            if ops.len() == 2 =>
        {
            let a = vec_reg(ops.get(1)?)?.0;
            let q = if wide { "q" } else { "" };
            let (how, to, from) = match m.strip_prefix("fcvt") {
                Some(k) => {
                    let mode = if k.starts_with('z') { "" } else { &k[..1] };
                    (mode, k.chars().nth(1)?, 'f')
                }
                None => ("", 'f', m.chars().next()?),
            };
            let name = format!("vcvt{how}{q}_{to}{lane_bits}_{from}{lane_bits}");
            out.push(Effect::Call {
                dst: Some(dst),
                name: Name::new(&name)?,
                args: [reg(a), None, None],
                touches: Touches::Nothing,
            });
            return Some(out);
        }
        "sdot" | "udot" => {
            let a = vec_reg(ops.get(1)?)?.0;
            // `v2.4b[1]`: four bytes, the same for every lane
            let b = ops.get(2)?.replace(".4b[", ".s[");
            let b = operand(&mut out, &b, same, 1)?;
            let t = (m.chars().next()?, lane_bits);
            let args = [reg(dst), reg(a), reg(b)];
            out.push(call(dst, "dot", wide, t, args));
            return Some(out);
        }
        "ext" => {
            let (a, b) = (vec_reg(ops.get(1)?)?.0, vec_reg(ops.get(2)?)?.0);
            let n = Some(Value::Imm(num(3)?));
            out.push(call(dst, "ext", wide, ('u', 8), [reg(a), reg(b), n]));
            return Some(out);
        }
        _ => {}
    }
    // from here on the operands are wider or narrower than the result; `…2` takes or makes the
    // high half
    let (m, high) = match m.strip_suffix('2') {
        Some(m) => (m, true),
        None => (m, false),
    };
    if let Some((op, t)) = find(NARROW, m) {
        let (a, bits, _) = vec_reg(ops.get(1)?)?;
        let second = match ops.get(2) {
            None => None,
            Some(s) => Some(match vec_reg(s) {
                Some((b, ..)) => Value::Reg(b),
                None => Value::Imm(num(2)?),
            }),
        };
        let low = if high { tmp(0, 64) } else { dst };
        out.push(call(low, op, false, (t, bits), [reg(a), second, None]));
        if high {
            out.push(Effect::SimdInsertLane {
                dst,
                lane_bits: 64,
                lane: 1,
                src: Value::Reg(low),
            });
        }
        return Some(out);
    }
    if matches!(m, "sshll" | "ushll" | "shll" | "sxtl" | "uxtl") {
        let (a, bits, _) = vec_reg(ops.get(1)?)?;
        let a = half(&mut out, a, high, 0);
        let t = if m.starts_with('s') && m != "shll" {
            's'
        } else {
            'u'
        };
        let n = if ops.len() > 2 { num(2)? } else { 0 };
        out.push(if n == 0 {
            call(dst, "movl", false, (t, bits), [reg(a), None, None])
        } else {
            let n = Some(Value::Imm(n));
            call(dst, "shll_n", false, (t, bits), [reg(a), n, None])
        });
        return Some(out);
    }
    if let Some((op, t)) = find(WIDE, m) {
        let a = vec_reg(ops.get(1)?)?.0;
        let (b, bits, _) = vec_reg(ops.get(2)?)?;
        let b = half(&mut out, b, high, 1);
        out.push(call(dst, op, false, (t, bits), [reg(a), reg(b), None]));
        return Some(out);
    }
    let accumulate = find(LONG_ACCUMULATE, m);
    let (op, t) = accumulate.or_else(|| find(LONG, m))?;
    let (a, bits, count) = vec_reg(ops.get(1)?)?;
    let a = half(&mut out, a, high, 0);
    let b = match vec_reg(ops.get(2)?) {
        Some((b, ..)) => half(&mut out, b, high, 1),
        // one lane repeated: the halves are the same
        None => Reg {
            bits: 64,
            ..operand(&mut out, ops.get(2)?, (bits, count), 1)?
        },
    };
    out.push(if accumulate.is_some() {
        call(dst, op, false, (t, bits), [reg(dst), reg(a), reg(b)])
    } else {
        call(dst, op, false, (t, bits), [reg(a), reg(b), None])
    });
    Some(out)
}

/// `add` / `fmul` … of at most two lanes
fn two_lanes(
    op: &str,
    t: char,
    dst: Reg,
    (lane_bits, lanes): (u32, u32),
    a: Reg,
    b: Reg,
) -> Option<Effect> {
    Some(if t == 'f' {
        Effect::SimdFloatBinary {
            dst,
            op: match op {
                "add" => FloatOp::Add,
                "sub" => FloatOp::Sub,
                "mul" => FloatOp::Mul,
                "div" => FloatOp::Div,
                _ => return None,
            },
            lane_bits,
            lanes,
            a,
            b,
        }
    } else {
        Effect::SimdBinary {
            dst,
            op: match op {
                "add" => Binary::Add,
                "sub" => Binary::Sub,
                "mul" => Binary::Mul,
                _ => return None,
            },
            lane_bits,
            lanes,
            a,
            b: Value::Reg(b),
        }
    })
}

/// A vector register in, a scalar one out; and operations on the `d` registers.
fn scalar(m: &str, ops: &[&str]) -> Option<Vec<Effect>> {
    let mut out = Vec::new();
    let dst = super::reg(ops.first()?)?;
    if dst.id < VEC_BASE {
        return None;
    }
    let bits = dst.bits;
    if let Some((src, lane_bits, _)) = vec_reg(ops.get(1)?) {
        if matches!(
            m,
            "addp" | "faddp" | "fmaxp" | "fminp" | "fmaxnmp" | "fminnmp"
        ) {
            for lane in 0..2 {
                out.push(Effect::SimdExtractLane {
                    dst: tmp(lane as u8, lane_bits),
                    src,
                    lane_bits,
                    lane,
                    signed: false,
                });
            }
            let (a, b) = (Value::Reg(tmp(0, bits)), Value::Reg(tmp(1, bits)));
            out.push(if m == "addp" {
                bin(Some(dst), Binary::Add, bits, a, b, false)
            } else {
                Effect::FloatBinary {
                    dst,
                    op: match m {
                        "faddp" => FloatOp::Add,
                        "fmaxp" | "fmaxnmp" => FloatOp::Max,
                        _ => FloatOp::Min,
                    },
                    bits,
                    a,
                    b,
                }
            });
            return Some(out);
        }
        let (op, t) = find(ACROSS, m)?;
        let args = [Some(Value::Reg(src)), None, None];
        out.push(call(dst, op, src.bits == 128, (t, lane_bits), args));
        return Some(out);
    }
    // `fmul d0, d1, v2.d[0]`
    if let Some((src, lane_bits, lane)) = ops.get(2).and_then(|s| vec_lane(s)) {
        let a = Value::Reg(super::reg(ops.get(1)?)?);
        let b = tmp(0, lane_bits);
        out.push(Effect::SimdExtractLane {
            dst: b,
            src,
            lane_bits,
            lane,
            signed: false,
        });
        let b = Value::Reg(b);
        out.push(match m {
            "fmul" => Effect::FloatBinary {
                dst,
                op: FloatOp::Mul,
                bits,
                a,
                b,
            },
            "fmla" | "fmls" => Effect::FloatMulAdd {
                dst,
                bits,
                a,
                b,
                addend: Value::Reg(dst),
                neg_mul: m == "fmls",
                neg_acc: false,
            },
            _ => return None,
        });
        return Some(out);
    }
    let a = value(ops.get(1)?)?;
    let b = ops.get(2).and_then(|s| value(s));
    let shift = |op| Some(bin(Some(dst), op, bits, a, b?, false));
    let compare = |pred| {
        Some(Effect::Select(
            dst,
            Condition::Compare(pred, bits, a, b?),
            Value::Imm(-1),
            Value::Imm(0),
        ))
    };
    let effect = match m {
        "shl" => shift(Binary::Shl)?,
        "ushr" | "sshr" if b.is_some_and(|b| matches!(b, Value::Imm(64))) => {
            if m == "ushr" {
                Effect::Move(dst, Value::Imm(0))
            } else {
                bin(Some(dst), Binary::Sar, bits, a, Value::Imm(63), false)
            }
        }
        "ushr" => shift(Binary::Shr)?,
        "sshr" => shift(Binary::Sar)?,
        "cmeq" => compare(Compare::Eq)?,
        "cmgt" => compare(Compare::Gt)?,
        "cmge" => compare(Compare::Ge)?,
        "cmlt" => compare(Compare::Lt)?,
        "cmle" => compare(Compare::Le)?,
        "cmhi" => compare(Compare::Ugt)?,
        "cmhs" => compare(Compare::Uge)?,
        "fabd" => {
            out.push(Effect::FloatBinary {
                dst,
                op: FloatOp::Sub,
                bits,
                a,
                b: b?,
            });
            Effect::FloatUnary {
                dst,
                op: FloatUnary::Abs,
                bits,
                src: Value::Reg(dst),
            }
        }
        _ => return None,
    };
    out.push(effect);
    Some(out)
}

/// `ld1` … `st4`, and table look-ups: operands in braces.
fn structure(m: &str, op_str: &str) -> Option<Vec<Effect>> {
    let mut out = Vec::new();
    let (before, rest) = op_str.split_once('{')?;
    let (list, after) = rest.split_once('}')?;
    let names: Vec<&str> = list.split(',').map(str::trim).collect();
    if m == "tbl" || m == "tbx" {
        let (dst, ..) = vec_reg(before.trim().trim_end_matches(','))?;
        let index = vec_reg(after.trim_start_matches(','))?.0;
        let regs: Vec<Reg> = names
            .iter()
            .map(|n| vec_reg(n).map(|r| r.0))
            .collect::<Option<_>>()?;
        // three or four registers: two look-ups, the second with the index less 32. What is out of
        // the range of one is 0
        if let ("tbl", [a, b, rest @ ..]) = (m, regs.as_slice())
            && !rest.is_empty()
        {
            let wide = dst.bits == 128;
            let [low, by, above] = [tmp(0, dst.bits), tmp(1, dst.bits), tmp(2, dst.bits)];
            let v = |r: Reg| Some(Value::Reg(r));
            let two = |out: &mut Vec<Effect>, dst, a: Reg, b: Option<&Reg>, index| {
                out.push(match b {
                    Some(b) => call(dst, "qtbl2", wide, ('u', 8), [v(a), v(*b), v(index)]),
                    None => call(dst, "qtbl1", wide, ('u', 8), [v(a), v(index), None]),
                });
            };
            two(&mut out, low, *a, Some(b), index);
            repeat(&mut out, by, (8, dst.bits / 8), Value::Imm(32));
            let args = [v(index), v(by), None];
            out.push(call(by, "sub", wide, ('u', 8), args));
            two(&mut out, above, *rest.first()?, rest.get(1), by);
            let bits = dst.bits;
            let (low, above) = (Value::Reg(low), Value::Reg(above));
            out.push(bin(Some(dst), Binary::Or, bits, low, above, false));
            return Some(out);
        }
        let index = Some(Value::Reg(index));
        let (op, args) = match (m, regs.as_slice()) {
            ("tbl", [t]) => ("qtbl1", [Some(Value::Reg(*t)), index, None]),
            ("tbl", [t, u]) => ("qtbl2", [Some(Value::Reg(*t)), Some(Value::Reg(*u)), index]),
            ("tbx", [t]) => (
                "qtbx1",
                [Some(Value::Reg(dst)), Some(Value::Reg(*t)), index],
            ),
            _ => return None,
        };
        out.push(call(dst, op, dst.bits == 128, ('u', 8), args));
        return Some(out);
    }
    let load = m.starts_with("ld");
    let count: usize = m.get(2..3)?.parse().ok()?;
    let (lane, address) = match after.trim_start().strip_prefix('[') {
        // `{v0.s}[1], [x0]`
        Some(a) if !after.trim_start().starts_with("[x") && !after.starts_with("[sp") => {
            let (lane, rest) = a.split_once(']')?;
            (Some(lane), rest.split_once('[')?.1)
        }
        _ => (None, after.split_once('[')?.1),
    };
    let (address, pre, post) = parse_bracket_addr(address, false)?;
    let Address::Base(base, off) = address else {
        return None;
    };
    out.extend(pre);
    let at = |bytes: u32| Address::Base(base, off + i64::from(bytes));

    if let Some(lane) = lane {
        // one lane of each register
        for (k, n) in names.iter().enumerate() {
            let (r, bits, lane) = vec_lane(&format!("{n}[{lane}]"))?;
            let one = tmp(0, bits);
            let addr = at(k as u32 * bits / 8);
            if load {
                out.push(Effect::Load(one, addr, bits, false));
                out.push(Effect::SimdInsertLane {
                    dst: r,
                    lane_bits: bits,
                    lane,
                    src: Value::Reg(one),
                });
            } else {
                out.push(Effect::SimdExtractLane {
                    dst: one,
                    src: r,
                    lane_bits: bits,
                    lane,
                    signed: false,
                });
                out.push(Effect::Store(Value::Reg(one), addr, bits));
            }
        }
        out.extend(post);
        return Some(out);
    }
    let vectors: Vec<(Reg, u32, u32)> = names.iter().map(|n| vec_reg(n)).collect::<Option<_>>()?;
    let &(Reg { bits: total, .. }, lane_bits, lanes) = vectors.first()?;
    if m.ends_with('r') {
        for (k, &(r, ..)) in vectors.iter().enumerate() {
            let one = tmp(0, lane_bits);
            out.push(Effect::Load(
                one,
                at(k as u32 * lane_bits / 8),
                lane_bits,
                false,
            ));
            repeat(&mut out, r, (lane_bits, lanes), Value::Reg(one));
        }
        out.extend(post);
        return Some(out);
    }
    let regs: Vec<Reg> = vectors.iter().map(|v| v.0).collect();
    let mix = |out: &mut Vec<Effect>, op: &str, dst: Reg, a: Reg, b: Reg| {
        let args = [Some(Value::Reg(a)), Some(Value::Reg(b)), None];
        out.push(call(dst, op, total == 128, ('u', lane_bits), args));
    };
    let t = |k: u8| tmp(k, total);
    let slot = |k: usize| at(k as u32 * total / 8);
    if load {
        for (k, &r) in regs.iter().enumerate() {
            out.push(Effect::Load(r, slot(k), total, false));
        }
    }
    match (load, count, regs.as_slice()) {
        (true, 1, _) => {}
        (false, 1, _) => {
            for (k, &r) in regs.iter().enumerate() {
                out.push(Effect::Store(Value::Reg(r), slot(k), total));
            }
        }
        (true, 2, &[a, b]) => {
            mix(&mut out, "uzp1", t(0), a, b);
            mix(&mut out, "uzp2", b, a, b);
            out.push(Effect::Move(a, Value::Reg(t(0))));
        }
        (false, 2, &[a, b]) => {
            mix(&mut out, "zip1", t(0), a, b);
            mix(&mut out, "zip2", t(1), a, b);
            for k in 0..2 {
                out.push(Effect::Store(Value::Reg(t(k)), slot(k.into()), total));
            }
        }
        (_, 3, &[a, b, c]) => {
            let kinds = if load {
                ["ld3a", "ld3b", "ld3c"]
            } else {
                ["st3a", "st3b", "st3c"]
            };
            let args = [a, b, c].map(|r| Some(Value::Reg(r)));
            for (k, op) in (0..).zip(kinds) {
                out.push(call(t(k), op, total == 128, ('u', lane_bits), args));
            }
            for (k, r) in (0..).zip([a, b, c]) {
                out.push(if load {
                    Effect::Move(r, Value::Reg(t(k)))
                } else {
                    Effect::Store(Value::Reg(t(k)), slot(k.into()), total)
                });
            }
        }
        (true, 4, &[a, b, c, d]) => {
            mix(&mut out, "uzp1", t(0), a, b);
            mix(&mut out, "uzp1", t(1), c, d);
            mix(&mut out, "uzp2", t(2), a, b);
            mix(&mut out, "uzp2", t(3), c, d);
            mix(&mut out, "uzp1", a, t(0), t(1));
            mix(&mut out, "uzp2", c, t(0), t(1));
            mix(&mut out, "uzp1", b, t(2), t(3));
            mix(&mut out, "uzp2", d, t(2), t(3));
        }
        (false, 4, &[a, b, c, d]) => {
            mix(&mut out, "zip1", t(0), a, c);
            mix(&mut out, "zip2", t(1), a, c);
            mix(&mut out, "zip1", t(2), b, d);
            mix(&mut out, "zip2", t(3), b, d);
            for (k, (op, x, y)) in [
                ("zip1", 0, 2),
                ("zip2", 0, 2),
                ("zip1", 1, 3),
                ("zip2", 1, 3),
            ]
            .into_iter()
            .enumerate()
            {
                mix(&mut out, op, t(4), t(x), t(y));
                out.push(Effect::Store(Value::Reg(t(4)), slot(k), total));
            }
        }
        _ => return None,
    }
    out.extend(post);
    Some(out)
}
