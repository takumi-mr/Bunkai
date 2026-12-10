use crate::disasm::{Insn, hex_or_dec};
use crate::lift::{Address, Binary, Condition, Effect, Reg, Registers, Semantics, Value};

pub(super) const REGISTERS: Registers = Registers {
    bits: 64,
    names: &[
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
        "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26",
        "x27", "x28", "x29", "x30", "sp",
    ],
    sp: 31,
    zero: 32,
    args: &[0, 1, 2, 3, 4, 5, 6, 7],
    clobbered: &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 30,
    ],
};

fn reg(s: &str) -> Option<Reg> {
    let (id, bits) = match s {
        "sp" => (31, 64),
        "wsp" => (31, 32),
        "xzr" => (32, 64),
        "wzr" => (32, 32),
        "fp" => (29, 64),
        "lr" => (30, 64),
        _ => {
            let bits = match s.as_bytes().first()? {
                b'x' => 64,
                b'w' => 32,
                _ => return None,
            };
            let id = s[1..].parse().ok()?;
            if id > 30 {
                return None;
            }
            (id, bits)
        }
    };
    Some(Reg { id, bits })
}

fn value(s: &str) -> Option<Value> {
    reg(s)
        .map(Value::Reg)
        .or_else(|| hex_or_dec(s).map(Value::Imm))
}

fn shift(s: &str) -> Option<(Binary, u32)> {
    let (op, amount) = s.split_once(' ')?;
    let op = match op {
        "lsl" => Binary::Shl,
        "lsr" => Binary::Shr,
        "asr" => Binary::Sar,
        _ => return None,
    };
    Some((op, hex_or_dec(amount)?.try_into().ok()?))
}

fn shifted(s: &str, modifier: Option<&&str>) -> Option<Value> {
    let v = value(s)?;
    let Some(modifier) = modifier else {
        return Some(v);
    };
    let (op, amount) = shift(modifier)?;
    match (v, op) {
        (Value::Imm(n), Binary::Shl) => Some(Value::Imm(n.checked_shl(amount)?)),
        (Value::Reg(r), _) if amount < r.bits => Some(Value::Shift(r, op, amount)),
        _ => None,
    }
}

fn cc(s: &str) -> Option<Condition> {
    let code = match s {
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
    };
    Some(Condition::Nzcv(code))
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
    let mut effects = Vec::new();
    let mut update_after = None;
    let address = match addr {
        Some(addr) => {
            let (inside, suffix) = addr.split_once(']')?;
            let parts: Vec<_> = inside.split(',').map(str::trim).collect();
            let base = reg(parts.first()?)?;
            let offset = match parts.get(1) {
                Some(s) => hex_or_dec(s).and_then(|n| n.try_into().ok()),
                None => Some(0),
            };
            match (suffix.trim(), offset) {
                ("!", Some(n)) if parts.len() <= 2 => {
                    effects.push(bin(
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
                    let scale = if let Some(modifier) = parts.get(2) {
                        let (Binary::Shl, scale) = shift(modifier)? else {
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
                (post, Some(0)) if parts.len() == 1 => {
                    let n = hex_or_dec(post.strip_prefix(',')?.trim())?;
                    update_after = Some(bin(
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
            }
        }
        None if load && !pair => Address::Absolute(i.mem_ref.or_else(|| {
            i.op_str
                .split_once(',')
                .and_then(|(_, s)| hex_or_dec(s))
                .map(|n| n as u64)
        })?),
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

pub(super) fn lower(i: &Insn) -> Option<Semantics> {
    let m = i.mnemonic.as_str();
    let ops: Vec<_> = i.op_str.split(',').map(str::trim).collect();
    let r = |k: usize| reg(ops.get(k)?);
    let v = |k: usize| value(ops.get(k)?);
    let mut sem = Semantics::effects(Vec::new());
    let effect = match m {
        "nop" | "bti" | "b" | "bl" | "ret" | "brk" | "udf" => return Some(sem),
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
            let bit: u32 = hex_or_dec(ops.get(1)?)?.try_into().ok()?;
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
        "mov" => Effect::Move(r(0)?, v(1)?),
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
            Effect::Insert(r, hex_or_dec(ops.get(1)?)?.try_into().ok()?, amount)
        }
        "sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" => {
            let bits = match m.as_bytes()[3] {
                b'b' => 8,
                b'h' => 16,
                _ => 32,
            };
            Effect::Extend(r(0)?, v(1)?, bits, m.starts_with('s'))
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
        "add" | "adds" | "sub" | "subs" | "and" | "ands" | "orr" | "eor" | "mul" | "lsl"
        | "lsr" | "asr" => {
            let op = match m {
                "add" | "adds" => Binary::Add,
                "sub" | "subs" => Binary::Sub,
                "and" | "ands" => Binary::And,
                "orr" => Binary::Or,
                "eor" => Binary::Xor,
                "mul" => Binary::Mul,
                "lsl" => Binary::Shl,
                "lsr" => Binary::Shr,
                _ => Binary::Sar,
            };
            let dst = r(0)?;
            bin(
                Some(dst),
                op,
                dst.bits,
                v(1)?,
                shifted(ops.get(2)?, ops.get(3))?,
                matches!(m, "adds" | "subs" | "ands"),
            )
        }
        "madd" | "msub" => Effect::MultiplyAdd(r(0)?, v(1)?, v(2)?, v(3)?, m == "msub"),
        "csel" => Effect::Select(r(0)?, cc(ops.get(3)?)?, v(1)?, v(2)?),
        "cset" | "csetm" => Effect::Select(
            r(0)?,
            cc(ops.get(1)?)?,
            Value::Imm(if m == "cset" { 1 } else { -1 }),
            Value::Imm(0),
        ),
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
        _ => return None,
    };
    sem.effects.push(effect);
    Some(sem)
}
