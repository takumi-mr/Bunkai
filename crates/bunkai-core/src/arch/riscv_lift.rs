use crate::Arch;
use crate::disasm::{Insn, hex_or_dec};
use crate::lift::{
    Address, AtomicOp, Binary, Compare, Condition, Effect, FloatCompare, FloatOp, FloatUnary, Name,
    Reg, Registers, Semantics, Touches, Unary, Value,
};

const VEC_BASE: u8 = 32;

pub(super) fn registers(arch: Arch) -> Registers {
    Registers {
        bits: if arch == Arch::RiscV32 { 32 } else { 64 },
        names: &[
            "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3",
            "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
            "t3", "t4", "t5", "t6", "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0",
            "fs1", "fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4",
            "fs5", "fs6", "fs7", "fs8", "fs9", "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
            "scratch0", "scratch1", "scratch2",
        ],
        sp: 2,
        zero: 0,
        scratch: 64,
        vec_base: VEC_BASE,
        vec_bits: 64,
        args: &[10, 11, 12, 13, 14, 15, 16, 17],
        fp_args: &[42, 43, 44, 45, 46, 47, 48, 49],
        // GPRs precede FP registers so tests checking `store i64 undef, ptr %ra` etc. see them first.
        clobbered: &[
            1, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
            39, 42, 43, 44, 45, 46, 47, 48, 49, 60, 61, 62, 63,
        ],
    }
}

fn reg(s: &str, regs: Registers) -> Option<Reg> {
    let id = match s {
        "fp" => 8,
        s if s.starts_with('x') => {
            let id: u8 = s[1..].parse().ok()?;
            if id >= 32 {
                return None;
            }
            id
        }
        _ => regs.names[..32].iter().position(|n| *n == s)? as u8,
    };
    Some(Reg {
        id,
        bits: regs.bits,
    })
}

fn freg(s: &str, bits: u32, regs: Registers) -> Option<Reg> {
    let id = if let Some(rest) = s.strip_prefix('f')
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        let n: u8 = rest.parse().ok()?;
        if n >= 32 {
            return None;
        }
        VEC_BASE + n
    } else {
        let pos = regs.names[32..].iter().position(|n| *n == s)?;
        VEC_BASE + pos as u8
    };
    Some(Reg { id, bits })
}

fn addr(s: &str, regs: Registers) -> Option<Address> {
    let (off, base) = s.strip_suffix(')')?.split_once('(')?;
    let off = if off.is_empty() {
        0
    } else {
        hex_or_dec(off)?.try_into().ok()?
    };
    Some(Address::Base(reg(base, regs)?, off))
}

fn encoded_upper(n: i128) -> i128 {
    i128::from(((n as u32 & 0xf_ffff) << 12) as i32)
}

fn is_rounding_mode(s: &str) -> bool {
    matches!(s, "rne" | "rtz" | "rdn" | "rup" | "rmm" | "dyn")
}

/// The control and status registers user code reads and writes.
fn state_register(name: &str) -> Option<&'static str> {
    Some(match name {
        "fcsr" | "csr" => "fcsr",
        "frm" | "rm" => "frm",
        "fflags" | "flags" => "fflags",
        "cycle" => "cycle",
        "time" => "time",
        "instret" => "instret",
        "vlenb" => "vlenb",
        _ => return None,
    })
}

/// `__read_frm()` / `__write_frm(v)`
fn state_call(dst: Option<Reg>, what: &str, csr: &str, arg: Option<Value>) -> Option<Effect> {
    Some(Effect::Call {
        dst,
        name: Name::new(&format!("__{what}_{csr}"))?,
        args: [arg, None, None],
        touches: Touches::Processor,
    })
}

fn atomic_bits(suffix: &str) -> Option<u32> {
    match suffix {
        "w" => Some(32),
        "d" => Some(64),
        _ => None,
    }
}

pub(super) fn lower(i: &Insn, regs: Registers) -> Option<Semantics> {
    let word = regs.bits;
    let m = i.mnemonic.as_str();
    let mut ops: Vec<&str> = i.op_str.split(',').map(str::trim).collect();
    let mut rounding = "dyn";
    if m.starts_with('f') && m.contains('.') && ops.last().is_some_and(|s| is_rounding_mode(s)) {
        rounding = ops.pop()?;
    }
    let tmp = |k: u8, bits: u32| Reg {
        id: regs.scratch + k,
        bits,
    };
    let r = |k: usize| reg(ops.get(k)?, regs);
    let num = |k: usize| hex_or_dec(ops.get(k)?);
    let v = |k: usize| r(k).map(Value::Reg).or_else(|| num(k).map(Value::Imm));
    let mut sem = Semantics::effects(Vec::new());
    let effect = match m {
        "nop" | "c.nop" | "ret" | "j" | "c.j" | "c.jal" | "jal" | "call" | "ebreak"
        | "c.ebreak" | "unimp" | "c.unimp" => return Some(sem),
        "fence" | "fence.i" | "fence.tso" => Effect::Fence,
        "jr" | "c.jr" | "c.jalr" | "jalr" => {
            let last = *ops.last()?;
            sem.indirect = Some(if let Some(address) = addr(last, regs) {
                address
            } else if ops.len() >= 2
                && let Some(off) = num(ops.len() - 1)
            {
                Address::Base(r(ops.len() - 2)?, off.try_into().ok()?)
            } else {
                Address::Base(reg(last, regs)?, 0)
            });
            return Some(sem);
        }
        "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "beqz" | "bnez" | "blez" | "bgez"
        | "bltz" | "bgtz" | "c.beqz" | "c.bnez" => {
            let pred = match m {
                "beq" | "beqz" | "c.beqz" => Compare::Eq,
                "bne" | "bnez" | "c.bnez" => Compare::Ne,
                "blt" | "bltz" => Compare::Lt,
                "bge" | "bgez" => Compare::Ge,
                "bltu" => Compare::Ult,
                "bgeu" => Compare::Uge,
                "blez" => Compare::Le,
                _ => Compare::Gt,
            };
            let rhs = if m.ends_with('z') {
                Value::Imm(0)
            } else {
                v(1)?
            };
            sem.condition = Some(Condition::Compare(pred, word, v(0)?, rhs));
            return Some(sem);
        }
        "mv" | "c.mv" | "li" | "c.li" => Effect::Move(r(0)?, v(1)?),
        "lui" | "c.lui" => Effect::Move(r(0)?, Value::Imm(encoded_upper(num(1)?))),
        "auipc" => Effect::Move(
            r(0)?,
            Value::Imm(i128::from(i.addr) + encoded_upper(num(1)?)),
        ),
        "sext.b" | "c.sext.b" | "sext.h" | "c.sext.h" | "sext.w" | "zext.b" | "c.zext.b"
        | "zext.h" | "c.zext.h" | "zext.w" | "c.zext.w" => {
            let bits = match m.as_bytes().last()? {
                b'b' => 8,
                b'h' => 16,
                _ => 32,
            };
            let signed = m.contains("sext");
            // (the compressed ones have one operand)
            Effect::Extend(r(0)?, v(ops.len() - 1)?, bits, signed)
        }
        "clz" | "clzw" | "ctz" | "ctzw" | "cpop" | "cpopw" | "rev8" | "orc.b" => {
            let bits = if m.ends_with('w') { 32 } else { word };
            let op = if m.starts_with("clz") {
                Unary::Clz
            } else if m.starts_with("ctz") {
                Unary::Ctz
            } else if m.starts_with("cpop") {
                Unary::Popcnt
            } else if m == "rev8" {
                Unary::Bswap
            } else {
                Unary::OrcB
            };
            Effect::Unary {
                dst: r(0)?,
                op,
                bits,
                src: v(1)?,
                signed: m.ends_with('w'),
            }
        }
        "clmul" | "clmulh" | "clmulr" if word == 64 => Effect::Call {
            dst: Some(r(0)?),
            name: Name::new(&format!("__riscv_{m}"))?,
            args: [Some(v(1)?), Some(v(2)?), None],
            touches: Touches::Nothing,
        },
        "seqz" | "snez" | "sltz" | "sgtz" | "slt" | "slti" | "sltu" | "sltiu" => {
            let (pred, rhs) = match m {
                "seqz" => (Compare::Eq, Value::Imm(0)),
                "snez" => (Compare::Ne, Value::Imm(0)),
                "sltz" => (Compare::Lt, Value::Imm(0)),
                "sgtz" => (Compare::Gt, Value::Imm(0)),
                "sltu" | "sltiu" => (Compare::Ult, v(2)?),
                _ => (Compare::Lt, v(2)?),
            };
            Effect::Select(
                r(0)?,
                Condition::Compare(pred, word, v(1)?, rhs),
                Value::Imm(1),
                Value::Imm(0),
            )
        }
        "lb" | "lbu" | "lh" | "lhu" | "lw" | "lwu" | "ld" | "sb" | "sh" | "sw" | "sd" | "c.lw"
        | "c.lbu" | "c.lhu" | "c.lh" | "c.sb" | "c.sh" | "c.lwsp" | "c.ld" | "c.ldsp" | "c.sw"
        | "c.swsp" | "c.sd" | "c.sdsp" => {
            let name = m.strip_prefix("c.").unwrap_or(m);
            let bits = match name.as_bytes()[1] {
                b'b' => 8,
                b'h' => 16,
                b'w' => 32,
                _ => 64,
            };
            let address = addr(ops.get(1)?, regs)?;
            if name.starts_with('l') {
                Effect::Load(r(0)?, address, bits, !name.ends_with('u'))
            } else {
                Effect::Store(v(0)?, address, bits)
            }
        }
        "flw" | "fld" | "c.flw" | "c.flwsp" | "c.fld" | "c.fldsp" | "fsw" | "fsd" | "c.fsw"
        | "c.fswsp" | "c.fsd" | "c.fsdsp" => {
            let name = m.strip_prefix("c.").unwrap_or(m);
            let bits = if name.ends_with('w') || name.ends_with("wsp") {
                32
            } else {
                64
            };
            let address = addr(ops.get(1)?, regs)?;
            let fr = freg(ops.first()?, bits, regs)?;
            if name.starts_with("fl") {
                Effect::Load(fr, address, bits, false)
            } else {
                Effect::Store(Value::Reg(fr), address, bits)
            }
        }
        "neg" | "negw" | "not" | "c.not" => {
            let bits = if m == "negw" { 32 } else { word };
            let src = if m == "c.not" { v(0)? } else { v(1)? };
            let (op, a, b) = if matches!(m, "not" | "c.not") {
                (Binary::Xor, src, Value::Imm(-1))
            } else {
                (Binary::Sub, Value::Imm(0), src)
            };
            Effect::Binary {
                dst: Some(r(0)?),
                op,
                bits,
                a,
                b,
                flags: false,
                signed: true,
            }
        }
        "add.uw" | "sh1add" | "sh2add" | "sh3add" | "sh1add.uw" | "sh2add.uw" | "sh3add.uw" => {
            let uw = m.ends_with(".uw");
            let sh = match m.as_bytes()[2] {
                b'1' => 1,
                b'2' => 2,
                b'3' => 3,
                _ => 0,
            };
            let rs1 = r(1)?;
            let lhs = if uw {
                Value::Extend(rs1, 32, false, sh)
            } else if sh > 0 {
                Value::Shift(rs1, Binary::Shl, sh)
            } else {
                Value::Reg(rs1)
            };
            Effect::Binary {
                dst: Some(r(0)?),
                op: Binary::Add,
                bits: word,
                a: lhs,
                b: v(2)?,
                flags: false,
                signed: false,
            }
        }
        "slli.uw" => Effect::Binary {
            dst: Some(r(0)?),
            op: Binary::Add,
            bits: word,
            a: Value::Extend(r(1)?, 32, false, num(2)?.try_into().ok()?),
            b: Value::Imm(0),
            flags: false,
            signed: false,
        },
        "andn" | "orn" | "xnor" => {
            let t = tmp(0, word);
            let op = match m {
                "andn" => Binary::And,
                "orn" => Binary::Or,
                _ => Binary::Xor,
            };
            sem.effects.push(Effect::Unary {
                dst: t,
                op: Unary::Not,
                bits: word,
                src: v(2)?,
                signed: false,
            });
            Effect::Binary {
                dst: Some(r(0)?),
                op,
                bits: word,
                a: v(1)?,
                b: Value::Reg(t),
                flags: false,
                signed: true,
            }
        }
        "czero.eqz" | "czero.nez" => {
            let pred = if m == "czero.eqz" {
                Compare::Eq
            } else {
                Compare::Ne
            };
            Effect::Select(
                r(0)?,
                Condition::Compare(pred, word, v(2)?, Value::Imm(0)),
                Value::Imm(0),
                v(1)?,
            )
        }
        "bset" | "bseti" | "bclr" | "bclri" | "binv" | "binvi" | "bext" | "bexti" => {
            let dst = r(0)?;
            let rs1 = r(1)?;
            let bit = v(2)?;
            if let Value::Imm(k) = bit {
                let idx: u32 = (k as u64 & u64::from(word - 1)) as u32;
                let one = 1i128 << idx;
                match &m[..4] {
                    "bset" => Effect::Binary {
                        dst: Some(dst),
                        op: Binary::Or,
                        bits: word,
                        a: Value::Reg(rs1),
                        b: Value::Imm(one),
                        flags: false,
                        signed: false,
                    },
                    "bclr" => Effect::Binary {
                        dst: Some(dst),
                        op: Binary::And,
                        bits: word,
                        a: Value::Reg(rs1),
                        b: Value::Imm(!one),
                        flags: false,
                        signed: false,
                    },
                    "binv" => Effect::Binary {
                        dst: Some(dst),
                        op: Binary::Xor,
                        bits: word,
                        a: Value::Reg(rs1),
                        b: Value::Imm(one),
                        flags: false,
                        signed: false,
                    },
                    _ => Effect::Bitfield {
                        dst,
                        src: Value::Reg(rs1),
                        src_lsb: idx,
                        dst_lsb: 0,
                        width: 1,
                        signed: false,
                        keep_dst: false,
                    },
                }
            } else {
                let int = |dst, op, a, b| Effect::Binary {
                    dst: Some(dst),
                    op,
                    bits: word,
                    a,
                    b,
                    flags: false,
                    signed: false,
                };
                let t = tmp(0, word);
                let src = Value::Reg(rs1);
                if m == "bext" {
                    sem.effects.push(int(t, Binary::Shr, src, bit));
                    int(dst, Binary::And, Value::Reg(t), Value::Imm(1))
                } else {
                    sem.effects.push(int(t, Binary::Shl, Value::Imm(1), bit));
                    match m {
                        "bset" => int(dst, Binary::Or, src, Value::Reg(t)),
                        "binv" => int(dst, Binary::Xor, src, Value::Reg(t)),
                        _ => {
                            sem.effects
                                .push(int(t, Binary::Xor, Value::Reg(t), Value::Imm(-1)));
                            int(dst, Binary::And, src, Value::Reg(t))
                        }
                    }
                }
            }
        }
        // ---- Control and status registers
        "frcsr" | "frrm" | "frflags" | "rdcycle" | "rdtime" | "rdinstret" | "csrr" => {
            let csr = if m == "csrr" {
                state_register(ops.get(1)?)?
            } else if let Some(name) = m.strip_prefix("rd") {
                name
            } else {
                state_register(&m[2..])?
            };
            state_call(Some(r(0)?), "read", csr, None)?
        }
        "fscsr" | "fsrm" | "fsflags" | "fsrmi" | "fsflagsi" | "csrw" | "csrwi" | "csrs"
        | "csrsi" | "csrc" | "csrci" | "csrrw" | "csrrs" | "csrrc" | "csrrwi" | "csrrsi"
        | "csrrci" => {
            let new = v(ops.len() - 1)?;
            // (an immediate is 5 bits)
            let new = match new {
                Value::Imm(n) => {
                    sem.effects.push(Effect::Move(tmp(1, word), Value::Imm(n)));
                    Value::Reg(tmp(1, word))
                }
                new => new,
            };
            let named = !m.starts_with("csr");
            let op = m.strip_prefix("csrr").or(m.strip_prefix("csr"));
            let op = op.map_or(b'w', |op| op.as_bytes()[0]);
            let dst = (m.starts_with("csrr") || named && ops.len() == 2).then(|| r(0));
            let dst = match dst {
                Some(d) => Some(d?).filter(|d| d.id != regs.zero),
                None => None,
            };
            let csr = if named {
                state_register(m[2..].trim_end_matches('i'))?
            } else {
                state_register(ops.get(ops.len().checked_sub(2)?)?)?
            };
            // the new value is read before the register gets the old one
            let (old, next) = (tmp(0, word), tmp(2, word));
            if op != b'w' || dst.is_some() {
                sem.effects.push(state_call(Some(old), "read", csr, None)?);
            }
            let binary = |op, dst, a, b| Effect::Binary {
                dst: Some(dst),
                op,
                bits: word,
                a,
                b,
                flags: false,
                signed: false,
            };
            match op {
                b'w' => sem.effects.push(Effect::Move(next, new)),
                b's' => sem
                    .effects
                    .push(binary(Binary::Or, next, Value::Reg(old), new)),
                _ => {
                    sem.effects
                        .push(binary(Binary::Xor, next, new, Value::Imm(-1)));
                    let kept = binary(Binary::And, next, Value::Reg(old), Value::Reg(next));
                    sem.effects.push(kept);
                }
            }
            sem.effects
                .push(state_call(None, "write", csr, Some(Value::Reg(next)))?);
            sem.effects
                .extend(dst.map(|d| Effect::Move(d, Value::Reg(old))));
            return Some(sem);
        }
        // ---- Floating-point (F / D extensions)
        m if m.starts_with('f') && m.contains('.') => {
            let (base, ext) = m.split_once('.')?;
            let bits = match ext.rsplit('.').next()? {
                "s" | "w" | "wu" => 32,
                "d" | "l" | "lu" => 64,
                "x" => word,
                _ => return None,
            };
            match base {
                "fmv" => match ext {
                    "s" | "d" => {
                        let dst = freg(ops.first()?, bits, regs)?;
                        let src = freg(ops.get(1)?, bits, regs)?;
                        Effect::Move(dst, Value::Reg(src))
                    }
                    "x.w" | "x.s" => Effect::Extend(
                        r(0)?,
                        Value::Reg(freg(ops.get(1)?, 32, regs)?),
                        32,
                        word == 64,
                    ),
                    "w.x" | "s.x" => Effect::Move(
                        freg(ops.first()?, 32, regs)?,
                        Value::Reg(Reg {
                            id: r(1)?.id,
                            bits: 32,
                        }),
                    ),
                    "x.d" => Effect::Move(r(0)?, Value::Reg(freg(ops.get(1)?, 64, regs)?)),
                    "d.x" => Effect::Move(freg(ops.first()?, 64, regs)?, Value::Reg(r(1)?)),
                    _ => return None,
                },
                "fadd" | "fsub" | "fmul" | "fdiv" | "fmin" | "fmax" | "fsgnj" | "fsgnjn"
                | "fsgnjx" => {
                    let dst = freg(ops.first()?, bits, regs)?;
                    let a = freg(ops.get(1)?, bits, regs)?;
                    let b = freg(ops.get(2)?, bits, regs)?;
                    if base.starts_with("fsgnj") && a.id == b.id {
                        match base {
                            "fsgnj" => Effect::Move(dst, Value::Reg(a)),
                            "fsgnjn" => Effect::FloatUnary {
                                dst,
                                op: FloatUnary::Neg,
                                bits,
                                src: Value::Reg(a),
                            },
                            _ => Effect::FloatUnary {
                                dst,
                                op: FloatUnary::Abs,
                                bits,
                                src: Value::Reg(a),
                            },
                        }
                    } else {
                        let op = match base {
                            "fadd" => FloatOp::Add,
                            "fsub" => FloatOp::Sub,
                            "fmul" => FloatOp::Mul,
                            "fdiv" => FloatOp::Div,
                            "fmin" => FloatOp::Min,
                            "fmax" => FloatOp::Max,
                            "fsgnj" => FloatOp::CopySign,
                            "fsgnjn" => FloatOp::CopySignNeg,
                            _ => FloatOp::CopySignXor,
                        };
                        Effect::FloatBinary {
                            dst,
                            op,
                            bits,
                            a: Value::Reg(a),
                            b: Value::Reg(b),
                        }
                    }
                }
                "fsqrt" | "fneg" | "fabs" => {
                    let dst = freg(ops.first()?, bits, regs)?;
                    let a = freg(ops.get(1)?, bits, regs)?;
                    let op = match base {
                        "fsqrt" => FloatUnary::Sqrt,
                        "fneg" => FloatUnary::Neg,
                        _ => FloatUnary::Abs,
                    };
                    Effect::FloatUnary {
                        dst,
                        op,
                        bits,
                        src: Value::Reg(a),
                    }
                }
                "fmadd" | "fmsub" | "fnmsub" | "fnmadd" => Effect::FloatMulAdd {
                    dst: freg(ops.first()?, bits, regs)?,
                    bits,
                    a: Value::Reg(freg(ops.get(1)?, bits, regs)?),
                    b: Value::Reg(freg(ops.get(2)?, bits, regs)?),
                    addend: Value::Reg(freg(ops.get(3)?, bits, regs)?),
                    neg_mul: matches!(base, "fnmsub" | "fnmadd"),
                    neg_acc: matches!(base, "fmsub" | "fnmadd"),
                },
                "fcvt" => {
                    let (dst_kind, src_kind) = ext.split_once('.')?;
                    let is_float = |k: &str| matches!(k, "s" | "d");
                    let width_of = |k: &str| match k {
                        "s" | "w" | "wu" => Some(32u32),
                        "d" | "l" | "lu" => Some(64),
                        _ => None,
                    };
                    let (dw, sw) = (width_of(dst_kind)?, width_of(src_kind)?);
                    match (is_float(dst_kind), is_float(src_kind)) {
                        (true, true) => Effect::FloatConvert {
                            dst: freg(ops.first()?, dw, regs)?,
                            src: Value::Reg(freg(ops.get(1)?, sw, regs)?),
                            src_bits: sw,
                            dst_bits: dw,
                        },
                        (true, false) => Effect::IntToFloat {
                            dst: freg(ops.first()?, dw, regs)?,
                            src: Value::Reg(Reg {
                                id: r(1)?.id,
                                bits: sw,
                            }),
                            src_bits: sw,
                            dst_bits: dw,
                            signed: !src_kind.ends_with('u'),
                        },
                        (false, true) => {
                            let mut src = freg(ops.get(1)?, sw, regs)?;
                            let round = match rounding {
                                "rtz" => None,
                                "rdn" => Some(FloatUnary::RintM),
                                "rup" => Some(FloatUnary::RintP),
                                "rmm" => Some(FloatUnary::RintA),
                                _ => Some(FloatUnary::RintN),
                            };
                            if let Some(op) = round {
                                let t = tmp(0, sw);
                                sem.effects.push(Effect::FloatUnary {
                                    dst: t,
                                    op,
                                    bits: sw,
                                    src: Value::Reg(src),
                                });
                                src = t;
                            }
                            Effect::FloatToInt {
                                dst: r(0)?,
                                src: Value::Reg(src),
                                src_bits: sw,
                                dst_bits: dw,
                                signed: !dst_kind.ends_with('u'),
                            }
                        }
                        _ => return None,
                    }
                }
                "fclass" => Effect::Call {
                    dst: Some(r(0)?),
                    name: Name::new(if bits == 32 {
                        "__riscv_fclass_s"
                    } else {
                        "__riscv_fclass_d"
                    })?,
                    args: [Some(Value::Reg(freg(ops.get(1)?, bits, regs)?)), None, None],
                    touches: Touches::Nothing,
                },
                "feq" | "flt" | "fle" | "fgt" | "fge" => {
                    let a = freg(ops.get(1)?, bits, regs)?;
                    let b = freg(ops.get(2)?, bits, regs)?;
                    let (pred, lhs, rhs) = match base {
                        "feq" => (FloatCompare::Eq, a, b),
                        "flt" => (FloatCompare::Lt, a, b),
                        "fle" => (FloatCompare::Le, a, b),
                        "fgt" => (FloatCompare::Lt, b, a),
                        _ => (FloatCompare::Le, b, a),
                    };
                    Effect::FloatCompare {
                        dst: r(0)?,
                        pred,
                        bits,
                        a: Value::Reg(lhs),
                        b: Value::Reg(rhs),
                    }
                }
                _ => return None,
            }
        }
        // ---- Atomics (A extension: lr/sc/amo*)
        _ if m.starts_with("lr.") || m.starts_with("sc.") || m.starts_with("amo") => {
            let core = m.split('.').take(2).collect::<Vec<_>>().join(".");
            let (op_name, size_s) = core.split_once('.')?;
            let bits = atomic_bits(size_s)?;
            let address = addr(ops.last()?, regs)?;
            match op_name {
                "lr" => Effect::AtomicLoad {
                    dst: r(0)?,
                    addr: address,
                    bits,
                    signed: true,
                },
                "sc" => Effect::AtomicStore {
                    status: Some(r(0)?),
                    val: Value::Reg(r(1)?),
                    addr: address,
                    bits,
                },
                _ => {
                    let op = match op_name {
                        "amoswap" => AtomicOp::Xchg,
                        "amoadd" => AtomicOp::Add,
                        "amoxor" => AtomicOp::Xor,
                        "amoand" => AtomicOp::And,
                        "amoor" => AtomicOp::Or,
                        "amomin" => AtomicOp::Min,
                        "amomax" => AtomicOp::Max,
                        "amominu" => AtomicOp::UMin,
                        "amomaxu" => AtomicOp::UMax,
                        _ => return None,
                    };
                    let rd = r(0)?;
                    Effect::AtomicRmw {
                        dst: (rd.id != regs.zero).then_some(rd),
                        op,
                        val: Value::Reg(r(1)?),
                        addr: address,
                        bits,
                        signed: true,
                    }
                }
            }
        }
        _ => {
            let name = m.strip_prefix("c.").unwrap_or(m);
            let bits = if name.ends_with('w') || name.ends_with("wu") {
                32
            } else {
                word
            };
            // (the result of a 32-bit operation is sign-extended, whatever its operands are)
            let word_op = bits < word;
            let (op, signed) = match name {
                "add" | "addi" | "addw" | "addiw" | "addi16sp" | "addi4spn" => (Binary::Add, true),
                "sub" | "subw" => (Binary::Sub, true),
                "mul" | "mulw" => (Binary::Mul, true),
                "mulh" => (Binary::SMulH, true),
                "mulhu" => (Binary::UMulH, false),
                "mulhsu" => (Binary::MulHSU, true),
                "div" | "divw" => (Binary::SDiv, true),
                "divu" | "divuw" => (Binary::UDiv, false),
                "rem" | "remw" => (Binary::SRem, true),
                "remu" | "remuw" => (Binary::URem, false),
                "min" => (Binary::Min, true),
                "max" => (Binary::Max, true),
                "minu" => (Binary::UMin, false),
                "maxu" => (Binary::UMax, false),
                "and" | "andi" => (Binary::And, true),
                "or" | "ori" => (Binary::Or, true),
                "xor" | "xori" => (Binary::Xor, true),
                "sll" | "slli" | "sllw" | "slliw" => (Binary::Shl, true),
                "srl" | "srli" | "srlw" | "srliw" => (Binary::Shr, true),
                "sra" | "srai" | "sraw" | "sraiw" => (Binary::Sar, true),
                "rol" | "rolw" => (Binary::Rol, true),
                "ror" | "rori" | "rorw" | "roriw" => (Binary::Ror, true),
                _ => return None,
            };
            let dst = r(0)?;
            let (a, b) = if m.starts_with("c.") && ops.len() == 2 {
                let src = if name == "addi4spn" {
                    Reg {
                        id: regs.sp,
                        bits: word,
                    }
                } else {
                    dst
                };
                (Value::Reg(src), v(1)?)
            } else {
                (v(1)?, v(2)?)
            };
            Effect::Binary {
                dst: Some(dst),
                op,
                bits,
                a,
                b,
                flags: false,
                signed: signed || word_op,
            }
        }
    };
    sem.effects.push(effect);
    Some(sem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::Flow;

    fn insn(mnemonic: &str, op_str: &str) -> Insn {
        Insn {
            addr: 0x1000,
            size: 4,
            bytes: vec![0; 4],
            mnemonic: mnemonic.into(),
            op_str: op_str.into(),
            flow: Flow::Seq,
            target: None,
            mem_ref: None,
            targets: vec![],
        }
    }

    #[test]
    fn lowers_zba_zbb_zbs_bitmanip() {
        let regs = registers(Arch::RiscV64);
        for (m, op) in [
            ("sh2add", "a0, a0, a1"),
            ("add.uw", "a0, a0, a1"),
            ("slli.uw", "a0, a0, 3"),
            ("clz", "a0, a0"),
            ("ctz", "a0, a0"),
            ("cpop", "a0, a0"),
            ("rev8", "a0, a0"),
            ("rori", "a0, a0, 7"),
            ("andn", "a2, a0, a1"),
            ("zext.h", "a0, a0"),
            ("bseti", "a0, a0, 5"),
            ("bexti", "a0, a0, 5"),
        ] {
            let sem = lower(&insn(m, op), regs).unwrap_or_else(|| panic!("not lifted: {m} {op}"));
            assert!(!sem.effects.is_empty(), "{m} {op}");
        }
    }
}
