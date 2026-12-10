use crate::Arch;
use crate::disasm::{Insn, hex_or_dec};
use crate::lift::{Address, Binary, Compare, Condition, Effect, Reg, Registers, Semantics, Value};

pub(super) fn registers(arch: Arch) -> Registers {
    Registers {
        bits: if arch == Arch::RiscV32 { 32 } else { 64 },
        names: &[
            "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3",
            "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
            "t3", "t4", "t5", "t6",
        ],
        sp: 2,
        zero: 0,
        args: &[10, 11, 12, 13, 14, 15, 16, 17],
        clobbered: &[1, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31],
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
        _ => regs.names.iter().position(|n| *n == s)? as u8,
    };
    Some(Reg {
        id,
        bits: regs.bits,
    })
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

pub(super) fn lower(i: &Insn, regs: Registers) -> Option<Semantics> {
    let word = regs.bits;
    let m = i.mnemonic.as_str();
    let ops: Vec<_> = i.op_str.split(',').map(str::trim).collect();
    let r = |k: usize| reg(ops.get(k)?, regs);
    let num = |k: usize| hex_or_dec(ops.get(k)?);
    let v = |k: usize| r(k).map(Value::Reg).or_else(|| num(k).map(Value::Imm));
    let mut sem = Semantics::effects(Vec::new());
    let effect = match m {
        "nop" | "c.nop" | "ret" | "j" | "c.j" | "c.jal" | "jal" | "call" | "ebreak"
        | "c.ebreak" | "unimp" | "c.unimp" => return Some(sem),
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
        "sext.w" => Effect::Extend(r(0)?, v(1)?, 32, true),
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
        | "c.lwsp" | "c.ld" | "c.ldsp" | "c.sw" | "c.swsp" | "c.sd" | "c.sdsp" => {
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
        "neg" | "negw" | "not" => {
            let bits = if m == "negw" { 32 } else { word };
            let (op, a, b) = if m == "not" {
                (Binary::Xor, v(1)?, Value::Imm(-1))
            } else {
                (Binary::Sub, Value::Imm(0), v(1)?)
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
        _ => {
            let name = m.strip_prefix("c.").unwrap_or(m);
            let bits = if name.ends_with('w') { 32 } else { word };
            let op = match name {
                "add" | "addi" | "addw" | "addiw" | "addi16sp" | "addi4spn" => Binary::Add,
                "sub" | "subw" => Binary::Sub,
                "mul" | "mulw" => Binary::Mul,
                "and" | "andi" => Binary::And,
                "or" | "ori" => Binary::Or,
                "xor" | "xori" => Binary::Xor,
                "sll" | "slli" | "sllw" | "slliw" => Binary::Shl,
                "srl" | "srli" | "srlw" | "srliw" => Binary::Shr,
                "sra" | "srai" | "sraw" | "sraiw" => Binary::Sar,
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
                signed: true,
            }
        }
    };
    sem.effects.push(effect);
    Some(sem)
}
