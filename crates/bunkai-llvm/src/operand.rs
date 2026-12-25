//! Intel-syntax operands as capstone prints them
//! (`qword ptr [rbp - 0x18]`, `byte ptr fs:[0x28]`, `[rbx + rdx*4 - 1]`, `eax`, `0x5a5`).

#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    Reg(Reg),
    Imm(i64),
    Mem(Mem),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Mem {
    /// access size in bytes (0 when not printed, as for `lea`)
    pub size: u32,
    pub seg: Option<String>,
    pub base: Option<Reg>,
    pub index: Option<(Reg, i64)>,
    pub disp: i64,
}

/// A general purpose register view: the full 64-bit register, and which bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reg {
    /// canonical 64-bit name index into [`GPRS`] (or `RIP`)
    pub id: usize,
    pub bits: u32,
    /// 8 for ah / bh / ch / dh
    pub shift: u32,
}

pub const GPRS: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RIP: usize = 16;
/// xmm0 is `XMM`, xmm15 is `XMM + 15`
pub const XMM: usize = 32;
/// The upper halves of ymm0..ymm15: a ymm operand is `XMM + k` with 256 bits, and the lifter
/// takes it apart.
pub const YMM_HIGH: usize = XMM + 16;
/// Two values of the lifter's own, for an operation that is done in two steps.
pub const VECTOR_TEMP: usize = YMM_HIGH + 16;

pub fn reg(name: &str) -> Option<Reg> {
    let r = |id, bits| Some(Reg { id, bits, shift: 0 });
    let legacy = |s: &str| {
        ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
            .iter()
            .position(|x| *x == s)
    };
    match name {
        "rip" => return r(RIP, 64),
        "ah" | "ch" | "dh" | "bh" => {
            let id = ["ah", "ch", "dh", "bh"].iter().position(|x| *x == name)?;
            return Some(Reg {
                id,
                bits: 8,
                shift: 8,
            });
        }
        "al" | "cl" | "dl" | "bl" => {
            return r(["al", "cl", "dl", "bl"].iter().position(|x| *x == name)?, 8);
        }
        "spl" | "bpl" | "sil" | "dil" => {
            return r(
                4 + ["spl", "bpl", "sil", "dil"]
                    .iter()
                    .position(|x| *x == name)?,
                8,
            );
        }
        _ => {}
    }
    if let Some(n) = name.strip_prefix("xmm")
        && let Ok(k) = n.parse::<usize>()
        && k < 16
    {
        return r(XMM + k, 128);
    }
    if let Some(n) = name.strip_prefix("ymm")
        && let Ok(k) = n.parse::<usize>()
        && k < 16
    {
        return r(XMM + k, 256);
    }
    if let Some(i) = GPRS.iter().position(|x| *x == name) {
        return r(i, 64);
    }
    if let Some(rest) = name.strip_prefix('e')
        && let Some(i) = legacy(rest)
    {
        return r(i, 32);
    }
    if let Some(i) = legacy(name) {
        return r(i, 16);
    }
    // r8d / r8w / r8b
    let n = name.strip_prefix('r')?;
    let (num, bits) = match n.as_bytes().last()? {
        b'd' => (&n[..n.len() - 1], 32),
        b'w' => (&n[..n.len() - 1], 16),
        b'b' => (&n[..n.len() - 1], 8),
        _ => return None,
    };
    let k: usize = num.parse().ok()?;
    (8..16).contains(&k).then_some(Reg {
        id: k,
        bits,
        shift: 0,
    })
}

fn imm(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r.trim()),
        None => (false, s),
    };
    let v = match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok()? as i64,
        None => s.parse::<i64>().ok()?,
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

fn size_of(word: &str) -> Option<u32> {
    Some(match word {
        "byte" => 1,
        "word" => 2,
        "dword" => 4,
        "qword" => 8,
        "xmmword" => 16,
        "tbyte" | "xword" => 10,
        "ymmword" => 32,
        _ => return None,
    })
}

pub fn parse(op: &str) -> Option<Operand> {
    let op = op.trim();
    if let Some(r) = reg(op) {
        return Some(Operand::Reg(r));
    }
    if let Some(v) = imm(op) {
        return Some(Operand::Imm(v));
    }
    // [size ptr] [seg:][expr]
    let mut rest = op;
    let mut size = 0;
    if let Some((w, r)) = rest.split_once(" ptr ") {
        size = size_of(w.trim())?;
        rest = r.trim();
    }
    let mut seg = None;
    if let Some((s, r)) = rest.split_once(':')
        && !s.contains('[')
    {
        seg = Some(s.trim().to_string());
        rest = r.trim();
    }
    let inner = rest.strip_prefix('[')?.strip_suffix(']')?;
    let mut m = Mem {
        size,
        seg,
        base: None,
        index: None,
        disp: 0,
    };
    // split into signed terms
    let mut terms: Vec<(bool, String)> = vec![];
    let mut sign = false;
    let mut cur = String::new();
    for c in inner.chars() {
        match c {
            '+' | '-' => {
                if !cur.trim().is_empty() {
                    terms.push((sign, cur.trim().to_string()));
                }
                cur.clear();
                sign = c == '-';
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        terms.push((sign, cur.trim().to_string()));
    }
    for (neg, t) in terms {
        if let Some((r, s)) = t.split_once('*') {
            m.index = Some((reg(r.trim())?, imm(s)?));
        } else if let Some(r) = reg(&t) {
            if m.base.is_none() {
                m.base = Some(r);
            } else {
                m.index = Some((r, 1));
            }
        } else {
            let v = imm(&t)?;
            m.disp = m.disp.wrapping_add(if neg { v.wrapping_neg() } else { v });
        }
    }
    Some(Operand::Mem(m))
}

/// Split an operand list at top-level commas.
pub fn split(ops: &str) -> Vec<&str> {
    if ops.trim().is_empty() {
        return vec![];
    }
    ops.split(", ").collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn operands() {
        assert_eq!(
            parse("eax"),
            Some(Operand::Reg(Reg {
                id: 0,
                bits: 32,
                shift: 0
            }))
        );
        assert_eq!(
            parse("r12b"),
            Some(Operand::Reg(Reg {
                id: 12,
                bits: 8,
                shift: 0
            }))
        );
        assert_eq!(
            parse("ah"),
            Some(Operand::Reg(Reg {
                id: 0,
                bits: 8,
                shift: 8
            }))
        );
        assert_eq!(
            parse("sil").unwrap(),
            Operand::Reg(Reg {
                id: 6,
                bits: 8,
                shift: 0
            })
        );
        assert_eq!(parse("-0x10"), Some(Operand::Imm(-16)));
        let Some(Operand::Mem(m)) = parse("dword ptr [rbx + rdx*4 - 0x14]") else {
            panic!()
        };
        assert_eq!(
            (
                m.size,
                m.base.unwrap().id,
                m.index.unwrap().0.id,
                m.index.unwrap().1,
                m.disp
            ),
            (4, 3, 2, 4, -0x14)
        );
        let Some(Operand::Mem(m)) = parse("qword ptr fs:[0x28]") else {
            panic!()
        };
        assert_eq!((m.seg.as_deref(), m.base, m.disp), (Some("fs"), None, 0x28));
        let Some(Operand::Mem(m)) = parse("[rbx + rdx - 1]") else {
            panic!()
        };
        assert_eq!(
            (m.size, m.index.unwrap(), m.disp),
            (0, (reg("rdx").unwrap(), 1), -1)
        );
    }
}
