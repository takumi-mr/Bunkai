//! Decoder for the RISC-V extensions Capstone 5 does not know: Zba, Zbb, Zbc, Zbs, Zicond and Zcb
//! (all in the RVA22 / RVA23 profiles that distributions build for).

const REGS: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

/// An instruction at the start of `code`: its size, mnemonic and operands.
pub(super) fn decode(code: &[u8], rv64: bool) -> Option<(usize, &'static str, String)> {
    let half = u16::from_le_bytes(code.get(..2)?.try_into().ok()?);
    if half & 3 != 3 {
        let (m, ops) = compressed(half, rv64)?;
        return Some((2, m, ops));
    }
    let word = u32::from_le_bytes(code.get(..4)?.try_into().ok()?);
    let field = |at: u32, bits: u32| (word >> at) & ((1 << bits) - 1);
    let reg = |at: u32| REGS[field(at, 5) as usize];
    let (rd, rs1, rs2) = (reg(7), reg(15), reg(20));
    let (f3, f7, imm) = (field(12, 3), field(25, 7), field(20, 12));
    let three = |m| Some((4, m, format!("{rd}, {rs1}, {rs2}")));
    let two = |m| Some((4, m, format!("{rd}, {rs1}")));
    // the shift amount has 6 bits on RV64
    let shamt = field(20, if rv64 { 6 } else { 5 });
    let f6 = if rv64 { f7 >> 1 << 1 } else { f7 };
    let shift = |m, n: u32| Some((4, m, format!("{rd}, {rs1}, {n:#x}")));
    match (word & 0x7f, f7, f3) {
        (0x33, 0x10, 2) => three("sh1add"),
        (0x33, 0x10, 4) => three("sh2add"),
        (0x33, 0x10, 6) => three("sh3add"),
        (0x33, 0x20, 7) => three("andn"),
        (0x33, 0x20, 6) => three("orn"),
        (0x33, 0x20, 4) => three("xnor"),
        (0x33, 0x05, 1) => three("clmul"),
        (0x33, 0x05, 2) => three("clmulr"),
        (0x33, 0x05, 3) => three("clmulh"),
        (0x33, 0x05, 4) => three("min"),
        (0x33, 0x05, 5) => three("minu"),
        (0x33, 0x05, 6) => three("max"),
        (0x33, 0x05, 7) => three("maxu"),
        (0x33, 0x30, 1) => three("rol"),
        (0x33, 0x30, 5) => three("ror"),
        (0x33, 0x24, 1) => three("bclr"),
        (0x33, 0x24, 5) => three("bext"),
        (0x33, 0x34, 1) => three("binv"),
        (0x33, 0x14, 1) => three("bset"),
        (0x33, 0x07, 5) => three("czero.eqz"),
        (0x33, 0x07, 7) => three("czero.nez"),
        (0x33, 0x04, 4) if !rv64 && field(20, 5) == 0 => two("zext.h"),
        (0x3b, 0x04, 4) if rv64 && field(20, 5) == 0 => two("zext.h"),
        (0x3b, 0x04, 0) if rv64 && rs2 == "zero" => two("zext.w"),
        (0x3b, 0x04, 0) if rv64 => three("add.uw"),
        (0x3b, 0x10, 2) if rv64 => three("sh1add.uw"),
        (0x3b, 0x10, 4) if rv64 => three("sh2add.uw"),
        (0x3b, 0x10, 6) if rv64 => three("sh3add.uw"),
        (0x3b, 0x30, 1) if rv64 => three("rolw"),
        (0x3b, 0x30, 5) if rv64 => three("rorw"),
        (0x13, _, 1) => match imm {
            0x600 => two("clz"),
            0x601 => two("ctz"),
            0x602 => two("cpop"),
            0x604 => two("sext.b"),
            0x605 => two("sext.h"),
            _ => match f6 {
                0x24 => shift("bclri", shamt),
                0x34 => shift("binvi", shamt),
                0x14 => shift("bseti", shamt),
                _ => None,
            },
        },
        (0x13, _, 5) => match imm {
            0x287 => two("orc.b"),
            0x6b8 if rv64 => two("rev8"),
            0x698 if !rv64 => two("rev8"),
            _ => match f6 {
                0x24 => shift("bexti", shamt),
                0x30 => shift("rori", shamt),
                _ => None,
            },
        },
        (0x1b, _, 1) if rv64 => match imm {
            0x600 => two("clzw"),
            0x601 => two("ctzw"),
            0x602 => two("cpopw"),
            _ if f6 == 0x04 => shift("slli.uw", shamt),
            _ => None,
        },
        (0x1b, 0x30, 5) if rv64 => shift("roriw", field(20, 5)),
        _ => None,
    }
}

/// Zcb
fn compressed(half: u16, rv64: bool) -> Option<(&'static str, String)> {
    let reg = |at: u16| REGS[8 + (half >> at & 7) as usize];
    let (first, second) = (reg(2), reg(7));
    let (b5, b6) = (half >> 5 & 1, half >> 6 & 1);
    let memory = |m, off: u16| Some((m, format!("{first}, {off:#x}({second})")));
    if half & 0xe003 == 0x8000 {
        return match (half >> 10 & 7, b6) {
            (0, _) => memory("c.lbu", b5 << 1 | b6),
            (1, 0) => memory("c.lhu", b5 << 1),
            (1, _) => memory("c.lh", b5 << 1),
            (2, _) => memory("c.sb", b5 << 1 | b6),
            (3, 0) => memory("c.sh", b5 << 1),
            _ => None,
        };
    }
    if half & 0xfc03 != 0x9c01 {
        return None;
    }
    let one = |m| Some((m, second.to_string()));
    match (half >> 5 & 3, half >> 2 & 7) {
        (2, _) => Some(("c.mul", format!("{second}, {first}"))),
        (3, 0) => one("c.zext.b"),
        (3, 1) => one("c.sext.b"),
        (3, 2) => one("c.zext.h"),
        (3, 3) => one("c.sext.h"),
        (3, 4) if rv64 => one("c.zext.w"),
        (3, 5) => one("c.not"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_what_gnu_as_encodes() {
        for (word, text) in [
            (0x40e7_f7b3u32, "andn a5, a5, a4"),
            (0x40e7_e7b3, "orn a5, a5, a4"),
            (0x40e7_c7b3, "xnor a5, a5, a4"),
            (0x28e7_97b3, "bset a5, a5, a4"),
            (0x6005_1513, "clz a0, a0"),
            (0x6b85_5513, "rev8 a0, a0"),
            (0x0805_453b, "zext.h a0, a0"),
            (0x6035_5513, "rori a0, a0, 0x3"),
            (0x20b5_2533, "sh1add a0, a0, a1"),
            (0x0eb5_5533, "czero.eqz a0, a0, a1"),
        ] {
            let (size, m, ops) = decode(&word.to_le_bytes(), true).unwrap();
            assert_eq!((size, format!("{m} {ops}")), (4, text.to_string()));
        }
        // add a0, a0, a1 / slli a0, a0, 3 / srai a0, a0, 3 are Capstone's
        for word in [0x00b5_0533u32, 0x0035_1513, 0x4035_5513] {
            assert!(decode(&word.to_le_bytes(), true).is_none(), "{word:#x}");
        }
        let zcb =
            |half: u16| decode(&half.to_le_bytes(), true).map(|(_, m, ops)| format!("{m} {ops}"));
        assert_eq!(zcb(0x9d61).as_deref(), Some("c.zext.b a0"));
        assert_eq!(zcb(0x9d4d).as_deref(), Some("c.mul a0, a1"));
        assert_eq!(zcb(0x8188).as_deref(), Some("c.lbu a0, 0x0(a1)"));
        // c.add / c.and
        assert_eq!(zcb(0x8d6d), None);
    }
}
