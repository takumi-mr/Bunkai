//! The operands of Dalvik instructions.

/// One instruction: what its operands are depends on the opcode (see the format of each in
/// the Dalvik specification). Registers are those named by the instruction.
#[derive(Debug, Clone, Default)]
pub(super) struct Op {
    pub addr: u64,
    /// length in 16-bit units
    pub units: usize,
    pub op: u8,
    /// the first register (or the count of registers of a 4-bit list)
    pub a: u16,
    pub b: u16,
    pub c: u16,
    /// a literal operand
    pub lit: i64,
    /// the index of a string, type, field, method or call site
    pub idx: u32,
    /// the second index of `invoke-polymorphic`: the prototype
    pub proto: u32,
    /// the registers of an invoke or `filled-new-array`
    pub regs: Vec<u16>,
    /// where a branch goes, or where the payload of a switch or array fill is
    pub target: Option<u64>,
}

fn at(base: u64, rel: i64) -> u64 {
    base.wrapping_add_signed(rel * 2)
}

/// Decode the instruction at the start of `u`. `None` for a payload or an invalid opcode.
pub(super) fn decode(u: &[u16], addr: u64) -> Option<Op> {
    let u0 = *u.first()?;
    let op = (u0 & 0xff) as u8;
    let hi = u0 >> 8;
    let w = |i: usize| u.get(i).copied();
    let s16 = |i: usize| w(i).map(|x| i64::from(x as i16));
    let s32 = |i: usize| {
        Some(i64::from(
            (u32::from(w(i)?) | u32::from(w(i + 1)?) << 16) as i32,
        ))
    };
    let mut o = Op {
        addr,
        op,
        units: 1,
        ..Op::default()
    };
    let (n1, n2) = (hi & 0xf, hi >> 4);
    match op {
        0x00 if hi != 0 => return None,
        0x00 | 0x0e => {}
        // vA, vB
        0x01 | 0x04 | 0x07 | 0x21 | 0x7b..=0x8f | 0xb0..=0xcf => {
            o.a = n1;
            o.b = n2;
        }
        0x02 | 0x05 | 0x08 => {
            o.units = 2;
            o.a = hi;
            o.b = w(1)?;
        }
        0x03 | 0x06 | 0x09 => {
            o.units = 3;
            o.a = w(1)?;
            o.b = w(2)?;
        }
        0x0a..=0x0d | 0x0f..=0x11 | 0x1d | 0x1e | 0x27 => o.a = hi,
        0x12 => {
            o.a = n1;
            o.lit = i64::from((n2 as i8) << 4 >> 4);
        }
        0x13 | 0x16 => {
            o.units = 2;
            o.a = hi;
            o.lit = s16(1)?;
        }
        0x14 | 0x17 => {
            o.units = 3;
            o.a = hi;
            o.lit = s32(1)?;
        }
        0x15 => {
            o.units = 2;
            o.a = hi;
            o.lit = i64::from(w(1)?) << 16;
        }
        0x18 => {
            o.units = 5;
            o.a = hi;
            o.lit = (0..4).fold(0u64, |v, i| v | u64::from(u[1 + i]) << (16 * i)) as i64;
            if u.len() < 5 {
                return None;
            }
        }
        0x19 => {
            o.units = 2;
            o.a = hi;
            o.lit = i64::from(w(1)?) << 48;
        }
        0x1a | 0x1c | 0x1f | 0x22 | 0x60..=0x6d | 0xfe | 0xff => {
            o.units = 2;
            o.a = hi;
            o.idx = u32::from(w(1)?);
        }
        0x1b => {
            o.units = 3;
            o.a = hi;
            o.idx = u32::from(w(1)?) | u32::from(w(2)?) << 16;
        }
        0x20 | 0x23 | 0x52..=0x5f => {
            o.units = 2;
            o.a = n1;
            o.b = n2;
            o.idx = u32::from(w(1)?);
        }
        0x24 | 0x6e..=0x72 | 0xfc | 0xfa => {
            o.units = if op == 0xfa { 4 } else { 3 };
            let count = usize::from(n2);
            o.idx = u32::from(w(1)?);
            let list = w(2)?;
            let regs = [
                list & 0xf,
                (list >> 4) & 0xf,
                (list >> 8) & 0xf,
                list >> 12,
                n1,
            ];
            o.regs = regs[..count.min(5)].to_vec();
            if op == 0xfa {
                o.proto = u32::from(w(3)?);
            }
        }
        0x25 | 0x74..=0x78 | 0xfd | 0xfb => {
            o.units = if op == 0xfb { 4 } else { 3 };
            o.idx = u32::from(w(1)?);
            let first = w(2)?;
            o.regs = (0..hi).map(|k| first.wrapping_add(k)).collect();
            if op == 0xfb {
                o.proto = u32::from(w(3)?);
            }
        }
        0x26 | 0x2b | 0x2c => {
            o.units = 3;
            o.a = hi;
            o.target = Some(at(addr, s32(1)?));
        }
        0x28 => o.target = Some(at(addr, i64::from(hi as u8 as i8))),
        0x29 => {
            o.units = 2;
            o.target = Some(at(addr, s16(1)?));
        }
        0x2a => {
            o.units = 3;
            o.target = Some(at(addr, s32(1)?));
        }
        0x2d..=0x31 | 0x44..=0x51 | 0x90..=0xaf => {
            o.units = 2;
            let x = w(1)?;
            o.a = hi;
            o.b = x & 0xff;
            o.c = x >> 8;
        }
        0x32..=0x37 => {
            o.units = 2;
            o.a = n1;
            o.b = n2;
            o.target = Some(at(addr, s16(1)?));
        }
        0x38..=0x3d => {
            o.units = 2;
            o.a = hi;
            o.target = Some(at(addr, s16(1)?));
        }
        0xd0..=0xd7 => {
            o.units = 2;
            o.a = n1;
            o.b = n2;
            o.lit = s16(1)?;
        }
        0xd8..=0xe2 => {
            o.units = 2;
            let x = w(1)?;
            o.a = hi;
            o.b = x & 0xff;
            o.lit = i64::from((x >> 8) as u8 as i8);
        }
        _ => return None,
    }
    (u.len() >= o.units).then_some(o)
}

/// The registers an instruction writes: the first, and whether it takes two.
pub(super) fn defines(o: &Op) -> Option<(u16, bool)> {
    Some(match o.op {
        0x01 | 0x02 | 0x03 | 0x07 | 0x08 | 0x09 => (o.a, false),
        0x04..=0x06 => (o.a, true),
        0x0a | 0x0c | 0x0d => (o.a, false),
        0x0b => (o.a, true),
        0x12..=0x15 | 0x1a..=0x1c | 0x1f..=0x22 | 0x2d..=0x31 => (o.a, false),
        0x16..=0x19 => (o.a, true),
        0x23 => (o.a, false),
        0x44 | 0x46..=0x4a => (o.a, false),
        0x45 => (o.a, true),
        0x52 | 0x54..=0x58 | 0x60 | 0x62..=0x66 => (o.a, false),
        0x53 | 0x61 => (o.a, true),
        // conversions: the width of the result is that of the type they make
        0x7b..=0x8f => (
            o.a,
            matches!(
                o.op,
                0x7d | 0x7e | 0x80 | 0x81 | 0x83 | 0x86 | 0x88 | 0x89 | 0x8b
            ),
        ),
        0x90..=0x9a | 0xa6..=0xaa | 0xb0..=0xba | 0xc6..=0xca => (o.a, false),
        0x9b..=0xa5 | 0xab..=0xaf | 0xbb..=0xc5 | 0xcb..=0xcf => (o.a, true),
        0xd0..=0xe2 => (o.a, false),
        0xfe | 0xff => (o.a, false),
        _ => return None,
    })
}

/// The registers an instruction reads (the first of a pair); a call's arguments as listed.
pub(super) fn reads(o: &Op) -> Vec<u16> {
    match o.op {
        0x01..=0x09 => vec![o.b],
        0x0f..=0x11 | 0x1d | 0x1e | 0x1f | 0x26 | 0x27 | 0x2b | 0x2c | 0x38..=0x3d => vec![o.a],
        0x20 | 0x21 | 0x23 => vec![o.b],
        0x24 | 0x25 | 0x6e..=0x78 | 0xfa..=0xfd => o.regs.clone(),
        0x2d..=0x31 | 0x44..=0x4a => vec![o.b, o.c],
        0x32..=0x37 => vec![o.a, o.b],
        0x4b..=0x51 => vec![o.a, o.b, o.c],
        0x52..=0x58 => vec![o.b],
        0x59..=0x5f => vec![o.a, o.b],
        0x67..=0x6d => vec![o.a],
        0x7b..=0x8f => vec![o.b],
        0x90..=0xaf => vec![o.b, o.c],
        0xb0..=0xcf => vec![o.a, o.b],
        0xd0..=0xe2 => vec![o.b],
        _ => vec![],
    }
}

/// The instruction at the start of `i`'s bytes.
pub(super) fn of_insn(i: &bunkai_core::Insn) -> Option<Op> {
    let (pairs, _) = i.bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|c| u16::from_le_bytes(*c)).collect();
    decode(&units, i.addr)
}
