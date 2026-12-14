//! Bounded absolute MIPS switches. Decode register fields directly so that
//! the register names chosen by different ABIs do not affect matching.
use crate::{Binary, Endian, Insn, JumpTable};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
enum Value {
    Unknown,
    Index,
    Constant(u64),
    Offset(u64),
    Address(u64, u64),
    Entry(u64, u64),
}

fn word(bin: &Binary, i: &Insn) -> Option<u32> {
    let b = i.bytes.as_slice().try_into().ok()?;
    Some(if bin.info.endian == Endian::Little {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

// Follow the guarded index from the beqz delay slot through the load.
// Unknown values may participate in the prologue but cannot form a table.
fn trace(body: &[(&Insn, u32)], index: usize, dest: usize, wide: bool) -> Option<(u64, u64)> {
    use Value::*;
    let mut regs = [Unknown; 32];
    let scale = if wide { 3 } else { 2 };
    regs[index] = Index;
    for &(i, w) in body.iter().rev() {
        let rs = (w >> 21 & 31) as usize;
        let rt = (w >> 16 & 31) as usize;
        let rd = (w >> 11 & 31) as usize;
        let shift = w >> 6 & 31;
        let imm = u64::from(w & 0xffff);
        let signed = w as i16 as i64;
        let (dst, value) = match w >> 26 {
            0 if w == 0 => continue,
            43 | 63 if rs == 29 => continue, // sw/sd to the stack
            15 => (rt, Constant((signed << 16) as u64)), // lui
            9 | 25 | 13 => {
                let v = match regs[rs] {
                    Constant(x) if w >> 26 == 13 => Constant(x | imm),
                    Constant(x) => Constant(x.wrapping_add_signed(signed)),
                    Address(base, at) if w >> 26 != 13 => {
                        Address(base.wrapping_add_signed(signed), at)
                    }
                    _ => Unknown,
                };
                (rt, v)
            }
            // dext tmp,index,0,32 after an unsigned guard preserves the value.
            31 if wide && w & 63 == 3 && rd == 31 && shift == 0 && matches!(regs[rs], Index) => {
                (rt, Index)
            }
            0 if matches!(w & 63, 0 | 56) && rs == 0 => {
                let v = match regs[rt] {
                    Index if shift == scale => Offset(i.addr),
                    Constant(x) if w & 63 == 56 => Constant(x << shift),
                    _ => Unknown,
                };
                (rd, v)
            }
            0 if matches!(w & 63, 33 | 45 | 37) && (rs == 0 || rt == 0) => (rd, regs[rs | rt]),
            0 if matches!(w & 63, 33 | 45) => {
                let v = match (regs[rs], regs[rt]) {
                    (Constant(v), Offset(at)) | (Offset(at), Constant(v)) => Address(v, at),
                    _ => Unknown,
                };
                (rd, v)
            }
            35 | 55 if (w >> 26 == 55) == wide => {
                let Address(base, at) = regs[rs] else {
                    return None;
                };
                (rt, Entry(base.wrapping_add_signed(signed), at))
            }
            _ => return None,
        };
        if dst != 0 {
            regs[dst] = value;
        }
    }
    let Entry(table, at) = regs[dest] else {
        return None;
    };
    Some((if wide { table } else { table & 0xffff_ffff }, at))
}

pub(super) fn resolve(
    bin: &Binary,
    before: &BTreeMap<u64, Insn>,
    jump: &Insn,
) -> Option<JumpTable> {
    if jump.mnemonic != "jr" {
        return None;
    }
    let dest = (word(bin, jump)? >> 21 & 31) as usize;
    let mut body = Vec::new();
    let mut end = jump.addr;
    let mut prev = before.range(..end).rev().take(24);
    let (index, count) = loop {
        let (_, i) = prev.next()?;
        if i.end() != end {
            return None;
        }
        end = i.addr;
        let w = word(bin, i)?;
        if w >> 26 != 4 {
            body.push((i, w));
            continue;
        }
        // sltiu tmp,index,N followed by beq tmp,zero,default
        let (_, cmp) = prev.next()?;
        let c = word(bin, cmp)?;
        let count = c & 0xffff;
        let index = (c >> 21 & 31) as usize;
        let test = (c >> 16 & 31) as usize;
        if cmp.end() != end
            || c >> 26 != 11
            || !(1..=4096).contains(&count)
            || test == 0
            || index == 0
            || index == test
            || ((w >> 21) & 31) as usize != test
            || w & 0x1f0000 != 0
            || (cmp.addr..jump.end().checked_add(4)?).contains(&i.target?)
        {
            return None;
        }
        break (index, count);
    };
    let (table, index_at) = trace(&body, index, dest, bin.info.bits == 64)?;
    let width = u64::from(bin.info.bits) / 8;
    let limit = table.checked_add(width * u64::from(count))?;
    let mut entries = Vec::new();
    for a in (table..limit).step_by(width as usize) {
        let t = bin.read_ptr(a)?;
        if t % 4 != 0
            || !bin.is_exec(t)
            || bin.read(t, 4)?.len() != 4
            || (table..limit).contains(&t)
        {
            return None;
        }
        entries.push(t);
    }
    Some(JumpTable {
        index_at,
        index_reg: Some((
            ((word(bin, before.get(&index_at)?)? >> 16) & 31) as u8,
            bin.info.bits,
        )),
        entries,
    })
}
