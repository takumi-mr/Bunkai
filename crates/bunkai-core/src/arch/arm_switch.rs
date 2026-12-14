//! Bounded ARM and Thumb table branches.
use super::{operands, parse_imm};
use crate::{Binary, Endian, Insn, JumpTable};
use std::collections::BTreeMap;

fn reg(s: &str) -> Option<u8> {
    match s {
        "sb" => Some(9),
        "sl" => Some(10),
        "fp" => Some(11),
        "ip" => Some(12),
        "lr" => Some(14),
        _ => s.strip_prefix('r')?.parse().ok().filter(|n: &u8| *n < 15),
    }
}

pub(super) fn resolve(
    bin: &Binary,
    before: &BTreeMap<u64, Insn>,
    jump: &Insn,
) -> Option<JumpTable> {
    let thumb = bin.is_thumb_at(jump.addr);
    let m = jump.mnemonic.trim_end_matches(".w");
    let ops = operands(&jump.op_str);
    let (base, index, width) = match (m, ops.as_slice()) {
        ("tbb", [b, x]) if thumb => (b.strip_prefix('[')?, x.strip_suffix(']')?, 1),
        ("tbh", [b, x, "lsl #1]"]) if thumb => (b.strip_prefix('[')?, *x, 2),
        ("ldr" | "ldrls" | "ldrlo" | "ldrcc", ["pc", b, x, "lsl #2]"]) => {
            (b.strip_prefix('[')?, *x, 4)
        }
        _ => return None,
    };
    let pc = jump.addr.checked_add(if thumb { 4 } else { 8 })?;
    let mut table = (base == "pc").then_some(pc & !3);
    let mut inclusive = match m {
        "ldrls" => Some(true),
        "ldrlo" | "ldrcc" => Some(false),
        _ => None,
    };
    let mut end = jump.addr;
    let mut count = None;
    let mut prev = before.range(..end).rev().take(8);
    // Only cross contiguous instructions that preserve the index and condition.
    while let Some((_, i)) = prev.next() {
        if i.end() != end {
            return None;
        }
        end = i.addr;
        let args = operands(&i.op_str);
        match (i.mnemonic.trim_end_matches(".w"), args.as_slice()) {
            ("bhi" | "bhs" | "bcs", _)
                if inclusive.is_none() && i.target.is_some_and(|a| a >= jump.end() || a < end) =>
            {
                inclusive = Some(i.mnemonic.starts_with("bhi"));
            }
            ("cmp", [r, n]) if *r == index && count.is_none() => {
                count = Some(parse_imm(n)?.checked_add(u64::from(inclusive?))?);
            }
            ("ldr", [r, ..]) if *r == base && base != index && table.is_none() => {
                table = Some(bin.read_ptr(i.mem_ref?)?);
            }
            ("adr", [r, n]) if *r == base && base != index && table.is_none() && thumb => {
                table = Some((i.addr.checked_add(4)? & !3).checked_add(parse_imm(n)?)?);
            }
            ("add" | "addw", [r, "pc", n]) if *r == base && base != index && table.is_none() => {
                let origin = if thumb {
                    i.addr.checked_add(4)? & !3
                } else {
                    i.addr.checked_add(8)?
                };
                table = Some(origin.checked_add(parse_imm(n)?)?);
            }
            // Clang can return a default value before setting up the frame.
            ("bxhi", ["lr"]) if inclusive.is_none() => inclusive = Some(true),
            ("mvnhi", _) if inclusive == Some(true) => {}
            ("bx", ["lr"]) if thumb && inclusive.is_none() && i.flow == crate::Flow::CondJump => {
                let (_, mov) = prev.next()?;
                let (_, it) = prev.next()?;
                if mov.end() != end
                    || it.end() != mov.addr
                    || !matches!(mov.mnemonic.as_str(), "mov.w" | "mvn" | "mvn.w")
                    || it.mnemonic != "itt"
                    || it.op_str != "hi"
                {
                    return None;
                }
                end = it.addr;
                inclusive = Some(true);
            }
            ("push", _) if index != "sp" && base != "sp" => {}
            ("mov", [r, "sp"]) if *r != index && *r != base => {}
            ("nop", _) => {}
            _ => return None,
        }
        if count.is_some() && table.is_some() {
            break;
        }
    }
    let table = table?;
    let n = count.filter(|n| (1..=4096).contains(n))?;
    let limit = table.checked_add(n * width)?;
    let mut entries = Vec::new();
    for k in 0..n {
        let addr = table.checked_add(k * width)?;
        let target = if width == 4 {
            bin.read_ptr(addr)? & !1
        } else {
            let b = bin.read(addr, width as usize)?;
            let offset = match b {
                [x] if width == 1 => u64::from(*x),
                [a, b] if width == 2 => u64::from(if bin.info.endian == Endian::Little {
                    u16::from_le_bytes([*a, *b])
                } else {
                    u16::from_be_bytes([*a, *b])
                }),
                _ => return None,
            };
            pc.checked_add(2 * offset)?
        };
        let align = if bin.is_thumb_at(target) { 2 } else { 4 };
        if !bin.is_exec(target)
            || bin.read(target, align)?.len() < align
            || target % align as u64 != 0
            || (table..limit).contains(&target)
        {
            return None;
        }
        entries.push(target);
    }
    Some(JumpTable {
        index_at: jump.addr,
        index_reg: Some((reg(index)?, 32)),
        entries,
    })
}
