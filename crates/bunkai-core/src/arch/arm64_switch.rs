//! Jump tables of AArch64.
//!
//! The compilers load an entry of a table of small offsets and add it, scaled, to a
//! label near the jump:
//!
//! ```text
//! cmp   w0, #11 ; b.ls  in_range
//! adrp  x1, table ; add x1, x1, :lo12:table
//! ldrb  w1, [x1, w2, uxtw]
//! adr   x2, label
//! add   x1, x2, w1, sxtb #2
//! br    x1
//! ```
//!
//! Entries that are relative to the table itself (`ldrsw`, `add x8, x8, x9`) are the same
//! shape with the table as the label.

use super::back::{Back, Step};
use crate::disasm::{Flow, Insn, JumpTable, last_operand_value};
use crate::loader::Binary;
use std::collections::BTreeMap;

const WINDOW: usize = 24;
const MAX_ENTRIES: u64 = 4096;

fn operands(i: &Insn) -> Vec<&str> {
    i.op_str.split(',').map(str::trim).collect()
}

/// `x12` / `w12` -> 12 (the stack pointer and the zero register are not table registers).
fn number(r: &str) -> Option<u8> {
    let n: u8 = r.strip_prefix(['x', 'w'])?.parse().ok()?;
    (n <= 30).then_some(n)
}

/// Does this instruction write its first operand (as far as table code is concerned)?
fn writes_first(i: &Insn) -> bool {
    let m = i.mnemonic.as_str();
    !(m.starts_with("str")
        || m.starts_with("stp")
        || m.starts_with('b')
        || m.starts_with("cb")
        || m.starts_with("tb")
        || matches!(m, "cmp" | "cmn" | "tst" | "ccmp" | "ccmn" | "ret"))
}

/// The nearest instruction at or after `from` (the window is nearest-first) that writes `reg`.
fn writer(window: &[&Insn], from: usize, reg: u8) -> Option<usize> {
    (from..window.len()).find(|&k| {
        writes_first(window[k])
            && operands(window[k])
                .first()
                .is_some_and(|r| number(r) == Some(reg))
    })
}

/// The address that an `adr`, or the `add` after an `adrp`, puts in its register.
/// `older` are the instructions before it, nearest first.
fn address_made(i: &Insn, older: &[&Insn]) -> Option<u64> {
    let ops = operands(i);
    match i.mnemonic.as_str() {
        "adr" | "adrp" => i.mem_ref,
        "add" if ops.len() == 3 => {
            let offset = ops[2].strip_prefix('#').and_then(|v| {
                last_operand_value(&format!("x, {v}")).and_then(|n| u64::try_from(n).ok())
            })?;
            let k = writer(older, 0, number(ops[1])?)?;
            Some(address_made(older[k], &older[k + 1..])?.wrapping_add(offset))
        }
        _ => None,
    }
}

/// The address a register holds as of window position `from`: set in the window, or, where a
/// loop has it set before it starts, on every path that leads there.
fn address_of(back: &Back, window: &[&Insn], from: usize, reg: u8) -> Option<u64> {
    if let Some(k) = writer(window, from, reg) {
        return address_made(window[k], &window[k + 1..]);
    }
    back.on_every_path(window.last()?.addr, |i| {
        if writer(&[i], 0, reg).is_some() {
            address_made(i, &back.path(i.addr, WINDOW)).map_or(Step::Lost, Step::Found)
        } else if loads_second(i, reg)
            || (matches!(i.flow, Flow::Call | Flow::IndirectCall) && !(19..=28).contains(&reg))
        {
            Step::Lost
        } else {
            Step::Past
        }
    })
}

/// Is `reg` the second register that a `ldp` loads?
fn loads_second(i: &Insn, reg: u8) -> bool {
    i.mnemonic.starts_with("ldp") && operands(i).get(1).is_some_and(|r| number(r) == Some(reg))
}

/// How many cases the compare and conditional branch before `from` let into the table of the
/// jump at `jump`, or how many a masked index has.
fn bound(window: &[&Insn], from: usize, jump: u64, index: u8) -> Option<u64> {
    let cases = |n: i128| {
        u64::try_from(n)
            .ok()
            .filter(|&n| (1..=MAX_ENTRIES).contains(&n))
    };
    if let Some(k) = writer(window, from, index)
        && window[k].mnemonic == "and"
        && let Some(m) = last_operand_value(&window[k].op_str)
        && (0..MAX_ENTRIES as i128).contains(&m)
        && m & (m + 1) == 0
        // compared after all: the compare says more
        && !window[from..k].iter().any(|i| {
            i.mnemonic == "cmp" && operands(i).first().is_some_and(|r| number(r) == Some(index))
        })
    {
        return cases(m + 1);
    }
    (from..window.len().saturating_sub(1)).find_map(|k| {
        let (jcc, cmp) = (window[k], window[k + 1]);
        if cmp.mnemonic != "cmp" {
            return None;
        }
        let n = last_operand_value(&cmp.op_str)?;
        // the branch enters the table when it goes on to the way to the jump
        let enters = jcc
            .target
            .is_some_and(|t| t == jump || window[..k].iter().any(|i| i.addr == t));
        match (jcc.mnemonic.as_str(), enters) {
            ("b.hi", false) | ("b.ls", true) => cases(n + 1),
            ("b.hs" | "b.cs", false) | ("b.lo" | "b.cc", true) => cases(n),
            _ => None,
        }
    })
}

/// `sxtb #2` -> (`sxtb`, 2); `lsl #2` -> (`lsl`, 2); `uxtw` -> (`uxtw`, 0)
fn extend(s: &str) -> (&str, u32) {
    match s.split_once(' ') {
        Some((e, n)) => (e, n.trim_start_matches('#').parse().unwrap_or(0)),
        None => (s, 0),
    }
}

fn extended(raw: u64, ext: &str) -> u64 {
    match ext {
        "sxtb" => raw as u8 as i8 as i64 as u64,
        "uxtb" => raw as u8 as u64,
        "sxth" => raw as u16 as i16 as i64 as u64,
        "uxth" => raw as u16 as u64,
        "sxtw" => raw as u32 as i32 as i64 as u64,
        "uxtw" => raw as u32 as u64,
        _ => raw,
    }
}

pub fn jump_table(bin: &Binary, before: &BTreeMap<u64, Insn>, jump: &Insn) -> Option<JumpTable> {
    if jump.mnemonic != "br" {
        return None;
    }
    let back = Back::new(before);
    // the one path that leads to the jump; where it is too short, what comes before in the code
    table(bin, &back, &back.path(jump.addr, WINDOW), jump).or_else(|| {
        let window: Vec<&Insn> = before
            .range(..jump.addr)
            .rev()
            .take(WINDOW)
            .map(|(_, i)| i)
            .collect();
        table(bin, &back, &window, jump)
    })
}

fn table(bin: &Binary, back: &Back, window: &[&Insn], jump: &Insn) -> Option<JumpTable> {
    let target = number(operands(jump).first()?)?;

    // add target, base, entry{, extend #shift}
    let k_add = writer(window, 0, target)?;
    let add_ops = operands(window[k_add]);
    if window[k_add].mnemonic != "add" || !(3..=4).contains(&add_ops.len()) {
        return None;
    }
    let base_reg = number(add_ops[1])?;
    let entry_reg = number(add_ops[2])?;
    let (add_ext, add_shift) = add_ops.get(3).map_or(("", 0), |e| extend(e));

    // ldr{b,h,sb,sh,sw} entry, [table, index{, extend #shift}]
    let k_ld = writer(window, k_add + 1, entry_reg)?;
    let load = window[k_ld];
    let m = load.mnemonic.as_str();
    let size: u64 = match m {
        "ldrb" | "ldrsb" => 1,
        "ldrh" | "ldrsh" => 2,
        "ldrsw" => 4,
        "ldr" if operands(load)[0].starts_with('w') => 4,
        "ldr" => 8,
        _ => return None,
    };
    let signed = m.starts_with("ldrs");
    let inner = load.op_str.split_once('[')?.1.split_once(']')?.0;
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    let [table_reg, index, rest @ ..] = parts.as_slice() else {
        return None;
    };
    let (ld_ext, ld_shift) = rest.first().map_or(("", 0), |e| extend(e));
    // the index is a 32-bit register read as unsigned, or a 64-bit one
    let index_bits = if index.starts_with('w') { 32 } else { 64 };
    if matches!(ld_ext, "sxtw" | "sxtx") || (index_bits == 32 && ld_ext != "uxtw") {
        return None;
    }
    if 1u64 << ld_shift != size {
        return None;
    }
    let index_reg = number(index)?;

    let table = address_of(back, window, k_ld + 1, number(table_reg)?)?;
    let base = address_of(back, window, k_add + 1, base_reg)?;
    let n = bound(window, k_ld + 1, jump.addr, index_reg)?;
    let entries = (0..n)
        .map(|k| {
            let b = bin.read(table + (k << ld_shift), size as usize)?;
            let mut v = [0u8; 8];
            v[..b.len()].copy_from_slice(b);
            let mut raw = u64::from_le_bytes(v);
            if signed {
                let bits = size * 8;
                raw = (((raw << (64 - bits)) as i64) >> (64 - bits)) as u64;
            }
            let value = extended(raw, add_ext) << add_shift;
            Some(base.wrapping_add(value))
        })
        .collect::<Option<Vec<u64>>>()?;
    entries
        .iter()
        .all(|&t| bin.is_exec(t))
        .then_some(JumpTable {
            index_at: load.addr,
            index_reg: Some((index_reg, index_bits)),
            entries,
        })
}
