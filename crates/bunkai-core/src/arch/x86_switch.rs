//! Jump tables of x86 / x86-64: `switch` statements that the compiler turned into an
//! indirect jump through a table.
//!
//! Two shapes are recognised, both guarded by a compare of the index against a constant:
//!
//! - entries relative to the table (gcc, clang; the table is read-only data):
//!   `lea base, [rip + table]; movsxd r, dword ptr [base + idx*4]; add r, base; jmp r`
//! - entries that are addresses (older or 32-bit code): `jmp [idx*8 + table]`

use crate::disasm::{Insn, JumpTable, last_operand_value};
use crate::loader::{Arch, Binary};
use std::collections::BTreeMap;

/// How far back from the jump the pattern is looked for.
const WINDOW: usize = 24;
/// The most entries a table is believed to have.
const MAX_ENTRIES: u64 = 4096;

fn operands(i: &Insn) -> Vec<&str> {
    i.op_str.split(',').map(str::trim).collect()
}

fn is_register(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric()) && !s.starts_with("0x")
}

/// `[base + index*scale]`: (base register, scale).
fn base_scaled(mem: &str) -> Option<(&str, u32)> {
    let inner = mem.split_once('[')?.1.split_once(']')?.0;
    let (base, index) = inner.split_once('+')?;
    let scale = index.trim().split_once('*')?.1.trim();
    Some((base.trim(), scale.parse().ok()?))
}

/// `[index*scale + 0xdisp]` (no base register): (scale, table address).
fn absolute_scaled(mem: &str) -> Option<(u32, u64)> {
    let inner = mem.split_once('[')?.1.split_once(']')?.0;
    let mut scale = None;
    let mut table = None;
    for part in inner.split('+').map(str::trim) {
        if let Some((_, s)) = part.split_once('*') {
            scale = Some(s.trim().parse().ok()?);
        } else {
            table = Some(u64::from_str_radix(part.strip_prefix("0x")?, 16).ok()?);
        }
    }
    Some((scale?, table?))
}

/// The number of cases that the compare-and-branch before the jump lets through.
///
/// `cmp idx, N` then `ja out` lets `0..=N` through; `jae out` lets `0..N`.
fn bound(window: &[&Insn]) -> Option<u64> {
    // window is nearest-first: a conditional jump, then (older) its compare
    window.windows(2).find_map(|w| {
        let (jcc, cmp) = (w[0], w[1]);
        if !cmp.mnemonic.starts_with("cmp") {
            return None;
        }
        let n = last_operand_value(&cmp.op_str)?;
        let inclusive = match jcc.mnemonic.as_str() {
            "ja" | "jnbe" | "jbe" | "jna" => 1,
            "jae" | "jnb" | "jb" | "jnae" | "jc" | "jnc" => 0,
            _ => return None,
        };
        u64::try_from(n + inclusive)
            .ok()
            .filter(|&n| (1..=MAX_ENTRIES).contains(&n))
    })
}

fn is_exec_all(bin: &Binary, targets: &[u64]) -> bool {
    !targets.is_empty() && targets.iter().all(|&t| bin.is_exec(t))
}

pub fn jump_table(
    mode: Arch,
    bin: &Binary,
    before: &BTreeMap<u64, Insn>,
    jump: &Insn,
) -> Option<JumpTable> {
    let window: Vec<&Insn> = before
        .range(..jump.addr)
        .rev()
        .take(WINDOW)
        .map(|(_, i)| i)
        .collect();
    let ops = operands(jump);
    let [target] = ops.as_slice() else {
        return None;
    };

    let (index_at, entries) = if target.contains('[') {
        // jmp [idx*8 + table]: the jump reads the index
        let (scale, table) = absolute_scaled(target)?;
        let size = mode.default_bits()? / 8;
        if scale != size {
            return None;
        }
        let n = bound(&window)?;
        let entries = (0..n)
            .map(|k| {
                let bytes = bin.read(table + k * size as u64, size as usize)?;
                let mut v = [0u8; 8];
                v[..bytes.len()].copy_from_slice(bytes);
                Some(u64::from_le_bytes(v))
            })
            .collect::<Option<Vec<u64>>>()?;
        (jump.addr, entries)
    } else if is_register(target) {
        relative_table(bin, &window, target)?
    } else {
        return None;
    };
    // an entry that is not code means this is not a table of destinations
    is_exec_all(bin, &entries).then_some(JumpTable {
        index_at,
        index_reg: None,
        entries,
    })
}

/// `jmp reg` after `add reg, base` of a value loaded from `[base + idx*4]`, with
/// `base` pointing at the table.
fn relative_table(bin: &Binary, window: &[&Insn], reg: &str) -> Option<(u64, Vec<u64>)> {
    let (add, base) = window.iter().enumerate().find_map(|(k, i)| {
        let ops = operands(i);
        (i.mnemonic == "add" && ops.len() == 2 && ops[0] == reg && is_register(ops[1]))
            .then(|| (k, ops[1].to_string()))
    })?;
    let load = add
        + 1
        + window[add + 1..].iter().position(|i| {
            let ops = operands(i);
            matches!(i.mnemonic.as_str(), "movsxd" | "mov")
                && ops.len() == 2
                && ops[0] == reg
                && base_scaled(ops[1]) == Some((base.as_str(), 4))
        })?;
    let lea = load
        + 1
        + window[load + 1..]
            .iter()
            .position(|i| i.mnemonic == "lea" && operands(i).first() == Some(&base.as_str()))?;
    let table = window[lea].mem_ref?;
    let n = bound(&window[lea + 1..])?;
    let entries = (0..n)
        .map(|k| {
            let b = bin.read(table + k * 4, 4)?;
            let rel = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            Some((table as i64 + rel as i64) as u64)
        })
        .collect::<Option<Vec<u64>>>()?;
    // the index is what the load reads: the register of its address
    Some((window[load].addr, entries))
}
