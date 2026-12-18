//! Jump tables of x86 / x86-64: `switch` statements that the compiler turned into an
//! indirect jump through a table.
//!
//! Two shapes are recognised, both guarded by a compare of the index against a constant:
//!
//! - entries relative to the table (gcc, clang; the table is read-only data):
//!   `lea base, [rip + table]; movsxd r, dword ptr [base + idx*4]; add r, base; jmp r`.
//!   The `lea` is looked for along the paths that lead to the load: in a loop the
//!   compiler sets `base` once, before it, and an early return between them may pop it.
//! - entries that are addresses (older or 32-bit code): `jmp [idx*8 + table]`

use crate::disasm::{Flow, Insn, JumpTable, last_operand_value};
use crate::loader::{Arch, Binary};
use std::collections::{BTreeMap, BTreeSet};

/// How far back from the jump the pattern is looked for.
const WINDOW: usize = 24;
/// How many instructions on the paths back from the load are searched for the `lea` of
/// the table base.
const FAR: usize = 2048;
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
///
/// Cases that start below zero are shifted up to it: `lea idx, [x + K]` before
/// `cmp x, -K; jb out` lets `x` from `-K` to `-1` through, so `idx` is `0..K`.
fn bound(window: &[&Insn]) -> Option<u64> {
    // window is nearest-first: a conditional jump, then (older) its compare
    window.windows(2).enumerate().find_map(|(k, w)| {
        let (jcc, cmp) = (w[0], w[1]);
        if !cmp.mnemonic.starts_with("cmp") {
            return None;
        }
        let n = last_operand_value(&cmp.op_str)?;
        if n < 0 {
            return shifted_bound(&window[k + 2..], jcc, cmp, n);
        }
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

/// The cases of `cmp x, n; jb out` with `n` below zero, when one of the few instructions
/// before the compare (`older`, nearest first) is `lea idx, [x + -n]`.
fn shifted_bound(older: &[&Insn], jcc: &Insn, cmp: &Insn, n: i128) -> Option<u64> {
    if !matches!(jcc.mnemonic.as_str(), "jb" | "jnae" | "jc") {
        return None;
    }
    let x = family(operands(cmp).first()?);
    let k = u64::try_from(-n)
        .ok()
        .filter(|k| (1..=MAX_ENTRIES).contains(k))?;
    older.iter().take(4).find_map(|i| {
        let ops = operands(i);
        if i.mnemonic != "lea" || ops.len() != 2 {
            return None;
        }
        let inner = ops[1].split_once('[')?.1.split_once(']')?.0;
        let (reg, disp) = inner.split_once('+')?;
        let disp = disp.trim();
        let disp = match disp.strip_prefix("0x") {
            Some(h) => u64::from_str_radix(h, 16).ok()?,
            None => disp.parse().ok()?,
        };
        (family(reg.trim()) == x && disp == k).then_some(k)
    })
}

/// The 64-bit register `r` is part of (`r12` for `r12d`, `rax` for `al`).
fn family(r: &str) -> String {
    if let Some(n) = r.strip_prefix('r')
        && let Some(d) = n.find(|c: char| !c.is_ascii_digit())
        && d > 0
    {
        return format!("r{}", &n[..d]);
    }
    if r.starts_with('r') {
        return r.to_string();
    }
    let core = r.trim_start_matches('e');
    let core = match core {
        "al" | "ah" | "ax" => "ax",
        "bl" | "bh" | "bx" => "bx",
        "cl" | "ch" | "cx" => "cx",
        "dl" | "dh" | "dx" => "dx",
        "sil" | "si" => "si",
        "dil" | "di" => "di",
        "bpl" | "bp" => "bp",
        "spl" | "sp" => "sp",
        other => other,
    };
    format!("r{core}")
}

/// The address that a `lea base, [rip + table]` before `load` sets `base` to: every path
/// that leads back from `load`, through the instructions decoded so far, has to meet
/// the same `lea`, and none may write `base` on the way (a call clobbers the registers
/// it may use). Paths are followed rather than addresses, so that a write on another
/// path, such as the `pop` of an epilogue placed between them, does not count.
fn table_base(before: &BTreeMap<u64, Insn>, load: &Insn, base: &str) -> Option<u64> {
    let base = family(base);
    let saved = matches!(base.as_str(), "rbx" | "rbp" | "r12" | "r13" | "r14" | "r15");
    let mut jumps_to: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for i in before.values() {
        if matches!(i.flow, Flow::Jump | Flow::CondJump)
            && let Some(t) = i.target
        {
            jumps_to.entry(t).or_default().push(i.addr);
        }
        for &t in &i.targets {
            jumps_to.entry(t).or_default().push(i.addr);
        }
    }
    let preds = |a: u64| {
        let fall = before
            .range(..a)
            .next_back()
            .filter(|(_, p)| p.end() == a && p.flow.falls_through())
            .map(|(&p, _)| p);
        fall.into_iter()
            .chain(jumps_to.get(&a).into_iter().flatten().copied())
    };
    let mut found = None;
    let mut seen = BTreeSet::new();
    let mut work: Vec<u64> = preds(load.addr).collect();
    if work.is_empty() {
        return None;
    }
    while let Some(a) = work.pop() {
        if !seen.insert(a) {
            continue;
        }
        if seen.len() > FAR {
            return None;
        }
        let i = &before[&a];
        let ops = operands(i);
        let first = ops.first().map(|o| family(o));
        if i.mnemonic == "lea" && first.as_deref() == Some(base.as_str()) {
            if found.is_some_and(|f| Some(f) != i.mem_ref) {
                return None;
            }
            found = Some(i.mem_ref?);
            continue;
        }
        let reads_only = matches!(
            i.mnemonic.as_str(),
            "cmp" | "test" | "push" | "bt" | "jmp" | "nop"
        ) || i.mnemonic.starts_with('j');
        let writes = !reads_only && first.as_deref() == Some(base.as_str());
        // `xchg` writes both of its operands
        let swaps = i.mnemonic == "xchg" && ops.iter().any(|o| family(o) == base);
        let clobbers = i.mnemonic == "call" && !saved;
        if writes || swaps || clobbers {
            return None;
        }
        let before_this = work.len();
        work.extend(preds(a));
        // the entry, or code not decoded yet: what `base` holds there is unknown
        if work.len() == before_this {
            return None;
        }
    }
    found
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
        relative_table(bin, before, &window, target)?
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
fn relative_table(
    bin: &Binary,
    before: &BTreeMap<u64, Insn>,
    window: &[&Insn],
    reg: &str,
) -> Option<(u64, Vec<u64>)> {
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
    let table = table_base(before, window[load], &base)?;
    let n = bound(&window[load + 1..])?;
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
