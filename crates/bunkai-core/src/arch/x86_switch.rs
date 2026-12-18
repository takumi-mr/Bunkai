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

/// How far back along the path to the jump the pattern is looked for.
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

/// The number of entries that the compare-and-branch before the jump lets the index
/// `idx` reach. `window` is the path that leads to the read of the table, nearest
/// first; `next` is the instruction that comes after its first one on that path.
///
/// What passes the branch is worked out as a range of the compared value `x`: from
/// the condition, which way the branch goes (towards the jump, or away from it) and
/// the width of the compare. The range is then carried to the index through what
/// makes the index out of `x` (`lea idx, [x + K]`, `movzx`, `add` / `sub` of a
/// constant), and has to start at or above zero and not wrap. So `cmp idx, N; ja out`
/// lets `0..=N` through, and `lea eax, [x + 5]; cmp x, -5; jb out` lets `x` from -5
/// to -1, which are the entries `0..5`.
fn bound(window: &[&Insn], next: u64, idx: &str) -> Option<u64> {
    window.iter().enumerate().find_map(|(k, jcc)| {
        // the compare is the nearest instruction before the branch that sets the flags
        let c = k
            + 1
            + window[k + 1..].iter().take(4).position(|i| {
                !matches!(
                    i.mnemonic.as_str(),
                    "mov" | "movzx" | "movsx" | "movsxd" | "lea" | "nop"
                )
            })?;
        let cmp = window[c];
        if cmp.mnemonic != "cmp" {
            return None;
        }
        let x = *operands(cmp).first()?;
        let bits = width(x).or_else(|| mem_width(x))?;
        let max = (1u128 << bits) - 1;
        let n = (last_operand_value(&cmp.op_str)? as u128) & max;
        // which way the path goes on from the branch: taken, or falling through
        let on = if k == 0 { next } else { window[k - 1].addr };
        let towards = match (jcc.target == Some(on), jcc.end() == on) {
            (true, false) => true,
            (false, true) => false,
            _ => return None,
        };
        let (above, inclusive) = match jcc.mnemonic.as_str() {
            "ja" | "jnbe" => (true, false),
            "jae" | "jnb" | "jnc" => (true, true),
            "jb" | "jnae" | "jc" => (false, false),
            "jbe" | "jna" => (false, true),
            _ => return None,
        };
        // the values the branch takes, as a range
        let taken = match (above, inclusive) {
            (true, false) => (n.checked_add(1)?, max),
            (true, true) => (n, max),
            (false, false) => (0, n.checked_sub(1)?),
            (false, true) => (0, n),
        };
        let (lo, hi) = if towards {
            taken
        } else if taken.0 == 0 {
            (taken.1.checked_add(1)?, max)
        } else {
            (0, taken.0 - 1)
        };
        if lo > hi {
            return None;
        }
        // where the index is not seen to come from `x` (spilled to the stack and read
        // back, made in another block), it is taken to be `x` itself; only for a range
        // from zero, the usual `cmp idx, N; ja out`
        let (shift, mask) = match index_of(&window[..c], &window[c + 1..], idx, cmp) {
            Some(made) => made,
            None if lo == 0 => (0, None),
            None => return None,
        };
        let (lo, hi) = (lo as i128 + shift, hi as i128 + shift);
        let hi = match mask {
            Some(m) => {
                if hi - lo >= m as i128 {
                    return None;
                }
                // a range that wraps keeps its part from zero: the values below it
                // index far past the table, which the compiler knows cannot come
                hi.rem_euclid(m as i128)
            }
            None => hi,
        };
        u64::try_from(hi + 1)
            .ok()
            .filter(|&n| (1..=MAX_ENTRIES).contains(&n))
    })
}

/// How the index `idx` is made out of the compared `x`: `idx = (x + shift) mod mask`. `newer` are the instructions between the
/// compare's branch and the read of the table, `older` those before the compare, both
/// nearest first.
fn index_of(
    newer: &[&Insn],
    older: &[&Insn],
    idx: &str,
    cmp: &Insn,
) -> Option<(i128, Option<u128>)> {
    let x = key(operands(cmp).first()?, cmp);
    let mut cur = family(idx);
    let mut shift: i128 = 0;
    // the address takes the whole register: arithmetic wraps at 64 bits at most
    let mut mask: Option<u128> = Some(1 << 64);
    let narrow = |mask: &mut Option<u128>, bits: u32| {
        let m = 1u128 << bits;
        *mask = Some(mask.map_or(m, |old| old.min(m)));
    };
    // what writes `cur`, newest first: carry the index back to what it came from
    let mut step = |i: &Insn, cur: &mut String| -> Option<bool> {
        let ops = operands(i);
        if cur.starts_with('[') {
            // a value read again from memory: nothing between may store there or move
            // the address
            let first = ops.first().map(|o| key(o, i)).unwrap_or_default();
            let moves = !first.starts_with('[')
                && !matches!(i.mnemonic.as_str(), "cmp" | "test" | "push")
                && cur
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|r| is_register(r) && family(r) == first);
            return if first == *cur || moves {
                None
            } else {
                Some(false)
            };
        }
        if ops.first().map(|o| family(o)).as_deref() != Some(cur.as_str()) || !is_register(ops[0]) {
            return Some(false);
        }
        let bits = width(ops[0])?;
        match (i.mnemonic.as_str(), ops.as_slice()) {
            ("movzx", [_, s]) => {
                narrow(&mut mask, width(s).or_else(|| mem_width(s))?);
                *cur = key(s, i);
            }
            ("mov", [_, s]) if is_register(s) || s.contains('[') => {
                narrow(&mut mask, bits);
                *cur = key(s, i);
            }
            ("lea", [_, m]) => {
                let inner = m.split_once('[')?.1.split_once(']')?.0;
                let (reg, disp) = match inner.split_once('+') {
                    Some((r, d)) => (r.trim(), signed(d.trim())?),
                    None => {
                        let (r, d) = inner.split_once('-')?;
                        (r.trim(), -signed(d.trim())?)
                    }
                };
                if !is_register(reg) {
                    return None;
                }
                narrow(&mut mask, bits);
                shift += disp;
                *cur = family(reg);
            }
            ("add" | "sub", [_, v]) => {
                let v = signed(v)?;
                narrow(&mut mask, bits);
                shift += if i.mnemonic == "add" { v } else { -v };
            }
            _ => return None,
        }
        Some(true)
    };
    for i in newer {
        step(i, &mut cur)?;
    }
    if cur == x {
        return Some((shift, mask));
    }
    // made before the compare, from an `x` that nothing writes in between
    for i in older {
        let writes_x = operands(i).first().is_some_and(|o| key(o, i) == x)
            && !matches!(i.mnemonic.as_str(), "cmp" | "test" | "push");
        if step(i, &mut cur)? && cur == x {
            return Some((shift, mask));
        }
        if writes_x {
            return None;
        }
    }
    None
}

/// What an operand of `i` names: the 64-bit register of a register, or the address of
/// a memory operand (`[rdi + 4]` for `dword ptr [rdi + 4]`, the address itself for
/// one relative to `rip`).
fn key(op: &str, i: &Insn) -> String {
    match op.find('[') {
        Some(_) if op.contains("rip") && i.mem_ref.is_some() => {
            format!("[{:#x}]", i.mem_ref.unwrap_or_default())
        }
        Some(at) => op[at..].to_string(),
        None => family(op),
    }
}

/// Bits of a memory operand, by its size.
fn mem_width(op: &str) -> Option<u32> {
    [("byte", 8), ("dword", 32), ("qword", 64), ("word", 16)]
        .into_iter()
        .find_map(|(k, w)| op.starts_with(&format!("{k} ptr")).then_some(w))
}

/// A constant operand: `5`, `-5`, `0x1f`, `-0x1f`.
fn signed(t: &str) -> Option<i128> {
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t),
    };
    let v = match t.strip_prefix("0x") {
        Some(h) => i128::from_str_radix(h, 16).ok()?,
        None => t.parse().ok()?,
    };
    Some(if neg { -v } else { v })
}

/// Bits of a register.
fn width(r: &str) -> Option<u32> {
    if !is_register(r) {
        return None;
    }
    if let Some(n) = r.strip_prefix('r')
        && n.starts_with(|c: char| c.is_ascii_digit())
    {
        return match n.trim_start_matches(|c: char| c.is_ascii_digit()) {
            "" => Some(64),
            "d" => Some(32),
            "w" => Some(16),
            "b" => Some(8),
            _ => None,
        };
    }
    match r {
        "al" | "bl" | "cl" | "dl" | "ah" | "bh" | "ch" | "dh" | "sil" | "dil" | "bpl" | "spl" => {
            Some(8)
        }
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => Some(16),
        _ if r.starts_with('e') => Some(32),
        _ if r.starts_with('r') => Some(64),
        _ => None,
    }
}

/// The index register of `[base + index*scale]` or `[index*scale + disp]`.
fn index_reg(mem: &str) -> Option<&str> {
    let inner = mem.split_once('[')?.1.split_once(']')?.0;
    inner
        .split('+')
        .find_map(|p| p.split_once('*').map(|(r, _)| r.trim()))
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

/// The instructions decoded so far, with where each can be reached from.
struct Back<'a> {
    before: &'a BTreeMap<u64, Insn>,
    jumps_to: BTreeMap<u64, Vec<u64>>,
}

impl<'a> Back<'a> {
    fn new(before: &'a BTreeMap<u64, Insn>) -> Back<'a> {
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
        Back { before, jumps_to }
    }

    /// The instructions that run right before `a`.
    fn preds(&self, a: u64) -> Vec<u64> {
        let fall = self
            .before
            .range(..a)
            .next_back()
            .filter(|(_, p)| p.end() == a && p.flow.falls_through())
            .map(|(&p, _)| p);
        fall.into_iter()
            .chain(self.jumps_to.get(&a).into_iter().flatten().copied())
            .collect()
    }

    /// The path that leads to `a`, nearest first, as far back as it is the only one
    /// (up to `n` instructions).
    fn path(&self, a: u64, n: usize) -> Vec<&'a Insn> {
        let mut out = vec![];
        let mut seen = BTreeSet::new();
        let mut cur = a;
        while out.len() < n {
            let [p] = self.preds(cur)[..] else { break };
            if !seen.insert(p) {
                break;
            }
            out.push(&self.before[&p]);
            cur = p;
        }
        out
    }
}

/// The address that a `lea base, [rip + table]` before `load` sets `base` to: every path
/// that leads back from `load`, through the instructions decoded so far, has to meet
/// the same `lea`, and none may write `base` on the way (a call clobbers the registers
/// it may use). Paths are followed rather than addresses, so that a write on another
/// path, such as the `pop` of an epilogue placed between them, does not count.
fn table_base(back: &Back, load: &Insn, base: &str) -> Option<u64> {
    let base = family(base);
    let saved = matches!(base.as_str(), "rbx" | "rbp" | "r12" | "r13" | "r14" | "r15");
    let preds = |a: u64| back.preds(a);
    let mut found = None;
    let mut seen = BTreeSet::new();
    let mut work: Vec<u64> = preds(load.addr);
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
        let i = &back.before[&a];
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
    let back = Back::new(before);
    let window = back.path(jump.addr, WINDOW);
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
        let n = bound(&window, jump.addr, index_reg(target)?)?;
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
        relative_table(bin, &back, &window, target)?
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
    back: &Back,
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
    let table = table_base(back, window[load], &base)?;
    let idx = index_reg(operands(window[load]).get(1)?)?;
    let n = bound(&window[load + 1..], window[load].addr, idx)?;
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
