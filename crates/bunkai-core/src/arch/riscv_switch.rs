//! Jump tables of RISC-V.
//!
//! The compilers index a table of 32-bit offsets from the table:
//!
//! ```text
//! li    a4, 11 ; bltu a4, a0, default
//! slli  a5, a0, 2
//! auipc a4, 0 ; addi a4, a4, table
//! add   a5, a5, a4
//! lw    a5, 0(a5)
//! add   a5, a5, a4
//! jr    a5
//! ```
//!
//! With the C extension most of these are the 16-bit forms (`c.slli a5, 2`, `c.add a5, a4`,
//! `c.lw`, `c.jr`), which are read as the instructions they stand for.

use super::back::{Back, Step};
use crate::disasm::{Flow, Insn, JumpTable};
use crate::loader::{Arch, Binary};
use std::collections::BTreeMap;

const WINDOW: usize = 24;
const MAX_ENTRIES: u64 = 4096;

/// An instruction by the mnemonic it stands for, with its operands as written
/// (the compressed forms with a shared destination are widened).
struct Op {
    m: String,
    ops: Vec<String>,
    addr: u64,
}

fn canonical(i: &Insn) -> Op {
    let ops: Vec<String> = i.op_str.split(',').map(|s| s.trim().to_string()).collect();
    let (m, ops) = match i.mnemonic.as_str() {
        "c.li" => ("li", ops),
        "addi" | "addiw" if ops.len() == 3 && ops[1] == "zero" => {
            ("li", vec![ops[0].clone(), ops[2].clone()])
        }
        "c.mv" => ("mv", ops),
        "c.slli" => ("slli", vec![ops[0].clone(), ops[0].clone(), ops[1].clone()]),
        "c.add" => ("add", vec![ops[0].clone(), ops[0].clone(), ops[1].clone()]),
        "c.addi" if ops.len() == 2 => {
            ("addi", vec![ops[0].clone(), ops[0].clone(), ops[1].clone()])
        }
        "c.lw" => ("lw", ops),
        "c.ld" => ("ld", ops),
        "c.jr" => ("jr", ops),
        "c.beqz" => ("beqz", ops),
        m => (m, ops),
    };
    Op {
        m: m.to_string(),
        ops,
        addr: i.addr,
    }
}

fn imm(s: &str) -> Option<i64> {
    super::parse_simm(s)
}

/// Does the instruction write its first operand?
fn writes_first(m: &str) -> bool {
    !(m.starts_with('b')
        || m.starts_with("c.b")
        || matches!(
            m,
            "sw" | "sd" | "sb" | "sh" | "fsw" | "fsd" | "jr" | "j" | "ret" | "fence"
        )
        || m.starts_with("c.s")
        || m.starts_with("c.f"))
}

fn writer(window: &[Op], from: usize, reg: &str) -> Option<usize> {
    (from..window.len())
        .find(|&k| writes_first(&window[k].m) && window[k].ops.first().is_some_and(|r| r == reg))
}

/// What an instruction puts in its register, if that is a constant: a number (`li`) or an
/// address (`auipc`, with the `addi` after it). `older` are the instructions before it,
/// nearest first.
fn made(o: &Op, older: &[Op]) -> Option<i64> {
    match o.m.as_str() {
        "li" => imm(o.ops.get(1)?),
        "auipc" => Some(o.addr as i64 + (imm(o.ops.get(1)?)? << 12)),
        "addi" => {
            let k = writer(older, 0, o.ops.get(1)?)?;
            let of = &older[k];
            (of.m == "auipc")
                .then(|| Some(made(of, &older[k + 1..])? + imm(o.ops.get(2)?)?))
                .flatten()
        }
        _ => None,
    }
}

/// The constant a register holds as of window position `from`: set in the window, or, where a
/// loop has it set before it starts, on every path that leads there.
fn constant(back: &Back, window: &[Op], from: usize, reg: &str) -> Option<i64> {
    if let Some(k) = writer(window, from, reg) {
        return made(&window[k], &window[k + 1..]);
    }
    let saved = reg.starts_with('s') && reg != "sp";
    back.on_every_path(window.last()?.addr, |i| {
        let o = canonical(i);
        if writes_first(&o.m) && o.ops.first().is_some_and(|r| r == reg) {
            let older: Vec<Op> = back
                .path(i.addr, WINDOW)
                .into_iter()
                .map(canonical)
                .collect();
            made(&o, &older).map_or(Step::Lost, Step::Found)
        } else if matches!(i.flow, Flow::Call | Flow::IndirectCall) && !saved {
            Step::Lost
        } else {
            Step::Past
        }
    })
}

/// What the value of `reg` is as of window position `from`: the register it was copied or
/// extended from, and the instruction that set that. An extension leaves the value as it is for
/// what a table is indexed with.
fn origin(window: &[Op], mut from: usize, reg: &str) -> (String, Option<usize>) {
    let mut reg = reg.to_string();
    loop {
        let set = writer(window, from, &reg);
        let Some(k) = set else { return (reg, set) };
        reg = match (window[k].m.as_str(), window[k].ops.as_slice()) {
            ("mv" | "sext.w" | "zext.w" | "zext.h" | "zext.b" | "c.zext.b", [_, x]) => x.clone(),
            ("addiw" | "andi", [_, x, n]) if matches!(imm(n), Some(0 | 0xff)) => x.clone(),
            _ => return (reg, set),
        };
        from = k + 1;
    }
}

/// How many cases there are for the index `reg`: what a mask leaves, or what the unsigned
/// comparison before `from` lets into the table of the jump at `jump`.
fn bound(back: &Back, window: &[Op], from: usize, reg: &str, jump: u64) -> Option<u64> {
    let cases = |n: i64| {
        u64::try_from(n)
            .ok()
            .filter(|&n| (1..=MAX_ENTRIES).contains(&n))
    };
    let constant = |k: usize, reg: &str| constant(back, window, k + 1, reg);
    let index = origin(window, from, reg);
    let is_index = |k: usize, r: &str| origin(window, k + 1, r) == index;
    let compared = (from..window.len()).find_map(|k| {
        let o = &window[k];
        let ops: Vec<&str> = o.ops.iter().map(String::as_str).collect();
        // `bltu a, b, to` is taken when `a < b`, `bgeu` when `a >= b`
        let (less, a, b, to) = match (o.m.as_str(), ops.as_slice()) {
            ("bltu", &[a, b, to]) => (true, a, b, to),
            ("bgtu", &[a, b, to]) => (true, b, a, to),
            ("bgeu", &[a, b, to]) => (false, a, b, to),
            ("bleu", &[a, b, to]) => (false, b, a, to),
            // sltiu t, idx, N ; beqz t, default
            ("beqz", &[t, _]) => {
                let w = writer(window, k + 1, t)?;
                let s = &window[w];
                if s.m != "sltiu" || !is_index(w, s.ops.get(1)?) {
                    return None;
                }
                return cases(imm(s.ops.get(2)?)?);
            }
            _ => return None,
        };
        // the branch leaves the table, or enters it over a jump that leaves
        let to = o.addr.wrapping_add_signed(imm(to)?);
        let enters = to == jump || window[..k].iter().any(|i| i.addr == to);
        if is_index(k, b) && less != enters {
            cases(constant(k, a)? + 1)
        } else if is_index(k, a) && less == enters {
            cases(constant(k, b)?)
        } else {
            None
        }
    });
    compared.or_else(|| {
        // `x & 7` needs no comparison
        let o = &window[index.1?];
        let mask = imm(o.ops.get(2)?).filter(|m| o.m == "andi" && m & (m + 1) == 0)?;
        cases(mask + 1)
    })
}

pub fn jump_table(
    mode: Arch,
    names: &[&str],
    bin: &Binary,
    before: &BTreeMap<u64, Insn>,
    jump: &Insn,
) -> Option<JumpTable> {
    let j = canonical(jump);
    if j.m != "jr" || j.ops.len() != 1 {
        return None;
    }
    let back = Back::new(before);
    let path: Vec<Op> = back
        .path(jump.addr, WINDOW)
        .into_iter()
        .map(canonical)
        .collect();
    // the one path that leads to the jump; where it is too short, what comes before in the code
    table(mode, names, bin, &back, &path, &j).or_else(|| {
        let window: Vec<Op> = before
            .range(..jump.addr)
            .rev()
            .take(WINDOW)
            .map(|(_, i)| canonical(i))
            .collect();
        table(mode, names, bin, &back, &window, &j)
    })
}

fn table(
    mode: Arch,
    names: &[&str],
    bin: &Binary,
    back: &Back,
    window: &[Op],
    j: &Op,
) -> Option<JumpTable> {
    // add target, entry, base
    let k_add = writer(window, 0, &j.ops[0])?;
    let add = &window[k_add];
    let [_, x, y] = add.ops.as_slice() else {
        return None;
    };
    if add.m != "add" {
        return None;
    }
    // the operand that was loaded is the entry, the other is the base of the table
    let is_load = |r: &str| {
        writer(window, k_add + 1, r)
            .filter(|&k| matches!(window[k].m.as_str(), "lw"))
            .map(|k| (k, r.to_string()))
    };
    let ((k_ld, _), base_reg) = match (is_load(x), is_load(y)) {
        (Some(l), None) => (l, y),
        (None, Some(l)) => (l, x),
        _ => return None,
    };
    let base = constant(back, window, k_add + 1, base_reg)? as u64;

    // lw entry, 0(ptr): ptr = base + (index << 2)
    let lw = &window[k_ld];
    let (off, ptr) = lw.ops.get(1)?.strip_suffix(')')?.split_once('(')?;
    if imm(if off.is_empty() { "0" } else { off })? != 0 {
        return None;
    }
    let k_ptr = writer(window, k_ld + 1, ptr)?;
    let p = &window[k_ptr];
    let [_, scaled, plus] = p.ops.as_slice() else {
        return None;
    };
    if p.m != "add" || (plus != base_reg && scaled != base_reg) {
        return None;
    }
    let scaled = if plus == base_reg { scaled } else { plus };
    let k_sl = writer(window, k_ptr + 1, scaled)?;
    let sl = &window[k_sl];
    let shift = sl.ops.get(2).and_then(|s| imm(s));
    // the index is `slli idx, x, 2`, or on RV64 a 32-bit index scaled in two steps:
    // `slli t, x, 32 ; srli idx, t, 30` (zero-extend and multiply by 4)
    let (at, source, bits, k_from) = match (sl.m.as_str(), shift) {
        ("slli", Some(2)) => (sl.addr, &sl.ops[1], mode.default_bits()?, k_sl + 1),
        ("srli", Some(30)) if mode == Arch::RiscV64 => {
            let k_t = writer(window, k_sl + 1, &sl.ops[1])?;
            let t = &window[k_t];
            if t.m != "slli" || t.ops.get(2).and_then(|s| imm(s)) != Some(32) {
                return None;
            }
            (t.addr, &t.ops[1], 32, k_t + 1)
        }
        _ => return None,
    };
    let index_reg = names.iter().position(|n| n == source)? as u8;

    let n = bound(back, window, k_from, source, j.addr)?;
    let entries = (0..n)
        .map(|k| {
            let b = bin.read(base + k * 4, 4)?;
            let rel = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            Some((base as i64 + rel as i64) as u64)
        })
        .collect::<Option<Vec<u64>>>()?;
    entries
        .iter()
        .all(|&t| bin.is_exec(t))
        .then_some(JumpTable {
            index_at: at,
            index_reg: Some((index_reg, bits)),
            entries,
        })
}
