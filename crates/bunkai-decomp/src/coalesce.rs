//! Values that can share one variable: a `phi` and what flows into it.
//!
//! A `phi` becomes an assignment on each edge into its block. When the value that
//! flows in and the `phi` are never live at the same time, they can be one variable,
//! and the assignment disappears:
//!
//! ```text
//! v4 = v2;                        v4 = v2;
//! while (*v4 != 0) {              while (*v4 != 0) {
//!     v6 = v4 + 1;                    v4 = v4 + 1;
//!     v4 = v6;                    }
//! }
//! ```
//!
//! Two SSA values whose live ranges meet are live together where the later one is
//! defined, and the earlier one dominates it; so the test is whether the dominating
//! one is still live just after the other is defined. An expression that is read once
//! is written where it is read, so what it reads counts as read there too.

use crate::cfg::Cfg;
use crate::ir::{Func, Op, Term, Value};
use std::collections::{HashMap, HashSet};

/// Where a value is defined or read: the block, and the position in it (`phi`s at 0,
/// the instructions from 1, the terminator after them, and the edges to the
/// successors last).
type Site = (usize, usize);

/// For each value that shares a variable with others, the value that names it.
/// `can` says which values may share one, `same` which two have the same type.
pub(crate) fn coalesce(
    f: &Func,
    cfg: &Cfg,
    can: &dyn Fn(&str) -> bool,
    same: &dyn Fn(&str, &str) -> bool,
) -> HashMap<String, String> {
    let mut def: HashMap<&str, Site> = HashMap::new();
    let mut operands: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut count: HashMap<&str, usize> = HashMap::new();
    for (b, blk) in f.blocks.iter().enumerate() {
        for (k, i) in blk.insts.iter().enumerate() {
            let phi = matches!(i.op, Op::Phi { .. });
            if let Some(d) = &i.dest {
                def.insert(d, (b, if phi { 0 } else { k + 1 }));
            }
            let read: Vec<&str> = match &i.op {
                Op::Phi { incoming } => incoming.iter().filter_map(|(v, _)| local(v)).collect(),
                Op::Dbg { .. } => vec![],
                op => op.values().into_iter().filter_map(local).collect(),
            };
            for &r in &read {
                *count.entry(r).or_default() += 1;
            }
            if let (Some(d), false) = (&i.dest, phi) {
                operands.insert(d, read);
            }
        }
        if let Some(r) = term_value(&blk.term).and_then(local) {
            *count.entry(r).or_default() += 1;
        }
    }
    // what reading `v` reads: an expression read once is written where it is read
    let mut memo: HashMap<&str, Vec<&str>> = HashMap::new();
    fn reads<'a>(
        v: &'a str,
        operands: &HashMap<&'a str, Vec<&'a str>>,
        count: &HashMap<&'a str, usize>,
        memo: &mut HashMap<&'a str, Vec<&'a str>>,
        depth: usize,
    ) -> Vec<&'a str> {
        if let Some(r) = memo.get(v) {
            return r.clone();
        }
        let mut r = vec![v];
        if count.get(v) == Some(&1)
            && depth < 64
            && let Some(ops) = operands.get(v)
        {
            for &o in ops {
                r.extend(reads(o, operands, count, memo, depth + 1));
            }
        }
        memo.insert(v, r.clone());
        r
    }

    // the values a `phi` joins
    let mut joined: Vec<(&str, Vec<&str>)> = vec![];
    for b in order(cfg) {
        for i in &f.blocks[b].insts {
            if let (Op::Phi { incoming }, Some(d)) = (&i.op, &i.dest)
                && can(d)
            {
                let ins: Vec<&str> = incoming
                    .iter()
                    .filter_map(|(v, _)| local(v))
                    .filter(|x| *x != d && can(x) && def.contains_key(x) && same(d, x))
                    .collect();
                if !ins.is_empty() {
                    joined.push((d, ins));
                }
            }
        }
    }
    let wanted: HashSet<&str> = joined
        .iter()
        .flat_map(|(d, ins)| std::iter::once(*d).chain(ins.iter().copied()))
        .collect();
    if wanted.is_empty() {
        return HashMap::new();
    }

    // where the wanted values are read
    let index: HashMap<&str, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.as_str(), i))
        .collect();
    let mut uses: HashMap<&str, Vec<Site>> = HashMap::new();
    for (b, blk) in f.blocks.iter().enumerate() {
        let end = blk.insts.len() + 1;
        for (k, i) in blk.insts.iter().enumerate() {
            match &i.op {
                Op::Phi { incoming } => {
                    for (v, from) in incoming {
                        if let (Some(v), Some(&p)) = (local(v), index.get(from.as_str())) {
                            let at = (p, f.blocks[p].insts.len() + 2);
                            for r in reads(v, &operands, &count, &mut memo, 0) {
                                if wanted.contains(r) {
                                    uses.entry(r).or_default().push(at);
                                }
                            }
                        }
                    }
                }
                Op::Dbg { .. } => {}
                op => {
                    for v in op.values().into_iter().filter_map(local) {
                        for r in reads(v, &operands, &count, &mut memo, 0) {
                            if wanted.contains(r) {
                                uses.entry(r).or_default().push((b, k + 1));
                            }
                        }
                    }
                }
            }
        }
        if let Some(v) = term_value(&blk.term).and_then(local) {
            for r in reads(v, &operands, &count, &mut memo, 0) {
                if wanted.contains(r) {
                    uses.entry(r).or_default().push((b, end));
                }
            }
        }
    }

    // the blocks at whose end each wanted value is live
    let mut live_out: HashMap<&str, HashSet<usize>> = HashMap::new();
    for &v in &wanted {
        let (d, at) = def[v];
        let mut out: HashSet<usize> = HashSet::new();
        let mut live_in: Vec<usize> = vec![];
        for &(b, k) in uses.get(v).map_or(&[][..], Vec::as_slice) {
            // read at the end of a predecessor, for a `phi`
            if k > f.blocks[b].insts.len() + 1 {
                out.insert(b);
                if b != d {
                    live_in.push(b);
                }
            } else if b != d || k <= at {
                live_in.push(b);
            }
        }
        let mut seen: HashSet<usize> = HashSet::new();
        while let Some(b) = live_in.pop() {
            if !seen.insert(b) {
                continue;
            }
            for &p in &cfg.preds[b] {
                out.insert(p);
                if p != d {
                    live_in.push(p);
                }
            }
        }
        live_out.insert(v, out);
    }

    // whether `a` is still live just after `b` is defined
    let live_after = |a: &str, b: &str| -> bool {
        let (bb, bk) = def[b];
        live_out[a].contains(&bb)
            || uses
                .get(a)
                .is_some_and(|u| u.iter().any(|&(x, k)| x == bb && k > bk))
    };
    let interfere = |a: &str, b: &str| -> bool {
        let ((da, ka), (db, kb)) = (def[a], def[b]);
        if da == db {
            match ka.cmp(&kb) {
                std::cmp::Ordering::Less => live_after(a, b),
                std::cmp::Ordering::Greater => live_after(b, a),
                // two `phi`s of one block are live together
                std::cmp::Ordering::Equal => true,
            }
        } else if cfg.dominates(da, db) {
            live_after(a, b)
        } else if cfg.dominates(db, da) {
            live_after(b, a)
        } else {
            false
        }
    };

    // join the classes that do not meet
    let mut class: HashMap<&str, usize> = HashMap::new();
    let mut members: Vec<Vec<&str>> = vec![];
    for &v in &wanted {
        class.insert(v, members.len());
        members.push(vec![v]);
    }
    for (d, ins) in &joined {
        for x in ins {
            let (cd, cx) = (class[d], class[x]);
            if cd == cx {
                continue;
            }
            let meet = members[cd]
                .iter()
                .any(|a| members[cx].iter().any(|b| interfere(a, b)));
            if meet {
                continue;
            }
            let moved = std::mem::take(&mut members[cx]);
            for m in &moved {
                class.insert(m, cd);
            }
            members[cd].extend(moved);
        }
    }
    let mut named = HashMap::new();
    for m in members.iter().filter(|m| m.len() > 1) {
        // named after the one defined first
        let first = *m
            .iter()
            .min_by_key(|v| (cfg.rpo_idx[def[**v].0], def[**v].1))
            .unwrap();
        for v in m {
            named.insert(v.to_string(), first.to_string());
        }
    }
    named
}

fn local(v: &Value) -> Option<&str> {
    match v {
        Value::Local(n) => Some(n.as_str()),
        _ => None,
    }
}

fn term_value(t: &Term) -> Option<&Value> {
    match t {
        Term::CondBr(v, ..) | Term::Switch { v, .. } | Term::Ret(Some(v)) => Some(v),
        _ => None,
    }
}

/// The reachable blocks in reverse postorder.
fn order(cfg: &Cfg) -> Vec<usize> {
    let mut o: Vec<usize> = (0..cfg.n)
        .filter(|&b| cfg.rpo_idx[b] != usize::MAX)
        .collect();
    o.sort_by_key(|&b| cfg.rpo_idx[b]);
    o
}
