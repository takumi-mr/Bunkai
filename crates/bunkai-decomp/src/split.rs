//! Give each jump to a small shared block its own copy.
//!
//! A block that several others jump to cannot sit inside all of their `if`s, so the
//! structurer writes a `goto` for all but one of them. When the block is small,
//! repeating it reads better. The copies are made in the IR, where SSA names and phis
//! keep the meaning, and the structurer is run again on the result (see
//! [`crate::structure::decompile_func`]).

use crate::cfg::Cfg;
use crate::ir::{Func, Op, Term, Value};
use std::collections::{HashMap, HashSet};

/// Most operations (phis and debug values aside) of a block that is repeated.
pub const MAX_INSTS: usize = 8;

fn each_value(op: &mut Op, f: &mut impl FnMut(&mut Value)) {
    match op {
        Op::Bin { a, b, .. } | Op::Icmp { a, b, .. } | Op::Fcmp { a, b, .. } => {
            f(a);
            f(b);
        }
        Op::Cast { v, .. } | Op::Copy(v) | Op::Dbg { v, .. } => f(v),
        Op::Select { c, a, b } => {
            f(c);
            f(a);
            f(b);
        }
        Op::Load { ptr } => f(ptr),
        Op::Store { val, ptr } => {
            f(val);
            f(ptr);
        }
        Op::Gep { ptr, idx } => {
            f(ptr);
            idx.iter_mut().for_each(f);
        }
        Op::Call { callee, args } => {
            f(callee);
            args.iter_mut().for_each(f);
        }
        Op::Phi { incoming } => incoming.iter_mut().for_each(|(v, _)| f(v)),
        Op::Other(_) => {}
    }
}

fn term_value(t: &mut Term) -> Option<&mut Value> {
    match t {
        Term::CondBr(c, ..) => Some(c),
        Term::Switch { v, .. } => Some(v),
        Term::Ret(Some(v)) => Some(v),
        _ => None,
    }
}

fn successors(t: &Term) -> Vec<&String> {
    match t {
        Term::Br(l) => vec![l],
        Term::CondBr(_, a, b) => vec![a, b],
        Term::Switch { default, cases, .. } => {
            cases.iter().map(|c| &c.1).chain([default]).collect()
        }
        _ => vec![],
    }
}

fn retarget(t: &mut Term, from: &str, to: &str) {
    let fix = |l: &mut String| {
        if l == from {
            *l = to.to_string();
        }
    };
    match t {
        Term::Br(l) => fix(l),
        Term::CondBr(_, a, b) => {
            fix(a);
            fix(b);
        }
        Term::Switch { default, cases, .. } => {
            fix(default);
            cases.iter_mut().for_each(|c| fix(&mut c.1));
        }
        _ => {}
    }
}

/// Copy the blocks labelled `targets` (the ones the `goto`s of a run lead to) when they
/// are small and have no other effect on the rest of the function. `None` if nothing
/// was copied.
pub fn split(f: &Func, targets: &HashSet<String>) -> Option<Func> {
    split_targets(f, targets, false)
}

pub(crate) fn split_conditionals(f: &Func, targets: &HashSet<String>) -> Option<Func> {
    split_targets(f, targets, true)
}

fn split_targets(f: &Func, targets: &HashSet<String>, conditional: bool) -> Option<Func> {
    let mut g = f.clone();
    let mut changed = false;
    let mut labels: Vec<&String> = targets.iter().collect();
    labels.sort();
    for label in labels {
        changed |= split_one(&mut g, label, conditional);
    }
    changed.then_some(g)
}

fn split_one(g: &mut Func, label: &str, conditional: bool) -> bool {
    let Some(ti) = g.blocks.iter().position(|b| b.label == label) else {
        return false;
    };
    if ti == 0 {
        return false;
    }
    let t = &g.blocks[ti];
    let branches = matches!(&t.term, Term::CondBr(_, a, b) if a != b);
    if branches != conditional {
        return false;
    }
    let index: HashMap<&str, usize> = g
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.as_str(), i))
        .collect();
    let succs: Vec<Vec<usize>> = g
        .blocks
        .iter()
        .map(|b| {
            let mut v: Vec<usize> = vec![];
            for l in successors(&b.term) {
                if let Some(&i) = index.get(l.as_str())
                    && !v.contains(&i)
                {
                    v.push(i);
                }
            }
            v
        })
        .collect();
    let cfg = Cfg::new(&succs);
    let mut preds: Vec<usize> = cfg.preds[ti]
        .iter()
        .copied()
        .filter(|&p| cfg.rpo_idx[p] != usize::MAX)
        .collect();
    preds.sort_by_key(|&p| cfg.rpo_idx[p]);
    preds.dedup();
    if preds.len() < 2 || cfg.loops.contains_key(&ti) {
        return false;
    }
    let small = t
        .insts
        .iter()
        .filter(|i| !matches!(i.op, Op::Phi { .. } | Op::Dbg { .. }))
        .count()
        <= MAX_INSTS;
    if !small || t.insts.iter().any(|i| matches!(i.op, Op::Other(_))) {
        return false;
    }
    let mut nexts: Vec<usize> = vec![];
    for l in successors(&t.term) {
        match index.get(l.as_str()) {
            Some(&i) if l != label => {
                if !nexts.contains(&i) {
                    nexts.push(i);
                }
            }
            _ => return false,
        }
    }
    if !conditional && nexts.len() > 1 {
        return false;
    }
    if conditional {
        // Limit the extra edges and leave cycles (including irreducible ones) alone.
        if preds.len() != 2 {
            return false;
        }
        let mut seen = vec![false; cfg.n];
        let mut pending = nexts.clone();
        while let Some(b) = pending.pop() {
            if b == ti {
                return false;
            }
            if !std::mem::replace(&mut seen[b], true) {
                pending.extend(&cfg.succs[b]);
            }
        }
    }
    // what the block defines may only be read inside it, or by the phis of its successor
    let defs: HashSet<String> = t.insts.iter().filter_map(|i| i.dest.clone()).collect();
    let mut outside: Vec<Value> = vec![];
    for (bi, b) in g.blocks.iter().enumerate() {
        if bi == ti {
            continue;
        }
        for i in &b.insts {
            if let Op::Phi { incoming } = &i.op
                && nexts.contains(&bi)
            {
                outside.extend(
                    incoming
                        .iter()
                        .filter(|(_, l)| l != label)
                        .map(|x| x.0.clone()),
                );
            } else if !matches!(i.op, Op::Dbg { .. }) {
                outside.extend(i.op.values().into_iter().cloned());
            }
        }
        match &b.term {
            Term::CondBr(v, ..) | Term::Switch { v, .. } | Term::Ret(Some(v)) => {
                outside.push(v.clone())
            }
            _ => {}
        }
    }
    if outside
        .iter()
        .any(|v| matches!(v, Value::Local(n) if defs.contains(n)))
    {
        return false;
    }

    let t = g.blocks[ti].clone();
    let mut known: HashSet<String> = g.blocks.iter().map(|b| b.label.clone()).collect();
    let mut names: HashSet<String> = g
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter().filter_map(|i| i.dest.clone()))
        .chain(g.params.iter().map(|(name, _)| name.clone()))
        .collect();
    for (k, &p) in preds.iter().skip(1).enumerate() {
        let plabel = g.blocks[p].label.clone();
        let edge_loc = g.blocks[p].term_loc;
        let mut n = k + 1;
        let (new_label, suffix) = loop {
            let suffix = format!("_d{n}");
            let label = format!("{}{suffix}", t.label);
            let clash = known.contains(&label)
                || t.insts
                    .iter()
                    .filter_map(|i| i.dest.as_ref())
                    .any(|d| names.contains(&format!("{d}{suffix}")));
            if !clash {
                break (label, suffix);
            }
            n += 1;
        };
        known.insert(new_label.clone());
        let rename = |v: &mut Value| {
            if let Value::Local(n) = v
                && defs.contains(n)
            {
                n.push_str(&suffix);
            }
        };
        let mut copy = t.clone();
        copy.label = new_label.clone();
        for i in &mut copy.insts {
            // entered from `p` only, a phi is a copy
            if let Op::Phi { incoming } = &i.op {
                let from_p = incoming.iter().find(|(_, l)| *l == plabel);
                i.op = Op::Copy(from_p.map_or(Value::Undef, |x| x.0.clone()));
                i.loc = edge_loc.or(i.loc);
            }
            each_value(&mut i.op, &mut |v| rename(v));
            if let Some(d) = &mut i.dest {
                d.push_str(&suffix);
                names.insert(d.clone());
            }
        }
        if let Some(v) = term_value(&mut copy.term) {
            rename(v);
        }
        // the copy is entered from `p` only
        retarget(&mut g.blocks[p].term, label, &new_label);
        for i in &mut g.blocks[ti].insts {
            if let Op::Phi { incoming } = &mut i.op {
                incoming.retain(|(_, l)| *l != plabel);
            }
        }
        // and leaves to the same place as the block does
        for &s in &nexts {
            for i in &mut g.blocks[s].insts {
                if let Op::Phi { incoming } = &mut i.op
                    && let Some((v, _)) = incoming.iter().find(|(_, l)| l == label).cloned()
                {
                    let mut v = v;
                    rename(&mut v);
                    incoming.push((v, new_label.clone()));
                }
            }
        }
        g.blocks.push(copy);
    }
    // the block itself is entered from one block now
    let edge_loc = g.blocks[preds[0]].term_loc;
    for i in &mut g.blocks[ti].insts {
        if let Op::Phi { incoming } = &i.op {
            i.op = Op::Copy(incoming.first().map_or(Value::Undef, |x| x.0.clone()));
            i.loc = edge_loc.or(i.loc);
        }
    }
    true
}
