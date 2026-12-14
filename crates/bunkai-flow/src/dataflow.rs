//! A monotone data-flow framework solved with a worklist.

use crate::cfg::Cfg;
use crate::ir::{BlockId, Function, VarId};
use std::collections::{BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Forward,
    Backward,
}

pub trait Analysis {
    type Fact: Clone + PartialEq;
    const DIRECTION: Direction;

    /// The fact that joins to anything else unchanged.
    fn bottom(&self) -> Self::Fact;
    /// The fact at the entry (forward) or at the exits (backward).
    fn boundary(&self) -> Self::Fact;
    /// Merges `other` into `into`.
    fn join(&self, into: &mut Self::Fact, other: &Self::Fact);
    /// The effect of the whole block: from its start to its end (forward) or
    /// from its end to its start (backward).
    fn transfer(&self, f: &Function, block: BlockId, input: &Self::Fact) -> Self::Fact;
}

/// Facts in program order: `before[b]` holds at the start of block `b` and
/// `after[b]` at its end. Unreachable blocks keep the bottom fact.
#[derive(Debug, Clone)]
pub struct Solution<F> {
    pub before: Vec<F>,
    pub after: Vec<F>,
}

pub fn solve<A: Analysis>(a: &A, f: &Function, cfg: &Cfg) -> Solution<A::Fact> {
    let n = cfg.len();
    let mut before = vec![a.bottom(); n];
    let mut after = vec![a.bottom(); n];
    let forward = A::DIRECTION == Direction::Forward;
    let order: Vec<BlockId> = if forward {
        cfg.rpo().to_vec()
    } else {
        cfg.rpo().iter().rev().copied().collect()
    };
    let mut queued = vec![false; n];
    let mut work: VecDeque<BlockId> = VecDeque::new();
    for &b in &order {
        queued[b.index()] = true;
        work.push_back(b);
    }
    while let Some(b) = work.pop_front() {
        queued[b.index()] = false;
        let (input, flows_to) = if forward {
            let mut input = if b == Function::ENTRY {
                a.boundary()
            } else {
                a.bottom()
            };
            for &p in cfg.preds(b) {
                if cfg.is_reachable(p) {
                    a.join(&mut input, &after[p.index()]);
                }
            }
            (input, cfg.succs(b))
        } else {
            let mut input = if cfg.succs(b).is_empty() {
                a.boundary()
            } else {
                a.bottom()
            };
            for &s in cfg.succs(b) {
                a.join(&mut input, &before[s.index()]);
            }
            (input, cfg.preds(b))
        };
        let output = a.transfer(f, b, &input);
        let (in_slot, out_slot) = if forward {
            (&mut before[b.index()], &mut after[b.index()])
        } else {
            (&mut after[b.index()], &mut before[b.index()])
        };
        *in_slot = input;
        if *out_slot != output {
            *out_slot = output;
            for &t in flows_to {
                if cfg.is_reachable(t) && !queued[t.index()] {
                    queued[t.index()] = true;
                    work.push_back(t);
                }
            }
        }
    }
    Solution { before, after }
}

/// Which variables may be read later: a backward may-analysis.
pub struct Liveness;

impl Analysis for Liveness {
    type Fact = BTreeSet<VarId>;
    const DIRECTION: Direction = Direction::Backward;

    fn bottom(&self) -> Self::Fact {
        BTreeSet::new()
    }

    fn boundary(&self) -> Self::Fact {
        BTreeSet::new()
    }

    fn join(&self, into: &mut Self::Fact, other: &Self::Fact) {
        into.extend(other.iter().copied());
    }

    fn transfer(&self, f: &Function, block: BlockId, input: &Self::Fact) -> Self::Fact {
        let b = f.block(block);
        let mut live = input.clone();
        let mut used = Vec::new();
        b.term.uses(&mut used);
        live.extend(used.drain(..));
        for s in b.stmts.iter().rev() {
            if let Some(d) = s.def() {
                live.remove(&d);
            }
            s.uses(&mut used);
            live.extend(used.drain(..));
        }
        live
    }
}
