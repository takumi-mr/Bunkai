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
    /// The effect of the whole block, without its exception edge: from its start to its end (forward) or
    /// from its end to its start (backward).
    fn transfer(&self, f: &Function, block: BlockId, input: &Self::Fact) -> Self::Fact;

    /// Forward analyses: the fact that flows along the exception edge of
    /// `block`. A statement may raise at any point of the block, so this must
    /// cover every point between `before` and `after`. The default joins the
    /// two ends, which is exact only when no statement of the block undoes
    /// the effect of an earlier one; override it when that matters.
    ///
    /// Backward analyses need no hook: the fact at the start of the handler
    /// is joined into the start of the block, which covers every point.
    fn raise_fact(
        &self,
        _f: &Function,
        _block: BlockId,
        before: &Self::Fact,
        after: &Self::Fact,
    ) -> Self::Fact {
        let mut r = before.clone();
        self.join(&mut r, after);
        r
    }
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
    // Forward only: the fact an exception carries to the handler of a block.
    let mut raised = vec![a.bottom(); n];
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
        let mut changed = false;
        if forward {
            let mut input = if b == Function::ENTRY {
                a.boundary()
            } else {
                a.bottom()
            };
            for &p in cfg.preds(b) {
                if !cfg.is_reachable(p) {
                    continue;
                }
                if f.block(p).term.successors().contains(&b) {
                    a.join(&mut input, &after[p.index()]);
                }
                if cfg.handler(p) == Some(b) {
                    a.join(&mut input, &raised[p.index()]);
                }
            }
            let output = a.transfer(f, b, &input);
            let r = a.raise_fact(f, b, &input, &output);
            before[b.index()] = input;
            if after[b.index()] != output {
                after[b.index()] = output;
                changed = true;
            }
            if raised[b.index()] != r {
                raised[b.index()] = r;
                changed = true;
            }
        } else {
            let mut input = if cfg.is_exit(b) {
                a.boundary()
            } else {
                a.bottom()
            };
            for s in f.block(b).term.successors() {
                if s.index() < n {
                    a.join(&mut input, &before[s.index()]);
                }
            }
            let mut output = a.transfer(f, b, &input);
            if let Some(h) = cfg.handler(b) {
                a.join(&mut output, &before[h.index()]);
            }
            after[b.index()] = input;
            if before[b.index()] != output {
                before[b.index()] = output;
                changed = true;
            }
        }
        if changed {
            let flows_to = if forward { cfg.succs(b) } else { cfg.preds(b) };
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
