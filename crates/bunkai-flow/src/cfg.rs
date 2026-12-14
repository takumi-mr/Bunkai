//! The control-flow graph of a function, with dominators, post-dominators and
//! natural loops.

use crate::ir::{BlockId, Function, Terminator};
use std::collections::BTreeSet;

#[derive(Debug, Clone)]
pub struct Cfg {
    /// Normal and exceptional successors together, without duplicates.
    succs: Vec<Vec<BlockId>>,
    handlers: Vec<Option<BlockId>>,
    exits: Vec<bool>,
    preds: Vec<Vec<BlockId>>,
    /// Blocks reachable from the entry, in reverse post-order.
    rpo: Vec<BlockId>,
    reachable: Vec<bool>,
}

impl Cfg {
    pub fn new(f: &Function) -> Self {
        let n = f.blocks.len();
        let mut succs: Vec<Vec<BlockId>> = Vec::with_capacity(n);
        for b in &f.blocks {
            let mut s = b.term.successors();
            s.extend(b.handler);
            s.retain(|t| t.index() < n);
            let mut seen = BTreeSet::new();
            s.retain(|t| seen.insert(*t));
            succs.push(s);
        }
        let mut preds = vec![Vec::new(); n];
        for (i, ss) in succs.iter().enumerate() {
            for s in ss {
                preds[s.index()].push(BlockId(i as u32));
            }
        }
        let raw: Vec<Vec<usize>> = succs
            .iter()
            .map(|v| v.iter().map(|b| b.index()).collect())
            .collect();
        let handlers: Vec<Option<BlockId>> = f
            .blocks
            .iter()
            .map(|b| b.handler.filter(|h| h.index() < n))
            .collect();
        // A block ends the function when control can leave it for good: a
        // return, or a raise (or a dead end) that no handler catches.
        let exits = f
            .blocks
            .iter()
            .zip(&handlers)
            .map(|(b, h)| match &b.term {
                Terminator::Return(_) => true,
                t => t.successors().iter().all(|s| s.index() >= n) && h.is_none(),
            })
            .collect();
        let post = postorder(n, 0, &raw);
        let mut reachable = vec![false; n];
        for &b in &post {
            reachable[b] = true;
        }
        let rpo = post.iter().rev().map(|&b| BlockId(b as u32)).collect();
        Cfg {
            succs,
            handlers,
            exits,
            preds,
            rpo,
            reachable,
        }
    }

    pub fn len(&self) -> usize {
        self.succs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.succs.is_empty()
    }

    /// Every successor: the normal ones and the handler.
    pub fn succs(&self, b: BlockId) -> &[BlockId] {
        &self.succs[b.index()]
    }

    /// The handler an exception in `b` goes to.
    pub fn handler(&self, b: BlockId) -> Option<BlockId> {
        self.handlers[b.index()]
    }

    /// Whether `b` ends the function: it returns, or raises where no handler
    /// catches the exception.
    pub fn is_exit(&self, b: BlockId) -> bool {
        self.exits[b.index()]
    }

    pub fn preds(&self, b: BlockId) -> &[BlockId] {
        &self.preds[b.index()]
    }

    pub fn is_reachable(&self, b: BlockId) -> bool {
        self.reachable[b.index()]
    }

    /// Reachable blocks in reverse post-order (the entry first).
    pub fn rpo(&self) -> &[BlockId] {
        &self.rpo
    }

    /// Reachable blocks where the function ends (see [`Cfg::is_exit`]).
    pub fn exits(&self) -> Vec<BlockId> {
        self.rpo
            .iter()
            .copied()
            .filter(|b| self.is_exit(*b))
            .collect()
    }

    pub fn dominators(&self) -> Dominators {
        let n = self.len();
        let succ: Vec<Vec<usize>> = self
            .succs
            .iter()
            .map(|v| v.iter().map(|b| b.index()).collect())
            .collect();
        let pred: Vec<Vec<usize>> = self
            .preds
            .iter()
            .map(|v| v.iter().map(|b| b.index()).collect())
            .collect();
        let idom = idoms(n, 0, &succ, &pred);
        Dominators {
            idom: idom
                .into_iter()
                .map(|o| o.map(|i| BlockId(i as u32)))
                .collect(),
        }
    }

    pub fn post_dominators(&self) -> PostDominators {
        // The reverse graph, with a virtual exit node `n` that every exit block
        // flows into.
        let n = self.len();
        let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
        let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
        for b in 0..n {
            if !self.reachable[b] {
                continue;
            }
            let id = BlockId(b as u32);
            for p in self.preds(id) {
                if self.reachable[p.index()] {
                    succ[b].push(p.index());
                    pred[p.index()].push(b);
                }
            }
            if self.is_exit(id) {
                succ[n].push(b);
                pred[b].push(n);
            }
        }
        let idom = idoms(n + 1, n, &succ, &pred);
        PostDominators {
            ipdom: idom[..n]
                .iter()
                .map(|o| {
                    o.map(|i| {
                        if i == n {
                            PostDom::Exit
                        } else {
                            PostDom::Block(BlockId(i as u32))
                        }
                    })
                })
                .collect(),
        }
    }

    pub fn loops(&self, dom: &Dominators) -> Loops {
        // Back edges: the target dominates the source.
        let mut by_header: Vec<(BlockId, Vec<BlockId>)> = Vec::new();
        for &t in &self.rpo {
            for &h in self.succs(t) {
                if dom.dominates(h, t) {
                    match by_header.iter_mut().find(|(x, _)| *x == h) {
                        Some((_, l)) => l.push(t),
                        None => by_header.push((h, vec![t])),
                    }
                }
            }
        }
        let mut loops: Vec<Loop> = by_header
            .into_iter()
            .map(|(header, latches)| {
                let mut body = BTreeSet::new();
                body.insert(header);
                let mut work: Vec<BlockId> = Vec::new();
                for &l in &latches {
                    if body.insert(l) {
                        work.push(l);
                    }
                }
                while let Some(b) = work.pop() {
                    for &p in self.preds(b) {
                        if self.is_reachable(p) && body.insert(p) {
                            work.push(p);
                        }
                    }
                }
                Loop {
                    header,
                    latches,
                    body,
                    depth: 1,
                    parent: None,
                }
            })
            .collect();
        for i in 0..loops.len() {
            let mut depth = 1;
            let mut parent: Option<usize> = None;
            for j in 0..loops.len() {
                if i != j
                    && loops[j].body.contains(&loops[i].header)
                    && loops[j].body.len() > loops[i].body.len()
                {
                    depth += 1;
                    if parent.is_none_or(|p| loops[j].body.len() < loops[p].body.len()) {
                        parent = Some(j);
                    }
                }
            }
            loops[i].depth = depth;
            loops[i].parent = parent;
        }
        Loops { loops }
    }
}

/// Post-order of the nodes reachable from `entry`, without recursion.
fn postorder(n: usize, entry: usize, succ: &[Vec<usize>]) -> Vec<usize> {
    let mut order = Vec::new();
    if n == 0 {
        return order;
    }
    let mut seen = vec![false; n];
    let mut stack = vec![(entry, 0usize)];
    seen[entry] = true;
    while let Some(&mut (b, ref mut i)) = stack.last_mut() {
        if let Some(&s) = succ[b].get(*i) {
            *i += 1;
            if !seen[s] {
                seen[s] = true;
                stack.push((s, 0));
            }
        } else {
            order.push(b);
            stack.pop();
        }
    }
    order
}

/// Immediate dominators by the algorithm of Cooper, Harvey and Kennedy.
/// `None` for the entry and for nodes the entry does not reach.
fn idoms(n: usize, entry: usize, succ: &[Vec<usize>], pred: &[Vec<usize>]) -> Vec<Option<usize>> {
    let post = postorder(n, entry, succ);
    let mut po = vec![usize::MAX; n];
    for (i, &b) in post.iter().enumerate() {
        po[b] = i;
    }
    let mut idom: Vec<Option<usize>> = vec![None; n];
    idom[entry] = Some(entry);
    let mut changed = true;
    while changed {
        changed = false;
        for &b in post.iter().rev() {
            if b == entry {
                continue;
            }
            let mut new: Option<usize> = None;
            for &p in &pred[b] {
                if idom[p].is_none() {
                    continue;
                }
                new = Some(match new {
                    None => p,
                    Some(cur) => {
                        let (mut a, mut c) = (p, cur);
                        while a != c {
                            while po[a] < po[c] {
                                a = idom[a].unwrap_or(entry);
                            }
                            while po[c] < po[a] {
                                c = idom[c].unwrap_or(entry);
                            }
                        }
                        a
                    }
                });
            }
            if new.is_some() && idom[b] != new {
                idom[b] = new;
                changed = true;
            }
        }
    }
    idom[entry] = None;
    idom
}

#[derive(Debug, Clone)]
pub struct Dominators {
    idom: Vec<Option<BlockId>>,
}

impl Dominators {
    /// The immediate dominator; `None` for the entry and unreachable blocks.
    pub fn idom(&self, b: BlockId) -> Option<BlockId> {
        self.idom[b.index()]
    }

    /// Whether `a` dominates `b` (every block dominates itself). Unreachable
    /// blocks are dominated by nothing but themselves.
    pub fn dominates(&self, a: BlockId, b: BlockId) -> bool {
        let mut cur = b;
        loop {
            if cur == a {
                return true;
            }
            match self.idom(cur) {
                Some(p) => cur = p,
                None => return false,
            }
        }
    }

    /// The blocks `b` immediately dominates.
    pub fn children(&self, b: BlockId) -> Vec<BlockId> {
        (0..self.idom.len())
            .filter(|&i| self.idom[i] == Some(b))
            .map(|i| BlockId(i as u32))
            .collect()
    }

    /// The dominance frontier of every block.
    pub fn frontiers(&self, cfg: &Cfg) -> Vec<BTreeSet<BlockId>> {
        let mut df = vec![BTreeSet::new(); self.idom.len()];
        for &b in cfg.rpo() {
            let preds: Vec<BlockId> = cfg
                .preds(b)
                .iter()
                .copied()
                .filter(|p| cfg.is_reachable(*p))
                .collect();
            if preds.len() < 2 {
                continue;
            }
            for p in preds {
                let mut runner = p;
                while Some(runner) != self.idom(b) {
                    df[runner.index()].insert(b);
                    match self.idom(runner) {
                        Some(next) => runner = next,
                        None => break,
                    }
                }
            }
        }
        df
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostDom {
    Block(BlockId),
    /// The function's end, after every exit block.
    Exit,
}

#[derive(Debug, Clone)]
pub struct PostDominators {
    ipdom: Vec<Option<PostDom>>,
}

impl PostDominators {
    /// The immediate post-dominator; `None` if the block cannot reach an exit
    /// (an infinite loop) or is unreachable.
    pub fn ipdom(&self, b: BlockId) -> Option<PostDom> {
        self.ipdom[b.index()]
    }

    /// Whether `a` post-dominates `b` (every block post-dominates itself).
    pub fn post_dominates(&self, a: BlockId, b: BlockId) -> bool {
        let mut cur = b;
        loop {
            if cur == a {
                return true;
            }
            match self.ipdom(cur) {
                Some(PostDom::Block(p)) => cur = p,
                _ => return false,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loop {
    pub header: BlockId,
    /// Sources of the back edges to the header.
    pub latches: Vec<BlockId>,
    pub body: BTreeSet<BlockId>,
    /// 1 for an outermost loop.
    pub depth: u32,
    /// The index of the smallest enclosing loop.
    pub parent: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct Loops {
    pub loops: Vec<Loop>,
}

impl Loops {
    /// How many loops contain `b`.
    pub fn depth_of(&self, b: BlockId) -> u32 {
        self.loops.iter().filter(|l| l.body.contains(&b)).count() as u32
    }
}
