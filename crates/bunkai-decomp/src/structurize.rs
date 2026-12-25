//! Rebuild `if` / loops / `switch` from a control flow graph.
//!
//! A front end describes its blocks through [`Source`]; what is in them stays its
//! business. Edges that fit no structure become `goto`s.

use crate::ast::{Case, Expr, Stmt};
use crate::cfg::Cfg;
use std::collections::{BTreeMap, BTreeSet};

/// How control leaves a block.
#[derive(Clone)]
pub enum Exit {
    /// a statement nothing follows: `return`, `throw`
    End(Stmt),
    Jump(usize),
    Branch {
        cond: Expr,
        then: usize,
        els: usize,
    },
    /// per target: the values that lead there, and whether it is the default
    Switch {
        value: Expr,
        groups: Vec<(usize, Vec<i128>, bool)>,
    },
    /// A statement that encloses code, such as `try`: the node itself holds nothing.
    /// `body` is what it encloses, `handlers` the other ways into it.
    /// See [`Source::region`] and [`Source::wrap`].
    Region {
        body: usize,
        handlers: Vec<usize>,
    },
    /// control reaches the end of the arm of a [`Exit::Region`] (a `finally`)
    Leave,
}

/// The blocks of an [`Exit::Region`].
pub struct Region {
    /// inside the enclosed statement: what is not reachable otherwise follows it
    pub covered: Vec<bool>,
    /// may be written inside it (`covered`, and code that behaves the same either way)
    pub allowed: Vec<bool>,
}

pub trait Source {
    /// Name of the label of a block.
    fn label(&self, b: usize) -> String;
    /// The statements of a block, without the transfer of control at its end.
    fn block(&mut self, b: usize) -> Vec<Stmt>;
    /// The transfer of control at the end of `b` (asked right after [`Source::block`]),
    /// and the source location of it.
    fn exit(&mut self, b: usize) -> (Option<u32>, Exit);
    /// What happens on the edge `from -> to` (phi copies).
    fn edge(&mut self, _from: usize, _to: usize) -> Vec<Stmt> {
        vec![]
    }
    /// The statement that can be repeated instead of jumping to a block that only leaves.
    fn tiny_exit(&mut self, _b: usize) -> Option<Stmt> {
        None
    }
    /// The extent of the [`Exit::Region`] at `b`, `None` for other blocks.
    fn region(&self, _b: usize) -> Option<Region> {
        None
    }
    /// The statement for the [`Exit::Region`] at `b`, with its structured parts
    /// (`arms` in the order of the handlers).
    fn wrap(&mut self, _b: usize, body: Vec<Stmt>, _arms: Vec<Vec<Stmt>>) -> Stmt {
        Stmt::Loop(body)
    }
}

struct LoopCtx {
    header: usize,
    exit: Option<usize>,
    body: Vec<bool>,
    /// inside a `switch` of this loop: `break` would leave the switch
    switch_depth: usize,
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum Go {
    Fall,
    Continue,
    Break,
    Goto,
    Inline,
}

pub struct Structurizer {
    cfg: Cfg,
    emitted: Vec<bool>,
    need_label: BTreeSet<usize>,
    open: Vec<LoopCtx>,
    stops: Vec<usize>,
    /// what may be written in the region being built
    fence: Option<Vec<bool>>,
    /// the regions whose body is being built, outermost first
    inside: Vec<usize>,
    placed: Vec<Vec<usize>>,
    /// the first block of a region's body, written there wherever it lies
    arm_entry: Option<usize>,
    /// the handlers being built: what only they lead to belongs to them
    handlers: Vec<usize>,
}

impl Structurizer {
    pub fn new(cfg: Cfg) -> Structurizer {
        Structurizer {
            emitted: vec![false; cfg.n],
            cfg,
            need_label: BTreeSet::new(),
            open: vec![],
            stops: vec![],
            fence: None,
            inside: vec![],
            placed: vec![],
            arm_entry: None,
            handlers: vec![],
        }
    }

    /// Statements of everything reachable from `start` that is not emitted yet,
    /// together with the blocks its `goto`s lead to.
    pub fn run(&mut self, src: &mut impl Source, start: usize) -> Vec<Stmt> {
        let mut body = if self.cfg.n == 0 {
            vec![]
        } else {
            self.seq(src, start, false)
        };
        // blocks that gotos lead to but nothing fell into
        loop {
            let missing: Vec<usize> = self
                .need_label
                .iter()
                .copied()
                .filter(|b| !self.emitted[*b])
                .collect();
            if missing.is_empty() {
                return body;
            }
            for b in missing {
                if !self.emitted[b] {
                    body.extend(self.seq(src, b, false));
                }
            }
        }
    }

    pub fn is_emitted(&self, b: usize) -> bool {
        self.emitted[b]
    }

    /// The region nodes in whose body the emitted block `b` ended up.
    pub fn regions_of(&self, b: usize) -> &[usize] {
        self.placed.get(b).map_or(&[], |v| v)
    }

    /// Continue with another analysis of the same blocks (code reached from another entry).
    pub fn set_cfg(&mut self, cfg: Cfg) {
        self.cfg = cfg;
    }

    fn classify(&self, t: usize) -> Go {
        if self.stops.last() == Some(&t) {
            return Go::Fall;
        }
        if let Some(l) = self.open.last() {
            if t == l.header {
                return Go::Continue;
            }
            if Some(t) == l.exit {
                return if l.switch_depth > 0 {
                    Go::Goto
                } else {
                    Go::Break
                };
            }
            if !l.body[t] && !self.belongs(t) {
                return Go::Goto;
            }
        }
        if self.fence.as_ref().is_some_and(|f| !f[t]) && !self.belongs(t) {
            return Go::Goto;
        }
        if self.emitted[t] {
            Go::Goto
        } else {
            Go::Inline
        }
    }

    /// `t` is part of the region part being built, though outside the loop around it.
    fn belongs(&self, t: usize) -> bool {
        self.arm_entry == Some(t) || self.handlers.iter().any(|&h| self.dominates(h, t))
    }

    /// Where the two arms of a branch in `b` meet again, if inside the current region.
    fn merge_of(&self, b: usize) -> Option<usize> {
        let m = self.cfg.ipdom[b]?;
        if let Some(l) = self.open.last() {
            if !l.body[m] {
                return None;
            }
            if m == l.header {
                return Some(m);
            }
        }
        if self.fence.as_ref().is_some_and(|f| !f[m]) && self.stops.last() != Some(&m) {
            return None;
        }
        (!self.emitted[m]).then_some(m)
    }

    /// Where the arms of a branch in `b` that do not leave on their own meet again:
    /// [`Structurizer::merge_of`], or else the first block that `b` dominates and that
    /// two or more arms reach. Code placed after the statement is reached only by the
    /// arms that fall through to it; the others end with their own `return`, `break`,
    /// `continue` or `goto`, so the placement is right without post-dominance.
    fn join_of(&self, b: usize, arms: &[usize]) -> Option<usize> {
        if let Some(m) = self.merge_of(b) {
            return Some(m);
        }
        let open = self.open.last();
        let allowed = |t: usize| {
            !self.emitted[t]
                && t != b
                && self.cfg.rpo_idx[t] != usize::MAX
                && open.is_none_or(|l| l.body[t] && t != l.header)
                && self.fence.as_ref().is_none_or(|f| f[t])
                && self.dominates(b, t)
        };
        let mut reached = vec![0usize; self.cfg.n];
        let mut seen = vec![usize::MAX; self.cfg.n];
        let mut distinct: Vec<usize> = vec![];
        for &a in arms {
            if !distinct.contains(&a) {
                distinct.push(a);
            }
        }
        if distinct.len() < 2 {
            return None;
        }
        for (k, &a) in distinct.iter().enumerate() {
            let mut work = vec![a];
            while let Some(t) = work.pop() {
                if !allowed(t) || seen[t] == k {
                    continue;
                }
                seen[t] = k;
                reached[t] += 1;
                work.extend(self.cfg.succs[t].iter().copied());
            }
        }
        (0..self.cfg.n)
            .filter(|&t| reached[t] >= 2)
            .max_by_key(|&t| (reached[t], std::cmp::Reverse(self.cfg.rpo_idx[t])))
    }

    fn dominates(&self, a: usize, mut b: usize) -> bool {
        while a != b {
            match self.cfg.idom[b] {
                Some(d) if d != b => b = d,
                _ => return false,
            }
        }
        true
    }

    /// Where control goes on after the region at `node`.
    fn follow_of(
        &self,
        src: &mut impl Source,
        node: usize,
        region: &Region,
        handlers: &[usize],
    ) -> Option<usize> {
        if let Some(m) = self.merge_of(node)
            && !region.covered[m]
        {
            return Some(m);
        }
        // otherwise (a part returns or throws): where most edges out of the parts lead,
        // rather than a mere exit, which can be repeated instead
        let mut edges: BTreeMap<usize, usize> = BTreeMap::new();
        for b in 0..self.cfg.n {
            if self.cfg.rpo_idx[b] == usize::MAX {
                continue;
            }
            for &s in &self.cfg.succs[b] {
                let from_body = region.covered[b] && !region.covered[s] && !handlers.contains(&s);
                let from_handler = handlers
                    .iter()
                    .any(|&h| self.dominates(h, b) && !self.dominates(h, s));
                if from_body || from_handler {
                    *edges.entry(s).or_default() += 1;
                }
            }
        }
        edges
            .into_iter()
            .filter(|&(s, _)| {
                !self.emitted[s]
                    && self.fence.as_ref().is_none_or(|f| f[s])
                    && self.open.last().is_none_or(|l| l.body[s])
            })
            .max_by_key(|&(s, n)| {
                let goes_on = src.tiny_exit(s).is_none();
                (goes_on, n, std::cmp::Reverse(self.cfg.rpo_idx[s]))
            })
            .map(|(s, _)| s)
    }

    /// A handler of a region.
    fn handler(&mut self, src: &mut impl Source, start: usize) -> Vec<Stmt> {
        self.handlers.push(start);
        let out = self.seq(src, start, false);
        self.handlers.pop();
        out
    }

    fn push_stop(&mut self, m: Option<usize>) -> bool {
        match m {
            Some(m) if self.stops.last() != Some(&m) => {
                self.stops.push(m);
                true
            }
            _ => false,
        }
    }

    /// Statements from `start` until control leaves the current region.
    fn seq(&mut self, src: &mut impl Source, start: usize, force: bool) -> Vec<Stmt> {
        let mut out = vec![];
        let mut cur = start;
        let mut forced = force;
        loop {
            if !forced {
                let go = self.classify(cur);
                self.arm_entry = None;
                match go {
                    Go::Fall => return out,
                    Go::Continue => {
                        out.push(Stmt::Continue);
                        return out;
                    }
                    Go::Break => {
                        out.push(Stmt::Break);
                        return out;
                    }
                    Go::Goto => {
                        if let Some(r) = src.tiny_exit(cur) {
                            out.push(r);
                            return out;
                        }
                        self.need_label.insert(cur);
                        out.push(Stmt::Goto(src.label(cur)));
                        return out;
                    }
                    Go::Inline => {}
                }
                if self.cfg.loops.contains_key(&cur) && !self.open.iter().any(|l| l.header == cur) {
                    out.push(Stmt::Label(src.label(cur)));
                    let (st, next) = self.emit_loop(src, cur);
                    out.push(st);
                    match next {
                        Some(n) => {
                            cur = n;
                            continue;
                        }
                        None => return out,
                    }
                }
                out.push(Stmt::Label(src.label(cur)));
            }
            forced = false;
            self.emitted[cur] = true;
            self.placed.resize(self.cfg.n, vec![]);
            self.placed[cur] = self.inside.clone();
            out.extend(src.block(cur));
            let (loc, exit) = src.exit(cur);
            out.extend(loc.map(Stmt::Loc));
            match exit {
                Exit::End(s) => {
                    out.push(s);
                    return out;
                }
                Exit::Jump(t) => {
                    out.extend(src.edge(cur, t));
                    cur = t;
                }
                Exit::Leave => return out,
                Exit::Region { body, handlers } => {
                    let Some(region) = src.region(cur) else {
                        return out;
                    };
                    let follow = self.follow_of(src, cur, &region, &handlers);
                    let pushed = self.push_stop(follow);
                    let outer = self.fence.clone();
                    let mut fence = region.allowed;
                    if let Some(o) = &outer {
                        fence.iter_mut().zip(o).for_each(|(a, b)| *a &= *b);
                    }
                    self.fence = Some(fence);
                    self.inside.push(cur);
                    self.arm_entry = Some(body);
                    let enclosed = self.seq(src, body, false);
                    self.inside.pop();
                    self.fence = outer;
                    let arms = handlers.into_iter().map(|h| self.handler(src, h)).collect();
                    if pushed {
                        self.stops.pop();
                    }
                    out.push(src.wrap(cur, enclosed, arms));
                    match follow {
                        Some(f) => cur = f,
                        None => return out,
                    }
                }
                Exit::Branch {
                    cond,
                    then: t,
                    els: e,
                } => {
                    let merge = self.join_of(cur, &[t, e]);
                    // both edges are evaluated before either arm, while this block's pending values are known
                    let (ct, ce) = (src.edge(cur, t), src.edge(cur, e));
                    let pushed = self.push_stop(merge);
                    let mut then = ct;
                    then.extend(self.seq(src, t, false));
                    let mut els = ce;
                    els.extend(self.seq(src, e, false));
                    if pushed {
                        self.stops.pop();
                    }
                    out.push(Stmt::If { cond, then, els });
                    match merge {
                        Some(m) => cur = m,
                        None => return out,
                    }
                }
                Exit::Switch { value, groups } => {
                    let arms: Vec<usize> = groups.iter().map(|g| g.0).collect();
                    let merge = self.join_of(cur, &arms);
                    let copies: Vec<Vec<Stmt>> =
                        groups.iter().map(|g| src.edge(cur, g.0)).collect();
                    let pushed = self.push_stop(merge);
                    if let Some(l) = self.open.last_mut() {
                        l.switch_depth += 1;
                    }
                    let mut cases = vec![];
                    for ((t, values, default), mut body) in groups.into_iter().zip(copies) {
                        body.extend(self.seq(src, t, false));
                        cases.push(Case {
                            values,
                            chars: false,
                            default,
                            body,
                        });
                    }
                    if let Some(l) = self.open.last_mut() {
                        l.switch_depth -= 1;
                    }
                    if pushed {
                        self.stops.pop();
                    }
                    out.push(Stmt::Switch { value, cases });
                    match merge {
                        Some(m) => cur = m,
                        None => return out,
                    }
                }
            }
        }
    }

    fn emit_loop(&mut self, src: &mut impl Source, h: usize) -> (Stmt, Option<usize>) {
        let mut body = self.cfg.loops[&h].clone();
        // what a statement inside the loop encloses is in it, though it may not go round
        let mut done = vec![false; self.cfg.n];
        while let Some(node) = (0..self.cfg.n).find(|&b| body[b] && !done[b]) {
            done[node] = true;
            if let Some(region) = src.region(node) {
                for b in 0..self.cfg.n {
                    body[b] |= region.covered[b] && self.dominates(node, b);
                }
            }
        }
        let mut exits: Vec<usize> = vec![];
        for b in 0..self.cfg.n {
            if body[b] {
                for &s in &self.cfg.succs[b] {
                    if !body[s] && !exits.contains(&s) {
                        exits.push(s);
                    }
                }
            }
        }
        // the primary exit is the one the header leaves through; other exits become gotos
        let exit = self.cfg.succs[h]
            .iter()
            .copied()
            .find(|s| exits.contains(s))
            .or_else(|| exits.iter().copied().min_by_key(|&e| self.cfg.rpo_idx[e]));
        for b in exits {
            if Some(b) == exit || !self.dominates(h, b) {
                continue;
            }
            let only: Vec<bool> = (0..self.cfg.n).map(|t| self.dominates(b, t)).collect();
            // a way out of the loop that only the loop leads to, and that ends or
            // goes on where the loop does, is written in the loop: it then ends with a
            // `return` or a `break` instead of a `goto` to code placed after the loop.
            // Inside a region a `goto` would take it out of the region, so there any
            // way out that never comes back is written in the loop.
            let closed = (0..self.cfg.n).filter(|&t| only[t]).all(|t| {
                self.cfg.succs[t]
                    .iter()
                    .all(|&s| only[s] || Some(s) == exit)
            });
            if closed || self.fence.is_some() {
                for (t, inside) in body.iter_mut().enumerate() {
                    *inside |= only[t];
                }
            }
        }
        self.open.push(LoopCtx {
            header: h,
            exit,
            body,
            switch_depth: 0,
        });
        let saved = std::mem::take(&mut self.stops);
        let stmts = self.seq(src, h, true);
        self.stops = saved;
        self.open.pop();
        (Stmt::Loop(stmts), exit)
    }
}
