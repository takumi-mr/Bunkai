//! Rebuild `if` / loops / `switch` from a control flow graph.
//!
//! A front end describes its blocks through [`Source`]; what is in them stays its
//! business. Edges that fit no structure become `goto`s.

use crate::ast::{Case, Expr, Stmt};
use crate::cfg::Cfg;
use std::collections::BTreeSet;

/// How control leaves a block.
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
}

impl Structurizer {
    pub fn new(cfg: Cfg) -> Structurizer {
        Structurizer {
            emitted: vec![false; cfg.n],
            cfg,
            need_label: BTreeSet::new(),
            open: vec![],
            stops: vec![],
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
            if !l.body[t] {
                return Go::Goto;
            }
        }
        if self.emitted[t] {
            Go::Goto
        } else {
            Go::Inline
        }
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
        (!self.emitted[m]).then_some(m)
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
                match self.classify(cur) {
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
                Exit::Branch {
                    cond,
                    then: t,
                    els: e,
                } => {
                    let merge = self.merge_of(cur);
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
                    let merge = self.merge_of(cur);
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
        let body = self.cfg.loops[&h].clone();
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
