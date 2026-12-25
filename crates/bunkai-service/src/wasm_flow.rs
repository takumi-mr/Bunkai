//! Fold the stack temporaries of a decompiled Wasm function that cross basic blocks.
//!
//! [`crate::wasm_simplify`] folds the temporaries inside one block. What is left are values that
//! a later block reads. This works on the control flow graph, before the structure is recovered:
//! there every way into a block is known, and a branch that only selects a value can go.
//!
//! A `try` adds ways that the graph does not show: every call in its body can lead to a clause,
//! with the variables as they are at that call.

use crate::wasm_frame;
use crate::wasm_simplify::{self, Eff, expr_eff, is_temporary};
use bunkai_decomp::ast::{Expr, Stmt};
use bunkai_decomp::structurize::Exit;
use std::collections::{BTreeSet, HashMap, HashSet};

type Names = HashSet<String>;

/// The blocks that a `try` protects and the ones that stand for its clauses.
pub(crate) struct Protected {
    pub(crate) covered: Vec<usize>,
    /// the block that leads to the clauses
    pub(crate) node: usize,
    pub(crate) entries: Vec<usize>,
}

pub(crate) struct Graph<'a> {
    pub(crate) body: &'a mut [Vec<Stmt>],
    pub(crate) exits: &'a mut [(Option<u32>, Exit)],
    /// what happens on the way from one block to another
    pub(crate) transfers: &'a mut HashMap<(usize, usize), Vec<Stmt>>,
    pub(crate) edges: &'a mut [Vec<usize>],
    /// may raise an exception that a `try` can catch
    pub(crate) throwing: &'a mut [bool],
    pub(crate) protected: Vec<Protected>,
}

/// A set of variables, by their numbers.
#[derive(Clone, Default, PartialEq)]
struct Set(Vec<u64>);

impl Set {
    fn insert(&mut self, id: usize) {
        if self.0.len() <= id / 64 {
            self.0.resize(id / 64 + 1, 0);
        }
        self.0[id / 64] |= 1 << (id % 64);
    }
    fn remove(&mut self, id: usize) {
        if let Some(word) = self.0.get_mut(id / 64) {
            *word &= !(1 << (id % 64));
        }
    }
    fn contains(&self, id: usize) -> bool {
        self.0
            .get(id / 64)
            .is_some_and(|word| word >> (id % 64) & 1 != 0)
    }
    /// Adds what is in `other` and not in `except`. Returns whether that was new.
    fn add(&mut self, other: &Set, except: &Set) -> bool {
        if self.0.len() < other.0.len() {
            self.0.resize(other.0.len(), 0);
        }
        let mut changed = false;
        for (i, (word, new)) in self.0.iter_mut().zip(&other.0).enumerate() {
            let sum = *word | (new & !except.0.get(i).copied().unwrap_or(0));
            changed |= sum != *word;
            *word = sum;
        }
        changed
    }
}

/// What a block, or what happens on the way between two, does to the variables.
#[derive(Default)]
struct Own {
    /// reads them before it sets them
    needed: Set,
    set: Set,
}

/// The variables that are read later, before they are set.
#[derive(Default)]
struct Live {
    ids: HashMap<String, usize>,
    own: Vec<Own>,
    on_way: HashMap<(usize, usize), Own>,
    /// at the start of each block
    before: Vec<Set>,
    /// at the end of each block, before what happens on the ways out
    after: Vec<Set>,
    /// in the clauses that a call in the block can lead to
    caught: Vec<Set>,
}

impl Live {
    fn is_in(&self, set: &Set, var: &str) -> bool {
        self.ids.get(var).is_some_and(|&id| set.contains(id))
    }
    fn before(&self, b: usize, var: &str) -> bool {
        self.is_in(&self.before[b], var)
    }
    fn after(&self, b: usize, var: &str) -> bool {
        self.is_in(&self.after[b], var)
    }
    fn caught(&self, b: usize, var: &str) -> bool {
        self.is_in(&self.caught[b], var)
    }
    fn id(&mut self, var: &str) -> usize {
        if let Some(&id) = self.ids.get(var) {
            return id;
        }
        let id = self.ids.len();
        self.ids.insert(var.into(), id);
        id
    }
    /// Goes back over statements: what they set is not needed before them, what they read is.
    fn own<'s>(&mut self, stmts: impl DoubleEndedIterator<Item = &'s Stmt>) -> Own {
        let mut own = Own::default();
        for s in stmts.rev() {
            for v in s.defines() {
                let id = self.id(v);
                own.needed.remove(id);
                own.set.insert(id);
            }
            s.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| {
                    if let Expr::Var(v) = x {
                        let id = self.id(v);
                        own.needed.insert(id);
                    }
                });
            });
        }
        own
    }
}

fn reads(s: &Stmt, names: &mut Names) {
    s.each_expr_shallow(&mut |e| variables(e, names));
}

fn variables(e: &Expr, names: &mut Names) {
    e.walk(&mut |x| {
        if let Expr::Var(v) = x
            && !names.contains(v)
        {
            names.insert(v.clone());
        }
    });
}

fn mentions(s: &Stmt, var: &str) -> bool {
    wasm_simplify::defines(s, var) || wasm_simplify::reads_of(s, var) > 0
}

fn is_marker(s: &Stmt) -> bool {
    matches!(s, Stmt::Loc(_))
}

/// Costs nothing to write in several places.
fn is_trivial(e: &Expr) -> bool {
    matches!(e, Expr::Var(_) | Expr::Int(_))
}

/// The temporary that some statements set and its value, if they do nothing else.
type Single = dyn Fn(&[Stmt]) -> Option<(String, Expr)>;

/// What is known of a temporary at one point.
#[derive(Clone, PartialEq)]
struct Value {
    /// the definitions that may have set it
    from: BTreeSet<usize>,
    /// what it is equal to, if that is the same on every way here
    expr: Option<Expr>,
}

type Values = HashMap<String, Value>;

/// Where a value is read, and which one.
#[derive(Default)]
struct Uses {
    /// by definition
    reads: HashMap<usize, usize>,
    /// definitions with a read that cannot be replaced
    kept: HashSet<usize>,
}

/// Makes the statement read the values instead of the temporaries.
fn substitute(s: &mut Stmt, values: &Values, wanted: &dyn Fn(&Value) -> bool) -> bool {
    let mut changed = false;
    s.each_expr_mut(&mut |e| {
        // (one pass over the original expression: what is put in is not looked at again)
        e.walk_mut(&mut |x| {
            if let Expr::Var(v) = x
                && let Some(value) = values.get(v)
                && let Some(expr) = &value.expr
                && wanted(value)
            {
                *x = expr.clone();
                changed = true;
            }
        });
    });
    changed
}

/// Follows the values over a statement. `id` is the number of the next definition.
fn step(s: &Stmt, values: &mut Values, id: &mut usize) {
    for v in s.defines() {
        for value in values.values_mut() {
            if value
                .expr
                .as_ref()
                .is_some_and(|e| wasm_simplify::reads_var(e, v))
            {
                value.expr = None;
            }
        }
        if is_temporary(v) {
            let expr = match s {
                Stmt::Assign(_, e)
                    if expr_eff(e) == Eff::Pure && !wasm_simplify::reads_var(e, v) =>
                {
                    Some(e.clone())
                }
                _ => None,
            };
            let from = BTreeSet::from([*id]);
            values.insert(v.clone(), Value { from, expr });
        }
        *id += 1;
    }
}

fn merge(into: &mut Values, other: &Values) {
    for (name, value) in other {
        match into.get_mut(name) {
            Some(known) => {
                known.from.extend(&value.from);
                if known.expr != value.expr {
                    known.expr = None;
                }
            }
            // (not set on the other way, so nothing reads it after both)
            None => {
                let from = value.from.clone();
                into.insert(name.clone(), Value { from, expr: None });
            }
        }
    }
    for (name, known) in into {
        if !other.contains_key(name) {
            known.expr = None;
        }
    }
}

impl Graph<'_> {
    /// Folds what can be folded, and recovers the stack frame if the module has a stack pointer.
    /// Returns the variables that some path reads before it sets them, and the size of the frame.
    pub(crate) fn simplify(&mut self, pointer: Option<&str>) -> (Names, Option<i128>) {
        self.join();
        // what happens on the only way out of a block is part of the block
        for b in 0..self.body.len() {
            if let Exit::Jump(to) = self.exits[b].1
                && let Some(copies) = self.transfers.remove(&(b, to))
            {
                self.body[b].extend(copies);
            }
        }
        self.fold();
        let frame = pointer.and_then(|pointer| wasm_frame::recover(self, pointer));
        if frame.is_some() {
            // without the stack pointer, more can move
            self.fold();
        }
        let live = self.live();
        let read = live
            .ids
            .iter()
            .filter(|(_, id)| live.before[0].contains(**id));
        (read.map(|(name, _)| name.clone()).collect(), frame)
    }

    /// Drops the addresses in the frame that nothing reads.
    pub(crate) fn drop_addresses(&mut self, bases: &Names) {
        // (one can be made from another)
        loop {
            let live = self.live();
            let mut changed = false;
            for b in 0..self.body.len() {
                self.with_tail(b, |stmts, _| {
                    let mut read: HashMap<String, bool> = HashMap::new();
                    for i in (0..stmts.len()).rev() {
                        let s = &stmts[i];
                        if let Stmt::Assign(v, _) = s
                            && bases.contains(v)
                            && wasm_frame::sets_address(s)
                            && !read.get(v).copied().unwrap_or_else(|| live.after(b, v))
                            && !live.caught(b, v)
                        {
                            stmts.remove(i);
                            changed = true;
                            continue;
                        }
                        read.extend(s.defines().map(|v| (v.clone(), false)));
                        let mut names = Names::new();
                        reads(s, &mut names);
                        read.extend(names.into_iter().map(|v| (v, true)));
                    }
                });
            }
            if !changed {
                return;
            }
        }
    }

    fn fold(&mut self) {
        // each round can make a value simple enough to go further in the next one
        const ROUNDS: usize = 8;
        for _ in 0..ROUNDS {
            let live = self.live();
            for b in 0..self.body.len() {
                self.with_tail(b, |stmts, has_tail| {
                    let after = |v: &str| live.after(b, v);
                    wasm_simplify::block(stmts, has_tail, &after, &|v| live.caught(b, v));
                });
            }
            let temporaries = live.ids.iter().filter(|(name, _)| is_temporary(name));
            let temporaries: Vec<_> = temporaries.map(|(_, &id)| id).collect();
            let crosses = |set: &Set| temporaries.iter().any(|&id| set.contains(id));
            if !live.after.iter().any(crosses) {
                break;
            }
            let mut changed = self.forward(&live);
            changed |= self.assign_directly();
            changed |= self.select();
            changed |= self.join();
            if !changed {
                break;
            }
        }
    }

    /// Makes one block of two if the first only leads to the second and nothing else does.
    fn join(&mut self) -> bool {
        // (these blocks stand for more than their statements)
        let mut fixed = vec![false; self.body.len()];
        for t in &self.protected {
            fixed[t.node] = true;
            t.entries.iter().for_each(|&entry| fixed[entry] = true);
        }
        let ways = self.ways_in();
        let around = |b: usize| {
            let tries = self.protected.iter().enumerate();
            tries.filter_map(move |(i, t)| t.covered.contains(&b).then_some(i))
        };
        let mut into: Vec<usize> = Vec::new();
        for b in 0..self.body.len() {
            let joins = matches!(self.exits[b].1, Exit::Jump(to)
                if to != 0
                    && to != b
                    && ways[to] == [b]
                    && !fixed[b]
                    && !fixed[to]
                    && self.edges[b] == [to]
                    && around(b).eq(around(to)));
            if joins {
                into.push(b);
            }
        }
        // from the last to the first, so that a chain ends up in its first block
        for &b in into.iter().rev() {
            let Exit::Jump(to) = self.exits[b].1 else {
                continue;
            };
            let copies = self.transfers.remove(&(b, to)).unwrap_or_default();
            let loc = self.exits[b].0.map(Stmt::Loc);
            let next = std::mem::take(&mut self.body[to]);
            self.body[b].extend(copies.into_iter().chain(loc).chain(next));
            self.exits[b] = std::mem::replace(&mut self.exits[to], (None, Exit::Leave));
            self.edges[b] = std::mem::take(&mut self.edges[to]);
            self.throwing[b] |= self.throwing[to];
            for i in 0..self.edges[b].len() {
                let after = self.edges[b][i];
                if let Some(copies) = self.transfers.remove(&(to, after)) {
                    self.transfers.insert((b, after), copies);
                }
            }
        }
        !into.is_empty()
    }

    /// Calls `f` with the statements of a block and what the block ends with (a condition, the
    /// value of a `switch`, a `return`) as the last statement, if it reads something.
    fn with_tail<R>(&mut self, b: usize, f: impl FnOnce(&mut Vec<Stmt>, bool) -> R) -> R {
        let exit = &mut self.exits[b].1;
        let tail = match exit {
            Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. } => {
                Some(Stmt::Expr(std::mem::replace(e, Expr::Undef)))
            }
            Exit::End(s) => Some(std::mem::replace(s, Stmt::Return(None))),
            _ => None,
        };
        let has_tail = tail.is_some();
        self.body[b].extend(tail);
        let result = f(&mut self.body[b], has_tail);
        if has_tail {
            let tail = self.body[b].pop();
            match (exit, tail) {
                (
                    Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. },
                    Some(Stmt::Expr(tail)),
                ) => *e = tail,
                (Exit::End(s), Some(tail)) => *s = tail,
                _ => unreachable!("the end of a block stays"),
            }
        }
        result
    }

    fn live(&self) -> Live {
        let blocks = self.body.len();
        let mut live = Live {
            before: vec![Set::default(); blocks],
            after: vec![Set::default(); blocks],
            caught: vec![Set::default(); blocks],
            ..Live::default()
        };
        for b in 0..blocks {
            live.own.push(Own::default());
            self.look_at(b, &mut live);
        }
        self.solve(&mut live);
        live
    }

    /// What a block and the ways out of it read and set.
    fn look_at(&self, b: usize, live: &mut Live) {
        let end;
        let tail = match &self.exits[b].1 {
            Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. } => {
                end = Stmt::Expr(e.clone());
                Some(&end)
            }
            Exit::End(s) => Some(s),
            _ => None,
        };
        live.own[b] = live.own(self.body[b].iter().chain(tail));
        for &to in &self.edges[b] {
            if let Some(copies) = self.transfers.get(&(b, to)) {
                let own = live.own(copies.iter());
                live.on_way.insert((b, to), own);
            }
        }
    }

    /// Carries what is needed back to where it is set.
    fn solve(&self, live: &mut Live) {
        let nothing = Set::default();
        loop {
            let mut changed = false;
            for t in &self.protected {
                for &entry in &t.entries {
                    for &b in &t.covered {
                        changed |= live.caught[b].add(&live.before[entry], &nothing);
                    }
                }
            }
            for b in (0..self.body.len()).rev() {
                let mut after = std::mem::take(&mut live.after[b]);
                after.add(&live.caught[b], &nothing);
                for &to in &self.edges[b] {
                    match live.on_way.get(&(b, to)) {
                        Some(own) => {
                            after.add(&live.before[to], &own.set);
                            after.add(&own.needed, &nothing);
                        }
                        None => {
                            after.add(&live.before[to], &nothing);
                        }
                    }
                }
                let before = &mut live.before[b];
                changed |= before.add(&live.own[b].needed, &nothing);
                changed |= before.add(&after, &live.own[b].set);
                changed |= before.add(&live.caught[b], &nothing);
                live.after[b] = after;
            }
            if !changed {
                return;
            }
        }
    }

    /// Brings `live` up to date after a change in `blocks` that is only about `names`.
    fn update(&self, live: &mut Live, blocks: &[usize], names: [&str; 2]) {
        for &b in blocks {
            self.look_at(b, live);
        }
        for name in names {
            let id = live.id(name);
            let sets = live.before.iter_mut().chain(&mut live.after);
            sets.chain(&mut live.caught).for_each(|set| set.remove(id));
        }
        self.solve(live);
    }

    /// Writes the value of a temporary where another block reads it, if the value depends on
    /// nothing that changed in between: a variable or a constant everywhere, an expression where
    /// it has a single reader.
    fn forward(&mut self, live: &Live) -> bool {
        // the number of the first definition in each block, and on each way
        let mut next = 0;
        let mut first = Vec::new();
        let mut on_way = HashMap::new();
        for b in 0..self.body.len() {
            first.push(next);
            next += self.body[b]
                .iter()
                .map(|s| s.defines().count())
                .sum::<usize>();
            for &to in &self.edges[b] {
                if let Some(copies) = self.transfers.get(&(b, to)) {
                    on_way.insert((b, to), next);
                    next += copies.iter().map(|s| s.defines().count()).sum::<usize>();
                }
            }
        }
        // what the body of a `try` sets is unknown in its clauses
        let mut changing: HashMap<(usize, usize), Names> = HashMap::new();
        for t in &self.protected {
            let mut set = Names::new();
            for &b in &t.covered {
                set.extend(self.body[b].iter().flat_map(|s| s.defines().cloned()));
                for to in &self.edges[b] {
                    let copies = self.transfers.get(&(b, *to)).into_iter().flatten();
                    set.extend(copies.flat_map(|s| s.defines().cloned()));
                }
            }
            for &entry in &t.entries {
                changing.insert((t.node, entry), set.clone());
            }
        }

        let mut before: Vec<Option<Values>> = vec![None; self.body.len()];
        before[0] = Some(Values::new());
        let mut work = BTreeSet::from([0]);
        while let Some(b) = work.pop_first() {
            let mut values = before[b].clone().unwrap_or_default();
            let mut id = first[b];
            for s in &self.body[b] {
                step(s, &mut values, &mut id);
            }
            for &to in &self.edges[b] {
                let mut along = values.clone();
                if let Some(copies) = self.transfers.get(&(b, to)) {
                    let mut id = on_way[&(b, to)];
                    copies.iter().for_each(|s| step(s, &mut along, &mut id));
                }
                // (nothing reads the others)
                along.retain(|name, _| live.before(to, name));
                if let Some(set) = changing.get(&(b, to)) {
                    for (name, value) in &mut along {
                        let expr = value.expr.as_ref();
                        if set.contains(name)
                            || expr.is_some_and(|e| {
                                let mut names = Names::new();
                                variables(e, &mut names);
                                !names.is_disjoint(set)
                            })
                        {
                            value.expr = None;
                        }
                    }
                }
                let merged = match &before[to] {
                    None => along,
                    Some(known) => {
                        let mut merged = known.clone();
                        merge(&mut merged, &along);
                        merged
                    }
                };
                if before[to].as_ref() != Some(&merged) {
                    before[to] = Some(merged);
                    work.insert(to);
                }
            }
        }

        let mut uses = Uses::default();
        let mut look = |s: &Stmt, values: &Values| {
            s.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| {
                    if let Expr::Var(v) = x
                        && let Some(value) = values.get(v)
                    {
                        for &d in &value.from {
                            *uses.reads.entry(d).or_default() += 1;
                            if value.expr.is_none() || value.from.len() > 1 {
                                uses.kept.insert(d);
                            }
                        }
                    }
                });
            });
        };
        for (b, values) in before.iter().enumerate() {
            let Some(mut values) = values.clone() else {
                continue;
            };
            let mut id = first[b];
            for s in &self.body[b] {
                look(s, &values);
                step(s, &mut values, &mut id);
            }
            match &self.exits[b].1 {
                Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. } => {
                    look(&Stmt::Expr(e.clone()), &values);
                }
                Exit::End(s) => look(s, &values),
                _ => {}
            }
            for &to in &self.edges[b] {
                if let Some(copies) = self.transfers.get(&(b, to)) {
                    let mut along = values.clone();
                    let mut id = on_way[&(b, to)];
                    for s in copies {
                        look(s, &along);
                        step(s, &mut along, &mut id);
                    }
                }
            }
        }

        let wanted = |value: &Value| {
            value.expr.as_ref().is_some_and(is_trivial)
                || value.from.len() == 1
                    && value
                        .from
                        .iter()
                        .all(|d| uses.reads.get(d) == Some(&1) && !uses.kept.contains(d))
        };
        let mut changed = false;
        for (b, values) in before.into_iter().enumerate() {
            let Some(mut values) = values else { continue };
            let mut id = first[b];
            changed |= self.with_tail(b, |stmts, has_tail| {
                let mut changed = false;
                let last = stmts.len() - usize::from(has_tail);
                for (i, s) in stmts.iter_mut().enumerate() {
                    // the values are the ones from before the change: they are equal, and the
                    // numbers of the definitions stay the same
                    let old = (i < last).then(|| s.clone());
                    changed |= substitute(s, &values, &wanted);
                    if let Some(old) = old {
                        step(&old, &mut values, &mut id);
                    }
                }
                changed
            });
            for &to in &self.edges[b] {
                if let Some(copies) = self.transfers.get_mut(&(b, to)) {
                    let mut along = values.clone();
                    let mut id = on_way[&(b, to)];
                    for s in copies {
                        let old = s.clone();
                        changed |= substitute(s, &along, &wanted);
                        step(&old, &mut along, &mut id);
                    }
                }
            }
        }
        changed
    }

    /// The blocks that lead to each block.
    fn ways_in(&self) -> Vec<Vec<usize>> {
        let mut ways = vec![vec![]; self.edges.len()];
        for (from, to) in self.edges.iter().enumerate() {
            for &to in to {
                if !ways[to].contains(&from) {
                    ways[to].push(from);
                }
            }
        }
        ways
    }

    /// Where ways meet and `local = temporary;` follows, lets every way set the local.
    fn assign_directly(&mut self) -> bool {
        let ways = self.ways_in();
        let mut live = self.live();
        let mut changed = false;
        for b in 1..self.body.len() {
            let mut at = 0;
            while at < self.body[b].len() {
                let s = &self.body[b][at];
                if let Stmt::Assign(to, Expr::Var(temp)) = s
                    && is_temporary(temp)
                    && to != temp
                {
                    let (to, temp) = (to.clone(), temp.clone());
                    if self.can_assign(b, at, &to, &temp, &ways[b], &live) {
                        for &from in &ways[b] {
                            if let Some((_, Stmt::Assign(v, _))) = self.setter(from, b, &temp) {
                                v.clone_from(&to);
                            }
                        }
                        self.body[b].remove(at);
                        let mut touched = ways[b].clone();
                        touched.push(b);
                        self.update(&mut live, &touched, [&to, &temp]);
                        changed = true;
                        continue;
                    }
                }
                at += 1;
            }
        }
        changed
    }

    /// The last statement that sets `var` before the way from `from` to `to` ends.
    fn setter(&mut self, from: usize, to: usize, var: &str) -> Option<(bool, &mut Stmt)> {
        let sets = |s: &&mut Stmt| wasm_simplify::defines(s, var);
        if let Some(copies) = self.transfers.get_mut(&(from, to))
            && copies.iter().any(|s| wasm_simplify::defines(s, var))
        {
            return Some((true, copies.iter_mut().rev().find(sets)?));
        }
        Some((false, self.body[from].iter_mut().rev().find(sets)?))
    }

    fn can_assign(
        &mut self,
        b: usize,
        at: usize,
        to: &str,
        temp: &str,
        ways: &[usize],
        live: &Live,
    ) -> bool {
        let touched = |s: &Stmt| mentions(s, to) || mentions(s, temp);
        if ways.is_empty() || self.body[b][..at].iter().any(touched) {
            return false;
        }
        // a clause must see the old value of `to` until `at`
        if live.caught(b, to) || live.caught(b, temp) {
            return false;
        }
        // nothing else reads the temporary
        let rest = &self.body[b][at + 1..];
        let mut set_again = false;
        for s in rest {
            if wasm_simplify::reads_of(s, temp) > 0 {
                return false;
            }
            if wasm_simplify::defines(s, temp) {
                set_again = true;
                break;
            }
        }
        if !set_again {
            let mut end = Names::new();
            match &self.exits[b].1 {
                Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. } => {
                    variables(e, &mut end);
                }
                Exit::End(s) => reads(s, &mut end),
                _ => {}
            }
            if end.contains(temp) || live.after(b, temp) {
                return false;
            }
        }
        ways.iter().all(|&from| {
            if live.caught(from, to) || live.caught(from, temp) {
                return false;
            }
            let copies = self.transfers.get(&(from, b));
            let is_set = |s: &Stmt| matches!(s, Stmt::Assign(v, _) if v == temp);
            let sets = |s: &Stmt| wasm_simplify::defines(s, temp);
            if let Some(copies) = copies
                && let Some(set) = copies.iter().rposition(sets)
            {
                return is_set(&copies[set]) && !copies[set + 1..].iter().any(touched);
            }
            if copies.is_some_and(|c| c.iter().any(touched)) {
                return false;
            }
            let body = &self.body[from];
            let Some(set) = body.iter().rposition(sets) else {
                return false;
            };
            // the other ways out must not see the change
            let others = self.edges[from].iter().filter(|&&other| other != b);
            let hidden = others.into_iter().all(|other| {
                // (what happens on such a way reads variables too)
                let copies = self.transfers.get(&(from, *other));
                !copies.is_some_and(|c| c.iter().any(touched))
                    && !live.before(*other, to)
                    && !live.before(*other, temp)
            });
            let mut end = Names::new();
            match &self.exits[from].1 {
                Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. } => {
                    variables(e, &mut end);
                }
                _ => {}
            }
            hidden
                && is_set(&body[set])
                && !body[set + 1..].iter().any(touched)
                && !end.contains(to)
                && !end.contains(temp)
        })
    }

    /// Writes a branch that only selects the value of a temporary as `cond ? a : b`.
    fn select(&mut self) -> bool {
        /// Larger ones are easier to read as an `if`.
        const MOST: usize = 12;
        let fits = |e: &Expr| {
            let (mut size, mut nested) = (0, false);
            e.walk(&mut |x| {
                size += 1;
                nested |= matches!(x, Expr::Cond(..));
            });
            size <= MOST && !nested && expr_eff(e) < Eff::Effect
        };
        // the only thing that the statements do is to set a temporary
        let single = move |stmts: &[Stmt]| {
            let mut own = stmts.iter().filter(|s| !is_marker(s));
            match (own.next(), own.next()) {
                (Some(Stmt::Assign(v, e)), None) if is_temporary(v) && fits(e) => {
                    Some((v.clone(), e.clone()))
                }
                _ => None,
            }
        };
        let ways = self.ways_in();
        let mut changed = false;
        for b in 0..self.body.len() {
            let Exit::Branch { cond, then, els } = &self.exits[b].1 else {
                continue;
            };
            let (cond, then, els) = (cond.clone(), *then, *els);
            if then == els {
                continue;
            }
            // where an arm that is a block of its own goes
            let after = |arm: usize| match self.exits[arm].1 {
                Exit::Jump(to)
                    if arm != 0
                        && to != arm
                        && ways[arm] == [b]
                        && !self.transfers.contains_key(&(b, arm)) =>
                {
                    single(&self.body[arm]).map(|set| (to, set))
                }
                _ => None,
            };
            let (join, name, yes, no) = match (after(then), after(els)) {
                (Some((to, (v, yes))), Some((other, (w, no)))) if to == other && v == w => {
                    (to, v, yes, no)
                }
                (Some((to, (v, yes))), _) if to == els => match self.direct(b, to, &v, &single) {
                    Some(no) => (to, v, yes, no),
                    None => continue,
                },
                (_, Some((to, (v, no)))) if to == then => match self.direct(b, to, &v, &single) {
                    Some(yes) => (to, v, yes, no),
                    None => continue,
                },
                _ => continue,
            };
            if join == b {
                continue;
            }
            let loc = self.exits[b].0;
            self.transfers.remove(&(b, join));
            for arm in [then, els] {
                if arm != join {
                    // nothing leads there any more
                    self.body[arm].clear();
                    self.edges[arm].clear();
                }
            }
            self.body[b].extend(loc.map(Stmt::Loc));
            let value = Expr::Cond(Box::new(cond), Box::new(yes), Box::new(no));
            self.body[b].push(Stmt::Assign(name, value));
            self.exits[b].1 = Exit::Jump(join);
            self.edges[b] = vec![join];
            changed = true;
        }
        changed
    }

    /// The value of `var` on the way from `b` straight to `to`, for the arm of a `?:`.
    fn direct(&self, b: usize, to: usize, var: &str, single: &Single) -> Option<Expr> {
        if let Some(copies) = self.transfers.get(&(b, to)) {
            return single(copies).filter(|(v, _)| v == var).map(|(_, e)| e);
        }
        // set before the branch, and simple enough to end up in the arm
        let set = self.body[b]
            .iter()
            .rposition(|s| wasm_simplify::defines(s, var))?;
        let Stmt::Assign(_, e) = &self.body[b][set] else {
            return None;
        };
        let mut names = Names::new();
        variables(e, &mut names);
        let unchanged = |s: &Stmt| !s.defines().any(|v| names.contains(v));
        (is_trivial(e) && !names.contains(var) && self.body[b][set + 1..].iter().all(unchanged))
            .then(|| e.clone())
    }
}
