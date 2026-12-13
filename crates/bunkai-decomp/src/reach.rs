//! Prove which way branches go, to drop code that cannot run.
//!
//! The values of integer variables are followed through the blocks as ranges,
//! parity and pairwise comparisons. Reference locals can be known null or non-null.
//! This is for front ends that do not go through LLVM, whose own passes
//! do this for native code. It relies on two things the front end must ensure:
//! variables change only by the assignments in the blocks (nothing points to
//! them), and integers wrap on overflow (two's complement).
//!
//! A branch is only removed if evaluating its condition does nothing else: no
//! call, no access that could throw.

use crate::ast::{BinOp, Expr, Stmt, Ty, UnOp};
use crate::structurize::Exit;
use std::collections::HashMap;

/// The integer types that are followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Int {
    Bool,
    Signed(u32),
    Unsigned(u32),
}

impl Int {
    fn limits(self) -> (i128, i128) {
        match self {
            Int::Bool => (0, 1),
            Int::Signed(b) => (-(1 << (b - 1)), (1 << (b - 1)) - 1),
            Int::Unsigned(b) => (0, (1 << b) - 1),
        }
    }

    /// The type arithmetic on this and `other` is done in (at least 32 bits).
    fn promoted(self, other: Int) -> Int {
        let bits = |t: Int| match t {
            Int::Bool => 1,
            Int::Signed(b) | Int::Unsigned(b) => b,
        };
        Int::Signed(bits(self).max(bits(other)).max(32))
    }
}

/// What the language of a front end means by its expressions.
pub trait Semantics {
    /// The type of a variable, `None` if it is not a followed integer.
    fn variable(&self, name: &str) -> Option<Int>;
    /// Whether a local holds a reference that can be compared with `null`.
    fn reference(&self, _name: &str) -> bool {
        false
    }
    /// A constant written as a name (`5L`).
    fn literal(&self, name: &str) -> Option<(i128, Int)>;
    /// The target of a conversion between primitive types, which cannot fail.
    fn cast(&self, ty: &Ty) -> Option<Int>;
}

/// A block as the analysis sees it.
pub struct Block<'a> {
    pub stmts: &'a [Stmt],
    pub exit: &'a Exit,
    /// where an exception raised anywhere in the block goes
    pub handlers: &'a [usize],
}

/// How a conditional exit always goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Branch(bool),
    /// index of the group of a `switch`
    Switch(usize),
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Value {
    lo: i128,
    hi: i128,
    even: Option<bool>,
    ty: Int,
}

impl Value {
    fn any(ty: Int) -> Value {
        let (lo, hi) = ty.limits();
        Value {
            lo,
            hi,
            even: None,
            ty,
        }
    }

    fn constant(v: i128, ty: Int) -> Value {
        Value {
            lo: v,
            hi: v,
            even: Some(v % 2 == 0),
            ty,
        }
    }

    /// `lo..=hi` computed without bound: wraps around if it does not fit.
    fn computed(lo: i128, hi: i128, even: Option<bool>, ty: Int) -> Value {
        let (min, max) = ty.limits();
        let mut v = if lo < min || hi > max {
            Value::any(ty)
        } else {
            Value::constant(lo, ty)
        };
        if lo >= min && hi <= max {
            v.hi = hi;
            if lo != hi {
                v.even = None;
            }
        }
        // wrapping by a power of two keeps the parity
        v.even = even.or(v.even);
        v
    }

    fn truth(known: Option<bool>) -> Value {
        match known {
            Some(b) => Value::constant(i128::from(b), Int::Bool),
            None => Value::any(Int::Bool),
        }
    }

    fn single(&self) -> Option<i128> {
        (self.lo == self.hi).then_some(self.lo)
    }

    fn join(self, o: Value) -> Value {
        Value {
            lo: self.lo.min(o.lo),
            hi: self.hi.max(o.hi),
            even: if self.even == o.even { self.even } else { None },
            ty: self.ty,
        }
    }
}

/// Absent entries impose no constraint.
#[derive(Clone, Default)]
struct State {
    integers: HashMap<String, Value>,
    nulls: HashMap<String, bool>,
    comparisons: HashMap<(String, String), u8>,
}

impl State {
    fn forget(&mut self, var: &str) {
        self.integers.remove(var);
        self.nulls.remove(var);
        self.comparisons.retain(|(a, b), _| a != var && b != var);
    }
}

const LESS: u8 = 1;
const EQUAL: u8 = 2;
const GREATER: u8 = 4;
const ANY_ORDER: u8 = LESS | EQUAL | GREATER;

/// The possible outcomes of comparing a pair of locals in canonical order.
fn comparison<'a>(op: BinOp, a: &'a str, b: &'a str) -> Option<((&'a str, &'a str), u8)> {
    let (pair, less, greater) = if a <= b {
        ((a, b), LESS, GREATER)
    } else {
        ((b, a), GREATER, LESS)
    };
    let outcomes = match op {
        BinOp::Eq => EQUAL,
        BinOp::Ne => less | greater,
        BinOp::SLt => less,
        BinOp::SLe => less | EQUAL,
        BinOp::SGt => greater,
        BinOp::SGe => greater | EQUAL,
        _ => return None,
    };
    Some((pair, outcomes))
}

fn compare(op: BinOp, a: Value, b: Value) -> Option<bool> {
    let apart = a.hi < b.lo || b.hi < a.lo || a.even.zip(b.even).is_some_and(|(x, y)| x != y);
    let same = a.single().is_some() && a.single() == b.single();
    let decided = |yes: bool, no: bool| match (yes, no) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    };
    match op {
        BinOp::Eq => decided(same, apart),
        BinOp::Ne => decided(apart, same),
        BinOp::SLt => decided(a.hi < b.lo, a.lo >= b.hi),
        BinOp::SLe => decided(a.hi <= b.lo, a.lo > b.hi),
        BinOp::SGt => decided(a.lo > b.hi, a.hi <= b.lo),
        BinOp::SGe => decided(a.lo >= b.hi, a.hi < b.lo),
        _ => None,
    }
}

/// `x + 1`, `x - 1` and the like: `x` plus an odd constant.
fn odd_from(e: &Expr, x: &Expr) -> bool {
    matches!(e, Expr::Bin(BinOp::Add | BinOp::Sub, a, k)
        if **a == *x && matches!(**k, Expr::Int(k) if k % 2 != 0))
}

/// Parity that follows from how the operands are related, whatever their values.
fn related_parity(op: BinOp, a: &Expr, b: &Expr) -> Option<bool> {
    match op {
        // of two numbers an odd distance apart, one is even
        BinOp::Mul if odd_from(a, b) || odd_from(b, a) => Some(true),
        // `x * x + x` is `x * (x + 1)`
        BinOp::Add | BinOp::Sub => {
            let square = |p: &Expr, x: &Expr| matches!(p, Expr::Bin(BinOp::Mul, l, r) if **l == *x && **r == *x);
            (matches!(a, Expr::Var(_)) && square(b, a) || matches!(b, Expr::Var(_)) && square(a, b))
                .then_some(true)
        }
        _ => None,
    }
}

fn arithmetic(op: BinOp, a: Value, b: Value, related: Option<bool>) -> Option<Value> {
    use BinOp::*;
    if matches!(op, Eq | Ne | SLt | SLe | SGt | SGe) {
        return Some(Value::truth(compare(op, a, b)));
    }
    if a.ty == Int::Bool && b.ty == Int::Bool && matches!(op, And | Or | Xor | LAnd | LOr) {
        let (x, y) = (a.single(), b.single());
        let known = match op {
            And | LAnd if x == Some(0) || y == Some(0) => Some(false),
            Or | LOr if x == Some(1) || y == Some(1) => Some(true),
            And | LAnd => x.zip(y).map(|(x, y)| x & y != 0),
            Or | LOr => x.zip(y).map(|(x, y)| x | y != 0),
            _ => x.zip(y).map(|(x, y)| x ^ y != 0),
        };
        return Some(Value::truth(known));
    }
    let ty = match op {
        // the count does not widen a shift
        Shl | AShr | LShr => a.ty.promoted(a.ty),
        _ => a.ty.promoted(b.ty),
    };
    let both = a.even.zip(b.even);
    let corners = |f: fn(i128, i128) -> Option<i128>| {
        let all = [f(a.lo, b.lo), f(a.lo, b.hi), f(a.hi, b.lo), f(a.hi, b.hi)];
        let all: Option<Vec<i128>> = all.into_iter().collect();
        all.map(|v| (v.iter().copied().min(), v.iter().copied().max()))
    };
    let ranged = |r: Option<(Option<i128>, Option<i128>)>, even| match r {
        Some((Some(lo), Some(hi))) => Value::computed(lo, hi, even, ty),
        _ => Value {
            even,
            ..Value::any(ty)
        },
    };
    Some(match op {
        Add | Sub => {
            let even = related.or(both.map(|(x, y)| x == y));
            let f = if op == Add {
                i128::checked_add
            } else {
                i128::checked_sub
            };
            ranged(corners(f), even)
        }
        Mul => {
            let one = a.even == Some(true) || b.even == Some(true);
            let even = related
                .or(one.then_some(true))
                .or(both.map(|(x, y)| x || y));
            ranged(corners(i128::checked_mul), even)
        }
        SDiv => match b.single() {
            // `MIN / -1` wraps, which `computed` sees as out of range
            Some(k) if k != 0 => ranged(corners(i128::checked_div), None),
            _ => Value::any(ty),
        },
        SRem => match b.single() {
            Some(k) if k != 0 => {
                let most = k.abs() - 1;
                let lo = if a.lo >= 0 { 0 } else { -most };
                let hi = if a.hi <= 0 { 0 } else { most };
                match a.single() {
                    Some(v) => Value::constant(v % k, ty),
                    None if k.abs() == 2 && a.even == Some(true) => Value::constant(0, ty),
                    None => Value::computed(lo, hi, None, ty),
                }
            }
            _ => Value::any(ty),
        },
        And => {
            let low = a.even == Some(true) || b.even == Some(true);
            match (a.single(), b.single()) {
                (Some(x), Some(y)) => Value::constant(x & y, ty),
                (_, Some(1)) if a.even.is_some() => {
                    Value::constant(i128::from(a.even == Some(false)), ty)
                }
                (_, Some(m)) if m >= 0 => Value::computed(0, m, low.then_some(true), ty),
                (Some(m), _) if m >= 0 => Value::computed(0, m, low.then_some(true), ty),
                _ => Value {
                    even: low.then_some(true),
                    ..Value::any(ty)
                },
            }
        }
        Or | Xor => match (a.single(), b.single()) {
            (Some(x), Some(y)) => Value::constant(if op == Or { x | y } else { x ^ y }, ty),
            _ => Value {
                even: both.map(|(x, y)| if op == Or { x && y } else { x == y }),
                ..Value::any(ty)
            },
        },
        Shl | AShr => match b.single() {
            Some(k) if (0..64).contains(&k) && ty.limits().1 >> k > 0 => {
                if op == Shl {
                    let by = 1i128 << k;
                    match (a.lo.checked_mul(by), a.hi.checked_mul(by)) {
                        (Some(lo), Some(hi)) => {
                            Value::computed(lo, hi, (k > 0).then_some(true), ty)
                        }
                        _ => Value::any(ty),
                    }
                } else {
                    Value::computed(a.lo >> k, a.hi >> k, None, ty)
                }
            }
            _ => Value::any(ty),
        },
        _ => return None,
    })
}

struct Analysis<'a> {
    sem: &'a dyn Semantics,
}

impl Analysis<'_> {
    fn null_test<'a>(&self, op: BinOp, a: &'a Expr, b: &'a Expr) -> Option<(&'a str, bool)> {
        match (op, a, b) {
            (BinOp::Eq | BinOp::Ne, Expr::Var(v), Expr::Name(n))
            | (BinOp::Eq | BinOp::Ne, Expr::Name(n), Expr::Var(v))
                if n == "null" && self.sem.reference(v) =>
            {
                Some((v, op == BinOp::Eq))
            }
            _ => None,
        }
    }

    /// `None` for what is not a followed integer.
    fn eval(&self, e: &Expr, s: &State) -> Option<Value> {
        Some(match e {
            Expr::Int(v) => Value::constant(*v, Int::Signed(32)),
            Expr::Bool(b) => Value::truth(Some(*b)),
            Expr::Name(n) => {
                let (v, ty) = self.sem.literal(n)?;
                Value::constant(v, ty)
            }
            Expr::Var(v) => {
                let ty = self.sem.variable(v)?;
                s.integers.get(v).copied().unwrap_or_else(|| Value::any(ty))
            }
            Expr::Un(op, a) => {
                let a = self.eval(a, s)?;
                match op {
                    UnOp::LNot => Value::truth(a.single().map(|v| v == 0)),
                    UnOp::Neg => Value::computed(-a.hi, -a.lo, a.even, a.ty.promoted(a.ty)),
                    UnOp::Not => Value::computed(
                        -a.hi - 1,
                        -a.lo - 1,
                        a.even.map(|e| !e),
                        a.ty.promoted(a.ty),
                    ),
                }
            }
            Expr::Bin(op, a, b) => {
                if let Some((var, is_eq)) = self.null_test(*op, a, b) {
                    return Some(Value::truth(
                        s.nulls.get(var).map(|is_null| *is_null == is_eq),
                    ));
                }
                let (x, y) = (self.eval(a, s)?, self.eval(b, s)?);
                if let (Expr::Var(a), Expr::Var(b)) = (&**a, &**b)
                    && let Some(((first, second), outcomes)) = comparison(*op, a, b)
                {
                    let possible = if a == b {
                        EQUAL
                    } else {
                        s.comparisons
                            .get(&(first.to_owned(), second.to_owned()))
                            .copied()
                            .unwrap_or(ANY_ORDER)
                    };
                    if possible & outcomes == 0 || possible & !outcomes == 0 {
                        return Some(Value::truth(Some(possible & outcomes != 0)));
                    }
                }
                let related = related_parity(*op, a, b);
                arithmetic(*op, x, y, related)?
            }
            Expr::Cast { ty, e, .. } => {
                let to = self.sem.cast(ty)?;
                let v = self.eval(e, s)?;
                let (min, max) = to.limits();
                if v.lo >= min && v.hi <= max {
                    Value { ty: to, ..v }
                } else {
                    Value {
                        even: v.even,
                        ..Value::any(to)
                    }
                }
            }
            Expr::Cond(c, a, b) => match self.eval(c, s)?.single() {
                Some(0) => self.eval(b, s)?,
                Some(_) => self.eval(a, s)?,
                None => self.eval(a, s)?.join(self.eval(b, s)?),
            },
            _ => return None,
        })
    }

    fn assign(&self, s: &mut State, var: &str, value: Option<Value>) {
        let (Some(ty), Some(v)) = (self.sem.variable(var), value) else {
            return;
        };
        let (min, max) = ty.limits();
        let fits = v.lo >= min && v.hi <= max;
        let kept = if fits {
            Value { ty, ..v }
        } else {
            Value::any(ty)
        };
        s.integers.insert(var.to_string(), kept);
    }

    fn run(&self, s: &mut State, stmt: &Stmt) {
        match stmt {
            Stmt::Assign(v, e) => {
                let value = self.eval(e, s);
                let is_null = match e {
                    Expr::Name(name) if name == "null" => Some(true),
                    Expr::Var(source) => s.nulls.get(source).copied(),
                    _ => None,
                };
                s.forget(v);
                self.assign(s, v, value);
                if let Some(is_null) = is_null
                    && self.sem.reference(v)
                {
                    s.nulls.insert(v.clone(), is_null);
                }
            }
            Stmt::Results(vars, _) => {
                for v in vars {
                    s.forget(v);
                }
            }
            _ => {}
        }
    }

    /// Narrow the variable `e` is, knowing `e <op> other`. `false` if impossible.
    fn narrow(&self, s: &mut State, e: &Expr, op: BinOp, other: Value) -> bool {
        let Expr::Var(name) = e else {
            return true;
        };
        let Some(mut v) = self.eval(e, s) else {
            return true;
        };
        match op {
            BinOp::Eq => {
                v.lo = v.lo.max(other.lo);
                v.hi = v.hi.min(other.hi);
                if v.even.zip(other.even).is_some_and(|(a, b)| a != b) {
                    return false;
                }
                v.even = v.even.or(other.even);
            }
            BinOp::Ne => {
                if let Some(k) = other.single() {
                    v.lo += i128::from(v.lo == k);
                    v.hi -= i128::from(v.hi == k);
                }
            }
            BinOp::SLt => v.hi = v.hi.min(other.hi - 1),
            BinOp::SLe => v.hi = v.hi.min(other.hi),
            BinOp::SGt => v.lo = v.lo.max(other.lo + 1),
            BinOp::SGe => v.lo = v.lo.max(other.lo),
            _ => {}
        }
        if v.lo > v.hi {
            return false;
        }
        s.integers.insert(name.clone(), v);
        true
    }

    /// What is known when `cond` turned out to be `truth`; `None` if it cannot.
    fn assume(&self, mut s: State, cond: &Expr, truth: bool) -> Option<State> {
        if let Some(v) = self.eval(cond, &s).and_then(|v| v.single())
            && (v != 0) != truth
        {
            return None;
        }
        match cond {
            Expr::Un(UnOp::LNot, c) => return self.assume(s, c, !truth),
            Expr::Bin(BinOp::LAnd, a, b) if truth => {
                let s = self.assume(s, a, true)?;
                return self.assume(s, b, true);
            }
            Expr::Bin(BinOp::LOr, a, b) if !truth => {
                let s = self.assume(s, a, false)?;
                return self.assume(s, b, false);
            }
            Expr::Var(v) if self.sem.variable(v) == Some(Int::Bool) => {
                s.integers.insert(v.clone(), Value::truth(Some(truth)));
            }
            Expr::Bin(op, a, b) => {
                if let Some((var, is_eq)) = self.null_test(*op, a, b) {
                    s.nulls.insert(var.to_owned(), truth == is_eq);
                    return Some(s);
                }
                let op = if truth { Some(*op) } else { op.negated() };
                if let Some(op) = op
                    && let (Some(x), Some(y)) = (self.eval(a, &s), self.eval(b, &s))
                {
                    if let (Expr::Var(a), Expr::Var(b)) = (&**a, &**b)
                        && a != b
                        && let Some(((first, second), outcomes)) = comparison(op, a, b)
                    {
                        *s.comparisons
                            .entry((first.to_owned(), second.to_owned()))
                            .or_insert(ANY_ORDER) &= outcomes;
                    }
                    // `a < b` is `b > a`
                    let mirrored = match op {
                        BinOp::SLt => BinOp::SGt,
                        BinOp::SLe => BinOp::SGe,
                        BinOp::SGt => BinOp::SLt,
                        BinOp::SGe => BinOp::SLe,
                        other => other,
                    };
                    if !self.narrow(&mut s, a, op, y) || !self.narrow(&mut s, b, mirrored, x) {
                        return None;
                    }
                }
            }
            _ => {}
        }
        Some(s)
    }

    /// The successors that can be reached, with what is known there.
    fn leave(&self, s: &State, exit: &Exit) -> Vec<(usize, State)> {
        match exit {
            Exit::End(_) | Exit::Leave => vec![],
            Exit::Jump(t) => vec![(*t, s.clone())],
            Exit::Branch { cond, then, els } => [(true, *then), (false, *els)]
                .into_iter()
                .filter_map(|(truth, t)| Some((t, self.assume(s.clone(), cond, truth)?)))
                .collect(),
            Exit::Switch { value, groups } => self
                .cases(s, value, groups)
                .into_iter()
                .map(|k| {
                    let (t, values, default) = &groups[k];
                    let mut s = s.clone();
                    if let ([v], false) = (&values[..], *default) {
                        let one = Value::constant(*v, Int::Signed(32));
                        self.narrow(&mut s, value, BinOp::Eq, one);
                    }
                    (*t, s)
                })
                .collect(),
            Exit::Region { body, handlers } => std::iter::once(body)
                .chain(handlers)
                .map(|&t| (t, s.clone()))
                .collect(),
        }
    }

    /// The groups of a `switch` that `value` can lead to.
    fn cases(&self, s: &State, value: &Expr, groups: &[(usize, Vec<i128>, bool)]) -> Vec<usize> {
        let v = self.eval(value, s);
        let possible = |k: &i128| v.is_none_or(|v| (v.lo..=v.hi).contains(k));
        let listed = groups.iter().flat_map(|g| &g.1).filter(|k| possible(k));
        // the default is left out only if the cases cover every possible value
        let covered = v.is_some_and(|v| v.hi - v.lo < listed.count() as i128);
        groups
            .iter()
            .enumerate()
            .filter(|(_, g)| g.1.iter().any(possible) || g.2 && !covered)
            .map(|(k, _)| k)
            .collect()
    }

    /// Evaluating it again does nothing and cannot fail.
    fn harmless(&self, e: &Expr) -> bool {
        match e {
            Expr::Int(_) | Expr::Bool(_) | Expr::Var(_) => true,
            Expr::Name(n) => self.sem.literal(n).is_some(),
            Expr::Un(_, a) => self.harmless(a),
            Expr::Bin(BinOp::SDiv | BinOp::SRem, a, b) => {
                matches!(**b, Expr::Int(k) if k != 0) && self.harmless(a)
            }
            Expr::Bin(op, a, b) => {
                self.null_test(*op, a, b).is_some() || self.harmless(a) && self.harmless(b)
            }
            Expr::Cast { ty, e, .. } => self.sem.cast(ty).is_some() && self.harmless(e),
            Expr::Cond(c, a, b) => self.harmless(c) && self.harmless(a) && self.harmless(b),
            _ => false,
        }
    }
}

/// Merge `new` into what is known at a block; `true` if that changed it.
fn merge(into: &mut Option<State>, new: State, widen: bool) -> bool {
    let Some(old) = into else {
        *into = Some(new);
        return true;
    };
    let mut changed = false;
    old.integers.retain(|name, v| {
        let Some(n) = new.integers.get(name) else {
            changed = true;
            return false;
        };
        let mut joined = v.join(*n);
        if joined != *v {
            changed = true;
            // a bound that keeps moving (a loop counter) goes to the end at once
            if widen {
                let (min, max) = v.ty.limits();
                if joined.lo < v.lo {
                    joined.lo = min;
                }
                if joined.hi > v.hi {
                    joined.hi = max;
                }
            }
            *v = joined;
        }
        true
    });
    old.nulls.retain(|name, v| {
        let keep = new.nulls.get(name) == Some(v);
        changed |= !keep;
        keep
    });
    old.comparisons.retain(|pair, outcomes| {
        let joined = *outcomes | new.comparisons.get(pair).copied().unwrap_or(ANY_ORDER);
        changed |= *outcomes != joined;
        *outcomes = joined;
        joined != ANY_ORDER
    });
    changed
}

/// How often a block's input may grow before moving bounds are given up.
const PATIENCE: u32 = 3;
/// Larger methods are left as they are.
const MOST_BLOCKS: usize = 2000;

/// For each block, how its conditional exit always goes, if that is proven.
pub fn decide(blocks: &[Block], entry: usize, sem: &dyn Semantics) -> Vec<Option<Decision>> {
    let nothing = vec![None; blocks.len()];
    let conditional = |b: &Block| matches!(b.exit, Exit::Branch { .. } | Exit::Switch { .. });
    if blocks.len() > MOST_BLOCKS || !blocks.iter().any(conditional) {
        return nothing;
    }
    let a = Analysis { sem };
    let mut inputs: Vec<Option<State>> = vec![None; blocks.len()];
    let mut grown = vec![0u32; blocks.len()];
    inputs[entry] = Some(State::default());
    let mut work = std::collections::BTreeSet::from([entry]);
    let mut steps = blocks.len() * 64;
    while let Some(b) = work.pop_first() {
        let Some(rest) = steps.checked_sub(1) else {
            return nothing;
        };
        steps = rest;
        let Some(mut s) = inputs[b].clone() else {
            continue;
        };
        let block = &blocks[b];
        // an exception may come between any two statements
        let mut raised = (!block.handlers.is_empty()).then(|| s.clone());
        for stmt in block.stmts {
            a.run(&mut s, stmt);
            if let Some(r) = &mut raised {
                let mut seen = Some(std::mem::take(r));
                merge(&mut seen, s.clone(), false);
                *r = seen.unwrap_or_default();
            }
        }
        let mut next = a.leave(&s, block.exit);
        if let Some(r) = raised {
            next.extend(block.handlers.iter().map(|&h| (h, r.clone())));
        }
        for (t, state) in next {
            // widen only where a loop comes round (every cycle has an edge back), so
            // that a condition inside the loop can still bound what it lets through
            if merge(&mut inputs[t], state, t <= b && grown[t] >= PATIENCE) {
                grown[t] += 1;
                work.insert(t);
            }
        }
    }
    blocks
        .iter()
        .zip(inputs)
        .map(|(block, input)| {
            let mut s = input?;
            for stmt in block.stmts {
                a.run(&mut s, stmt);
            }
            match block.exit {
                Exit::Branch { cond, .. } if a.harmless(cond) => {
                    let can = |truth| a.assume(s.clone(), cond, truth).is_some();
                    match (can(true), can(false)) {
                        (true, false) => Some(Decision::Branch(true)),
                        (false, true) => Some(Decision::Branch(false)),
                        _ => None,
                    }
                }
                Exit::Switch { value, groups } if a.harmless(value) => {
                    match a.cases(&s, value, groups)[..] {
                        [only] => Some(Decision::Switch(only)),
                        _ => None,
                    }
                }
                _ => None,
            }
        })
        .collect()
}

/// Replace a decided exit by a jump; returns the condition that was removed.
pub fn apply(exit: &mut Exit, decision: Decision) -> Option<Expr> {
    let (cond, to) = match (&*exit, decision) {
        (Exit::Branch { cond, then, els }, Decision::Branch(truth)) => {
            (cond.clone(), if truth { *then } else { *els })
        }
        (Exit::Switch { value, groups }, Decision::Switch(k)) => (value.clone(), groups.get(k)?.0),
        _ => return None,
    };
    *exit = Exit::Jump(to);
    Some(cond)
}
