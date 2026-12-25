//! Pointers into the middle of an element, moved to its start.
//!
//! A compiler lets the pointer of a loop start at the field that is read first:
//!
//! ```text
//! v1 = p + 8;                              v1 = p;
//! do {                                     do {
//!     n = n + *(int *)v1;                      n = n + *(int *)(v1 + 8);
//!     v1 = v1 + 24;                            v1 = v1 + 24;
//! } while (v1 != p + 248);                 } while (v1 != p + 240);
//! ```
//!
//! From the start of the elements, `v1` is a pointer to the same structures as `p` (see
//! [`crate::structs`]). The variables that are copied into each other move together, by what is
//! added where they are first set; every other use of them adds it again.

use crate::ast::{BinOp, Expr, Function, Stmt, Ty};
use std::collections::{HashMap, HashSet};

/// The largest size of an element that is looked for.
const LARGEST: i128 = 1 << 12;

/// `e` as its terms and a constant.
fn sum(mut e: &Expr) -> (Vec<&Expr>, i128) {
    let mut constant = 0;
    while let Expr::Bin(BinOp::Sub, a, b) = e
        && let Expr::Int(k) = **b
    {
        constant -= k;
        e = a;
    }
    let mut all = vec![];
    crate::pointers::terms(e, &mut all);
    all.retain(|t| match t {
        Expr::Int(k) => {
            constant += k;
            false
        }
        _ => true,
    });
    (all, constant)
}

/// The variable among `vars` that `e` adds something to.
fn base<'a>(e: &'a Expr, vars: &dyn Fn(&str) -> bool) -> Option<&'a str> {
    let mut found = None;
    for t in sum(e).0 {
        if let Expr::Var(v) = t
            && vars(v)
            && found.replace(v.as_str()).is_some()
        {
            return None;
        }
    }
    found
}

fn find(parent: &mut HashMap<String, String>, v: &str) -> String {
    let mut at = v.to_string();
    while let Some(up) = parent.get(&at)
        && *up != at
    {
        at = up.clone();
    }
    at
}

/// How much each variable of `f` moves.
fn moves(f: &Function) -> HashMap<String, i128> {
    let named: HashSet<&String> = f.slots.iter().map(|s| &s.0).collect();
    let mut sets: HashMap<String, Vec<Expr>> = (f.locals.iter())
        .filter(|(v, t)| matches!(t, Ty::Int(64) | Ty::UInt(64) | Ty::Ptr) && !named.contains(v))
        .map(|(v, _)| (v.clone(), vec![]))
        .collect();
    for s in &f.body {
        s.walk(&mut |s| match s {
            Stmt::Assign(v, e) => {
                if let Some(all) = sets.get_mut(v) {
                    all.push(e.clone());
                }
            }
            s => {
                for v in s.defines() {
                    sets.remove(v);
                }
            }
        });
    }
    // those that are copied into each other
    let mut parent: HashMap<String, String> = HashMap::new();
    for (v, all) in &sets {
        for e in all {
            if let Expr::Var(w) = e
                && sets.contains_key(w)
            {
                let (a, b) = (find(&mut parent, v), find(&mut parent, w));
                parent.insert(a, b.clone());
                parent.entry(b.clone()).or_insert(b);
            }
        }
    }
    let mut groups: HashMap<String, Vec<&String>> = HashMap::new();
    for v in sets.keys() {
        groups.entry(find(&mut parent, v)).or_default().push(v);
    }
    let mut out = HashMap::new();
    for group in groups.into_values() {
        let within = |v: &str| group.iter().any(|w| *w == v);
        let mut step: Option<i128> = None;
        let mut start: Option<i128> = None;
        let fits = group.iter().flat_map(|v| &sets[*v]).all(|e| {
            let (terms, constant) = sum(e);
            if base(e, &within).is_some() {
                if terms.len() == 1 && constant != 0 {
                    return step
                        .replace(constant.abs())
                        .is_none_or(|n| n == constant.abs());
                }
                return true;
            }
            // from another pointer
            matches!(terms[..], [Expr::Var(_)])
                && start.replace(constant).is_none_or(|n| n == constant)
        });
        if let (true, Some(step), Some(start)) = (fits, step, start)
            && (8..=LARGEST).contains(&step)
            && start != 0
            && start.abs() < step
        {
            out.extend(group.iter().map(|v| ((*v).clone(), start)));
        }
    }
    out
}

struct Rebase {
    by: HashMap<String, i128>,
    pointers: HashSet<String>,
}

impl Rebase {
    fn base(&self, e: &Expr) -> Option<String> {
        base(e, &|v| self.by.contains_key(v)).map(str::to_string)
    }

    /// `e`, which adds to the variable `v`, with `by` more. What it adds is rewritten too.
    fn moved(&self, e: &Expr, v: &str, by: i128) -> Expr {
        let (terms, constant) = sum(e);
        let constant = constant + by;
        let mut rest: Option<Expr> = None;
        for t in terms {
            if matches!(t, Expr::Var(w) if w == v) {
                continue;
            }
            let mut t = t.clone();
            self.expr(&mut t);
            rest = Some(match rest {
                Some(r) => Expr::bin(BinOp::Add, r, t),
                None => t,
            });
        }
        let var = Expr::Var(v.to_string());
        let pointer = self.pointers.contains(v);
        let add = |a: Expr, b: Expr| match pointer {
            true => Expr::PtrAdd(Box::new(a), Box::new(b)),
            false => Expr::bin(BinOp::Add, a, b),
        };
        match (rest, constant) {
            (None, 0) => var,
            (None, k) => add(var, Expr::Int(k)),
            (Some(r), 0) => add(var, r),
            (Some(r), k) => add(var, Expr::bin(BinOp::Add, r, Expr::Int(k))),
        }
    }

    fn expr(&self, e: &mut Expr) {
        if let Expr::Bin(op, a, b) = e
            && op.negated().is_some()
        {
            // both sides are compared as they are, or the other moves back
            match (self.base(a), self.base(b)) {
                (Some(v), Some(w)) if self.by[&v] == self.by[&w] => {
                    (**a, **b) = (self.moved(a, &v, 0), self.moved(b, &w, 0));
                    return;
                }
                (Some(v), None) if back(b, self.by[&v]) => {
                    **a = self.moved(a, &v, 0);
                    return self.expr(b);
                }
                (None, Some(w)) if back(a, self.by[&w]) => {
                    **b = self.moved(b, &w, 0);
                    return self.expr(a);
                }
                _ => {}
            }
        }
        if let Some(v) = self.base(e) {
            *e = self.moved(e, &v, self.by[&v]);
            return;
        }
        e.children_mut(&mut |x| self.expr(x));
    }

    fn stmts(&self, body: &mut [Stmt]) {
        for s in body {
            for b in s.blocks_mut() {
                self.stmts(b);
            }
            if let Stmt::Assign(v, e) = s
                && let Some(&by) = self.by.get(v)
            {
                match self.base(e) {
                    Some(w) => *e = self.moved(e, &w, 0),
                    None => {
                        back(e, by);
                    }
                }
                continue;
            }
            s.each_expr_shallow_mut(&mut |e| self.expr(e));
        }
    }
}

/// Take `by` from the constant that `e` adds, if it adds one.
fn back(e: &mut Expr, by: i128) -> bool {
    match e {
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b) if matches!(**b, Expr::Int(_)) => {
            let Expr::Int(k) = **b else { return false };
            let k = if *op == BinOp::Add { k - by } else { -k - by };
            *e = match k {
                0 => std::mem::replace(&mut **a, Expr::Undef),
                k => Expr::bin(
                    BinOp::Add,
                    std::mem::replace(&mut **a, Expr::Undef),
                    Expr::Int(k),
                ),
            };
            true
        }
        Expr::PtrAdd(a, b) => match &mut **b {
            Expr::Int(k) if *k == by => {
                *e = std::mem::replace(&mut **a, Expr::Undef);
                true
            }
            Expr::Int(k) => {
                *k -= by;
                true
            }
            b => back(b, by),
        },
        _ => false,
    }
}

/// Move the pointers of `f` that go over structures to the start of these.
pub fn apply(f: &mut Function) {
    let by = moves(f);
    if by.is_empty() {
        return;
    }
    let pointers = (f.locals.iter())
        .filter(|(v, t)| *t == Ty::Ptr && by.contains_key(v))
        .map(|(v, _)| v.clone())
        .collect();
    Rebase { by, pointers }.stmts(&mut f.body);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(n: &str) -> Expr {
        Expr::Var(n.into())
    }
    fn add(a: Expr, k: i128) -> Expr {
        Expr::bin(BinOp::Add, a, Expr::Int(k))
    }

    fn function(first: Expr, end: Expr) -> Function {
        Function {
            name: "f".into(),
            ret: Ty::Void,
            params: vec![("p".into(), Ty::Int(64))],
            variadic: false,
            locals: vec![("q".into(), Ty::Int(64))],
            slots: vec![],
            structs: vec![],
            reaches: Default::default(),
            body: vec![
                Stmt::Assign("q".into(), first),
                Stmt::DoWhile {
                    body: vec![
                        Stmt::Store {
                            ty: Ty::Int(32),
                            ptr: add(v("q"), 4),
                            val: Expr::Int(0),
                        },
                        Stmt::Assign("q".into(), add(v("q"), 24)),
                    ],
                    cond: Expr::bin(BinOp::Ne, v("q"), end),
                },
                Stmt::Return(Some(v("q"))),
            ],
        }
    }

    #[test]
    fn a_pointer_into_an_element_starts_with_it() {
        let mut f = function(add(v("p"), 8), add(v("p"), 248));
        apply(&mut f);
        let c = f.to_c();
        assert!(c.contains("q = p;"), "{c}");
        assert!(c.contains("*(int32_t *)(q + 0xc) = 0;"), "{c}");
        assert!(c.contains("while (q != p + 0xf0);"), "{c}");
        assert!(c.contains("return q + 8;"), "{c}");
        // the other side adds nothing
        let mut f = function(add(v("p"), 8), v("p"));
        apply(&mut f);
        assert!(f.to_c().contains("while (q + 8 != p);"), "{}", f.to_c());
    }

    #[test]
    fn a_pointer_that_starts_at_an_element_stays() {
        for first in [v("p"), add(v("p"), 24), Expr::Int(0)] {
            let mut f = function(first, v("p"));
            let before = f.clone();
            apply(&mut f);
            assert_eq!(f, before);
        }
    }
}
