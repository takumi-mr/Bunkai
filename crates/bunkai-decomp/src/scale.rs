//! Variables that count bytes, made to count elements.
//!
//! A compiler keeps the offset into an array in a register of its own, multiplied already:
//!
//! ```text
//! v1 = 0;                                  v1 = 0;
//! do {                                     do {
//!     if (*(long *)(p + v1 + 8) == 0)          if (*(long *)(p + v1 * 24 + 8) == 0)
//!         break;                                   break;
//!     v1 = v1 + 0x18;                          v1 = v1 + 1;
//! } while (v1 != 0x60);                    } while (v1 != 4);
//! ```
//!
//! Counted in elements, the accesses can be written with an index (see [`crate::pointers`] and
//! [`crate::globals`]). A variable is taken when all it is set to are multiples of one size and
//! it is only added to addresses, to itself and, where it counts from a constant by a constant,
//! compared with one: the numbers are then the same but for the factor.

use crate::ast::{BinOp, Expr, Function, Stmt, Ty};
use crate::stack::each_child;
use std::collections::{HashMap, HashSet};

/// The largest size of an element that is looked for.
const LARGEST: i128 = 1 << 12;

/// `e` as `x` and how often it is taken: `(i + (i << 1)) << 3` is 24 times `i`.
pub(crate) fn linear(e: &Expr) -> (Expr, i128) {
    let extended = |e: &Expr| match e {
        Expr::Cast {
            ty: Ty::Int(64),
            signed: true,
            e,
        } => (**e).clone(),
        e => e.clone(),
    };
    match e {
        Expr::Bin(BinOp::Shl, x, s) => {
            if let Expr::Int(s @ 0..32) = **s {
                let (y, k) = linear(x);
                return (y, k << s);
            }
        }
        Expr::Bin(BinOp::Mul, x, k) => {
            if let Expr::Int(n @ 1..=LARGEST) = **k {
                let (y, k) = linear(x);
                return (y, k * n);
            }
        }
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b) if !matches!(**b, Expr::Int(_)) => {
            let ((x, m), (y, n)) = (linear(a), linear(b));
            if extended(&x) == extended(&y) && !x.has_call() {
                let k = if *op == BinOp::Add { m + n } else { m - n };
                // the one of the two that is extended says the width
                let wide = if matches!(x, Expr::Cast { .. }) { x } else { y };
                if k > 0 {
                    return (wide, k);
                }
            }
        }
        _ => {}
    }
    (e.clone(), 1)
}

pub(crate) fn gcd(a: i128, b: i128) -> i128 {
    if b == 0 { a.abs() } else { gcd(b, a % b) }
}

/// The `x & m` that `e` extends, if it is the same number in every type on the way.
pub(crate) fn extended_mask(mut e: &Expr) -> Option<&Expr> {
    let mut narrowest = 32;
    while let Expr::Cast {
        ty: Ty::Int(b) | Ty::UInt(b),
        e: x,
        ..
    } = e
    {
        narrowest = narrowest.min(*b);
        e = x;
    }
    match e {
        Expr::Bin(BinOp::And, _, m) if matches!(**m, Expr::Int(m) if m > 0 && m >> narrowest.max(1).saturating_sub(1) == 0) => {
            Some(e)
        }
        _ => None,
    }
}

/// The size of the elements that `e`, which is added to the address of an array, goes over (1: not
/// known).
pub(crate) fn stride(e: &Expr) -> i128 {
    match e {
        Expr::Int(k) => k.abs(),
        Expr::Bin(BinOp::And, x, m) => match **m {
            // the mask of an index that is multiplied, or of one that a shift does both to
            Expr::Int(m) if m > 0 => {
                let low = 1 << m.trailing_zeros();
                match linear(x).1 {
                    1 => low,
                    k => k.min(low),
                }
            }
            _ => 1,
        },
        Expr::Cast { .. } if let Some(e) = extended_mask(e) => stride(e),
        Expr::Bin(BinOp::Add | BinOp::Sub, a, b) => match linear(e).1 {
            1 => gcd(stride(a), stride(b)),
            k => k,
        },
        e => linear(e).1,
    }
}

/// The largest number `e` is a multiple of, `v` being one of what is asked for (0: any).
fn factor(e: &Expr, v: &str) -> i128 {
    match e {
        Expr::Int(k) => k.abs(),
        Expr::Var(w) if w == v => 0,
        Expr::Bin(BinOp::Add | BinOp::Sub, a, b) => match linear(e) {
            (_, 1) => gcd(factor(a, v), factor(b, v)),
            (_, k) => k,
        },
        e => linear(e).1,
    }
}

/// `e / n`, where [`factor`] says that it is a multiple.
fn divided(e: &Expr, v: &str, n: i128) -> Expr {
    match e {
        Expr::Int(k) => Expr::Int(k / n),
        Expr::Var(w) if w == v => e.clone(),
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b) if linear(e).1 == 1 => {
            Expr::bin(*op, divided(a, v, n), divided(b, v, n))
        }
        e => {
            let (x, k) = linear(e);
            times(x, k / n)
        }
    }
}

fn times(x: Expr, k: i128) -> Expr {
    match k {
        1 => x,
        k if k > 0 && k.count_ones() == 1 => {
            Expr::bin(BinOp::Shl, x, Expr::Int(i128::from(k.trailing_zeros())))
        }
        k => Expr::bin(BinOp::Mul, x, Expr::Int(k)),
    }
}

#[derive(Default)]
struct Uses {
    set_to: HashMap<String, Vec<Expr>>,
    /// added to an address
    added: HashSet<String>,
    compared: HashMap<String, Vec<i128>>,
    other: HashSet<String>,
}

impl Uses {
    /// The terms of the address `e`.
    fn address(&mut self, e: &Expr, sum: bool) {
        match e {
            Expr::Bin(BinOp::Add, a, b) | Expr::PtrAdd(a, b) => {
                self.address(a, true);
                self.address(b, true);
            }
            Expr::Var(v) if sum => {
                self.added.insert(v.clone());
            }
            Expr::Cast {
                ty: Ty::Int(64) | Ty::UInt(64) | Ty::Ptr,
                e,
                ..
            } => {
                self.address(e, sum);
            }
            e => self.expr(e),
        }
    }

    fn expr(&mut self, e: &Expr) {
        match e {
            Expr::Var(v) => {
                self.other.insert(v.clone());
            }
            Expr::Deref { ptr, .. } => self.address(ptr, false),
            Expr::Bin(op, a, b) if op.negated().is_some() => match (&**a, &**b) {
                (Expr::Var(v), Expr::Int(k)) => {
                    self.compared.entry(v.clone()).or_default().push(*k);
                }
                _ => each_child(e, &mut |x| self.expr(x)),
            },
            e => each_child(e, &mut |x| self.expr(x)),
        }
    }

    fn stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Store { ptr, val, .. } => {
                self.address(ptr, false);
                self.expr(val);
            }
            Stmt::Assign(v, e) => {
                self.set_to.entry(v.clone()).or_default().push(e.clone());
                // adding to itself is no other use
                match e {
                    Expr::Bin(BinOp::Add | BinOp::Sub, a, k)
                        if **a == Expr::Var(v.clone()) && matches!(**k, Expr::Int(_)) => {}
                    e => self.expr(e),
                }
            }
            s => {
                self.other.extend(s.defines().cloned());
                s.each_expr_shallow(&mut |e| self.expr(e));
            }
        }
    }
}

/// Make the variables of `f` that count bytes count elements.
/// `x << 32 >> 30`, how a register that holds an `int` is made an offset: `(long)(int)x << 2`.
fn shifted_twice(e: &mut Expr) {
    if let Expr::Bin(op @ (BinOp::AShr | BinOp::LShr), y, down) = e
        && let Expr::Int(down @ 1..32) = **down
        && let Expr::Bin(BinOp::Shl, x, up) = &mut **y
        && **up == Expr::Int(32)
    {
        let signed = *op == BinOp::AShr;
        let as_int = |ty, e| Expr::Cast { ty, signed, e };
        let x = std::mem::replace(&mut **x, Expr::Undef);
        let x = as_int(Ty::Int(64), Box::new(as_int(Ty::Int(32), Box::new(x))));
        *e = Expr::bin(BinOp::Shl, x, Expr::Int(32 - down));
    }
}

pub fn apply(f: &mut Function) {
    for s in &mut f.body {
        s.each_expr_mut(&mut |e| e.walk_mut(&mut shifted_twice));
    }
    let mut uses = Uses::default();
    for s in &f.body {
        s.walk(&mut |x| uses.stmt(x));
    }
    let named: HashSet<&String> = f.slots.iter().map(|s| &s.0).collect();
    let mut sizes: HashMap<String, i128> = HashMap::new();
    for (v, t) in &f.locals {
        if !matches!(t, Ty::Int(64) | Ty::UInt(64))
            || uses.other.contains(v)
            || !uses.added.contains(v)
            || named.contains(v)
        {
            continue;
        }
        let Some(all) = uses.set_to.get(v) else {
            continue;
        };
        let step = |e: &Expr| {
            matches!(e, Expr::Bin(BinOp::Add | BinOp::Sub, a, k)
                if **a == Expr::Var(v.clone()) && matches!(**k, Expr::Int(_)))
        };
        let counts = all.iter().all(|e| matches!(e, Expr::Int(_)) || step(e));
        // a choice between places, or an address
        let far = |e: &Expr| matches!(e, Expr::Int(k) if k.abs() >= 1 << 16);
        if (counts && !all.iter().any(step)) || all.iter().any(far) {
            continue;
        }
        // a constant other than 0 is as likely where the array starts
        let from = |e: &Expr| matches!(e, Expr::Int(k) if *k != 0);
        let compared = uses.compared.get(v).map_or(&[][..], Vec::as_slice);
        if (!compared.is_empty() && !counts) || (!counts && all.iter().any(from)) {
            continue;
        }
        let n = all.iter().fold(0, |n, e| gcd(n, factor(e, v)));
        let n = compared.iter().fold(n, |n, k| gcd(n, *k));
        if (2..=LARGEST).contains(&n) {
            sizes.insert(v.clone(), n);
        }
    }
    if !sizes.is_empty() {
        rewrite(&mut f.body, &sizes);
    }
}

fn rewrite(body: &mut [Stmt], sizes: &HashMap<String, i128>) {
    for s in body {
        for b in s.blocks_mut() {
            rewrite(b, sizes);
        }
        if let Stmt::Assign(v, e) = s
            && let Some(&n) = sizes.get(v)
        {
            *e = divided(e, v, n);
            continue;
        }
        s.each_expr_shallow_mut(&mut |e| in_expr(e, sizes));
    }
}

fn in_expr(e: &mut Expr, sizes: &HashMap<String, i128>) {
    match e {
        Expr::Bin(op, a, b) if op.negated().is_some() => {
            if let (Expr::Var(v), Expr::Int(k)) = (&**a, &mut **b)
                && let Some(n) = sizes.get(v)
            {
                *k /= n;
                return;
            }
        }
        Expr::Var(v) => {
            if let Some(&n) = sizes.get(v) {
                let x = std::mem::replace(e, Expr::Undef);
                *e = times(x, n);
            }
            return;
        }
        _ => {}
    }
    e.children_mut(&mut |x| in_expr(x, sizes));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(n: &str) -> Expr {
        Expr::Var(n.into())
    }

    #[test]
    fn a_product_written_as_sums_is_one() {
        let i = Expr::Cast {
            ty: Ty::Int(64),
            signed: true,
            e: Box::new(v("i")),
        };
        // (i + ((long)i << 1)) << 3
        let twice = Expr::bin(BinOp::Shl, i.clone(), Expr::Int(1));
        let sum = Expr::bin(BinOp::Add, v("i"), twice);
        let e = Expr::bin(BinOp::Shl, sum, Expr::Int(3));
        assert_eq!(linear(&e), (i, 24));
        assert_eq!(linear(&Expr::bin(BinOp::Add, v("i"), v("j"))).1, 1);
    }

    fn function(first: Expr, step: i128, end: i128) -> Function {
        let sum = |a, b| Expr::bin(BinOp::Add, a, b);
        Function {
            name: "f".into(),
            ret: Ty::Void,
            params: vec![("p".into(), Ty::Int(64)), ("n".into(), Ty::Int(64))],
            variadic: false,
            locals: vec![("i".into(), Ty::Int(64))],
            slots: vec![],
            structs: vec![],
            reaches: Default::default(),
            body: vec![
                Stmt::Assign("i".into(), first),
                Stmt::DoWhile {
                    body: vec![
                        Stmt::Store {
                            ty: Ty::Int(64),
                            ptr: sum(v("p"), v("i")),
                            val: Expr::Int(0),
                        },
                        Stmt::Assign("i".into(), sum(v("i"), Expr::Int(step))),
                    ],
                    cond: Expr::bin(BinOp::Ne, v("i"), Expr::Int(end)),
                },
            ],
        }
    }

    #[test]
    fn a_loop_counts_elements() {
        let mut f = function(Expr::Int(0), 8, 0x40);
        apply(&mut f);
        let c = f.to_c();
        assert!(c.contains("i = i + 1;"), "{c}");
        assert!(c.contains("while (i != 8);"), "{c}");
        assert!(c.contains("p + (i << 3)"), "{c}");
    }

    #[test]
    fn a_bound_that_is_no_multiple_or_a_start_that_may_wrap_stays() {
        let shifted = Expr::bin(BinOp::Shl, v("n"), Expr::Int(3));
        for f in [function(Expr::Int(0), 8, 0x41), function(shifted, 8, 0x40)] {
            let mut g = f.clone();
            apply(&mut g);
            assert_eq!(f, g);
        }
    }
}
