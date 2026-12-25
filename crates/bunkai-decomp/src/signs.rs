//! Declare integer variables signed or unsigned as their uses read them.
//!
//! The machine code has no types, and the structurer goes by the operations: a variable that
//! something reads as signed is signed. Where most of the others read it as unsigned, each of
//! them says so with a cast:
//!
//! ```text
//! int v1 = f();                                unsigned int v1 = f();
//! if ((unsigned int)v1 < n)                    if (v1 < n)
//!     g((unsigned long)(unsigned int)v1);          g(v1);
//! ```
//!
//! So the sign is the one the C text needs the fewest casts with. The bits of the variable are
//! the same either way, and every use reads it as the type it had, so nothing else changes.

use crate::ast::{Expr, Stmt, Ty};
use crate::legalize::Pass;
use crate::pointers::{casts_in, shallow};
use std::collections::{HashMap, HashSet};

/// How often all variables are looked at: a use may name two of them.
const ROUNDS: usize = 3;

/// The integer type of the other sign.
fn other(t: &Ty) -> Option<Ty> {
    match t {
        Ty::Int(b @ (8 | 16 | 32 | 64)) => Some(Ty::UInt(*b)),
        Ty::UInt(b) => Some(Ty::Int(*b)),
        _ => None,
    }
}

/// Read the variable `v` as the type `t` that it had.
fn read_as(e: &mut Expr, v: &str, t: &Ty) {
    match e {
        Expr::Var(w) if w == v => {
            *e = Expr::Cast {
                ty: Ty::Int(t.bits()),
                signed: matches!(t, Ty::Int(_)),
                e: Box::new(std::mem::replace(e, Expr::Undef)),
            }
        }
        e => e.children_mut(&mut |x| read_as(x, v, t)),
    }
}

/// The variables whose type something else depends on: one with an address taken, one that an
/// expression assigns to or a call sets together with others, and one in a statement that is
/// not looked at.
fn fixed(body: &[Stmt]) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut all = |e: &Expr| {
        e.walk(&mut |x| {
            if let Expr::Var(v) = x {
                out.insert(v.clone());
            }
        });
    };
    let mut set = vec![];
    for s in body {
        s.walk(&mut |s| {
            if shallow(s).is_none() {
                s.each_expr_shallow(&mut all);
                return;
            }
            if let Stmt::Results(..) = s {
                set.extend(s.defines().cloned());
            }
            s.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| match x {
                    Expr::AddrOf(p) => all(p),
                    Expr::Assign(v, _) => set.push(v.clone()),
                    _ => {}
                });
            });
        });
    }
    out.extend(set);
    out
}

/// Choose the signs of the local variables of `f`, on a body without the casts C makes itself.
pub(crate) fn choose(pass: &mut Pass, body: &mut [Stmt], locals: &mut [(String, Ty)], ret: &Ty) {
    let mut stmts: Vec<Stmt> = vec![];
    for s in body.iter() {
        s.walk(&mut |x| stmts.extend(shallow(x)));
    }
    let fixed = fixed(body);
    let mut uses: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, s) in stmts.iter().enumerate() {
        let mut add = |v: &String| {
            let u = uses.entry(v.clone()).or_default();
            if u.last() != Some(&i) {
                u.push(i);
            }
        };
        s.defines().for_each(&mut add);
        s.each_expr_shallow(&mut |e| {
            e.walk(&mut |x| {
                if let Expr::Var(v) = x {
                    add(v);
                }
            });
        });
    }
    let mut cost: Vec<usize> = stmts.iter().map(casts_in).collect();
    for _ in 0..ROUNDS {
        let mut changed = false;
        for (v, t) in locals.iter_mut() {
            let Some(own) = uses.get(v).filter(|_| !fixed.contains(v)) else {
                continue;
            };
            let Some(new) = other(t) else { continue };
            // the variable was given a type of its own since
            if pass.vars.get(v) != Some(t) {
                continue;
            }
            // without a cast there is nothing to win
            if own.iter().all(|&i| cost[i] == 0) {
                continue;
            }
            pass.vars.insert(v.clone(), new.clone());
            let tried: Vec<Stmt> = own
                .iter()
                .map(|&i| {
                    let mut s = [stmts[i].clone()];
                    s[0].each_expr_shallow_mut(&mut |e| read_as(e, v, t));
                    pass.leave_out(&mut s, ret);
                    let [s] = s;
                    s
                })
                .collect();
            let costs: Vec<usize> = tried.iter().map(casts_in).collect();
            if costs.iter().sum::<usize>() >= own.iter().map(|&i| cost[i]).sum() {
                pass.vars.insert(v.clone(), t.clone());
                continue;
            }
            for ((&i, s), n) in own.iter().zip(tried).zip(costs) {
                stmts[i] = s;
                cost[i] = n;
            }
            *t = new;
            changed = true;
        }
        if !changed {
            break;
        }
    }
    put_back(body, &mut stmts.into_iter());
}

/// Give the statements of `body` the expressions that [`shallow`] took from them, in order.
fn put_back(body: &mut [Stmt], new: &mut impl Iterator<Item = Stmt>) {
    for s in body {
        if shallow(s).is_some() {
            let from = new.next();
            match (&mut *s, from) {
                (
                    Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::DoWhile { cond, .. },
                    Some(Stmt::While { cond: new, .. }),
                ) => *cond = new,
                (Stmt::Switch { value, .. }, Some(Stmt::Switch { value: new, .. })) => *value = new,
                (s, Some(new)) => *s = new,
                (_, None) => return,
            }
        }
        for b in s.blocks_mut() {
            put_back(b, new);
        }
    }
}
