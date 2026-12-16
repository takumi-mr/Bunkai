//! Fold the temporaries that are used once into the statement that uses them.

use crate::simulate::{Block, float_compare};
use bunkai_decomp::ast::{Expr, Stmt};
use bunkai_decomp::structurize::Exit;
use std::collections::{HashMap, HashSet};

/// Whether evaluating the expression reads or changes anything but locals.
fn impure(e: &Expr) -> bool {
    let mut r = false;
    e.walk(&mut |x| r |= matches!(x, Expr::Call { .. } | Expr::Member(..) | Expr::Index(..)));
    r
}

fn exit_stmt(exit: &mut Exit) -> Vec<&mut Expr> {
    match exit {
        Exit::Branch { cond, .. } => vec![cond],
        Exit::Switch { value, .. } => vec![value],
        _ => vec![],
    }
}

fn exprs_of(s: &mut Stmt) -> Vec<&mut Expr> {
    match s {
        Stmt::Assign(_, e) | Stmt::Expr(e) | Stmt::Throw(e) => vec![e],
        Stmt::Store { ptr, val, .. } => vec![ptr, val],
        Stmt::Return(Some(e)) => vec![e],
        _ => vec![],
    }
}

/// `compare(a, b) <op> 0` as a comparison of `a` and `b`.
pub(super) fn fold_compare(e: &mut Expr) {
    e.walk_mut(&mut |x| {
        let Expr::Bin(op, l, r) = x else { return };
        let (Expr::Call { callee, args }, Expr::Int(0)) = (&**l, &**r) else {
            return;
        };
        let (Expr::Name(n), [a, b]) = (&**callee, args.as_slice()) else {
            return;
        };
        let nan = match n.as_str() {
            "cmpl" => -1,
            "cmpg" => 1,
            "lcmp" => 0,
            _ => return,
        };
        *x = float_compare(*op, a.clone(), b.clone(), nan);
    });
}

fn uses_of(blocks: &mut [Block]) -> (HashMap<String, usize>, HashMap<String, usize>) {
    let mut uses: HashMap<String, usize> = HashMap::new();
    let mut defs: HashMap<String, usize> = HashMap::new();
    for b in blocks {
        let mut count = |s: &mut Stmt| {
            if let Stmt::Assign(n, _) = s {
                *defs.entry(n.clone()).or_default() += 1;
            }
            for e in exprs_of(s) {
                e.walk(&mut |x| {
                    if let Expr::Var(n) = x {
                        *uses.entry(n.clone()).or_default() += 1;
                    }
                });
            }
        };
        b.stmts.iter_mut().for_each(&mut count);
        if let Exit::End(s) = &mut b.exit {
            count(s);
        }
        for e in exit_stmt(&mut b.exit) {
            e.walk(&mut |x| {
                if let Expr::Var(n) = x {
                    *uses.entry(n.clone()).or_default() += 1;
                }
            });
        }
    }
    (uses, defs)
}

fn holds_var(e: &Expr, name: &str) -> bool {
    let mut holds = false;
    e.walk(&mut |y| holds |= matches!(y, Expr::Var(n) if n == name));
    holds
}

/// Put `value` where `name` is read, if nothing that it depends on can change before.
fn substitute(es: Vec<&mut Expr>, name: &str, value: &Expr) -> bool {
    let value_impure = impure(value);
    let mut seen_impure = false;
    let mut selectors: HashSet<*const Expr> = HashSet::new();
    let mut done = false;
    let mut blocked = false;
    for e in es {
        e.walk_mut(&mut |x| {
            if done || blocked {
                return;
            }
            if matches!(x, Expr::Var(n) if n == name) {
                if value_impure && seen_impure {
                    blocked = true;
                } else {
                    *x = value.clone();
                    done = true;
                }
            } else if let Expr::Call { callee, .. } = x
                && matches!(**callee, Expr::Member(..))
            {
                // naming the method to call reads nothing
                selectors.insert(&**callee as *const Expr);
                seen_impure |= !holds_var(x, name);
            } else if matches!(x, Expr::Member(..)) && selectors.contains(&(x as *const Expr)) {
            } else if matches!(x, Expr::Call { .. } | Expr::Member(..) | Expr::Index(..)) {
                // a node acts after its operands: the one that holds the variable is later
                seen_impure |= !holds_var(x, name);
            }
        });
        if done || blocked {
            break;
        }
    }
    done
}

/// Returns the names of the variables that no longer exist.
pub(super) fn run(blocks: &mut [Block], protected: &HashSet<String>) -> HashSet<String> {
    let (uses, defs) = uses_of(blocks);
    let mut gone = HashSet::new();
    for b in blocks.iter_mut() {
        // the candidates are tried from the last statement backwards, so that chains fold
        let mut i = b.stmts.len();
        while i > 0 {
            i -= 1;
            let Stmt::Assign(name, value) = &b.stmts[i] else {
                continue;
            };
            if protected.contains(name)
                || uses.get(name) != Some(&1)
                || defs.get(name) != Some(&1)
                || matches!(value, Expr::Name(n) if n == "exception")
            {
                continue;
            }
            let (name, value) = (name.clone(), value.clone());
            // the next statement that is not a position marker
            let mut j = i + 1;
            while matches!(b.stmts.get(j), Some(Stmt::Loc(_))) {
                j += 1;
            }
            let ok = if j < b.stmts.len() {
                substitute(exprs_of(&mut b.stmts[j]), &name, &value)
            } else {
                let mut ok = match &mut b.exit {
                    Exit::End(s) => substitute(exprs_of(s), &name, &value),
                    _ => false,
                };
                if !ok {
                    ok = substitute(exit_stmt(&mut b.exit), &name, &value);
                }
                ok
            };
            if ok {
                b.stmts.remove(i);
                if i > 0 && matches!(b.stmts[i - 1], Stmt::Loc(_)) {
                    b.stmts.remove(i - 1);
                    i -= 1;
                }
                gone.insert(name);
            }
        }
        for e in exit_stmt(&mut b.exit) {
            fold_compare(e);
        }
    }
    gone
}

/// Rename the variables (`old` -> `new`) in all blocks.
pub(super) fn rename(blocks: &mut [Block], map: &HashMap<String, String>) {
    let fix = |e: &mut Expr| {
        e.walk_mut(&mut |x| {
            if let Expr::Var(n) = x
                && let Some(new) = map.get(n.as_str())
            {
                *n = new.clone();
            }
        });
    };
    let fix_stmt = |s: &mut Stmt| {
        if let Stmt::Assign(n, _) = s
            && let Some(new) = map.get(n.as_str())
        {
            *n = new.clone();
        }
        exprs_of(s).into_iter().for_each(fix);
    };
    for b in blocks {
        b.stmts.iter_mut().for_each(fix_stmt);
        if let Exit::End(s) = &mut b.exit {
            fix_stmt(s);
        }
        exit_stmt(&mut b.exit).into_iter().for_each(fix);
    }
}
