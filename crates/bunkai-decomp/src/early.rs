//! Leaving early instead of nesting what is left to do.
//!
//! A function that gives up where a step fails is structured as a test in a test in a test:
//!
//! ```text
//! if (a() == 0) {                      if (a() != 0) return -1;
//!     x();                             x();
//!     if (b() == 0) {                  if (b() != 0) return -1;
//!         y();                         y();
//!         return 0;                    return 0;
//!     }
//! }
//! return -1;
//! ```
//!
//! The end is written again for each test, so it has to be short. A value that one arm only sets
//! to have it returned behind the test (`if (c) { v = -1; } else { .. } return v;`) is returned
//! there. Applied only when the C is printed: it says nothing new to an analysis.

use crate::ast::{Expr, Stmt};
use crate::structure::{negate, push_nots};
use std::collections::HashSet;

/// Turn around the tests of `body` that hold nearly all that is left of the function.
/// `returned`: whether the variable has the type the function returns.
pub fn leave(body: &mut Vec<Stmt>, returned: &dyn Fn(&str) -> bool) {
    let mut targets = HashSet::new();
    for s in body.iter() {
        s.walk(&mut |x| {
            if let Stmt::Goto(l) = x {
                targets.insert(l.clone());
            }
        });
    }
    flatten(body, &targets, returned);
}

fn flatten(list: &mut Vec<Stmt>, targets: &HashSet<String>, returned: &dyn Fn(&str) -> bool) {
    let mut k = 0;
    while k < list.len() {
        if let Some((end, taken)) = ending(&list[k + 1..], targets)
            && let Stmt::If { cond, then, els } = &mut list[k]
            && let Some(turned) = turn(then, els, targets)
        {
            if turned {
                *cond = negate(std::mem::replace(cond, Expr::Bool(true)));
                push_nots(cond);
                std::mem::swap(then, els);
            }
            let mut rest = std::mem::take(els);
            for arm in [then, &mut rest] {
                if !falls_through(arm) {
                    continue;
                }
                arm.extend(end.iter().cloned());
                return_there(arm, returned);
            }
            list.splice(k + 1..k + 1 + taken, rest);
        }
        k += 1;
    }
    for s in list {
        for b in s.blocks_mut() {
            flatten(b, targets, returned);
        }
    }
}

fn quiet(s: &Stmt) -> bool {
    matches!(s, Stmt::Loc(_) | Stmt::Label(_))
}

fn falls_through(list: &[Stmt]) -> bool {
    !list
        .iter()
        .rfind(|s| !quiet(s))
        .is_some_and(Stmt::is_terminator)
}

/// `v = x; return v;` as `return x;`.
fn return_there(list: &mut Vec<Stmt>, returned: &dyn Fn(&str) -> bool) {
    let mut last = list
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, s)| !matches!(s, Stmt::Loc(_)));
    if let Some((end, Stmt::Return(Some(Expr::Var(r))))) = last.next()
        && let Some((set, Stmt::Assign(v, x))) = last.next()
        && v == r
        && returned(v)
    {
        let x = x.clone();
        list[set] = Stmt::Return(Some(x));
        list.drain(set + 1..=end);
    }
}

/// Whether one arm of a test holds nearly all that is left, and the test has to be turned around
/// for the other one to come first.
fn turn(then: &[Stmt], els: &[Stmt], targets: &HashSet<String>) -> Option<bool> {
    const SHORT: usize = 3;
    const LONG: usize = 5;
    let lines = crate::exits::lines;
    if els.is_empty() {
        let last = then.iter().rfind(|s| !quiet(s))?;
        // the next one of a chain, or nothing that the end has to be written again for
        let on = last.is_terminator()
            || matches!(last, Stmt::If { .. }) && lines(std::slice::from_ref(last)) >= LONG;
        return (on && lines(then) >= LONG).then_some(true);
    }
    let short = |arm: &[Stmt]| {
        lines(arm) <= SHORT
            && arm.iter().all(|s| match s {
                Stmt::Label(l) => !targets.contains(l),
                Stmt::If { .. } | Stmt::Switch { .. } => false,
                _ => true,
            })
    };
    if short(then) && lines(els) >= LONG {
        Some(false)
    } else if short(els) && lines(then) >= LONG {
        Some(true)
    } else {
        None
    }
}

/// What `list` starts with when that leaves the function and is short enough to be written
/// again, and how many statements it is.
fn ending(list: &[Stmt], targets: &HashSet<String>) -> Option<(Vec<Stmt>, usize)> {
    const LINES: usize = 2;
    let mut end = vec![];
    let mut lines = 0;
    for (k, s) in list.iter().enumerate() {
        match s {
            Stmt::Label(l) if !targets.contains(l) => continue,
            Stmt::Loc(_) => {}
            Stmt::Assign(..) | Stmt::Expr(_) | Stmt::Return(_) => lines += 1,
            _ => return None,
        }
        if lines > LINES {
            return None;
        }
        end.push(s.clone());
        if matches!(s, Stmt::Return(_)) {
            return Some((end, k + 1));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(n: &str) -> Stmt {
        Stmt::Expr(Expr::Call {
            callee: Box::new(Expr::Global(n.into())),
            args: vec![],
        })
    }
    fn ret(v: i128) -> Stmt {
        Stmt::Return(Some(Expr::Int(v)))
    }
    fn when(cond: Expr, then: Vec<Stmt>) -> Stmt {
        Stmt::If {
            cond,
            then,
            els: vec![],
        }
    }
    fn var(n: &str) -> Expr {
        Expr::Var(n.into())
    }
    fn steps(n: &str, end: Stmt) -> Vec<Stmt> {
        let mut all = vec![call(n); 5];
        all.push(end);
        all
    }

    #[test]
    fn steps_that_can_fail_are_a_list() {
        let inner = when(var("b"), steps("y", ret(0)));
        let mut got = vec![when(var("a"), steps("x", inner)), ret(-1)];
        leave(&mut got, &|_| true);
        let mut want = vec![when(negate(var("a")), vec![ret(-1)])];
        want.extend(vec![call("x"); 5]);
        want.push(when(negate(var("b")), vec![ret(-1)]));
        want.extend(steps("y", ret(0)));

        assert_eq!(got[..want.len()], want);
        assert_eq!(got.len(), want.len());
    }

    #[test]
    fn a_value_set_to_be_returned_is_returned() {
        let set = |x: i128| Stmt::Assign("v".into(), Expr::Int(x));
        let test = |then, els| Stmt::If {
            cond: var("a"),
            then,
            els,
        };
        let end = || Stmt::Return(Some(var("v")));
        let body = vec![test(steps("x", set(0)), vec![call("z"), set(-1)]), end()];
        let mut got = body.clone();
        leave(&mut got, &|_| true);
        let mut want = vec![when(negate(var("a")), vec![call("z"), ret(-1)])];
        want.extend(steps("x", ret(0)));
        assert_eq!(got, want);
        // the variable cuts the value off, or extends it
        let mut got = body;
        leave(&mut got, &|_| false);
        let mut want = vec![when(negate(var("a")), vec![call("z"), set(-1), end()])];
        want.extend(steps("x", set(0)));
        want.push(end());
        assert_eq!(got, want);
    }

    #[test]
    fn a_short_test_and_a_shared_end_stay() {
        for end in [
            vec![ret(-1)],
            vec![call("z"), call("z"), call("z"), ret(-1)],
            vec![Stmt::Label("L".into()), ret(-1)],
        ] {
            let short = end.len() == 1;
            let then = if short {
                vec![call("x"), ret(0)]
            } else {
                steps("x", ret(0))
            };
            let mut body = vec![when(var("c"), vec![Stmt::Goto("L".into())])];
            body.push(when(var("a"), then));
            body.extend(end);
            let mut got = body.clone();
            leave(&mut got, &|_| true);
            assert_eq!(got, body);
        }
        // a place that others jump to stays behind
        let label = || vec![Stmt::Label("L".into()), call("w"), ret(2)];
        let mut got = vec![when(var("c"), vec![Stmt::Goto("L".into())])];
        got.push(when(var("a"), steps("x", ret(0))));
        got.push(ret(-1));
        got.extend(label());
        leave(&mut got, &|_| true);
        assert_eq!(got[got.len() - 3..], label());
        // what goes on behind the test
        let body = vec![when(var("a"), steps("x", call("y"))), ret(0)];
        let mut got = body.clone();
        leave(&mut got, &|_| true);
        assert_eq!(got, body);
    }
}
