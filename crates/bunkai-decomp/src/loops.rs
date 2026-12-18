//! Loops whose test is written as `if (..) break;` at an end of the body.
//!
//! ```text
//! while (1) { X; if (c) break; }              do { X; } while (!c);
//! while (1) { v = e; if (c) break; X; }       while (!c[v := (v = e)]) { X; }
//! ```
//!
//! The first is made with the rest of the structure, when the body has no `continue`
//! of its own (in `while (1)` it goes to the top, in `do .. while` to the test). The
//! second puts an assignment into the condition, so it is made only when the C text is
//! printed (see [`crate::shortcircuit::merge_assigned`]): the analyses never meet one.

use crate::ast::{Expr, Stmt};
use crate::shortcircuit::fold;
use crate::structure::negate;

/// `while (1) { X; if (c) break; }` as `do { X; } while (!c);`, in `body` and the
/// statements nested in it.
pub fn bottom_tests(body: &mut [Stmt]) {
    for s in body.iter_mut() {
        for b in s.blocks_mut() {
            bottom_tests(b);
        }
        let Stmt::Loop(list) = s else {
            continue;
        };
        let Some(k) = list.iter().rposition(|s| !matches!(s, Stmt::Loc(_))) else {
            continue;
        };
        let Some(c) = break_test(&list[k]) else {
            continue;
        };
        if continues(&list[..k]) {
            continue;
        }
        let mut list = std::mem::take(list);
        list.truncate(k);
        *s = Stmt::DoWhile {
            body: list,
            cond: negate(c),
        };
    }
}

/// `while (1) { v = e; if (c) break; X; }` as `while (!c) { X; }` with the assignment in
/// the condition, in `body` and the statements nested in it. Only for printing.
pub fn top_tests(body: &mut [Stmt]) {
    for s in body.iter_mut() {
        for b in s.blocks_mut() {
            top_tests(b);
        }
        let Stmt::Loop(list) = s else {
            continue;
        };
        let mut at = list
            .iter()
            .enumerate()
            .filter(|(_, s)| !matches!(s, Stmt::Loc(_)));
        let (Some((i, Stmt::Assign(v, e))), Some((j, test))) = (at.next(), at.next()) else {
            continue;
        };
        let Some(c) = break_test(test).and_then(|c| fold(v, e, c)) else {
            continue;
        };
        let mut list = std::mem::take(list);
        list.remove(j);
        list.remove(i);
        *s = Stmt::While {
            cond: negate(c),
            body: list,
        };
    }
}

/// `if (c) break;`: the test.
fn break_test(s: &Stmt) -> Option<Expr> {
    let Stmt::If { cond, then, els } = s else {
        return None;
    };
    let quiet = |s: &Stmt| matches!(s, Stmt::Loc(_));
    let mut rest = then.iter().filter(|s| !quiet(s));
    match (rest.next(), rest.next()) {
        (Some(Stmt::Break), None) if els.iter().all(quiet) => Some(cond.clone()),
        _ => None,
    }
}

/// Recognize an induction variable without moving the update across a continue.
/// Return the while index and the start of the update (including its markers).
pub(crate) fn counted(list: &[Stmt]) -> Option<(usize, usize)> {
    let Stmt::Assign(name, _) = list.first()? else {
        return None;
    };
    let index = 1 + list[1..].iter().position(|s| !matches!(s, Stmt::Loc(_)))?;
    let Stmt::While { cond, body } = &list[index] else {
        return None;
    };
    let (
        Stmt::Assign(dst, Expr::Bin(crate::ast::BinOp::Add | crate::ast::BinOp::Sub, lhs, _)),
        prefix,
    ) = body.split_last()?
    else {
        return None;
    };
    if dst != name || !matches!(lhs.as_ref(), Expr::Var(v) if v == name) {
        return None;
    }
    let mut tested = false;
    cond.walk(&mut |e| tested |= matches!(e, Expr::Var(v) if v == name));
    if !tested || continues(prefix) {
        return None;
    }
    let start = prefix
        .iter()
        .rposition(|s| !matches!(s, Stmt::Loc(_)))
        .map_or(0, |i| i + 1);
    Some((index, start))
}

/// A `continue` in `list` that belongs to the loop around it.
fn continues(list: &[Stmt]) -> bool {
    list.iter().any(|s| match s {
        Stmt::Continue => true,
        Stmt::If { then, els, .. } => continues(then) || continues(els),
        Stmt::Switch { cases, .. } => cases.iter().any(|c| continues(&c.body)),
        Stmt::Try {
            body,
            catches,
            finally,
        } => continues(body) || catches.iter().any(|c| continues(&c.body)) || continues(finally),
        Stmt::Synchronized { body, .. } => continues(body),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::BinOp;

    fn v(n: &str) -> Expr {
        Expr::Var(n.into())
    }
    fn call(n: &str) -> Stmt {
        Stmt::Expr(Expr::Call {
            callee: Box::new(Expr::Global(n.into())),
            args: vec![],
        })
    }
    fn break_if(c: Expr) -> Stmt {
        Stmt::If {
            cond: c,
            then: vec![Stmt::Break],
            els: vec![],
        }
    }

    #[test]
    fn a_test_at_the_bottom_makes_a_do_while() {
        let mut body = vec![Stmt::Loop(vec![call("x"), break_if(v("c"))])];
        bottom_tests(&mut body);
        assert_eq!(
            body,
            vec![Stmt::DoWhile {
                body: vec![call("x")],
                cond: negate(v("c")),
            }]
        );
    }

    #[test]
    fn a_loop_that_continues_stays() {
        let body = vec![Stmt::Loop(vec![
            Stmt::If {
                cond: v("d"),
                then: vec![Stmt::Continue],
                els: vec![],
            },
            call("x"),
            break_if(v("c")),
        ])];
        let mut after = body.clone();
        bottom_tests(&mut after);
        assert_eq!(after, body);
    }

    #[test]
    fn an_assignment_and_a_test_at_the_top_make_a_while() {
        let zero = |e: Expr| Expr::bin(BinOp::Eq, e, Expr::Int(0));
        let load = Expr::Deref {
            ty: crate::ast::Ty::Int(8),
            signed: false,
            ptr: Box::new(v("p")),
        };
        let mut body = vec![Stmt::Loop(vec![
            Stmt::Assign("c".into(), load.clone()),
            break_if(zero(v("c"))),
            call("x"),
        ])];
        top_tests(&mut body);
        let set = Expr::Assign("c".into(), Box::new(load));
        assert_eq!(
            body,
            vec![Stmt::While {
                cond: negate(zero(set)),
                body: vec![call("x")],
            }]
        );
    }
}
