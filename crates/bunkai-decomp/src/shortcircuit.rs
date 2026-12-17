//! Conditions joined with `&&` and `||`, rebuilt from the `goto`s they leave behind.
//!
//! A compiler writes `if (a || b) Y else X` as two tests that lead to the same code:
//! the structurizer places `Y` under the first test and reaches it from the second
//! one with a `goto`. The four shapes it leaves, and what they mean:
//!
//! ```text
//! if (a) { L: Y } else { if (b) goto L; X }     if (a || b) Y else X
//! if (a) { if (b) goto L; X } else { L: Y }     if (a && !b) X else Y
//! if (a) goto L; if (b) X else { L: Y }         if (!a && b) X else Y
//! if (a) goto L; if (b) { L: Y } else X         if (a || b) Y else X
//! ```
//!
//! Only a label that one `goto` leads to is taken, and only when nothing comes
//! between the two tests (source markers aside), so that `b` is evaluated exactly
//! when it was before.

use crate::ast::{BinOp, Expr, Stmt};
use crate::structure::negate;
use std::collections::HashMap;

/// Join the tests of `body` that lead to shared code into one condition.
pub fn merge(body: &mut Vec<Stmt>) {
    loop {
        let mut gotos: HashMap<String, usize> = HashMap::new();
        for s in body.iter() {
            s.walk(&mut |x| {
                if let Stmt::Goto(l) = x {
                    *gotos.entry(l.clone()).or_default() += 1;
                }
            });
        }
        if !rewrite(body, &Gotos(gotos)) {
            return;
        }
    }
}

/// How many `goto`s lead to each label.
struct Gotos(HashMap<String, usize>);

impl Gotos {
    fn once(&self, l: &str) -> bool {
        self.0.get(l) == Some(&1)
    }

    /// A statement that does nothing: a source marker, or a label no `goto` leads to.
    fn quiet(&self, s: &Stmt) -> bool {
        match s {
            Stmt::Loc(_) => true,
            Stmt::Label(l) => !self.0.contains_key(l),
            _ => false,
        }
    }

    /// The label that a list of statements starts with (after quiet ones), if one
    /// `goto` leads to it, and where it is.
    fn leading_label(&self, list: &[Stmt]) -> Option<(usize, String)> {
        let k = list.iter().position(|s| !self.quiet(s))?;
        match &list[k] {
            Stmt::Label(l) if self.once(l) => Some((k, l.clone())),
            _ => None,
        }
    }

    /// `if (b) goto L;`: the test and the label.
    fn goto_test(&self, s: &Stmt) -> Option<(Expr, String)> {
        let Stmt::If { cond, then, els } = s else {
            return None;
        };
        if !els.iter().all(|s| self.quiet(s)) {
            return None;
        }
        let mut rest = then.iter().filter(|s| !self.quiet(s));
        match (rest.next(), rest.next()) {
            (Some(Stmt::Goto(l)), None) if self.once(l) => Some((cond.clone(), l.clone())),
            _ => None,
        }
    }

    /// Take `if (b) goto l;` from the start of `list` (after quiet statements) and give `b`.
    fn take_goto_test(&self, list: &mut Vec<Stmt>, l: &str) -> Option<Expr> {
        let k = list.iter().position(|s| !self.quiet(s))?;
        let (b, to) = self.goto_test(&list[k])?;
        if to != l {
            return None;
        }
        list.remove(k);
        Some(b)
    }
}

fn rewrite(list: &mut Vec<Stmt>, g: &Gotos) -> bool {
    let mut changed = false;
    for s in list.iter_mut() {
        for b in s.blocks_mut() {
            changed |= rewrite(b, g);
        }
    }
    for s in list.iter_mut() {
        let Stmt::If { cond, then, els } = s else {
            continue;
        };
        if let Some((k, l)) = g.leading_label(then)
            && let Some(b) = g.take_goto_test(els, &l)
        {
            then.remove(k);
            *cond = or(cond.clone(), b);
            changed = true;
        } else if let Some((k, l)) = g.leading_label(els)
            && let Some(b) = g.take_goto_test(then, &l)
        {
            els.remove(k);
            *cond = and(cond.clone(), negate(b));
            changed = true;
        }
    }
    let mut i = 0;
    while i < list.len() {
        let Some((a, l)) = g.goto_test(&list[i]) else {
            i += 1;
            continue;
        };
        let Some(j) = (i + 1..list.len()).find(|&j| !g.quiet(&list[j])) else {
            break;
        };
        let Stmt::If { cond, then, els } = &mut list[j] else {
            i += 1;
            continue;
        };
        if let Some((k, _)) = g.leading_label(els).filter(|(_, x)| *x == l) {
            els.remove(k);
            *cond = and(negate(a), cond.clone());
        } else if let Some((k, _)) = g.leading_label(then).filter(|(_, x)| *x == l) {
            then.remove(k);
            *cond = or(a, cond.clone());
        } else {
            i += 1;
            continue;
        }
        list.remove(i);
        changed = true;
    }
    changed
}

fn or(a: Expr, b: Expr) -> Expr {
    Expr::bin(BinOp::LOr, a, b)
}

fn and(a: Expr, b: Expr) -> Expr {
    Expr::bin(BinOp::LAnd, a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(n: &str) -> Expr {
        Expr::Var(n.into())
    }
    fn call(n: &str) -> Stmt {
        Stmt::Expr(Expr::Call {
            callee: Box::new(Expr::Global(n.into())),
            args: vec![],
        })
    }
    fn goto_if(c: &str, l: &str) -> Stmt {
        Stmt::If {
            cond: v(c),
            then: vec![Stmt::Goto(l.into())],
            els: vec![],
        }
    }

    #[test]
    fn or_from_a_goto_into_the_then_arm() {
        let mut body = vec![Stmt::If {
            cond: v("a"),
            then: vec![Stmt::Label("L".into()), call("y")],
            els: vec![Stmt::Loc(4), goto_if("b", "L"), call("x")],
        }];
        merge(&mut body);
        assert_eq!(
            body,
            vec![Stmt::If {
                cond: or(v("a"), v("b")),
                then: vec![call("y")],
                els: vec![Stmt::Loc(4), call("x")],
            }]
        );
    }

    #[test]
    fn and_from_a_goto_before_the_test() {
        let mut body = vec![
            goto_if("a", "L"),
            Stmt::If {
                cond: v("b"),
                then: vec![call("x")],
                els: vec![Stmt::Label("L".into()), call("y")],
            },
        ];
        merge(&mut body);
        assert_eq!(
            body,
            vec![Stmt::If {
                cond: and(negate(v("a")), v("b")),
                then: vec![call("x")],
                els: vec![call("y")],
            }]
        );
    }

    #[test]
    fn a_label_with_two_gotos_stays() {
        let mut body = vec![
            goto_if("c", "L"),
            Stmt::If {
                cond: v("a"),
                then: vec![Stmt::Label("L".into()), call("y")],
                els: vec![goto_if("b", "L"), call("x")],
            },
        ];
        let before = body.clone();
        merge(&mut body);
        assert_eq!(body, before);
    }

    #[test]
    fn code_between_the_tests_stays() {
        let mut body = vec![Stmt::If {
            cond: v("a"),
            then: vec![Stmt::Label("L".into()), call("y")],
            els: vec![call("z"), goto_if("b", "L"), call("x")],
        }];
        let before = body.clone();
        merge(&mut body);
        assert_eq!(body, before);
    }
}
