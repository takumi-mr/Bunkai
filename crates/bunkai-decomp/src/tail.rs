//! Code that only a `goto` reaches, moved to where the `goto` is.
//!
//! The structurizer places a block that leaves a loop or a branch on its own way
//! (`internal_error(); return 0;`) after the code it does not merge with, and reaches it
//! with a `goto`:
//!
//! ```text
//! while (c) { if (d) goto L; ... }        while (c) { if (d) { X; return v; } ... }
//! ...                                     ...
//! return v;                               return v;
//! L: X; return v;
//! ```
//!
//! A labelled run of statements is moved when one `goto` leads to it, nothing falls
//! into it (the statement before it does not continue), it ends in a statement that
//! does not continue, and it has no `break` / `continue` of the statement around it.
//! Where it runs from then does not matter: a label is the whole function's.

use crate::ast::Stmt;
use std::collections::HashMap;

/// Move each run of statements that only a `goto` reaches to that `goto`.
pub fn inline(body: &mut Vec<Stmt>) {
    loop {
        let mut gotos: HashMap<String, usize> = HashMap::new();
        for s in body.iter() {
            s.walk(&mut |x| {
                if let Stmt::Goto(l) = x {
                    *gotos.entry(l.clone()).or_default() += 1;
                }
            });
        }
        let Some((l, run)) = take(body, &gotos) else {
            return;
        };
        let placed = put(body, &l, run);
        debug_assert!(placed, "the goto to {l} is outside the run");
    }
}

/// A statement that does nothing: a source marker, or a label no `goto` leads to.
fn quiet(s: &Stmt, gotos: &HashMap<String, usize>) -> bool {
    match s {
        Stmt::Loc(_) => true,
        Stmt::Label(l) => !gotos.contains_key(l),
        _ => false,
    }
}

/// Take out of `list` (or a list nested in it) a labelled run that can be moved: its
/// label and its statements.
fn take(list: &mut Vec<Stmt>, gotos: &HashMap<String, usize>) -> Option<(String, Vec<Stmt>)> {
    for k in 0..list.len() {
        let Stmt::Label(l) = &list[k] else {
            continue;
        };
        if gotos.get(l) != Some(&1) {
            continue;
        }
        // nothing falls into it
        let before = list[..k].iter().rev().find(|s| !quiet(s, gotos));
        if !before.is_some_and(Stmt::is_terminator) {
            continue;
        }
        let Some(end) = (k + 1..list.len()).find(|&j| list[j].is_terminator()) else {
            continue;
        };
        let run = &list[k + 1..=end];
        let mut inside = false;
        for s in run {
            s.walk(&mut |x| inside |= matches!(x, Stmt::Goto(g) if g == l));
        }
        if inside || escapes(run, false) {
            continue;
        }
        let l = l.clone();
        let run: Vec<Stmt> = list.drain(k..=end).skip(1).collect();
        return Some((l, run));
    }
    list.iter_mut()
        .flat_map(Stmt::blocks_mut)
        .find_map(|b| take(b, gotos))
}

/// A `break` or `continue` in `list` that belongs to a statement around it.
pub(crate) fn escapes(list: &[Stmt], in_switch: bool) -> bool {
    list.iter().any(|s| match s {
        Stmt::Break => !in_switch,
        Stmt::Continue => true,
        // they belong to the loop
        Stmt::While { .. } | Stmt::DoWhile { .. } | Stmt::Loop(_) => false,
        Stmt::Switch { cases, .. } => cases.iter().any(|c| escapes(&c.body, true)),
        Stmt::If { then, els, .. } => escapes(then, in_switch) || escapes(els, in_switch),
        Stmt::Try {
            body,
            catches,
            finally,
        } => {
            escapes(body, in_switch)
                || catches.iter().any(|c| escapes(&c.body, in_switch))
                || escapes(finally, in_switch)
        }
        Stmt::Synchronized { body, .. } => escapes(body, in_switch),
        _ => false,
    })
}

/// Put `run` where `goto l;` is.
fn put(list: &mut Vec<Stmt>, l: &str, run: Vec<Stmt>) -> bool {
    if let Some(k) = list
        .iter()
        .position(|s| matches!(s, Stmt::Goto(g) if g == l))
    {
        list.splice(k..=k, run);
        return true;
    }
    let mut run = Some(run);
    for s in list.iter_mut() {
        for b in s.blocks_mut() {
            let found = b.iter().any(|x| {
                let mut f = false;
                x.walk(&mut |y| f |= matches!(y, Stmt::Goto(g) if g == l));
                f
            });
            if found {
                return put(b, l, run.take().unwrap_or_default());
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::Expr;

    fn call(n: &str) -> Stmt {
        Stmt::Expr(Expr::Call {
            callee: Box::new(Expr::Global(n.into())),
            args: vec![],
        })
    }
    fn goto_if(c: &str, l: &str) -> Stmt {
        Stmt::If {
            cond: Expr::Var(c.into()),
            then: vec![Stmt::Goto(l.into())],
            els: vec![],
        }
    }
    fn ret() -> Stmt {
        Stmt::Return(Some(Expr::Var("v".into())))
    }

    #[test]
    fn a_tail_only_a_goto_reaches_goes_to_the_goto() {
        let mut body = vec![
            Stmt::While {
                cond: Expr::Var("c".into()),
                body: vec![goto_if("d", "L"), call("y")],
            },
            ret(),
            Stmt::Label("L".into()),
            call("x"),
            ret(),
        ];
        inline(&mut body);
        assert_eq!(
            body,
            vec![
                Stmt::While {
                    cond: Expr::Var("c".into()),
                    body: vec![
                        Stmt::If {
                            cond: Expr::Var("d".into()),
                            then: vec![call("x"), ret()],
                            els: vec![],
                        },
                        call("y")
                    ],
                },
                ret(),
            ]
        );
    }

    #[test]
    fn a_tail_that_code_falls_into_stays() {
        let body = vec![
            goto_if("d", "L"),
            call("y"),
            Stmt::Label("L".into()),
            call("x"),
            ret(),
        ];
        let mut after = body.clone();
        inline(&mut after);
        assert_eq!(after, body);
    }

    #[test]
    fn a_tail_that_breaks_out_stays() {
        let body = vec![Stmt::Loop(vec![
            goto_if("d", "L"),
            call("y"),
            Stmt::Continue,
            Stmt::Label("L".into()),
            call("x"),
            Stmt::Break,
        ])];
        let mut after = body.clone();
        inline(&mut after);
        assert_eq!(after, body);
    }
}
