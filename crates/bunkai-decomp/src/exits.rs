//! `goto`s to where a statement goes on anyway.
//!
//! The structurizer decides where a loop leads before it knows what its exits do. An exit that
//! does something of its own first ends the loop there, and the others jump over it:
//!
//! ```text
//! while (1) {                          while (1) {
//!     if (a) break;                        if (a) { X; break; }
//!     if (b) goto L;                       if (b) break;
//! }                                    }
//! X;
//! L: Y;                                Y;
//! ```
//!
//! In the same way, the end of one arm that the other arms only jump to moves behind the branch:
//!
//! ```text
//! if (a) { X; L: Y } else { if (b) return; goto L; }
//! if (a) { X } else { if (b) return; } Y
//! ```
//!
//! A `goto` to what follows is then left out, or is a `break` or a `continue`.
//!
//! A few statements that end the function or the round of a loop are written again where a `goto`
//! leads to them ([`copy_short`]): they are read faster than the label is found.

use crate::ast::{BinOp, Expr, Stmt};
use crate::tail::escapes;
use std::collections::{HashMap, HashSet};

type Labels = HashSet<String>;

/// Everything that places code where its `goto` is, or leaves the `goto` out, in the order that
/// works best. It only moves and copies statements, so no condition is negated. It does not look
/// at what a `try` protects: the caller leaves out the functions that have one.
pub fn settle(body: &mut Vec<Stmt>) {
    crate::tail::inline(body);
    simplify(body);
    copy_short(body);
    crate::tail::inline(body);
}

/// Leave out the `goto`s of `body` that lead to where a statement goes on.
pub fn simplify(body: &mut Vec<Stmt>) {
    // each round leaves out a `goto` or moves the end of an arm outwards
    const ROUNDS: usize = 32;
    for _ in 0..ROUNDS {
        let mut targets: HashMap<String, usize> = HashMap::new();
        for s in body.iter() {
            s.walk(&mut |x| {
                if let Stmt::Goto(l) = x {
                    *targets.entry(l.clone()).or_default() += 1;
                }
            });
        }
        if targets.is_empty() {
            return;
        }
        let none = Labels::new();
        let moved = arrange(body, &targets);
        let left = follow(body, &none, None, None);
        if !moved && !left {
            return;
        }
    }
}

fn quiet(s: &Stmt, targets: &HashMap<String, usize>) -> bool {
    match s {
        Stmt::Loc(_) => true,
        Stmt::Label(l) => !targets.contains_key(l),
        _ => false,
    }
}

/// The labels `list` starts with.
fn leading(list: &[Stmt]) -> impl Iterator<Item = &String> {
    list.iter()
        .take_while(|s| matches!(s, Stmt::Loc(_) | Stmt::Label(_)))
        .filter_map(|s| match s {
            Stmt::Label(l) => Some(l),
            _ => None,
        })
}

/// Leave out what leads to `next`, the labels after `list`, to `out`, those a `break` leads to,
/// or to `again`, those a `continue` does.
fn follow(
    list: &mut Vec<Stmt>,
    next: &Labels,
    out: Option<&Labels>,
    again: Option<&Labels>,
) -> bool {
    let mut changed = false;
    for k in (0..list.len()).rev() {
        let mut here: Labels = leading(&list[k + 1..]).cloned().collect();
        let at_end = list[k + 1..]
            .iter()
            .all(|s| matches!(s, Stmt::Loc(_) | Stmt::Label(_)));
        if at_end {
            here.extend(next.iter().cloned());
        }
        match &mut list[k] {
            Stmt::Goto(l) => {
                let to = |set: Option<&Labels>| set.is_some_and(|s| s.contains(l.as_str()));
                if here.contains(l.as_str()) {
                    list.remove(k);
                } else if to(out) {
                    list[k] = Stmt::Break;
                } else if to(again) {
                    list[k] = Stmt::Continue;
                } else {
                    continue;
                }
                changed = true;
            }
            Stmt::If { then, els, .. } => {
                changed |= follow(then, &here, out, again);
                changed |= follow(els, &here, out, again);
            }
            Stmt::Switch { cases, .. } => {
                for c in cases {
                    changed |= follow(&mut c.body, &here, Some(&here), again);
                }
            }
            Stmt::Loop(b) => {
                let start: Labels = leading(b).cloned().collect();
                changed |= follow(b, &start, Some(&here), Some(&start));
            }
            // these go on with the condition, which no label is at
            Stmt::While { body: b, .. } | Stmt::DoWhile { body: b, .. } => {
                changed |= follow(b, &Labels::new(), Some(&here), None);
            }
            _ => {}
        }
    }
    changed
}

/// Is what comes after `list` reached from its end?
fn completes(list: &[Stmt]) -> bool {
    let Some(last) = list.iter().rev().find(|s| !matches!(s, Stmt::Loc(_))) else {
        return true;
    };
    match last {
        Stmt::If { then, els, .. } => completes(then) || completes(els),
        Stmt::Loop(b) => breaks(b) > 0,
        s => !s.is_terminator(),
    }
}

/// How many `break`s in `list` belong to the statement around it.
fn breaks(list: &[Stmt]) -> usize {
    list.iter()
        .map(|s| match s {
            Stmt::Break => 1,
            Stmt::If { then, els, .. } => breaks(then) + breaks(els),
            Stmt::Synchronized { body, .. } => breaks(body),
            Stmt::Try {
                body,
                catches,
                finally,
            } => {
                breaks(body)
                    + catches.iter().map(|c| breaks(&c.body)).sum::<usize>()
                    + breaks(finally)
            }
            _ => 0,
        })
        .sum()
}

/// Does a `goto l` of `list` stand where a `break` belongs to the statement around it?
fn jumps(list: &[Stmt], l: &str) -> bool {
    list.iter().any(|s| match s {
        Stmt::Goto(g) => g == l,
        Stmt::If { then, els, .. } => jumps(then, l) || jumps(els, l),
        _ => false,
    })
}

/// Put `run` before the one `break` of `list`.
fn before_break(list: &mut Vec<Stmt>, run: &mut Option<Vec<Stmt>>) {
    if let Some(k) = list.iter().position(|s| *s == Stmt::Break) {
        let run = run.take().unwrap_or_default();
        let end = if completes(&run) { k } else { k + 1 };
        list.splice(k..end, run);
        return;
    }
    for s in list {
        if let Stmt::If { then, els, .. } = s {
            for b in [then, els] {
                if run.is_some() && breaks(b) == 1 {
                    before_break(b, run);
                }
            }
        }
    }
}

/// Is a `break` of `list` where [`before_break`] looks?
fn plain_break(list: &[Stmt]) -> bool {
    list.iter().any(|s| match s {
        Stmt::Break => true,
        Stmt::If { then, els, .. } => plain_break(then) || plain_break(els),
        _ => false,
    })
}

fn arrange(list: &mut Vec<Stmt>, targets: &HashMap<String, usize>) -> bool {
    let mut changed = false;
    for s in list.iter_mut() {
        for b in s.blocks_mut() {
            changed |= arrange(b, targets);
        }
    }
    let mut k = 0;
    while k < list.len() {
        changed |= leaves(list, k, targets) || shared_end(list, k, targets);
        if let Stmt::Loop(_) = &list[k] {
            let next: Labels = leading(&list[k + 1..]).cloned().collect();
            if let Stmt::Loop(b) = &mut list[k] {
                changed |= leaving_case(b, &next);
            }
        }
        k += 1;
    }
    changed
}

/// What the loop `list[k]` does after its only `break`, moved to the `break`.
fn leaves(list: &mut Vec<Stmt>, k: usize, targets: &HashMap<String, usize>) -> bool {
    let Stmt::Loop(body) = &list[k] else {
        return false;
    };
    if breaks(body) != 1 || !plain_break(body) {
        return false;
    }
    let label = (k + 1..list.len()).find(|&j| match &list[j] {
        Stmt::Label(l) => jumps(body, l),
        _ => false,
    });
    let Some(end) = label else { return false };
    let run = &list[k + 1..end];
    if run
        .iter()
        .all(|s| quiet(s, targets) || matches!(s, Stmt::Label(_)))
        || escapes(run, false)
    {
        return false;
    }
    let mut run = Some(list.drain(k + 1..end).collect());
    if let Stmt::Loop(body) = &mut list[k] {
        before_break(body, &mut run);
    }
    debug_assert!(run.is_none());
    true
}

/// The end of one arm of `list[k]` that starts with a label the other arms jump to, when none of
/// them goes on after the branch: moved there.
fn shared_end(list: &mut Vec<Stmt>, k: usize, targets: &HashMap<String, usize>) -> bool {
    let (arms, in_switch): (Vec<&mut Vec<Stmt>>, bool) = match &mut list[k] {
        Stmt::If { then, els, .. } => (vec![then, els], false),
        s @ Stmt::Switch { .. } => {
            if let Stmt::Switch { cases, .. } = &*s
                && (!cases.iter().any(|c| c.default) || cases.iter().any(|c| breaks(&c.body) > 0))
            {
                return false;
            }
            (s.blocks_mut(), true)
        }
        _ => return false,
    };
    let going: Vec<usize> = (0..arms.len()).filter(|&i| completes(arms[i])).collect();
    let mut arms = arms;
    let candidates: Vec<usize> = match going[..] {
        [i] => vec![i],
        [] => (0..arms.len()).collect(),
        _ => return false,
    };
    for i in candidates {
        let at = arms[i].iter().position(|s| match s {
            Stmt::Label(l) => {
                targets.contains_key(l)
                    && arms.iter().enumerate().any(|(j, a)| j != i && jumps(a, l))
            }
            _ => false,
        });
        let Some(at) = at else { continue };
        // a `break` of a `switch` would mean something else behind it
        if in_switch && breaks(&arms[i][at..]) > 0 {
            continue;
        }
        let run: Vec<Stmt> = arms[i].drain(at..).collect();
        list.splice(k + 1..k + 1, run);
        return true;
    }
    false
}

/// `switch (v) { case 0: goto L; ... }` where a `break` would lead out of the loop to `L`: the
/// case becomes a test before the `switch`.
fn leaving_case(body: &mut Vec<Stmt>, next: &Labels) -> bool {
    const MOST: usize = 2;
    let mut k = 0;
    let mut changed = false;
    while k < body.len() {
        if let Stmt::Switch { value, cases } = &mut body[k]
            && matches!(value, Expr::Var(_))
            && cases.len() > 1
        {
            let leaves = |b: &[Stmt]| {
                let mut rest = b.iter().filter(|s| !matches!(s, Stmt::Loc(_)));
                matches!((rest.next(), rest.next()), (Some(Stmt::Goto(l)), None) if next.contains(l))
            };
            let found = cases
                .iter()
                .position(|c| !c.default && c.values.len() <= MOST && leaves(&c.body));
            if let Some(i) = found {
                let c = cases.remove(i);
                let test = |v: &i128| Expr::bin(BinOp::Eq, value.clone(), Expr::Int(*v));
                let cond = c
                    .values
                    .iter()
                    .map(test)
                    .reduce(|a, b| Expr::bin(BinOp::LOr, a, b));
                if let Some(cond) = cond {
                    let test = Stmt::If {
                        cond,
                        then: vec![Stmt::Break],
                        els: vec![],
                    };
                    body.insert(k, test);
                    changed = true;
                }
            }
        }
        k += 1;
    }
    changed
}

/// Which statements a `continue` and a `break` belong to, numbered in the order of the text.
#[derive(Clone, Copy, PartialEq)]
struct Around {
    again: usize,
    out: usize,
}

/// Call `f` for each list of `list` and those nested in it, with what is around it.
fn each_list(
    list: &mut Vec<Stmt>,
    around: Around,
    number: &mut usize,
    f: &mut dyn FnMut(&mut Vec<Stmt>, Around),
) {
    for s in list.iter_mut() {
        *number += 1;
        let own = *number;
        let inner = match s {
            Stmt::Loop(_) | Stmt::While { .. } | Stmt::DoWhile { .. } => Around {
                again: own,
                out: own,
            },
            Stmt::Switch { .. } => Around { out: own, ..around },
            _ => around,
        };
        for b in s.blocks_mut() {
            each_list(b, inner, number, f);
        }
    }
    f(list, around);
}

/// How many lines `list` takes, more or less.
pub(crate) fn lines(list: &[Stmt]) -> usize {
    let mut n = 0;
    for s in list {
        s.walk(&mut |x| {
            n += match x {
                Stmt::Loc(_) | Stmt::Label(_) => 0,
                Stmt::If { els, .. } => 2 + usize::from(!els.is_empty()),
                Stmt::Switch { cases, .. } => 2 + cases.len(),
                Stmt::While { .. } | Stmt::DoWhile { .. } | Stmt::Loop(_) => 2,
                _ => 1,
            }
        });
    }
    n
}

/// Write what a `goto` leads to in its place, if that is short, ends in a statement that does not
/// go on, and means the same there.
pub fn copy_short(body: &mut Vec<Stmt>) {
    const LINES: usize = 6;
    /// a label that many lead to is a place of its own
    const GOTOS: usize = 3;
    let top = Around { again: 0, out: 0 };
    let mut gotos: HashMap<String, usize> = HashMap::new();
    for s in body.iter() {
        s.walk(&mut |x| {
            if let Stmt::Goto(l) = x {
                *gotos.entry(l.clone()).or_default() += 1;
            }
        });
    }
    if gotos.is_empty() {
        return;
    }
    let mut runs: HashMap<String, (Vec<Stmt>, Around)> = HashMap::new();
    each_list(body, top, &mut 0, &mut |list, around| {
        for k in 0..list.len() {
            let Stmt::Label(l) = &list[k] else { continue };
            let Some(end) = (k + 1..list.len()).find(|&j| list[j].is_terminator()) else {
                continue;
            };
            let run = &list[k + 1..=end];
            let mut whole = gotos.get(l).is_some_and(|n| *n <= GOTOS) && lines(run) <= LINES;
            for s in run {
                s.walk(&mut |x| {
                    whole &= match x {
                        Stmt::Goto(_) => false,
                        Stmt::Label(l) => !gotos.contains_key(l),
                        _ => true,
                    }
                });
            }
            if whole {
                let run = run.iter().filter(|s| !matches!(s, Stmt::Label(_)));
                runs.insert(l.clone(), (run.cloned().collect(), around));
            }
        }
    });
    each_list(body, top, &mut 0, &mut |list, around| {
        for k in (0..list.len()).rev() {
            if let Stmt::Goto(l) = &list[k]
                && let Some((run, at)) = runs.get(l)
                && (*at == around || !escapes(run, false))
            {
                list.splice(k..=k, run.iter().cloned());
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::Case;

    fn call(n: &str) -> Stmt {
        Stmt::Expr(Expr::Call {
            callee: Box::new(Expr::Global(n.into())),
            args: vec![],
        })
    }
    fn when(c: &str, then: Vec<Stmt>, els: Vec<Stmt>) -> Stmt {
        Stmt::If {
            cond: Expr::Var(c.into()),
            then,
            els,
        }
    }
    fn goto() -> Stmt {
        Stmt::Goto("L".into())
    }
    fn label() -> Stmt {
        Stmt::Label("L".into())
    }
    fn simplified(mut body: Vec<Stmt>) -> Vec<Stmt> {
        simplify(&mut body);
        body.retain(|s| !matches!(s, Stmt::Label(_)));
        body
    }

    #[test]
    fn what_one_exit_does_first_moves_into_the_loop() {
        let body = |a: Vec<Stmt>, b: Stmt| {
            Stmt::Loop(vec![when("a", a, vec![]), when("b", vec![b], vec![])])
        };
        let got = simplified(vec![
            body(vec![Stmt::Break], goto()),
            call("x"),
            label(),
            call("y"),
        ]);
        let want = vec![body(vec![call("x"), Stmt::Break], Stmt::Break), call("y")];
        assert_eq!(got, want);
    }

    #[test]
    fn a_second_break_or_an_outer_one_keeps_it_where_it_is() {
        let two = vec![
            Stmt::Loop(vec![
                when("a", vec![Stmt::Break], vec![]),
                when("c", vec![Stmt::Break], vec![]),
                when("b", vec![goto()], vec![]),
            ]),
            call("x"),
            label(),
            call("y"),
        ];
        let mut got = two.clone();
        simplify(&mut got);
        assert_eq!(got, two);
        let outer = vec![Stmt::Loop(vec![
            Stmt::Loop(vec![
                when("a", vec![Stmt::Break], vec![]),
                when("b", vec![goto()], vec![]),
            ]),
            when("c", vec![Stmt::Break], vec![]),
            label(),
            call("y"),
        ])];
        let mut got = outer.clone();
        simplify(&mut got);
        assert_eq!(got, outer);
    }

    #[test]
    fn the_end_that_arms_share_moves_behind_them() {
        let got = simplified(vec![
            when(
                "a",
                vec![call("x"), label(), call("y")],
                vec![when("b", vec![Stmt::Return(None)], vec![]), goto()],
            ),
            call("z"),
        ]);
        let want = vec![
            when(
                "a",
                vec![call("x")],
                vec![when("b", vec![Stmt::Return(None)], vec![])],
            ),
            call("y"),
            call("z"),
        ];
        assert_eq!(got, want);
        // the other arm goes on without it
        let apart = vec![when(
            "a",
            vec![call("x"), label(), call("y")],
            vec![when("b", vec![goto()], vec![]), call("w")],
        )];
        let mut same = apart.clone();
        simplify(&mut same);
        assert_eq!(same, apart);
    }

    #[test]
    fn a_case_that_leaves_the_loop_is_tested_before() {
        let case = |v: i128, body: Vec<Stmt>| Case {
            values: vec![v],
            chars: false,
            default: false,
            body,
        };
        let value = Expr::Var("v".into());
        let got = simplified(vec![
            Stmt::Loop(vec![Stmt::Switch {
                value: value.clone(),
                cases: vec![
                    case(0, vec![goto()]),
                    case(1, vec![call("x")]),
                    case(2, vec![call("y")]),
                ],
            }]),
            label(),
            call("z"),
        ]);
        let Stmt::Loop(b) = &got[0] else { panic!() };
        let zero = Stmt::If {
            cond: Expr::bin(BinOp::Eq, value, Expr::Int(0)),
            then: vec![Stmt::Break],
            els: vec![],
        };
        assert_eq!(b[0], zero);
        assert!(matches!(&b[1], Stmt::Switch { cases, .. } if cases.len() == 2));
    }

    #[test]
    fn a_few_statements_are_written_again() {
        let end = |v| vec![call("x"), Stmt::Return(Some(Expr::Int(v)))];
        let long: Vec<Stmt> = (0..9).map(|_| call("w")).collect();
        let body = |tail: Vec<Stmt>, at: Stmt| {
            let mut all = vec![when("a", vec![at], vec![]), call("y"), label()];
            all.extend(tail);
            all
        };
        let mut got = body(end(1), goto());
        copy_short(&mut got);
        assert_eq!(got[0], when("a", end(1), vec![]));
        let kept = body([long, end(1)].concat(), goto());
        let mut got = kept.clone();
        copy_short(&mut got);
        assert_eq!(got, kept);
        // a `continue` of another loop
        let kept = vec![Stmt::Loop(vec![
            Stmt::Loop(vec![when("a", vec![goto()], vec![]), call("z")]),
            label(),
            call("x"),
            Stmt::Continue,
        ])];
        let mut got = kept.clone();
        copy_short(&mut got);
        assert_eq!(got, kept);
    }
}
