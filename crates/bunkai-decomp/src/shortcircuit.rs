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
//! if (a) goto L; if (b) goto L;                   if (a || b) goto L;
//! ```
//!
//! Except in the last shape, only a label that one `goto` leads to is taken, and only when nothing comes
//! between the two tests (source markers aside), so that `b` is evaluated exactly
//! when it was before.
//!
//! When the C text is printed, `if (a) { if (b) X }` becomes `if (a && b) X` as well, and
//! [`merge_assigned`] also takes an assignment and its copies between
//! the tests into the second one: `if (a) goto L; v = e; if (v == 0) goto L;` is
//! `if (a || (v = e) == 0)`. It runs on a copy, so the analyses never see an
//! assignment inside an expression.

use crate::ast::{BinOp, Expr, Stmt};
use crate::structure::negate;
use std::collections::HashMap;

/// Join the tests of `body` that lead to shared code into one condition.
pub fn merge(body: &mut Vec<Stmt>) {
    merge_with(body, false);
}

/// [`merge`], also taking into the second test an assignment that comes before it.
pub fn merge_assigned(body: &mut Vec<Stmt>) {
    merge_with(body, true);
}

fn merge_with(body: &mut Vec<Stmt>, assign: bool) {
    loop {
        let mut gotos: HashMap<String, usize> = HashMap::new();
        for s in body.iter() {
            s.walk(&mut |x| {
                if let Stmt::Goto(l) = x {
                    *gotos.entry(l.clone()).or_default() += 1;
                }
            });
        }
        let mut changed = rewrite(body, &Gotos { gotos, assign });
        if assign {
            changed |= nested(body);
        }
        if !changed {
            break;
        }
    }
    if assign {
        for s in body.iter_mut() {
            s.each_expr_mut(&mut crate::structure::push_nots);
        }
    }
}

/// `if (a) { if (b) X }` as `if (a && b) X`.
fn nested(body: &mut Vec<Stmt>) -> bool {
    let quiet = |s: &Stmt| matches!(s, Stmt::Loc(_));
    let mut changed = false;
    for s in body.iter_mut() {
        for b in s.blocks_mut() {
            changed |= nested(b);
        }
    }
    for k in (0..body.len()).rev() {
        let marked = k > 0 && quiet(&body[k - 1]);
        let Stmt::If { cond, then, els } = &mut body[k] else {
            continue;
        };
        let mut rest = (0..then.len()).filter(|&i| !quiet(&then[i]));
        let (Some(at), None) = (rest.next(), rest.next()) else {
            continue;
        };
        if !els.iter().all(quiet)
            || !matches!(&then[at], Stmt::If { els, .. } if els.iter().all(quiet))
        {
            continue;
        }
        let loc = at.checked_sub(1).map(|i| then[i].clone());
        let Stmt::If {
            cond: b, then: x, ..
        } = then.swap_remove(at)
        else {
            unreachable!("just looked at");
        };
        *cond = and(std::mem::replace(cond, Expr::Undef), b);
        *then = x;
        // the line comes from the first test that says where it is from
        if let Some(loc) = loc.filter(|_| !marked) {
            body.insert(k, loc);
        }
        changed = true;
    }
    changed
}

struct Gotos {
    /// How many `goto`s lead to each label.
    gotos: HashMap<String, usize>,
    /// An assignment may come between the tests.
    assign: bool,
}

struct Assignment {
    first: usize,
    last: usize,
    name: String,
    value: Expr,
}

impl Assignment {
    fn fold_test(&self, test: Expr) -> Option<Expr> {
        if self.first != self.last {
            // A sibling read of an earlier destination could be evaluated before
            // the nested assignment. Restrict the test to pure scalar expressions.
            let mut safe = true;
            test.walk(&mut |x| match x {
                Expr::Var(v) => {
                    let mut e = &self.value;
                    while let Expr::Assign(name, rhs) = e {
                        safe &= v != name;
                        e = rhs;
                    }
                }
                Expr::Bin(..) | Expr::Un(..) | Expr::Cast { .. } | Expr::Bool(_) | Expr::Int(_) => {
                }
                _ => safe = false,
            });
            if !safe {
                return None;
            }
        }
        fold(&self.name, &self.value, test)
    }

    fn remove(self, list: &mut Vec<Stmt>) {
        list.drain(self.first..=self.last);
    }
}

impl Gotos {
    fn once(&self, l: &str) -> bool {
        self.gotos.get(l) == Some(&1)
    }

    /// The next statement from `from` on that is not quiet.
    fn next(&self, list: &[Stmt], from: usize) -> Option<usize> {
        (from..list.len()).find(|&j| !self.quiet(&list[j]))
    }

    /// Keep every conversion and every write in `w = (v = e)`. Never cross
    /// a location marker, label or unrelated statement while extending a chain.
    fn assignment(&self, list: &[Stmt], k: usize) -> Option<Assignment> {
        if !self.assign {
            return None;
        }
        let Stmt::Assign(v, e) = &list[k] else {
            return None;
        };
        let mut set = Assignment {
            first: k,
            last: k,
            name: v.clone(),
            value: e.clone(),
        };
        const MAX_ASSIGNMENTS: usize = 8;
        while set.last - k + 1 < MAX_ASSIGNMENTS
            && let Some(Stmt::Assign(dst, Expr::Var(src))) = list.get(set.last + 1)
            && *src == set.name
        {
            if list[k..=set.last]
                .iter()
                .any(|s| matches!(s, Stmt::Assign(v, _) if v == dst))
            {
                return None;
            }
            set.value = Expr::Assign(set.name, Box::new(set.value));
            set.name = dst.clone();
            set.last += 1;
        }
        // Moving a chain with its own location would leave that marker on
        // an unrelated statement. Only absorb unmarked chains and tests.
        if set.first != set.last
            && (matches!(list[..k].last(), Some(Stmt::Loc(_)))
                || !matches!(list.get(set.last + 1), Some(Stmt::If { .. })))
        {
            return None;
        }
        Some(set)
    }

    /// A statement that does nothing: a source marker, or a label no `goto` leads to.
    fn quiet(&self, s: &Stmt) -> bool {
        match s {
            Stmt::Loc(_) => true,
            Stmt::Label(l) => !self.gotos.contains_key(l),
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

    /// `if (b) goto L;`, when one `goto` leads to `L`: the test and the label.
    fn goto_test(&self, s: &Stmt) -> Option<(Expr, String)> {
        self.jump_test(s).filter(|(_, l)| self.once(l))
    }

    /// `if (b) goto L;`: the test and the label.
    fn jump_test(&self, s: &Stmt) -> Option<(Expr, String)> {
        let Stmt::If { cond, then, els } = s else {
            return None;
        };
        if !els.iter().all(|s| self.quiet(s)) {
            return None;
        }
        let mut rest = then.iter().filter(|s| !self.quiet(s));
        match (rest.next(), rest.next()) {
            (Some(Stmt::Goto(l)), None) => Some((cond.clone(), l.clone())),
            _ => None,
        }
    }

    /// Take `if (b) goto l;` from the start of `list` (after quiet statements) and give `b`.
    /// With [`Gotos::assign`], `v = e; if (b) goto l;` gives `b` with the assignment in it.
    fn take_goto_test(&self, list: &mut Vec<Stmt>, l: &str) -> Option<Expr> {
        let k = self.next(list, 0)?;
        if let Some(set) = self.assignment(list, k) {
            let j = self.next(list, set.last + 1)?;
            let (b, to) = self.goto_test(&list[j])?;
            let b = set.fold_test(b).filter(|_| to == l)?;
            list.remove(j);
            set.remove(list);
            return Some(b);
        }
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
        let Some((a, l)) = g.jump_test(&list[i]) else {
            i += 1;
            continue;
        };
        let Some(mut j) = g.next(list, i + 1) else {
            break;
        };
        let set = g.assignment(list, j);
        if let Some(set) = &set {
            let Some(after) = g.next(list, set.last + 1) else {
                break;
            };
            j = after;
        }
        // `if (a) goto L; if (b) goto L;`
        if let Some((b, to)) = g.jump_test(&list[j])
            && to == l
            && let Some(b) = match &set {
                Some(set) => set.fold_test(b),
                None => Some(b),
            }
        {
            list.remove(j);
            if let Some(set) = set {
                set.remove(list);
            }
            if let Stmt::If { cond, .. } = &mut list[i] {
                *cond = or(a, b);
            }
            changed = true;
            continue;
        }
        if !g.once(&l) {
            i += 1;
            continue;
        }
        let Stmt::If { cond, then, els } = &mut list[j] else {
            i += 1;
            continue;
        };
        let Some(b) = (match &set {
            Some(set) => set.fold_test(cond.clone()),
            None => Some(cond.clone()),
        }) else {
            i += 1;
            continue;
        };
        if let Some((k, _)) = g.leading_label(els).filter(|(_, x)| *x == l) {
            els.remove(k);
            *cond = and(negate(a), b);
        } else if let Some((k, _)) = g.leading_label(then).filter(|(_, x)| *x == l) {
            then.remove(k);
            *cond = or(a, b);
        } else {
            i += 1;
            continue;
        }
        if let Some(set) = set {
            set.remove(list);
        }
        list.remove(i);
        changed = true;
    }
    changed
}

/// `b` with its one read of `v` made `(v = e)`, when that changes nothing: `v` is read
/// once, where it is always evaluated (not behind `&&`, `||` or `?:`), and nothing else
/// in `b` could see `e` evaluated later or be seen by it.
pub(crate) fn fold(v: &str, e: &Expr, mut b: Expr) -> Option<Expr> {
    let mut reads = 0;
    b.walk(&mut |x| reads += usize::from(matches!(x, Expr::Var(y) if y == v)));
    if reads != 1 || (e.has_call() && b.has_effect()) || (e.has_effect() && b.has_call()) {
        return None;
    }
    let mut value = Some(e.clone());
    place(&mut b, v, &mut value).then_some(b)
}

/// Put `value` as `(v = value)` where `x` reads `v`, if that read is always evaluated.
fn place(x: &mut Expr, v: &str, value: &mut Option<Expr>) -> bool {
    match x {
        Expr::Var(y) if y == v => match value.take() {
            Some(e) => {
                *x = Expr::Assign(v.to_string(), Box::new(e));
                true
            }
            None => false,
        },
        Expr::Bin(BinOp::LAnd | BinOp::LOr, a, _) | Expr::Cond(a, ..) => place(a, v, value),
        Expr::Bin(_, a, b) | Expr::PtrAdd(a, b) | Expr::Index(a, b) => {
            place(a, v, value) || place(b, v, value)
        }
        Expr::Un(_, a)
        | Expr::Cast { e: a, .. }
        | Expr::Deref { ptr: a, .. }
        | Expr::Pointee(a)
        | Expr::Field(a, _)
        | Expr::Member(a, _)
        | Expr::InstanceOf(a, _) => place(a, v, value),
        Expr::Call { callee, args } => {
            place(callee, v, value) || args.iter_mut().any(|a| place(a, v, value))
        }
        Expr::ObjcMessage { receiver, args, .. } => {
            place(receiver, v, value) || args.iter_mut().any(|a| place(a, v, value))
        }
        // `&v` stays the variable itself
        _ => false,
    }
}

fn or(a: Expr, b: Expr) -> Expr {
    join(BinOp::LOr, a, b)
}

fn and(a: Expr, b: Expr) -> Expr {
    join(BinOp::LAnd, a, b)
}

/// `a op b`, grouped from the left (`a || b || c`, not `a || (b || c)`), as it is
/// evaluated the same.
fn join(op: BinOp, a: Expr, b: Expr) -> Expr {
    match b {
        Expr::Bin(o, x, y) if o == op => Expr::bin(op, join(op, a, *x), *y),
        b => Expr::bin(op, a, b),
    }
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

    fn assign(n: &str, e: Expr) -> Stmt {
        Stmt::Assign(n.into(), e)
    }
    fn is_zero(e: Expr) -> Expr {
        Expr::bin(BinOp::Eq, e, Expr::Int(0))
    }
    fn goto_if_zero(n: &str, l: &str) -> Stmt {
        Stmt::If {
            cond: is_zero(v(n)),
            then: vec![Stmt::Goto(l.into())],
            els: vec![],
        }
    }
    fn load(p: &str) -> Expr {
        Expr::Deref {
            ty: crate::ast::Ty::Int(64),
            signed: true,
            ptr: Box::new(v(p)),
        }
    }

    #[test]
    fn an_assignment_between_the_tests_goes_into_the_second() {
        let body = vec![
            goto_if("a", "L"),
            assign("w", load("p")),
            Stmt::If {
                cond: is_zero(v("w")),
                then: vec![Stmt::Label("L".into()), call("y")],
                els: vec![call("x")],
            },
        ];
        let mut plain = body.clone();
        merge(&mut plain);
        assert_eq!(plain, body);
        let mut joined = body;
        merge_assigned(&mut joined);
        let set = Expr::Assign("w".into(), Box::new(load("p")));
        assert_eq!(
            joined,
            vec![Stmt::If {
                cond: or(v("a"), is_zero(set)),
                then: vec![call("y")],
                els: vec![call("x")],
            }]
        );
        assert_eq!(
            crate::ast::expr(&joined_cond(&joined), 0),
            "a || (w = *(int64_t *)p) == 0"
        );
    }

    fn joined_cond(body: &[Stmt]) -> Expr {
        match &body[0] {
            Stmt::If { cond, .. } => cond.clone(),
            _ => unreachable!(),
        }
    }

    #[test]
    fn an_assignment_before_a_goto_test_in_the_other_arm() {
        let mut body = vec![Stmt::If {
            cond: v("a"),
            then: vec![Stmt::Label("L".into()), call("y")],
            els: vec![assign("w", load("p")), goto_if_zero("w", "L"), call("x")],
        }];
        merge_assigned(&mut body);
        let set = Expr::Assign("w".into(), Box::new(load("p")));
        assert_eq!(
            body,
            vec![Stmt::If {
                cond: or(v("a"), is_zero(set)),
                then: vec![call("y")],
                els: vec![call("x")],
            }]
        );
    }

    #[test]
    fn an_assignment_read_behind_a_short_circuit_stays() {
        // `c && w`: `w` would not be assigned when `c` is false
        let body = vec![Stmt::If {
            cond: v("a"),
            then: vec![Stmt::Label("L".into()), call("y")],
            els: vec![
                assign("w", load("p")),
                Stmt::If {
                    cond: and(v("c"), v("w")),
                    then: vec![Stmt::Goto("L".into())],
                    els: vec![],
                },
                call("x"),
            ],
        }];
        let mut joined = body.clone();
        merge_assigned(&mut joined);
        assert_eq!(joined, body);
    }

    #[test]
    fn a_call_assigned_before_a_test_that_reads_memory_stays() {
        let f = Expr::Call {
            callee: Box::new(Expr::Global("f".into())),
            args: vec![],
        };
        let body = vec![
            goto_if("a", "L"),
            assign("w", f),
            Stmt::If {
                cond: Expr::bin(BinOp::Eq, v("w"), load("p")),
                then: vec![Stmt::Label("L".into()), call("y")],
                els: vec![call("x")],
            },
        ];
        let mut joined = body.clone();
        merge_assigned(&mut joined);
        assert_eq!(joined, body);
    }

    #[test]
    fn two_tests_that_jump_to_the_same_label_are_one() {
        let mut body = vec![
            goto_if("a", "L"),
            goto_if("b", "L"),
            assign("w", load("p")),
            goto_if_zero("w", "L"),
            call("x"),
            Stmt::Label("L".into()),
            call("y"),
        ];
        let mut plain = body.clone();
        merge(&mut plain);
        assert_eq!(
            plain[0],
            Stmt::If {
                cond: or(v("a"), v("b")),
                then: vec![Stmt::Goto("L".into())],
                els: vec![],
            }
        );
        assert_eq!(plain.len(), 6);
        merge_assigned(&mut body);
        let set = Expr::Assign("w".into(), Box::new(load("p")));
        assert_eq!(
            body,
            vec![
                Stmt::If {
                    cond: or(or(v("a"), v("b")), is_zero(set)),
                    then: vec![Stmt::Goto("L".into())],
                    els: vec![],
                },
                call("x"),
                Stmt::Label("L".into()),
                call("y"),
            ]
        );
    }

    #[test]
    fn copy_chain_keeps_all_writes_and_evaluates_the_source_once() {
        let mut body = vec![
            goto_if("a", "L"),
            assign(
                "u",
                Expr::Call {
                    callee: Box::new(Expr::Name("read_one".into())),
                    args: vec![],
                },
            ),
            assign("v", v("u")),
            assign("w", v("v")),
            goto_if_zero("w", "L"),
            call("x"),
            Stmt::Label("L".into()),
            call("y"),
        ];
        let original = body.clone();
        merge(&mut body);
        assert_eq!(body, original);
        merge_assigned(&mut body);
        assert_eq!(body.len(), 4);
        assert_eq!(
            crate::ast::expr(&joined_cond(&body), 0),
            "a || (w = v = u = read_one()) == 0"
        );
        assert_eq!(body[1..], original[5..]);
    }

    #[test]
    fn copy_chains_in_and_before_branches() {
        let mut nested = vec![Stmt::If {
            cond: v("a"),
            then: vec![Stmt::Label("L".into()), call("y")],
            els: vec![
                assign("v", load("p")),
                assign("w", v("v")),
                goto_if_zero("w", "L"),
                call("x"),
            ],
        }];
        merge_assigned(&mut nested);
        assert_eq!(
            crate::ast::expr(&joined_cond(&nested), 0),
            "a || (w = v = *(int64_t *)p) == 0"
        );
        assert!(matches!(&nested[0], Stmt::If { els, .. } if els == &[call("x")]));
        let mut before = vec![
            goto_if("a", "L"),
            assign("v", load("p")),
            assign("w", v("v")),
            Stmt::If {
                cond: is_zero(v("w")),
                then: vec![call("x")],
                els: vec![Stmt::Label("L".into()), call("y")],
            },
        ];
        merge_assigned(&mut before);
        assert_eq!(before.len(), 1);
        assert_eq!(
            crate::ast::expr(&joined_cond(&before), 0),
            "!a && (w = v = *(int64_t *)p) == 0"
        );
    }

    #[test]
    fn leaves_interfering_and_conditional_copies_alone() {
        let original = vec![
            goto_if("a", "L"),
            assign("v", load("p")),
            assign("w", v("v")),
            goto_if_zero("w", "L"),
        ];
        for i in 1..=3 {
            let mut body = original.clone();
            body.insert(i, Stmt::Loc(42));
            let before = body.clone();
            merge_assigned(&mut body);
            assert_eq!(body, before);
        }
        for barrier in [
            call("side_effect"),
            assign("q", v("r")),
            assign("v", v("v")),
        ] {
            let mut body = original.clone();
            body.insert(2, barrier);
            let before = body.clone();
            merge_assigned(&mut body);
            assert_eq!(body, before);
        }
        for test in [
            Expr::bin(BinOp::Eq, v("w"), v("v")),
            and(v("c"), v("w")),
            is_zero(load("w")),
        ] {
            let mut body = original.clone();
            body[3] = Stmt::If {
                cond: test,
                then: vec![Stmt::Goto("L".into())],
                els: vec![],
            };
            let before = body.clone();
            merge_assigned(&mut body);
            assert_eq!(body, before);
        }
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
