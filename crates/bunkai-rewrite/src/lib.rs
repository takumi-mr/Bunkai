//! Readability passes over the decompiled AST, before rendering source and its address map.

use bunkai_decomp::ast::{BinOp, Expr, Function, Stmt};
use bunkai_decomp::structure::negate;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, hash_map::Entry};

mod exits;
mod temps;

/// Return a display version of the function, preserving the original AST.
pub fn rewrite(function: &Function) -> Cow<'_, Function> {
    let has_goto = has_jumps(function);
    let candidates = temps::candidates(function);
    if !has_goto && candidates.is_empty() {
        return Cow::Borrowed(function);
    }
    let mut display = function.clone();
    let inlined = !candidates.is_empty() && temps::inline(&mut display, &candidates);
    if (has_goto && rewrite_jumps(&mut display)) || inlined {
        return Cow::Owned(display);
    }
    Cow::Borrowed(function)
}

fn has_jumps(function: &Function) -> bool {
    function.body.iter().any(|stmt| {
        let mut found = false;
        stmt.walk(&mut |stmt| found |= matches!(stmt, Stmt::Goto(_)));
        found
    })
}

/// Bytecode printers differ in how long a source location remains active.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Bytecode {
    Jvm,
    Wasm,
}

/// Only local control flow: no expression substitution, comparison reversal,
/// jump threading across protected regions, or movement between switch arms.
pub fn rewrite_bytecode(function: &Function, kind: Bytecode) -> Cow<'_, Function> {
    if !has_jumps(function) {
        return Cow::Borrowed(function);
    }
    let mut display = function.clone();
    let mut orphaned = HashSet::new();
    exits::recover_breaks(&mut display.body, &mut orphaned);
    if kind == Bytecode::Wasm {
        // JVM cleanup already handles fallthrough before exception recovery.
        drop_fallthrough_gotos(&mut display.body, &mut orphaned);
    }
    // Reversing a relational comparison is not a logical complement for NaN.
    // Negate the result, leaving the original evaluation and traps intact.
    structure_forward_gotos(&mut display.body, &mut orphaned, |cond| {
        Expr::Un(bunkai_decomp::ast::UnOp::LNot, Box::new(cond))
    });
    structure_backward_gotos(&mut display.body, &mut orphaned);
    if orphaned.is_empty() {
        return Cow::Borrowed(function);
    }
    prune(&mut display, orphaned, kind == Bytecode::Jvm);
    Cow::Owned(display)
}

fn rewrite_jumps(display: &mut Function) -> bool {
    let mut orphaned = HashSet::new();
    thread_gotos(&mut display.body, &mut orphaned);
    exits::recover(&mut display.body, &mut orphaned);
    drop_fallthrough_gotos(&mut display.body, &mut orphaned);
    let mut uses = HashMap::new();
    for stmt in &display.body {
        stmt.walk(&mut |s| {
            if let Stmt::Goto(label) = s {
                *uses.entry(label.clone()).or_insert(0usize) += 1;
            }
        });
    }
    structure_branches(&mut display.body, &uses, &mut orphaned);
    structure_forward_gotos(&mut display.body, &mut orphaned, negate);
    structure_backward_gotos(&mut display.body, &mut orphaned);
    if orphaned.is_empty() {
        return false;
    }
    prune(display, orphaned, false);
    true
}

fn prune(display: &mut Function, mut orphaned: HashSet<String>, java: bool) {
    // Labels are function-scoped, so a jump from any nested list keeps its target alive.
    for stmt in &display.body {
        stmt.walk(&mut |stmt| {
            if let Stmt::Goto(target) = stmt {
                orphaned.remove(target);
            }
            // JVM exception recovery may refer to a handler in a comment.
            if java
                && let Stmt::Comment(text) = stmt
                && let Some((_, label)) = text.rsplit_once(": at ")
            {
                orphaned.remove(label);
            }
        });
    }
    if !orphaned.is_empty() {
        drop_orphaned_labels(&mut display.body, &orphaned, java);
    }
}

fn thread_gotos(body: &mut [Stmt], replaced: &mut HashSet<String>) {
    let mut edges = HashMap::new();
    collect_label_edges(body, &mut edges);
    let destinations = resolve_label_edges(&edges);
    retarget_gotos(body, &destinations, replaced);
}

/// An edge exists only when entering a label immediately executes an unconditional jump.
fn collect_label_edges(body: &mut [Stmt], edges: &mut HashMap<String, Option<String>>) {
    let mut next_jump: Option<&String> = None;
    for stmt in body.iter_mut().rev() {
        match stmt {
            Stmt::Loc(_) => {}
            Stmt::Label(label) => {
                edges.insert(label.clone(), next_jump.cloned());
            }
            Stmt::Goto(target) => next_jump = Some(target),
            _ => {
                next_jump = None;
                for nested in stmt.blocks_mut() {
                    collect_label_edges(nested, edges);
                }
            }
        }
    }
}

fn resolve_label_edges(edges: &HashMap<String, Option<String>>) -> HashMap<&str, Option<&str>> {
    let mut resolved = HashMap::new();
    let mut path = Vec::new();
    for start in edges.keys() {
        let mut label = start.as_str();
        let destination = loop {
            match edges.get(label) {
                Some(Some(next)) => match resolved.entry(label) {
                    Entry::Occupied(entry) => break *entry.get(),
                    Entry::Vacant(entry) => {
                        // Revisiting a pending label means this path enters a cycle.
                        entry.insert(None);
                        path.push(label);
                        label = next;
                    }
                },
                Some(None) => break Some(label),
                None => break None,
            }
        };
        for label in path.drain(..) {
            resolved.insert(label, destination);
        }
    }
    resolved
}

fn retarget_gotos(
    body: &mut [Stmt],
    destinations: &HashMap<&str, Option<&str>>,
    replaced: &mut HashSet<String>,
) {
    for stmt in body {
        if let Stmt::Goto(target) = stmt
            && let Some(Some(destination)) = destinations.get(target.as_str())
        {
            replaced.insert(std::mem::replace(target, (*destination).to_owned()));
        }
        for nested in stmt.blocks_mut() {
            retarget_gotos(nested, destinations, replaced);
        }
    }
}

fn drop_fallthrough_gotos(body: &mut Vec<Stmt>, targets: &mut HashSet<String>) {
    let mut next_label = None;
    let mut drop_location = false;
    // Work backwards so each goto sees the next surviving statement in its own block.
    body.reverse();
    body.retain_mut(|stmt| {
        if matches!(stmt, Stmt::Loc(_)) {
            // These markers belong to the statement to their right in source order.
            return !drop_location;
        }
        drop_location = false;
        match stmt {
            Stmt::Goto(target) if next_label.as_deref() == Some(target.as_str()) => {
                drop_location = true;
                targets.insert(std::mem::take(target));
                false
            }
            Stmt::Label(label) => {
                next_label = Some(label.clone());
                true
            }
            _ => {
                next_label = None;
                for nested in stmt.blocks_mut() {
                    drop_fallthrough_gotos(nested, targets);
                }
                true
            }
        }
    });
    body.reverse();
}

fn guard_target(stmt: &Stmt) -> Option<&str> {
    if let Stmt::If { then, els, .. } = stmt
        && els.is_empty()
        && let Some(Stmt::Goto(label)) = then.last()
        && is_jump_to(then, label)
    {
        return Some(label);
    }
    None
}

/// Match `A; goto end; other: B; end:` after a guard. Only the guard can
/// enter 'other'. Keep the join in place for jumps from elsewhere.
fn diamond(rest: &[Stmt], other: &str) -> Option<(usize, usize, usize)> {
    let edge = rest.iter().position(has_jump_or_label)?;
    let Stmt::Goto(end) = &rest[edge] else {
        return None;
    };
    let arm = edge
        + 1
        + rest[edge + 1..]
            .iter()
            .position(|s| !matches!(s, Stmt::Loc(_)))?;
    if !matches!(&rest[arm], Stmt::Label(l) if l == other) {
        return None;
    }
    let join = arm + 1 + rest[arm + 1..].iter().position(has_jump_or_label)?;
    if !matches!(&rest[join], Stmt::Label(l) if l == end) {
        return None;
    }
    let a = rest[..edge]
        .iter()
        .rposition(|s| !matches!(s, Stmt::Loc(_)))?
        + 1;
    let b = rest[arm + 1..join]
        .iter()
        .rposition(|s| !matches!(s, Stmt::Loc(_)))?
        + 1;
    Some((a, arm + 1 - a, b))
}

fn has_jump_or_label(stmt: &Stmt) -> bool {
    let mut found = false;
    stmt.walk(&mut |s| found |= matches!(s, Stmt::Label(_) | Stmt::Goto(_)));
    found
}

fn structure_branches(
    body: &mut Vec<Stmt>,
    uses: &HashMap<String, usize>,
    removed: &mut HashSet<String>,
) {
    for stmt in &mut *body {
        for block in stmt.blocks_mut() {
            structure_branches(block, uses, removed);
        }
    }
    let mut input = std::mem::take(body).into_iter();
    while let Some(mut stmt) = input.next() {
        if let Some(target) = guard_target(&stmt) {
            let target = target.to_owned();
            let Stmt::If { cond, then, els } = &mut stmt else {
                unreachable!()
            };
            // Bound expression depth. A separate condition location needs its own line.
            let mut count = 1;
            while count < 16 && input.as_slice().first().and_then(guard_target) == Some(&target) {
                let Some(Stmt::If { cond: rhs, .. }) = input.next() else {
                    unreachable!()
                };
                *cond = Expr::bin(BinOp::LOr, std::mem::replace(cond, Expr::Bool(false)), rhs);
                count += 1;
                removed.insert(target.clone());
            }
            if uses.get(&target) == Some(&count)
                && let Some((a, skip, b)) = diamond(input.as_slice(), &target)
            {
                *els = input.by_ref().take(a).collect();
                for s in input.by_ref().take(skip) {
                    if let Stmt::Goto(join) = s {
                        removed.insert(join);
                    }
                }
                *then = input.by_ref().take(b).collect();
                removed.insert(target);
            }
        }
        body.push(stmt);
    }
}

fn structure_forward_gotos(
    body: &mut Vec<Stmt>,
    removed_targets: &mut HashSet<String>,
    complement: fn(Expr) -> Expr,
) {
    let mut out = Vec::with_capacity(body.len());
    let mut destination: Option<(String, usize)> = None;
    for mut stmt in std::mem::take(body).into_iter().rev() {
        for nested in stmt.blocks_mut() {
            structure_forward_gotos(nested, removed_targets, complement);
        }
        let stmt = match stmt {
            Stmt::Label(label) => {
                destination = Some((label.clone(), out.len() + 1));
                Stmt::Label(label)
            }
            Stmt::Loc(_) => {
                // Adjacent markers belong to the label and must stay outside the new arm.
                if let Some((_, start)) = &mut destination
                    && *start == out.len()
                {
                    *start += 1;
                }
                stmt
            }
            Stmt::If { cond, then, els }
                if els.is_empty()
                    && destination.as_ref().is_some_and(|(label, start)| {
                        *start < out.len() && is_jump_to(&then, label)
                    }) =>
            {
                let (label, start) = destination.take().unwrap();
                removed_targets.insert(label);
                let mut then = out.split_off(start);
                then.reverse();
                Stmt::If {
                    cond: complement(cond),
                    then,
                    els,
                }
            }
            stmt => {
                // Keep this pass to a single-entry region without any intervening goto.
                if destination.is_some() {
                    stmt.walk(&mut |s| {
                        if matches!(s, Stmt::Label(_) | Stmt::Goto(_)) {
                            destination = None;
                        }
                    });
                }
                stmt
            }
        };
        out.push(stmt);
    }
    out.reverse();
    *body = out;
}

fn is_jump_to(body: &[Stmt], label: &str) -> bool {
    matches!(body.split_last(), Some((Stmt::Goto(target), markers))
        if target == label && markers.iter().all(|stmt| matches!(stmt, Stmt::Loc(_))))
}

// A switch binds break, but continue still refers to the enclosing loop.
fn blocks_loop(stmt: &mut Stmt, in_switch: bool) -> bool {
    match stmt {
        Stmt::Goto(_) | Stmt::Label(_) | Stmt::Continue => true,
        Stmt::Break => !in_switch,
        Stmt::Loop(_) | Stmt::While { .. } | Stmt::DoWhile { .. } => has_jump_or_label(stmt),
        _ => {
            let in_switch = in_switch || matches!(stmt, Stmt::Switch { .. });
            stmt.blocks_mut()
                .into_iter()
                .flatten()
                .any(|s| blocks_loop(s, in_switch))
        }
    }
}

fn structure_backward_gotos(body: &mut Vec<Stmt>, removed_targets: &mut HashSet<String>) {
    let mut out = Vec::with_capacity(body.len());
    let mut entry: Option<(String, usize)> = None;
    for mut stmt in std::mem::take(body) {
        for nested in stmt.blocks_mut() {
            structure_backward_gotos(nested, removed_targets);
        }
        let stmt = match stmt {
            Stmt::Label(label) => {
                entry = Some((label.clone(), out.len() + 1));
                Stmt::Label(label)
            }
            Stmt::If { cond, then, els }
                if els.is_empty()
                    && entry.as_ref().is_some_and(|(label, start)| {
                        is_jump_to(&then, label)
                            && out[*start..].iter().any(|s| !matches!(s, Stmt::Loc(_)))
                    }) =>
            {
                let (label, start) = entry.take().unwrap();
                removed_targets.insert(label);
                // The original condition's markers now precede the printed loop footer.
                Stmt::DoWhile {
                    cond,
                    body: out.split_off(start),
                }
            }
            mut stmt => {
                if entry.is_some() && blocks_loop(&mut stmt, false) {
                    entry = None;
                }
                stmt
            }
        };
        out.push(stmt);
    }
    *body = out;
}

fn drop_orphaned_labels(body: &mut Vec<Stmt>, orphaned: &HashSet<String>, keep_locations: bool) {
    let mut drop_location = false;
    body.reverse();
    body.retain_mut(|stmt| {
        if matches!(stmt, Stmt::Loc(_)) {
            // Java locations apply until the next marker, even across labels.
            return keep_locations || !drop_location;
        }
        drop_location = matches!(stmt, Stmt::Label(label) if orphaned.contains(label));
        if drop_location {
            return false;
        }
        for nested in stmt.blocks_mut() {
            drop_orphaned_labels(nested, orphaned, keep_locations);
        }
        true
    });
    body.reverse();
}

#[cfg(test)]
mod tests {
    use super::*;
    use bunkai_decomp::ast::{Expr, UnOp};

    fn guard(label: &str) -> Stmt {
        Stmt::If {
            cond: Expr::Var("skip".into()),
            then: vec![Stmt::Loc(2), Stmt::Goto(label.into())],
            els: vec![],
        }
    }

    #[test]
    fn structures_a_backward_guard_and_keeps_a_target_used_by_another_jump() {
        let work = Stmt::Assign("value".into(), Expr::Int(1));
        let prefix = vec![
            Stmt::Goto("head".into()),
            Stmt::Comment("gap".into()),
            Stmt::Loc(3),
            Stmt::Label("head".into()),
        ];
        let mut body = prefix.clone();
        body.extend([
            Stmt::Loc(4),
            work.clone(),
            Stmt::Loc(5),
            guard("head"),
            Stmt::Return(None),
        ]);
        let function = Function {
            name: "test".into(),
            ret: bunkai_decomp::ast::Ty::Void,
            params: vec![],
            variadic: false,
            locals: vec![],
            slots: vec![],
            body,
            structs: vec![],
            reaches: Default::default(),
        };
        let mut expected = prefix;
        expected.extend([
            Stmt::DoWhile {
                cond: Expr::Var("skip".into()),
                body: vec![Stmt::Loc(4), work, Stmt::Loc(5)],
            },
            Stmt::Return(None),
        ]);
        assert_eq!(rewrite(&function).body, expected);
    }

    #[test]
    fn keeps_backward_gotos_when_a_new_loop_would_capture_existing_control_flow() {
        for barrier in [
            Stmt::Break,
            Stmt::Continue,
            Stmt::Goto("exit".into()),
            Stmt::Label("other_entry".into()),
        ] {
            let mut body = vec![Stmt::Loop(vec![
                Stmt::Label("head".into()),
                Stmt::If {
                    cond: Expr::Var("take_edge".into()),
                    then: vec![barrier],
                    els: vec![],
                },
                guard("head"),
            ])];
            let original = body.clone();
            let mut targets = HashSet::new();
            structure_backward_gotos(&mut body, &mut targets);
            assert_eq!(body, original);
            assert!(targets.is_empty());
        }
    }

    #[test]
    fn structures_a_forward_guard_and_keeps_a_target_used_by_another_jump() {
        let mut body = vec![
            Stmt::Loc(1),
            guard("done"),
            Stmt::Loc(3),
            Stmt::Assign("value".into(), Expr::Int(1)),
            Stmt::Loc(4),
            Stmt::Label("done".into()),
            Stmt::Return(None),
            Stmt::Goto("done".into()),
        ];
        let function = Function {
            name: "test".into(),
            ret: bunkai_decomp::ast::Ty::Void,
            params: vec![],
            variadic: false,
            locals: vec![],
            slots: vec![],
            body: body.clone(),
            structs: vec![],
            reaches: Default::default(),
        };
        body[1] = Stmt::If {
            cond: Expr::Un(UnOp::LNot, Box::new(Expr::Var("skip".into()))),
            then: body.drain(2..4).collect(),
            els: vec![],
        };
        assert_eq!(rewrite(&function).body, body);
    }

    #[test]
    fn keeps_guards_with_backward_targets_other_entries_or_nonempty_else_arms() {
        let mut with_else = guard("done");
        if let Stmt::If { els, .. } = &mut with_else {
            els.push(Stmt::Return(None));
        }
        let mut body = vec![
            Stmt::Label("back".into()),
            guard("back"),
            guard("done"),
            Stmt::Loop(vec![Stmt::Label("nested_entry".into()), Stmt::Break]),
            guard("done"),
            Stmt::Label("entry".into()),
            with_else,
            Stmt::Return(None),
            Stmt::Label("done".into()),
        ];
        let original = body.clone();
        let mut targets = HashSet::new();
        structure_forward_gotos(&mut body, &mut targets, negate);
        assert_eq!(body, original);
        assert!(targets.is_empty());
    }

    #[test]
    fn threads_chains_across_statement_lists_without_crossing_work() {
        let mut body = vec![
            Stmt::Loop(vec![Stmt::Loc(1), Stmt::Goto("alias".into())]),
            Stmt::Goto("work".into()),
            Stmt::Label("alias".into()),
            Stmt::Label("first".into()),
            Stmt::Loc(2),
            Stmt::Goto("second".into()),
            Stmt::Label("second".into()),
            Stmt::Goto("work".into()),
            Stmt::Label("work".into()),
            Stmt::Assign("value".into(), bunkai_decomp::ast::Expr::Var("arg".into())),
            Stmt::Goto("end".into()),
            Stmt::Label("end".into()),
            Stmt::Return(None),
        ];
        let mut expected = body.clone();
        expected[0] = Stmt::Loop(vec![Stmt::Loc(1), Stmt::Goto("work".into())]);
        expected[5] = Stmt::Goto("work".into());
        let mut replaced = HashSet::new();
        thread_gotos(&mut body, &mut replaced);
        assert_eq!(body, expected);
        assert_eq!(replaced, HashSet::from(["alias".into(), "second".into()]));
    }

    #[test]
    fn keeps_jumps_into_cycles_self_loops_and_missing_targets() {
        let mut body = vec![
            Stmt::Goto("entry".into()),
            Stmt::Label("entry".into()),
            Stmt::Goto("a".into()),
            Stmt::Label("a".into()),
            Stmt::Goto("b".into()),
            Stmt::Label("b".into()),
            Stmt::Goto("a".into()),
            Stmt::Label("self_loop".into()),
            Stmt::Goto("self_loop".into()),
            Stmt::Goto("incomplete".into()),
            Stmt::Label("incomplete".into()),
            Stmt::Goto("missing".into()),
        ];
        let original = body.clone();
        let mut replaced = HashSet::new();
        thread_gotos(&mut body, &mut replaced);
        assert_eq!(body, original);
        assert!(replaced.is_empty());
    }

    #[test]
    fn only_removes_jumps_to_the_next_label_in_the_same_block() {
        let outer = "outer".to_owned();
        let inner = "inner".to_owned();
        let body = vec![
            Stmt::Goto(outer.clone()),
            Stmt::Loop(vec![
                Stmt::Loc(1),
                Stmt::Loc(2),
                Stmt::Goto(inner.clone()),
                Stmt::Loc(3),
                Stmt::Label(inner.clone()),
                Stmt::Loc(4),
                Stmt::Goto(outer.clone()),
            ]),
            Stmt::Label(outer.clone()),
        ];
        let mut rewritten = body;
        let mut targets = HashSet::new();
        drop_fallthrough_gotos(&mut rewritten, &mut targets);
        assert_eq!(targets, HashSet::from([inner.clone()]));
        assert_eq!(
            rewritten,
            vec![
                Stmt::Goto(outer.clone()),
                Stmt::Loop(vec![
                    Stmt::Loc(3),
                    Stmt::Label(inner),
                    Stmt::Loc(4),
                    Stmt::Goto(outer.clone()),
                ]),
                Stmt::Label(outer),
            ],
        );
        targets.clear();
        drop_fallthrough_gotos(&mut rewritten, &mut targets);
        assert!(targets.is_empty());
    }

    #[test]
    fn removes_only_labels_whose_last_reference_was_removed() {
        let body = vec![
            Stmt::Loop(vec![Stmt::Goto("shared".into())]),
            Stmt::Goto("shared".into()),
            Stmt::Loc(2),
            Stmt::Label("shared".into()),
            Stmt::Loop(vec![
                Stmt::Goto("orphaned".into()),
                Stmt::Loc(4),
                Stmt::Loc(5),
                Stmt::Label("orphaned".into()),
                Stmt::Loc(6),
                Stmt::Break,
            ]),
            Stmt::Label("already_unused".into()),
            Stmt::Return(None),
        ];
        let function = Function {
            name: "test".into(),
            ret: bunkai_decomp::ast::Ty::Void,
            params: vec![],
            variadic: false,
            locals: vec![],
            slots: vec![],
            body,
            structs: vec![],
            reaches: Default::default(),
        };
        assert_eq!(
            rewrite(&function).body,
            vec![
                Stmt::Loop(vec![Stmt::Goto("shared".into())]),
                Stmt::Loc(2),
                Stmt::Label("shared".into()),
                Stmt::Loop(vec![Stmt::Loc(6), Stmt::Break]),
                Stmt::Label("already_unused".into()),
                Stmt::Return(None),
            ]
        );
    }
}
