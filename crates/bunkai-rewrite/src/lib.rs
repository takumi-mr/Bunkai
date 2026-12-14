//! Readability passes over the decompiled AST, before rendering source and its address map.

use bunkai_decomp::ast::{Function, Stmt};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, hash_map::Entry};

/// Return a display version of the function, preserving the original AST.
pub fn rewrite(function: &Function) -> Cow<'_, Function> {
    let has_goto = function.body.iter().any(|stmt| {
        let mut found = false;
        stmt.walk(&mut |stmt| found |= matches!(stmt, Stmt::Goto(_)));
        found
    });
    if !has_goto {
        return Cow::Borrowed(function);
    }
    let mut display = function.clone();
    let mut orphaned = HashSet::new();
    thread_gotos(&mut display.body, &mut orphaned);
    drop_fallthrough_gotos(&mut display.body, &mut orphaned);
    if orphaned.is_empty() {
        return Cow::Borrowed(function);
    }

    // Labels are function-scoped, so a jump from any nested list keeps its target alive.
    for stmt in &display.body {
        stmt.walk(&mut |stmt| {
            if let Stmt::Goto(target) = stmt {
                orphaned.remove(target);
            }
        });
    }
    if !orphaned.is_empty() {
        drop_orphaned_labels(&mut display.body, &orphaned);
    }
    Cow::Owned(display)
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

fn drop_orphaned_labels(body: &mut Vec<Stmt>, orphaned: &HashSet<String>) {
    let mut drop_location = false;
    body.reverse();
    body.retain_mut(|stmt| {
        if matches!(stmt, Stmt::Loc(_)) {
            return !drop_location;
        }
        drop_location = matches!(stmt, Stmt::Label(label) if orphaned.contains(label));
        if drop_location {
            return false;
        }
        for nested in stmt.blocks_mut() {
            drop_orphaned_labels(nested, orphaned);
        }
        true
    });
    body.reverse();
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut rewritten = body.clone();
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
            locals: vec![],
            slots: vec![],
            body,
            structs: vec![],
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
