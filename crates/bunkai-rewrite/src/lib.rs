//! Readability passes over the decompiled AST, before rendering source and its address map.

use bunkai_decomp::ast::{Function, Stmt};
use std::borrow::Cow;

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
    if drop_fallthrough_gotos(&mut display.body) {
        Cow::Owned(display)
    } else {
        Cow::Borrowed(function)
    }
}

fn drop_fallthrough_gotos(body: &mut Vec<Stmt>) -> bool {
    let mut next_label = None;
    let mut drop_location = false;
    let mut changed = false;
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
                changed = true;
                false
            }
            Stmt::Label(label) => {
                next_label = Some(label.clone());
                true
            }
            _ => {
                next_label = None;
                for nested in stmt.blocks_mut() {
                    changed |= drop_fallthrough_gotos(nested);
                }
                true
            }
        }
    });
    body.reverse();
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(drop_fallthrough_gotos(&mut rewritten));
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
        assert!(!drop_fallthrough_gotos(&mut rewritten));
    }
}
