//! Recover shared tails of if arms and jumps to the nearest break target.
use bunkai_decomp::ast::Stmt;
use std::collections::HashSet;

pub(super) fn recover(body: &mut Vec<Stmt>, removed: &mut HashSet<String>) {
    let mut out = Vec::with_capacity(body.len());
    for mut stmt in std::mem::take(body) {
        for nested in stmt.blocks_mut() {
            recover(nested, removed);
        }
        // Both arms reach the suffix: one by falling through, one by jumping.
        // Keep the label until function-wide reference counting is complete.
        let tail = if let Stmt::If { then, els, .. } = &mut stmt {
            shared_tail(then, els, removed).or_else(|| shared_tail(els, then, removed))
        } else {
            None
        };
        out.push(stmt);
        if let Some(tail) = tail {
            out.extend(tail);
        }
    }
    breaks(&mut out, removed);
    *body = out;
}

/// Recover exits without moving tails across arms or exception scopes.
pub(super) fn recover_breaks(body: &mut [Stmt], removed: &mut HashSet<String>) {
    for stmt in &mut *body {
        for nested in stmt.blocks_mut() {
            recover_breaks(nested, removed);
        }
    }
    breaks(body, removed);
}

fn breaks(body: &mut [Stmt], removed: &mut HashSet<String>) {
    let mut exits = HashSet::new();
    for stmt in body.iter_mut().rev() {
        match stmt {
            Stmt::Loc(_) => continue,
            Stmt::Label(label) => {
                exits.insert(label.clone());
                continue;
            }
            Stmt::Switch { .. } | Stmt::Loop(_) | Stmt::While { .. } | Stmt::DoWhile { .. }
                if !exits.is_empty() =>
            {
                for nested in stmt.blocks_mut() {
                    replace_breaks(nested, &exits, removed);
                }
            }
            _ => {}
        }
        exits.clear();
    }
}

fn shared_tail(
    jumping: &mut Vec<Stmt>,
    other: &mut Vec<Stmt>,
    removed: &mut HashSet<String>,
) -> Option<Vec<Stmt>> {
    let Stmt::Goto(target) = jumping.last()? else {
        return None;
    };
    let label = other
        .iter()
        .position(|s| matches!(s, Stmt::Label(l) if l == target))?;
    let start = other[..label]
        .iter()
        .rposition(|s| !matches!(s, Stmt::Loc(_)))
        .map_or(0, |i| i + 1);
    removed.insert(target.clone());
    jumping.pop();
    while matches!(jumping.last(), Some(Stmt::Loc(_))) {
        jumping.pop();
    }
    Some(other.split_off(start))
}

fn replace_breaks(body: &mut [Stmt], exits: &HashSet<String>, removed: &mut HashSet<String>) {
    for stmt in body {
        match stmt {
            Stmt::Goto(label) if exits.contains(label) => {
                removed.insert(std::mem::take(label));
                *stmt = Stmt::Break;
            }
            // A break in a nested loop or switch would have a different destination.
            Stmt::If { then, els, .. } => {
                replace_breaks(then, exits, removed);
                replace_breaks(els, exits, removed);
            }
            _ => {}
        }
    }
}
