//! Simplify the blocks before the control structure is rebuilt.

use crate::simulate::{Block, Try, TryKind};
use bunkai_decomp::ast::{BinOp, Expr, Stmt};
use bunkai_decomp::structure::negate;
use bunkai_decomp::structurize::Exit;
use std::collections::HashSet;

/// Remove the `goto`s that lead where control goes anyway: to `after`, the label
/// that follows the statement list.
pub(crate) fn drop_fallthrough_gotos(body: &mut Vec<Stmt>, after: Option<&str>) {
    let mut next: Option<String> = after.map(str::to_string);
    for k in (0..body.len()).rev() {
        match &mut body[k] {
            Stmt::Goto(l) if Some(l.as_str()) == next.as_deref() => {
                body.remove(k);
            }
            Stmt::Label(l) => next = Some(l.clone()),
            Stmt::Loc(_) => {}
            Stmt::If { then, els, .. } => {
                drop_fallthrough_gotos(then, next.as_deref());
                drop_fallthrough_gotos(els, next.as_deref());
                next = None;
            }
            // so does the end of a `try` or of its clauses
            Stmt::Try {
                body,
                catches,
                finally,
            } => {
                drop_fallthrough_gotos(body, next.as_deref());
                for c in catches {
                    drop_fallthrough_gotos(&mut c.body, next.as_deref());
                }
                drop_fallthrough_gotos(finally, None);
                next = None;
            }
            Stmt::Synchronized { body, .. } => {
                drop_fallthrough_gotos(body, next.as_deref());
                next = None;
            }
            // the end of a loop or a case is no fall through to what follows
            s => {
                for b in s.blocks_mut() {
                    drop_fallthrough_gotos(b, None);
                }
                next = None;
            }
        }
    }
}

fn empty(b: &Block) -> bool {
    b.stmts.iter().all(|s| matches!(s, Stmt::Loc(_)))
}

fn targets(exit: &mut Exit) -> Vec<&mut usize> {
    match exit {
        Exit::End(_) => vec![],
        Exit::Jump(t) => vec![t],
        Exit::Branch { then, els, .. } => vec![then, els],
        Exit::Switch { groups, .. } => groups.iter_mut().map(|g| &mut g.0).collect(),
        Exit::Region { body, handlers } => std::iter::once(body).chain(handlers).collect(),
        Exit::Leave => vec![],
    }
}

/// Lead edges past blocks that only jump: compilers write `break` and `continue`
/// that way, and the structure is easier to see without them.
pub(crate) fn thread_jumps(blocks: &mut [Block]) -> Vec<usize> {
    let to: Vec<usize> = (0..blocks.len())
        .map(|start| {
            let mut b = start;
            let mut seen = HashSet::new();
            while seen.insert(b) {
                match blocks[b].exit {
                    Exit::Jump(t) if empty(&blocks[b]) => b = t,
                    _ => return b,
                }
            }
            // an endless loop of nothing
            start
        })
        .collect();
    for block in blocks.iter_mut() {
        for t in targets(&mut block.exit) {
            *t = to[*t];
        }
    }
    to
}

/// `if (a) { if (b) x else y } else y` is `if (a && b) x else y`, and likewise `||`.
/// The second test must be nothing but a test that only the first one leads to, and
/// `same` tells whether an exception of it would be caught like one of the first.
pub(crate) fn merge_conditions(
    blocks: &mut [Block],
    roots: &[usize],
    same: &dyn Fn(usize, usize) -> bool,
) {
    loop {
        let mut preds = vec![0usize; blocks.len()];
        let mut seen = HashSet::new();
        let mut work = roots.to_vec();
        while let Some(b) = work.pop() {
            if seen.insert(b) {
                for s in blocks[b].succs() {
                    preds[s] += 1;
                    work.push(s);
                }
            }
        }
        let branch = |b: usize| match &blocks[b].exit {
            Exit::Branch { cond, then, els } => Some((cond.clone(), *then, *els)),
            _ => None,
        };
        let and = |a: Expr, b: Expr| Expr::bin(BinOp::LAnd, a, b);
        let or = |a: Expr, b: Expr| Expr::bin(BinOp::LOr, a, b);
        let merged = seen.iter().copied().find_map(|a| {
            let (first, then, els) = branch(a)?;
            let second = |b: usize| {
                (b != a && preds[b] == 1 && empty(&blocks[b]) && !roots.contains(&b) && same(a, b))
                    .then(|| branch(b))
                    .flatten()
            };
            if then == els {
                return None;
            }
            if let Some((c, t, e)) = second(then) {
                if e == els {
                    return Some((a, and(first, c), t, els));
                }
                if t == els {
                    return Some((a, and(first, negate(c)), e, els));
                }
            }
            if let Some((c, t, e)) = second(els) {
                if t == then {
                    return Some((a, or(first, c), then, e));
                }
                if e == then {
                    return Some((a, or(first, negate(c)), then, t));
                }
            }
            None
        });
        let Some((a, cond, then, els)) = merged else {
            return;
        };
        blocks[a].exit = Exit::Branch { cond, then, els };
    }
}

/// Put a node in front of each `try`: what enters it from outside goes through the
/// node. `covered` of each statement is extended to the nodes, which are returned.
pub(crate) fn add_regions(
    blocks: &mut Vec<Block>,
    entry: &mut usize,
    tries: &mut [Try],
) -> Vec<usize> {
    let mut nodes = vec![];
    for k in 0..tries.len() {
        let (node, start) = (blocks.len(), tries[k].entry);
        let handlers = match &tries[k].kind {
            TryKind::Catch(clauses) => clauses.iter().map(|c| c.0).collect(),
            TryKind::Finally(h) => vec![*h],
            TryKind::Synchronized(_) => vec![],
        };
        for (b, block) in blocks.iter_mut().enumerate() {
            if !tries[k].covered[b] {
                for t in targets(&mut block.exit) {
                    if *t == start {
                        *t = node;
                    }
                }
            }
        }
        if *entry == start {
            *entry = node;
        }
        // the node is inside whatever is around this one and holds its start
        for (i, t) in tries.iter_mut().enumerate() {
            let inside = i < k && t.covered[start];
            t.covered.push(inside);
        }
        blocks.push(Block {
            addr: blocks[start].addr,
            stmts: vec![],
            exit: Exit::Region {
                body: start,
                handlers,
            },
            loc: None,
        });
        nodes.push(node);
    }
    nodes
}
