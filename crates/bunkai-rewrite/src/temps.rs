//! Substitute a single-use local only when the assignment's conversion is redundant.
use bunkai_decomp::ast::{Expr, Function, Stmt, Ty};
use std::collections::{HashMap, HashSet};

pub(super) fn candidates(f: &Function) -> HashSet<&str> {
    let mut counts: HashMap<_, _> = f
        .locals
        .iter()
        .filter_map(|(v, ty)| {
            let n = v.strip_prefix('v')?;
            (n.parse::<u32>().is_ok() && matches!(ty, Ty::Int(_) | Ty::UInt(_)))
                .then_some((v.as_str(), (0usize, 0usize)))
        })
        .collect();
    if counts.is_empty() {
        return HashSet::new();
    }
    for (v, _) in &f.slots {
        counts.remove(v.as_str());
    }
    for s in &f.body {
        s.walk(&mut |s| {
            for v in s.defines() {
                if let Some((writes, _)) = counts.get_mut(v.as_str()) {
                    *writes += 1;
                }
            }
            s.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| match x {
                    Expr::Var(v) => {
                        if let Some((_, reads)) = counts.get_mut(v.as_str()) {
                            *reads += 1;
                        }
                    }
                    Expr::Assign(v, _) => {
                        counts.remove(v.as_str());
                    }
                    // Opaque source may reference locals by name.
                    Expr::Raw(_) => counts.clear(),
                    _ => {}
                });
            });
        });
    }
    counts
        .into_iter()
        .filter_map(|(v, counts)| (counts == (1, 1)).then_some(v))
        .collect()
}

pub(super) fn inline(f: &mut Function, candidates: &HashSet<&str>) -> bool {
    let types = f
        .locals
        .iter()
        .chain(&f.params)
        .map(|(v, t)| (v.as_str(), t))
        .collect();
    let mut removed = HashSet::new();
    fold(&mut f.body, candidates, &types, &mut removed);
    f.locals.retain(|(v, _)| !removed.contains(v));
    !removed.is_empty()
}

fn fold(
    body: &mut Vec<Stmt>,
    candidates: &HashSet<&str>,
    types: &HashMap<&str, &Ty>,
    removed: &mut HashSet<String>,
) {
    let mut out = Vec::with_capacity(body.len());
    for mut s in std::mem::take(body) {
        for block in s.blocks_mut() {
            fold(block, candidates, types, removed);
        }
        if let Stmt::Assign(_, e) | Stmt::Return(Some(e)) | Stmt::If { cond: e, .. } = &mut s {
            substitute(&mut out, e, candidates, types, removed);
        }
        out.push(s);
    }
    *body = out;
}

fn substitute(
    out: &mut Vec<Stmt>,
    expr: &mut Expr,
    candidates: &HashSet<&str>,
    types: &HashMap<&str, &Ty>,
    removed: &mut HashSet<String>,
) {
    if !simple(expr) {
        return;
    }
    // Bound both the search and the cost of removing a definition from the tail.
    let mut changed = HashSet::new();
    for i in (out.len().saturating_sub(16)..out.len()).rev() {
        let Stmt::Assign(v, value) = &out[i] else {
            break;
        };
        if !simple(value) {
            break;
        }
        let mut reads = false;
        expr.walk(&mut |e| reads |= matches!(e, Expr::Var(name) if name == v));
        let mut invalidated = false;
        value.walk(&mut |e| {
            invalidated |= matches!(e, Expr::Var(name) if changed.contains(name));
        });
        // Never transfer a definition's marker to an unrelated statement.
        let mapped = i > 0 && matches!(out[i - 1], Stmt::Loc(_));
        if reads
            && candidates.contains(v.as_str())
            && !invalidated
            && (!mapped || i + 1 == out.len())
            && types
                .get(v.as_str())
                .is_some_and(|ty| same_type(value, ty, types))
        {
            expr.walk_mut(&mut |e| {
                if matches!(e, Expr::Var(name) if name == v) {
                    *e = value.clone();
                }
            });
            removed.insert(v.clone());
            out.remove(i);
            if !simple(expr) {
                break;
            }
        } else {
            changed.insert(v.clone());
        }
    }
}

fn same_type(value: &Expr, ty: &Ty, types: &HashMap<&str, &Ty>) -> bool {
    use bunkai_decomp::ast::BinOp::*;
    match value {
        Expr::Var(src) => types.get(src.as_str()) == Some(&ty),
        Expr::Cast {
            ty: dest, signed, ..
        } => dest == ty && (*signed || matches!(ty, Ty::UInt(_))),
        // Smaller integers undergo promotion. Keep their assignment's truncation.
        Expr::Bin(Add | Sub | Mul | And | Or | Xor, lhs, rhs)
            if matches!(ty, Ty::Int(32 | 64) | Ty::UInt(32 | 64)) =>
        {
            matches!(&**lhs, Expr::Var(v) if types.get(v.as_str()) == Some(&ty))
                && (matches!(&**rhs, Expr::Var(v) if types.get(v.as_str()) == Some(&ty))
                    || matches!(&**rhs, Expr::Int(n) if i32::try_from(*n).is_ok()))
        }
        _ => false,
    }
}

// Exclude address-taking, effects, and conditional or potentially trapping evaluation.
fn simple(expr: &Expr) -> bool {
    use bunkai_decomp::ast::BinOp::*;
    let mut size = 0;
    let mut ok = true;
    expr.walk(&mut |e| {
        size += 1;
        ok &= matches!(
            e,
            Expr::Var(_)
                | Expr::Int(_)
                | Expr::Bool(_)
                | Expr::Cast { .. }
                | Expr::Un(..)
                | Expr::Bin(Add | Sub | Mul | And | Or | Xor | Eq | Ne, ..)
        );
    });
    ok && size <= 32
}
