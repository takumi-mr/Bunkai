//! Fold the stack temporaries of a decompiled Wasm basic block into the expressions that use them.
//!
//! The decompiler gives every pushed operand a variable (`s0_i32 = local_1; s1_i32 = 2; ..`).
//! Within one basic block the value pushed by an instruction is popped by exactly one later
//! instruction, so most of those variables can be written as one nested expression. A value is
//! only moved when nothing between its definition and its use can change the result: no write to
//! a variable it reads, no store or call past a memory read, and no side effect past another.
//! [`crate::wasm_flow`] does the same for the values that cross blocks.

use bunkai_decomp::ast::{BinOp, Expr, Stmt, Ty};
use std::collections::{HashMap, HashSet};

/// How much an expression depends on or changes the world beyond its operands.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Eff {
    /// computes from variables only and cannot trap
    Pure,
    /// reads memory or a global, or may trap
    Reads,
    /// a call, a store or anything unknown
    Effect,
}

/// Whether an expression of effect `moved` cannot be evaluated after / before one of `other`.
fn conflict(moved: Eff, other: Eff) -> bool {
    match moved {
        Eff::Pure => false,
        Eff::Reads => other == Eff::Effect,
        Eff::Effect => other != Eff::Pure,
    }
}

fn call_eff(callee: &Expr) -> Eff {
    let Expr::Global(name) = callee else {
        return Eff::Effect;
    };
    let Some(op) = name.strip_prefix("__wasm_") else {
        return Eff::Effect;
    };
    if op == "exception_value" {
        Eff::Pure
    } else if op.contains("store") {
        Eff::Effect
    } else if op.contains("load")
        || op.contains("div")
        || op.contains("rem")
        || (op.contains("trunc_f") && !op.contains("sat"))
    {
        Eff::Reads
    } else if [
        "i32_", "i64_", "f32_", "f64_", "v128_", "i8x16_", "i16x8_", "i32x4_", "i64x2_", "f32x4_",
        "f64x2_",
    ]
    .iter()
    .any(|ty| op.starts_with(ty))
    {
        Eff::Pure
    } else {
        Eff::Effect
    }
}

pub(crate) fn expr_eff(e: &Expr) -> Eff {
    let mut eff = Eff::Pure;
    e.walk(&mut |x| {
        let own = match x {
            Expr::Call { callee, .. } => call_eff(callee),
            Expr::Name(n) if n.starts_with("global_") => Eff::Reads,
            Expr::Deref { .. } => Eff::Reads,
            _ => Eff::Pure,
        };
        eff = eff.max(own);
    });
    eff
}

fn stmt_eff(s: &Stmt) -> Eff {
    match s {
        Stmt::Loc(_) => Eff::Pure,
        Stmt::Assign(_, e) | Stmt::Results(_, e) | Stmt::Expr(e) => expr_eff(e),
        _ => Eff::Effect,
    }
}

fn is_flat(s: &Stmt) -> bool {
    matches!(
        s,
        Stmt::Loc(_)
            | Stmt::Assign(..)
            | Stmt::Results(..)
            | Stmt::Expr(_)
            | Stmt::Store { .. }
            | Stmt::Return(_)
            | Stmt::Throw(_)
    )
}

/// How often `s` reads `var`.
pub(crate) fn reads_of(s: &Stmt, var: &str) -> usize {
    let mut n = 0;
    s.each_expr_shallow(&mut |e| {
        e.walk(&mut |x| {
            if matches!(x, Expr::Var(v) if v == var) {
                n += 1;
            }
        });
    });
    n
}

pub(crate) fn reads_var(e: &Expr, var: &str) -> bool {
    let mut found = false;
    e.walk(&mut |x| found |= matches!(x, Expr::Var(v) if v == var));
    found
}

pub(crate) fn defines(s: &Stmt, var: &str) -> bool {
    s.defines().any(|v| v == var)
}

/// Whether a variable stands for a slot of the operand stack (`s3_i32`), not for a local.
pub(crate) fn is_temporary(name: &str) -> bool {
    name.strip_prefix('s')
        .and_then(|rest| rest.split_once('_'))
        .is_some_and(|(slot, _)| slot.parse::<u32>().is_ok())
}

/// Visit `e` in evaluation order, counting the reads of `var` and noting whether anything that
/// runs before the first of them conflicts with moving an expression of effect `moved` there.
fn order(e: &Expr, var: &str, moved: Eff, before: &mut Eff, count: &mut usize, ok: &mut bool) {
    match e {
        Expr::Var(v) if v == var => {
            *count += 1;
            if conflict(moved, *before) {
                *ok = false;
            }
        }
        Expr::Cond(a, b, c) => {
            // the condition always runs, and before the rest
            order(a, var, moved, before, count, ok);
            // only one of the others does; a moved effect must not end up there
            let mut inner = 0;
            for x in [b, c] {
                x.walk(&mut |y| {
                    if matches!(y, Expr::Var(v) if v == var) {
                        inner += 1;
                    }
                });
            }
            if inner > 0 && moved != Eff::Pure {
                *ok = false;
            }
            *count += inner;
            *before = (*before).max(expr_eff(b)).max(expr_eff(c));
        }
        Expr::Call { callee, args } => {
            for a in args {
                order(a, var, moved, before, count, ok);
            }
            *before = (*before).max(call_eff(callee));
        }
        Expr::Un(_, a) | Expr::Cast { e: a, .. } => order(a, var, moved, before, count, ok),
        Expr::Bin(_, a, b) | Expr::PtrAdd(a, b) | Expr::Index(a, b) => {
            order(a, var, moved, before, count, ok);
            order(b, var, moved, before, count, ok);
        }
        Expr::Deref { ptr, .. } => {
            order(ptr, var, moved, before, count, ok);
            *before = (*before).max(Eff::Reads);
        }
        Expr::Name(n) if n.starts_with("global_") => *before = (*before).max(Eff::Reads),
        _ => {}
    }
}

/// Tells whether a variable belongs to a set.
type Vars<'a> = &'a dyn Fn(&str) -> bool;

/// Move the value `stmts[i]` assigns to a temporary into the statement that reads it, if that
/// is safe. The caller removes `stmts[i]` when this returns true.
fn inline(stmts: &mut [Stmt], i: usize, live: Vars<'_>) -> bool {
    let Stmt::Assign(t, e) = &stmts[i] else {
        return false;
    };
    if !is_temporary(t) {
        return false;
    }
    let (t, e) = (t.clone(), e.clone());
    let moved = expr_eff(&e);
    let mut vars = HashSet::new();
    e.walk(&mut |x| {
        if let Expr::Var(v) = x {
            vars.insert(v.clone());
        }
    });

    // the statement that reads it first; nothing in between may interfere
    let mut j = i + 1;
    loop {
        let Some(s) = stmts.get(j) else {
            return false;
        };
        if !is_flat(s) {
            return false;
        }
        if reads_of(s, &t) > 0 {
            break;
        }
        if defines(s, &t) || s.defines().any(|d| vars.contains(d)) || conflict(moved, stmt_eff(s)) {
            return false;
        }
        j += 1;
    }

    let (mut before, mut count, mut ok) = (Eff::Pure, 0, true);
    stmts[j].each_expr_shallow(&mut |x| order(x, &t, moved, &mut before, &mut count, &mut ok));
    if count != 1 || !ok {
        return false;
    }

    // nothing may read this value again
    let mut killed = defines(&stmts[j], &t);
    for s in &stmts[j + 1..] {
        if killed {
            break;
        }
        if reads_of(s, &t) > 0 {
            return false;
        }
        killed = defines(s, &t);
    }
    if !killed && live(&t) {
        return false;
    }

    let mut done = false;
    stmts[j].each_expr_mut(&mut |x| {
        x.walk_mut(&mut |y| {
            if !done && matches!(y, Expr::Var(v) if *v == t) {
                *y = e.clone();
                done = true;
            }
        });
    });
    done
}

/// The value of `(int32_t)0xffffffff`, when it is an `int`: that is signed without the cast.
fn signed_constant(e: &Expr) -> Option<i128> {
    let Expr::Cast {
        ty: Ty::Int(bits @ (32 | 64)),
        signed: true,
        e,
    } = e
    else {
        return None;
    };
    let Expr::Int(v) = **e else { return None };
    let sign = 1i128 << (bits - 1);
    let v = ((v & ((1i128 << bits) - 1)) ^ sign) - sign;
    (v.abs() < 1 << 31).then_some(v)
}

/// Evaluate what became constant once its operands were folded in (`2 & 31`, `(uint64_t)1`,
/// `x < (int32_t)0xffffffff`).
fn fold_constants(s: &mut Stmt) {
    s.each_expr_mut(&mut |e| {
        e.walk_mut(&mut |x| {
            if let Expr::Bin(BinOp::SLt | BinOp::SLe | BinOp::SGt | BinOp::SGe, a, b) = x {
                for side in [a, b] {
                    if let Some(v) = signed_constant(side) {
                        **side = Expr::Int(v);
                    }
                }
            }
            let folded = match x {
                Expr::Bin(BinOp::And, a, b) => match (&**a, &**b) {
                    (Expr::Int(a), Expr::Int(b)) => Some(a & b),
                    _ => None,
                },
                Expr::Cast {
                    ty: Ty::UInt(bits @ (32 | 64)),
                    e,
                    ..
                } => match **e {
                    Expr::Int(v) if v >= 0 => Some(v & ((1i128 << *bits) - 1)),
                    _ => None,
                },
                _ => None,
            };
            if let Some(v) = folded {
                *x = Expr::Int(v);
            }
        });
    });
}

/// `local.tee` writes a local and leaves the value on the stack, so the temporary is read again
/// later. Until either is overwritten the local holds the same value: read that instead, which
/// leaves the temporary with the one read that `inline` can fold.
fn read_tee_locals(stmts: &mut [Stmt]) {
    for i in 0..stmts.len() {
        let Stmt::Assign(local, Expr::Var(temp)) = &stmts[i] else {
            continue;
        };
        let (local, temp) = (local.clone(), temp.clone());
        if !is_temporary(&temp) || is_temporary(&local) {
            continue;
        }
        for s in &mut stmts[i + 1..] {
            if !is_flat(s) {
                break;
            }
            s.each_expr_mut(&mut |e| {
                e.walk_mut(&mut |x| {
                    if matches!(x, Expr::Var(v) if *v == temp) {
                        *x = Expr::Var(local.clone());
                    }
                });
            });
            if defines(s, &temp) || defines(s, &local) {
                break;
            }
        }
    }
}

/// `local = temp; local = f(local);` with a later read of the temporary: the local only repeats
/// it until it is overwritten, so read the temporary and drop the copy.
fn drop_short_copies(stmts: &mut Vec<Stmt>, live: Vars<'_>, caught: Vars<'_>) {
    let mut i = 0;
    while i < stmts.len() {
        i += 1;
        let at = i - 1;
        let Stmt::Assign(local, Expr::Var(temp)) = &stmts[at] else {
            continue;
        };
        if !is_temporary(temp) || is_temporary(local) || caught(local) {
            continue;
        }
        let (local, temp) = (local.clone(), temp.clone());
        let Some(end) = stmts[i..].iter().position(|s| defines(s, &local)) else {
            continue;
        };
        let end = i + end;
        if !stmts[i..=end].iter().all(is_flat) || stmts[i..end].iter().any(|s| defines(s, &temp)) {
            continue;
        }
        let mut needed = live(&temp);
        for s in stmts[end..].iter().rev() {
            needed = needed && !defines(s, &temp) || reads_of(s, &temp) > 0;
        }
        if !needed {
            continue;
        }
        for s in &mut stmts[i..=end] {
            s.each_expr_mut(&mut |e| {
                e.walk_mut(&mut |x| {
                    if matches!(x, Expr::Var(v) if *v == local) {
                        *x = Expr::Var(temp.clone());
                    }
                });
            });
        }
        stmts.remove(at);
        i = at;
    }
}

/// Drop the values that nothing reads. What may trap or has an effect stays, without a name.
fn drop_unused(stmts: &mut Vec<Stmt>, has_tail: bool, live: Vars<'_>, caught: Vars<'_>) {
    // whether a temporary is read later; `live` tells it for the ones that are not here yet
    let mut read: HashMap<String, bool> = HashMap::new();
    let end = stmts.len() - usize::from(has_tail);
    for i in (0..stmts.len()).rev() {
        if i < end
            && let Stmt::Assign(t, e) = &stmts[i]
            && is_temporary(t)
            && !read.get(t).copied().unwrap_or_else(|| live(t))
            && !caught(t)
        {
            if expr_eff(e) == Eff::Pure {
                stmts.remove(i);
                continue;
            }
            stmts[i] = Stmt::Expr(e.clone());
        }
        let s = &stmts[i];
        for v in s.defines().filter(|v| is_temporary(v)) {
            read.insert(v.clone(), false);
        }
        s.each_expr_shallow(&mut |e| {
            e.walk(&mut |x| {
                if let Expr::Var(v) = x
                    && is_temporary(v)
                {
                    read.insert(v.clone(), true);
                }
            });
        });
    }
}

/// Fold the temporaries of one block. With `has_tail`, the last statement is what the block ends
/// with (a branch condition, a switch value, a return): it reads temporaries too, and stays.
/// `live` are the variables read after the block, `caught` those of them that the clauses of a
/// `try` around the block read: a call anywhere in the block can lead there.
pub(crate) fn block(stmts: &mut Vec<Stmt>, has_tail: bool, live: Vars<'_>, caught: Vars<'_>) {
    read_tee_locals(stmts);
    drop_short_copies(stmts, live, caught);
    let mut i = stmts.len() - usize::from(has_tail);
    while i > 0 {
        i -= 1;
        if inline(stmts, i, live) {
            stmts.remove(i);
        }
    }
    drop_unused(stmts, has_tail, live, caught);
    stmts.iter_mut().for_each(fold_constants);
}
