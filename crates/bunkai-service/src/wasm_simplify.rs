//! Fold the stack temporaries of a decompiled Wasm basic block into the expressions that use them.
//!
//! The decompiler gives every pushed operand a variable (`s0_i32 = local_1; s1_i32 = 2; ..`).
//! Within one basic block the value pushed by an instruction is popped by exactly one later
//! instruction, so most of those variables can be written as one nested expression. A value is
//! only moved when nothing between its definition and its use can change the result: no write to
//! a variable it reads, no store or call past a memory read, and no side effect past another.

use bunkai_decomp::ast::{BinOp, Expr, Stmt, Ty};
use std::collections::HashSet;

/// How much an expression depends on or changes the world beyond its operands.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Eff {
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
    } else if ["i32_", "i64_", "f32_", "f64_"]
        .iter()
        .any(|ty| op.starts_with(ty))
    {
        Eff::Pure
    } else {
        Eff::Effect
    }
}

fn expr_eff(e: &Expr) -> Eff {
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

fn reads_of(s: &Stmt, var: &str) -> usize {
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

/// Whether `s` assigns the stack slot `k` (under any type: a slot is reused for other types).
fn defines_slot(s: &Stmt, k: u32) -> bool {
    s.defines().any(|v| slot(v) == Some(k))
}

/// The slot of a stack temporary (`s3_i32` is slot 3).
fn slot(name: &str) -> Option<u32> {
    let rest = name.strip_prefix('s')?;
    let (digits, _) = rest.split_once('_')?;
    digits.parse().ok()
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
            // a `select` evaluates all three operands; a moved effect must not end up in one
            let mut inner = 0;
            for x in [a, b, c] {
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
            *before = (*before).max(expr_eff(e));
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

/// Move the value `stmts[i]` assigns to a temporary into the statement that reads it, if that
/// is safe. The caller removes `stmts[i]` when this returns true.
fn inline(stmts: &mut [Stmt], i: usize, live: u32, edge_reads: &HashSet<String>) -> bool {
    let Stmt::Assign(t, e) = &stmts[i] else {
        return false;
    };
    let Some(k) = slot(t) else {
        return false;
    };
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
        if defines_slot(s, k)
            || s.defines().any(|d| vars.contains(d))
            || conflict(moved, stmt_eff(s))
        {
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
    let mut killed = defines_slot(&stmts[j], k);
    for s in &stmts[j + 1..] {
        if killed {
            break;
        }
        if reads_of(s, &t) > 0 {
            return false;
        }
        killed = defines_slot(s, k);
    }
    if !killed && (k < live || edge_reads.contains(&t)) {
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
        let Some(k) = slot(&temp) else {
            continue;
        };
        if slot(&local).is_some() {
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
            if defines_slot(s, k) || s.defines().any(|d| *d == local) {
                break;
            }
        }
    }
}

/// Fold the temporaries of one block. `tail` is what the block ends with (a branch condition,
/// a switch value, a return, as a statement) and reads temporaries too. `live` is the stack height at the end:
/// the slots below it carry values into the next block. `edge_reads` are the variables the
/// edges out of the block copy.
pub(crate) fn block(
    stmts: &mut Vec<Stmt>,
    tail: Option<Stmt>,
    live: u32,
    edge_reads: &HashSet<String>,
) -> Option<Stmt> {
    let has_tail = tail.is_some();
    if let Some(t) = tail {
        stmts.push(t);
    }
    read_tee_locals(stmts);
    let mut i = stmts.len() - usize::from(has_tail);
    while i > 0 {
        i -= 1;
        if inline(stmts, i, live, edge_reads) {
            stmts.remove(i);
        }
    }
    stmts.iter_mut().for_each(fold_constants);
    if has_tail { stmts.pop() } else { None }
}
