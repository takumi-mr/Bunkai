//! Decompile JVM bytecode to Java-like code.
//!
//! The operand stack is simulated block by block to get expressions and
//! statements; `bunkai-decomp` then rebuilds the control structure. This does
//! not go through LLVM: Java code may throw where machine code would be
//! undefined (division by zero, `null`), so nothing is reordered or dropped.
//!
//! `try` / `catch` is not rebuilt yet: handlers follow the method body, each
//! with a comment that tells what it covers.

mod cleanup;
mod print;
mod simulate;
mod types;

use bunkai_core::{Function, Program};
use bunkai_decomp::ast;
use bunkai_decomp::cfg::Cfg;
use bunkai_decomp::structure::{opt, prune_labels};
use bunkai_decomp::structurize::{Exit, Source, Structurizer};
use std::collections::{HashMap, HashSet};

pub use print::print;

/// A decompiled method.
pub struct Method {
    /// `function.name` is the method name as it is declared (the class name for constructors)
    pub function: ast::Function,
    /// access modifiers, e.g. `public static`
    pub modifiers: String,
}

struct Blocks {
    blocks: Vec<simulate::Block>,
}

impl Source for Blocks {
    fn label(&self, b: usize) -> String {
        format!("loc_{:x}", self.blocks[b].addr)
    }

    fn block(&mut self, b: usize) -> Vec<ast::Stmt> {
        self.blocks[b].stmts.clone()
    }

    fn exit(&mut self, b: usize) -> (Option<u32>, Exit) {
        let block = &self.blocks[b];
        let exit = match &block.exit {
            Exit::End(s) => Exit::End(s.clone()),
            Exit::Jump(t) => Exit::Jump(*t),
            Exit::Branch { cond, then, els } => Exit::Branch {
                cond: cond.clone(),
                then: *then,
                els: *els,
            },
            Exit::Switch { value, groups } => Exit::Switch {
                value: value.clone(),
                groups: groups.clone(),
            },
        };
        (block.loc, exit)
    }

    /// A block that only leaves with a constant or a variable is repeated instead.
    fn tiny_exit(&mut self, b: usize) -> Option<ast::Stmt> {
        let block = &self.blocks[b];
        match &block.exit {
            Exit::End(s) if block.stmts.is_empty() => {
                let mut simple = true;
                s.each_expr_shallow(&mut |e| simple &= !e.has_call());
                simple.then(|| s.clone())
            }
            _ => None,
        }
    }
}

/// Decompile the method `f`. `renamed` gives the names the user (or a model) chose
/// for addresses of the image.
pub fn decompile(
    p: &Program,
    f: &Function,
    renamed: &dyn Fn(u64) -> Option<String>,
) -> Result<Method, String> {
    let mut sim = simulate::run(p, f, renamed)?;
    cleanup::thread_jumps(&mut sim.blocks);
    let mut roots = vec![sim.entry];
    roots.extend(sim.handlers.iter().map(|h| h.0));
    cleanup::merge_conditions(&mut sim.blocks, &roots);
    let succs: Vec<Vec<usize>> = sim.blocks.iter().map(|b| b.succs()).collect();
    let mut source = Blocks { blocks: sim.blocks };
    let mut structurizer = Structurizer::new(Cfg::rooted(&succs, sim.entry));
    let mut body = structurizer.run(&mut source, sim.entry);
    for (target, caught) in sim.handlers {
        if structurizer.is_emitted(target) {
            body.push(ast::Stmt::Comment(format!(
                "{caught}: at {}",
                source.label(target)
            )));
            // keep the label the comment points to
            continue;
        }
        body.push(ast::Stmt::Comment(caught));
        structurizer.set_cfg(Cfg::rooted(&succs, target));
        body.extend(structurizer.run(&mut source, target));
    }
    cleanup::drop_fallthrough_gotos(&mut body, None);
    let mut body = opt(body);
    cleanup::drop_fallthrough_gotos(&mut body, None);
    let mut targets = HashSet::new();
    for s in &body {
        s.walk(&mut |x| {
            if let ast::Stmt::Goto(l) = x {
                targets.insert(l.clone());
            }
        });
    }
    prune_labels(&mut body, &targets);
    let reads = count_reads(&body);
    fold_conditionals(&mut body, &sim.stack_vars, &reads);
    if matches!(body.last(), Some(ast::Stmt::Return(None))) {
        body.pop();
    }
    if let Some(copy) = sim.this_copy {
        let this = ast::Expr::Name("this".into());
        body.insert(0, ast::Stmt::Assign(copy, this));
    }

    let mut used = HashSet::new();
    for s in &body {
        s.walk(&mut |x| {
            used.extend(x.defines().cloned());
            x.each_expr_shallow(&mut |e| {
                e.walk(&mut |y| {
                    if let ast::Expr::Var(v) = y {
                        used.insert(v.clone());
                    }
                })
            });
        });
    }
    let declare = |vars: Vec<(String, String)>| -> Vec<(String, ast::Ty)> {
        vars.into_iter()
            .map(|(n, t)| (n, ast::Ty::Other(types::name(&t))))
            .collect()
    };
    let locals: Vec<(String, String)> = sim
        .locals
        .into_iter()
        .filter(|(n, _)| used.contains(n))
        .collect();
    let slots: HashMap<String, String> = sim.slots;
    let mut slots: Vec<(String, String)> = slots
        .into_iter()
        .filter(|(v, _)| used.contains(v) || sim.params.iter().any(|p| p.0 == *v))
        .collect();
    slots.sort();
    Ok(Method {
        function: ast::Function {
            name: sim.name,
            // constructors and initializers have none
            ret: ast::Ty::Other(if sim.ret.is_empty() {
                String::new()
            } else {
                types::name(&sim.ret)
            }),
            params: declare(sim.params),
            locals: declare(locals),
            slots,
            body,
            structs: vec![],
        },
        modifiers: sim.modifiers,
    })
}

/// How often each variable is read, in the whole method.
fn count_reads(body: &[ast::Stmt]) -> HashMap<String, usize> {
    let mut reads = HashMap::new();
    for s in body {
        s.walk(&mut |x| {
            x.each_expr_shallow(&mut |e| {
                e.walk(&mut |y| {
                    if let ast::Expr::Var(v) = y {
                        *reads.entry(v.clone()).or_default() += 1;
                    }
                })
            });
        });
    }
    reads
}

/// `if (c) { s = a; } else { s = b; }` for a value kept on the stack is `c ? a : b`;
/// when the next statement is its only reader, it moves there.
fn fold_conditionals(
    body: &mut Vec<ast::Stmt>,
    stack: &HashSet<String>,
    reads: &HashMap<String, usize>,
) {
    use ast::{BinOp, Expr, Stmt};
    for s in body.iter_mut() {
        for b in s.blocks_mut() {
            fold_conditionals(b, stack, reads);
        }
    }
    /// The only statement of an arm, ignoring location markers.
    fn only(arm: &[Stmt]) -> Option<(&String, &Expr)> {
        let mut real = arm.iter().filter(|s| !matches!(s, Stmt::Loc(_)));
        match (real.next(), real.next()) {
            (Some(Stmt::Assign(v, e)), None) => Some((v, e)),
            _ => None,
        }
    }
    for s in body.iter_mut() {
        if let Stmt::If { cond, then, els } = s
            && let (Some((a, x)), Some((b, y))) = (only(then), only(els))
            && a == b
            && stack.contains(a)
        {
            let value = match (x, y) {
                (Expr::Int(1), Expr::Int(0)) | (Expr::Bool(true), Expr::Bool(false)) => {
                    cond.clone()
                }
                (Expr::Int(0), Expr::Int(1)) | (Expr::Bool(false), Expr::Bool(true)) => {
                    bunkai_decomp::structure::negate(cond.clone())
                }
                _ => Expr::Cond(
                    Box::new(cond.clone()),
                    Box::new(x.clone()),
                    Box::new(y.clone()),
                ),
            };
            *s = Stmt::Assign(a.clone(), value);
        }
    }
    let mut i = 0;
    while i < body.len() {
        let Stmt::Assign(v, value) = &body[i] else {
            i += 1;
            continue;
        };
        let (v, value) = (v.clone(), value.clone());
        let next = (i + 1..body.len()).find(|&k| !matches!(body[k], Stmt::Loc(_)));
        let moves = stack.contains(&v)
            && reads.get(&v) == Some(&1)
            && next.is_some_and(|k| {
                let mut here = false;
                if matches!(
                    body[k],
                    Stmt::Return(_) | Stmt::Assign(..) | Stmt::Expr(_) | Stmt::Store { .. }
                ) {
                    body[k].each_expr_shallow(&mut |e| here |= e.reads(&v));
                }
                here
            });
        let Some(k) = next.filter(|_| moves) else {
            i += 1;
            continue;
        };
        body[k].each_expr_mut(&mut |e| {
            e.walk_mut(&mut |x| {
                // `(c) != 0` of a condition kept as an int is `c`
                if let Expr::Bin(op @ (BinOp::Ne | BinOp::Eq), a, b) = x
                    && matches!(&**a, Expr::Var(n) if *n == v)
                    && matches!(**b, Expr::Int(0))
                    && is_condition(&value)
                {
                    *x = if *op == BinOp::Ne {
                        value.clone()
                    } else {
                        bunkai_decomp::structure::negate(value.clone())
                    };
                } else if matches!(x, Expr::Var(n) if *n == v) {
                    *x = value.clone();
                }
            })
        });
        body.remove(i);
    }
}

fn is_condition(e: &ast::Expr) -> bool {
    use ast::{BinOp, Expr, UnOp};
    match e {
        Expr::Un(UnOp::LNot, _) | Expr::InstanceOf(..) => true,
        Expr::Bin(op, ..) => op.negated().is_some() || matches!(op, BinOp::LAnd | BinOp::LOr),
        _ => false,
    }
}
