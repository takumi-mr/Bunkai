//! Decompile JVM bytecode to Java-like code.
//!
//! The operand stack is simulated block by block to get expressions and
//! statements; `bunkai-decomp` then rebuilds the control structure. This does
//! not go through LLVM: Java code may throw where machine code would be
//! undefined (division by zero, `null`), so nothing is reordered or dropped.
//!
//! `try` statements come from the exception table. If the structure found would not
//! cover exactly what the table says, handlers follow the method body instead,
//! each with a comment that tells what it covers.

mod cleanup;
mod dalvik;
mod exceptions;
mod print;
mod reach;
mod simulate;
mod types;

use bunkai_core::{Function, Program};
use bunkai_decomp::ast;
use bunkai_decomp::cfg::Cfg;
use bunkai_decomp::structure::{opt, prune_labels};
use bunkai_decomp::structurize::{Exit, Region, Source, Structurizer};
use simulate::{Try, TryKind};
use std::collections::{HashMap, HashSet};

pub use print::print;

/// A decompiled method.
pub struct Method {
    /// `function.name` is the method name as it is declared (the class name for constructors)
    pub function: ast::Function,
    /// access modifiers, e.g. `public static`
    pub modifiers: String,
    /// Exception types in declaration order.
    pub exceptions: Vec<String>,
}

struct Blocks {
    blocks: Vec<simulate::Block>,
    tries: Vec<Try>,
    throwing: Vec<bool>,
    /// the first of the nodes that stand for `tries`
    nodes: usize,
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
            Exit::Region { body, handlers } => Exit::Region {
                body: *body,
                handlers: handlers.clone(),
            },
            Exit::Leave => Exit::Leave,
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

    fn region(&self, b: usize) -> Option<Region> {
        let covered = self.tries.get(b.checked_sub(self.nodes)?)?.covered.clone();
        // what cannot throw behaves the same inside
        let allowed = (0..covered.len())
            .map(|b| covered[b] || !self.throwing.get(b).copied().unwrap_or(true))
            .collect();
        Some(Region { covered, allowed })
    }

    fn wrap(&mut self, b: usize, body: Vec<ast::Stmt>, arms: Vec<Vec<ast::Stmt>>) -> ast::Stmt {
        let mut arms = arms.into_iter();
        match &self.tries[b - self.nodes].kind {
            TryKind::Catch(clauses) => ast::Stmt::Try {
                body,
                catches: clauses
                    .iter()
                    .zip(arms)
                    .map(|((_, types), body)| ast::Catch {
                        types: types.clone(),
                        var: String::new(),
                        body,
                    })
                    .collect(),
                finally: vec![],
            },
            TryKind::Finally(_) => ast::Stmt::Try {
                body,
                catches: vec![],
                finally: arms.next().unwrap_or_default(),
            },
            TryKind::Synchronized(lock) => ast::Stmt::Synchronized {
                lock: lock.clone(),
                body,
            },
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
    expressions(p, f, renamed)?.structure(p, f, renamed)
}

/// Expressions in the original control flow, before folding exception regions.
#[derive(Clone)]
pub struct Expressions(simulate::Simulated);

/// Recover expressions from JVM stack operations or Dalvik registers.
pub fn expressions(
    p: &Program,
    f: &Function,
    renamed: &dyn Fn(u64) -> Option<String>,
) -> Result<Expressions, String> {
    if p.bin.dex.is_some() {
        dalvik::expressions(p, f, renamed)
    } else {
        simulate::run(p, f, renamed, None)
    }
    .map(Expressions)
}

impl Expressions {
    /// Recover exception regions and structure the same method with the same names.
    pub fn structure(
        self,
        p: &Program,
        f: &Function,
        renamed: &dyn Fn(u64) -> Option<String>,
    ) -> Result<Method, String> {
        // Prove branches on the original code, where each copy of a finally runs.
        let decisions = reach::decide(f, &self.0);
        let first = p.bin.handlers.partition_point(|h| h.start < f.addr);
        let end = f.blocks.iter().map(|b| b.end).max().unwrap_or(f.addr);
        let handlers: Vec<_> = p.bin.handlers[first..]
            .iter()
            .take_while(|h| h.start < end)
            .collect();
        if !handlers.is_empty() {
            if p.bin.dex.is_some() {
                if let Some(method) = dalvik::recover(p, f, renamed, &handlers, &decisions) {
                    return Ok(method);
                }
            } else if let Some(plan) = exceptions::analyze(f, &handlers)
                && let Ok(sim) = simulate::run(p, f, renamed, Some(&plan))
                && let Ok(Some(method)) = finish(sim, &decisions)
            {
                return Ok(method);
            }
        }
        // Keep the handlers separate if no plan covers exactly the protected code.
        finish(self.0, &decisions)?.ok_or_else(|| "cannot structure the method".into())
    }
}

/// Structure the blocks of a simulated method and print them as a method.
fn finish(
    mut sim: simulate::Simulated,
    decisions: &[Option<bunkai_decomp::reach::Decision>],
) -> Result<Option<Method>, String> {
    let pruned = reach::apply(&mut sim, decisions);
    let to = cleanup::thread_jumps(&mut sim.blocks);
    for t in &mut sim.tries {
        if t.covered[to[t.entry]] {
            t.entry = to[t.entry];
        }
        // all that is left of the handler's first block may be a jump
        if let TryKind::Finally(h) = &mut t.kind {
            *h = to[*h];
        }
    }
    let mut roots = vec![sim.entry];
    roots.extend(sim.handlers.iter().map(|h| h.0));
    for t in &sim.tries {
        match &t.kind {
            TryKind::Catch(clauses) => roots.extend(clauses.iter().map(|c| c.0)),
            TryKind::Finally(h) => roots.push(*h),
            TryKind::Synchronized(_) => {}
        }
        roots.push(t.entry);
    }
    let same = |a: usize, b: usize| sim.tries.iter().all(|t| t.covered[a] == t.covered[b]);
    cleanup::merge_conditions(&mut sim.blocks, &roots, &same);
    let real = sim.blocks.len();
    let nodes = cleanup::add_regions(&mut sim.blocks, &mut sim.entry, &mut sim.tries);
    let succs: Vec<Vec<usize>> = sim.blocks.iter().map(|b| b.succs()).collect();
    let mut source = Blocks {
        blocks: sim.blocks,
        tries: sim.tries,
        throwing: sim.throwing,
        nodes: real,
    };
    let mut structurizer = Structurizer::new(Cfg::rooted(&succs, sim.entry));
    let mut body = structurizer.run(&mut source, sim.entry);
    if !nodes.is_empty() && !faithful(&structurizer, &source, &succs, sim.entry, pruned) {
        return Ok(None);
    }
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
    join_finally(&mut body);
    let caught = name_catches(&mut body);
    let reads = count_reads(&body);
    return_directly(&mut body, &reads);
    fold_conditionals(&mut body, &sim.stack_vars, &reads);
    let types: HashMap<&str, &str> = sim
        .params
        .iter()
        .chain(&sim.locals)
        .map(|(n, t)| (n.as_str(), t.as_str()))
        .collect();
    numbers_from_booleans(&mut body, &types);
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
                });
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
        // a `catch` clause declares its variable itself
        .filter(|(n, _)| used.contains(n) && !caught.contains(n))
        .collect();
    let slots: HashMap<String, String> = sim.slots;
    let mut slots: Vec<(String, String)> = slots
        .into_iter()
        .filter(|(v, _)| used.contains(v) || sim.params.iter().any(|p| p.0 == *v))
        .collect();
    slots.sort();
    Ok(Some(Method {
        function: ast::Function {
            name: sim.name,
            // constructors and initializers have none
            ret: ast::Ty::Other(if sim.ret.is_empty() {
                String::new()
            } else {
                types::name(&sim.ret)
            }),
            params: declare(sim.params),
            variadic: false,
            locals: declare(locals),
            slots,
            body,
            structs: vec![],
            reaches: Default::default(),
        },
        modifiers: sim.modifiers,
        exceptions: sim.exceptions,
    }))
}

/// Whether every block that can throw ended up inside exactly the statements that
/// cover it. `pruned`: some code was proven not to run.
fn faithful(
    s: &Structurizer,
    source: &Blocks,
    succs: &[Vec<usize>],
    entry: usize,
    pruned: bool,
) -> bool {
    let mut seen = vec![false; succs.len()];
    let mut work = vec![entry];
    while let Some(b) = work.pop() {
        if !std::mem::replace(&mut seen[b], true) {
            work.extend(&succs[b]);
        }
    }
    (0..succs.len()).all(|b| {
        let node = b >= source.nodes;
        if !seen[b] || !(node || source.throwing[b]) {
            // a statement nothing enters would be lost, unless it is dead code
            return seen[b] || !node || pruned;
        }
        let inside = s.regions_of(b);
        s.is_emitted(b)
            && (node
                || source
                    .tries
                    .iter()
                    .enumerate()
                    .all(|(k, t)| t.covered[b] == inside.contains(&(source.nodes + k))))
    })
}

/// `try { try { .. } catch .. } finally ..` is one statement.
fn join_finally(body: &mut [ast::Stmt]) {
    use ast::Stmt;
    for s in body.iter_mut() {
        for b in s.blocks_mut() {
            join_finally(b);
        }
        let Stmt::Try {
            body,
            catches,
            finally,
        } = s
        else {
            continue;
        };
        let mut real = body.iter().filter(|s| !matches!(s, Stmt::Loc(_)));
        let alone = matches!(
            (real.next(), real.next()),
            (Some(Stmt::Try { finally, .. }), None) if finally.is_empty()
        );
        if !catches.is_empty() || finally.is_empty() || !alone {
            continue;
        }
        let inner = std::mem::take(body)
            .into_iter()
            .find(|s| matches!(s, Stmt::Try { .. }));
        if let Some(Stmt::Try {
            body: b,
            catches: c,
            ..
        }) = inner
        {
            (*body, *catches) = (b, c);
        }
    }
}

/// How often `v` is assigned or read in `body`.
fn mentions(body: &[ast::Stmt], v: &str) -> usize {
    let mut n = 0;
    for s in body {
        s.walk(&mut |x| {
            n += x.defines().filter(|d| *d == v).count();
            x.each_expr_shallow(&mut |e| {
                e.walk(&mut |y| n += usize::from(matches!(y, ast::Expr::Var(a) if a == v)));
            });
        });
    }
    n
}

/// The variable a handler stores the exception to, if it starts that way.
fn caught_variable(body: &[ast::Stmt]) -> Option<(usize, &String)> {
    use ast::{Expr, Stmt};
    let (at, first) = body
        .iter()
        .enumerate()
        .find(|(_, s)| !matches!(s, Stmt::Loc(_)))?;
    match first {
        Stmt::Assign(v, Expr::Name(n)) if n == "exception" => Some((at, v)),
        _ => None,
    }
}

/// Give the `catch` clauses their variables: the local the handler stores the
/// exception to, unless that is used elsewhere too. Returns those locals.
fn name_catches(body: &mut [ast::Stmt]) -> HashSet<String> {
    use ast::{Expr, Stmt};
    // local -> how often the clauses that store to it mention it
    let mut inside: HashMap<String, usize> = HashMap::new();
    for s in body.iter() {
        s.walk(&mut |x| {
            if let Stmt::Try { catches, .. } = x {
                for c in catches {
                    if let Some((_, v)) = caught_variable(&c.body) {
                        *inside.entry(v.clone()).or_default() += mentions(&c.body, v);
                    }
                }
            }
        });
    }
    let own: HashSet<String> = inside
        .into_iter()
        .filter(|(v, n)| mentions(body, v) == *n)
        .map(|x| x.0)
        .collect();

    fn name(body: &mut [Stmt], own: &HashSet<String>, count: &mut usize) {
        for s in body.iter_mut() {
            for b in s.blocks_mut() {
                name(b, own, count);
            }
            if let Stmt::Try { catches, .. } = s {
                for c in catches {
                    let local = caught_variable(&c.body)
                        .filter(|(_, v)| own.contains(*v))
                        .map(|(at, v)| (at, v.clone()));
                    c.var = match local {
                        Some((at, v)) => {
                            c.body.remove(at);
                            v
                        }
                        None => {
                            *count += 1;
                            match *count {
                                1 => "ex".to_string(),
                                n => format!("ex{n}"),
                            }
                        }
                    };
                    let var = c.var.clone();
                    for s in &mut c.body {
                        s.each_expr_mut(&mut |e| {
                            e.walk_mut(&mut |x| {
                                if matches!(x, Expr::Name(n) if n == "exception") {
                                    *x = Expr::Name(var.clone());
                                }
                            });
                        });
                    }
                }
            }
        }
    }
    name(body, &own, &mut 0);
    own
}

/// `v = x; return v;` is `return x;` for a variable nothing else reads: a `try`
/// keeps the value this way while the `finally` copy runs.
fn return_directly(body: &mut Vec<ast::Stmt>, reads: &HashMap<String, usize>) {
    use ast::Stmt;
    for s in body.iter_mut() {
        for b in s.blocks_mut() {
            return_directly(b, reads);
        }
    }
    let mut i = 0;
    while i < body.len() {
        let next = (i + 1..body.len()).find(|&k| !matches!(body[k], Stmt::Loc(_)));
        if let (Stmt::Assign(v, value), Some(k)) = (&body[i], next)
            && let Stmt::Return(Some(returned)) = &body[k]
            && reads.get(v) == Some(&1)
            && let Some(value) = returned_value(returned, v, value)
        {
            body[k] = Stmt::Return(Some(value));
            body.remove(i);
        } else {
            i += 1;
        }
    }
}

/// What `return returned` gives right after `v = value`, if it can be written.
fn returned_value(returned: &ast::Expr, v: &str, value: &ast::Expr) -> Option<ast::Expr> {
    use ast::{BinOp, Expr};
    match returned {
        Expr::Var(r) if r == v => Some(value.clone()),
        // a `boolean` kept in an `int` slot
        Expr::Bin(BinOp::Ne, a, zero)
            if matches!(&**a, Expr::Var(r) if r == v) && **zero == Expr::Int(0) =>
        {
            match value {
                Expr::Int(n @ (0 | 1)) => Some(Expr::Bool(*n == 1)),
                _ => None,
            }
        }
        _ => None,
    }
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
                });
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
                (Expr::Bool(true), Expr::Bool(false)) => cond.clone(),
                (Expr::Bool(false), Expr::Bool(true)) => {
                    bunkai_decomp::structure::negate(cond.clone())
                }
                // numbers stay numbers: where a `boolean` is wanted it is `!= 0`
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
                    Stmt::Return(_)
                        | Stmt::Assign(..)
                        | Stmt::Expr(_)
                        | Stmt::Store { .. }
                        | Stmt::Synchronized { .. }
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
                    && let Some(condition) = as_condition(&value)
                {
                    *x = if *op == BinOp::Ne {
                        condition
                    } else {
                        bunkai_decomp::structure::negate(condition)
                    };
                } else if matches!(x, Expr::Var(n) if *n == v) {
                    *x = value.clone();
                }
            });
        });
        body.remove(i);
    }
}

/// The bytecode mixes `boolean` and `int`; Java does not: a condition kept in an
/// `int` variable is `c ? 1 : 0`.
fn numbers_from_booleans(body: &mut [ast::Stmt], types: &HashMap<&str, &str>) {
    use ast::{Expr, Stmt};
    for s in body.iter_mut() {
        for b in s.blocks_mut() {
            numbers_from_booleans(b, types);
        }
        let Stmt::Assign(v, e) = s else {
            continue;
        };
        let number = matches!(types.get(v.as_str()), Some(&("I" | "J" | "B" | "S" | "C")));
        let boolean = match &*e {
            Expr::Bool(_) => true,
            Expr::Var(a) => types.get(a.as_str()) == Some(&"Z"),
            other => is_condition(other),
        };
        if number && boolean {
            let value = std::mem::replace(e, Expr::Int(0));
            *e = match value {
                Expr::Bool(b) => Expr::Int(b.into()),
                c => Expr::Cond(Box::new(c), Box::new(Expr::Int(1)), Box::new(Expr::Int(0))),
            };
        }
    }
}

/// The condition `e != 0` stands for, if there is a plainer way to write it.
fn as_condition(e: &ast::Expr) -> Option<ast::Expr> {
    use ast::Expr;
    match e {
        Expr::Cond(c, a, b) => match (&**a, &**b) {
            (Expr::Int(1), Expr::Int(0)) => Some((**c).clone()),
            (Expr::Int(0), Expr::Int(1)) => Some(bunkai_decomp::structure::negate((**c).clone())),
            _ => None,
        },
        e => is_condition(e).then(|| e.clone()),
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
