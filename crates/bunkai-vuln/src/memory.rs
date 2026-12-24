//! Detectors about the life and the size of heap memory: a block that is used or freed after it
//! was freed (CWE-416 / CWE-415), and a size that wraps around when it is computed (CWE-190).
//!
//! Both read the optimized IR: a pointer is one SSA value for as long as it is not assigned a
//! new one, so "the same pointer" needs no alias analysis, only the casts it went through.

use crate::detectors::{DEPTH, Hit, base, calls, finding, path_of, step, taint};
use crate::{Detector, Finding, IrContext, RuleMeta, Severity, StepKind};
use bunkai_decomp::ast::Ty;
use bunkai_decomp::ir::{Inst, Op, Term, Value};
use std::collections::{HashMap, HashSet};

/// Functions that give a block back. `ZdlPv` is `operator delete(void *)`.
const FREES: &[&str] = &["free", "cfree", "ZdlPv", "ZdaPv", "ZdlPvm", "ZdaPvm"];

/// Library functions that read through a pointer argument: (callee, index of the pointer).
const READERS: &[(&str, usize)] = &[
    ("strlen", 0),
    ("strcpy", 1),
    ("strcat", 1),
    ("strcmp", 0),
    ("strncmp", 0),
    ("strchr", 0),
    ("strdup", 0),
    ("puts", 0),
    ("fputs", 0),
    ("printf", 1),
    ("memcpy", 1),
    ("memmove", 1),
    ("memcmp", 0),
    ("write", 1),
    ("fwrite", 0),
    ("send", 1),
    ("atoi", 0),
    ("fopen", 0),
    ("open", 0),
    ("system", 0),
];

/// Is the callee a function of the program itself (not an import)?
fn internal(ctx: &IrContext<'_>, callee: &Value) -> bool {
    match callee {
        Value::Int(a) => u64::try_from(*a)
            .ok()
            .and_then(|a| ctx.prog.functions.get(&a))
            .is_some_and(|f| f.thunk_of.is_none()),
        Value::Global(g) => ctx
            .prog
            .functions
            .values()
            .any(|f| f.thunk_of.is_none() && bunkai_llvm::ident(&f.name) == *g),
        _ => false,
    }
}

fn is_free(name: &str) -> bool {
    base(name.trim_start_matches('_'), |n| FREES.contains(&n)).is_some()
}

// ------------------------------------------------------------------ control flow

struct Cfg {
    succ: Vec<Vec<usize>>,
}

impl Cfg {
    fn of(ctx: &IrContext<'_>) -> Self {
        let index: HashMap<&str, usize> = ctx
            .ir
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.label.as_str(), i))
            .collect();
        let succ = ctx
            .ir
            .blocks
            .iter()
            .map(|b| {
                let labels: Vec<&String> = match &b.term {
                    Term::Br(l) => vec![l],
                    Term::CondBr(_, a, c) => vec![a, c],
                    Term::Switch { default, cases, .. } => std::iter::once(default)
                        .chain(cases.iter().map(|(_, l)| l))
                        .collect(),
                    Term::Ret(_) | Term::Unreachable => vec![],
                };
                labels
                    .into_iter()
                    .filter_map(|l| index.get(l.as_str()).copied())
                    .collect()
            })
            .collect();
        Cfg { succ }
    }

    /// The blocks that can be entered after leaving block `from` (itself, if there is a loop).
    fn after(&self, from: usize) -> Vec<bool> {
        let mut seen = vec![false; self.succ.len()];
        let mut work: Vec<usize> = self.succ[from].clone();
        while let Some(b) = work.pop() {
            if !std::mem::replace(&mut seen[b], true) {
                work.extend(&self.succ[b]);
            }
        }
        seen
    }
}

// ------------------------------------------------------------------ use after free

/// A block that is used (CWE-416) or freed (CWE-415) after it was freed.
pub struct UseAfterFree;

impl UseAfterFree {
    fn meta() -> RuleMeta {
        RuleMeta {
            id: "use-after-free".into(),
            name: "Use of freed memory".into(),
            cwe: 416,
            severity: Severity::High,
            description: "a pointer is used, or freed again, on a path after it was freed".into(),
        }
    }

    fn meta_double() -> RuleMeta {
        RuleMeta {
            id: "double-free".into(),
            name: "Block freed twice".into(),
            cwe: 415,
            severity: Severity::High,
            description: "a pointer is freed again on a path after it was freed".into(),
        }
    }
}

/// Is `i` a cast that keeps the address?
fn keeps_address(i: &Inst) -> bool {
    matches!(&i.op, Op::Cast { op, .. } if matches!(op.as_str(), "ptrtoint" | "inttoptr" | "bitcast"))
}

/// The names that `n` was cast from, and `n`.
fn pointer_sources(ctx: &IrContext<'_>, n: &str) -> HashSet<String> {
    let mut set: HashSet<String> = HashSet::from([n.to_string()]);
    let mut at = n.to_string();
    for _ in 0..DEPTH {
        let Some(def) = ctx.def(&at) else { break };
        match &def.op {
            Op::Copy(Value::Local(x)) => at = x.clone(),
            Op::Cast {
                v: Value::Local(x), ..
            } if keeps_address(def) => at = x.clone(),
            _ => break,
        }
        set.insert(at.clone());
    }
    set
}

/// Add what is cast or offset from the names of `set`.
fn with_derived(ctx: &IrContext<'_>, mut set: HashSet<String>) -> HashSet<String> {
    loop {
        let before = set.len();
        for i in ctx.ir.blocks.iter().flat_map(|b| &b.insts) {
            let Some(d) = &i.dest else { continue };
            let from = match &i.op {
                Op::Copy(Value::Local(x)) => Some(x),
                Op::Cast {
                    v: Value::Local(x), ..
                } if keeps_address(i) => Some(x),
                Op::Gep {
                    ptr: Value::Local(x),
                    ..
                } => Some(x),
                Op::Bin {
                    op,
                    a: Value::Local(x),
                    b: Value::Int(_),
                } if op == "add" => Some(x),
                _ => None,
            };
            if from.is_some_and(|x| set.contains(x)) {
                set.insert(d.clone());
            }
        }
        if set.len() == before {
            return set;
        }
    }
}

impl Detector for UseAfterFree {
    fn info(&self) -> RuleMeta {
        Self::meta()
    }

    fn rules(&self) -> Vec<RuleMeta> {
        vec![Self::meta(), Self::meta_double()]
    }

    fn check_ir(&self, ctx: &IrContext<'_>, out: &mut Vec<Finding>) {
        let rule = Self::meta();
        let rule_double = Self::meta_double();
        let cfg = Cfg::of(ctx);
        let def_block: HashMap<&str, usize> = ctx
            .ir
            .blocks
            .iter()
            .enumerate()
            .flat_map(|(b, blk)| {
                blk.insts
                    .iter()
                    .filter_map(move |i| Some((i.dest.as_deref()?, b)))
            })
            .collect();
        let mut reported: HashSet<*const Inst> = HashSet::new();

        for (a_block, blk) in ctx.ir.blocks.iter().enumerate() {
            for (a_at, a) in blk.insts.iter().enumerate() {
                let Op::Call { callee, args } = &a.op else {
                    continue;
                };
                let Some(freed) = ctx.callee_name(callee).filter(|n| is_free(n)) else {
                    continue;
                };
                let Some(Value::Local(p)) = args.first() else {
                    continue;
                };
                let after = cfg.after(a_block);
                // a name that is defined again on the way (a loop) is not the pointer that was freed
                // (what is derived from it is made again each time, and is the same address)
                let mut sources = pointer_sources(ctx, p);
                sources.retain(|n| def_block.get(n.as_str()).is_none_or(|&b| !after[b]));
                if sources.is_empty() {
                    continue;
                }
                let set = with_derived(ctx, sources);
                for (b_block, other) in ctx.ir.blocks.iter().enumerate() {
                    for (b_at, b) in other.insts.iter().enumerate() {
                        if std::ptr::eq(a, b) {
                            continue;
                        }
                        let later = after[b_block] || (b_block == a_block && b_at > a_at);
                        if !later {
                            continue;
                        }
                        let uses = |v: &Value| matches!(v, Value::Local(n) if set.contains(n));
                        let (second_free, confidence, how) = match &b.op {
                            Op::Call { callee, args } => {
                                let name = ctx.callee_name(callee).unwrap_or_default();
                                if name.starts_with("llvm.") {
                                    continue;
                                }
                                if is_free(&name) {
                                    if !args.first().is_some_and(uses) {
                                        continue;
                                    }
                                    (true, 0.85, format!("freed again by `{name}`"))
                                } else if let Some(&(_, at)) =
                                    READERS.iter().find(|r| base(&name, |n| n == r.0).is_some())
                                {
                                    if !args.get(at).is_some_and(uses) {
                                        continue;
                                    }
                                    (false, 0.7, format!("passed to `{name}`"))
                                } else if args.first().is_some_and(uses) && internal(ctx, callee) {
                                    // a function of the program: how many arguments it takes is
                                    // not known, and the registers that it does not take still
                                    // hold what they held
                                    (false, 0.4, format!("passed to `{name}`"))
                                } else {
                                    continue;
                                }
                            }
                            Op::Load { ptr } if uses(ptr) => {
                                (false, 0.75, "read through the pointer".to_string())
                            }
                            Op::Store { ptr, .. } if uses(ptr) => {
                                (false, 0.75, "written through the pointer".to_string())
                            }
                            _ => continue,
                        };
                        if !reported.insert(b as *const Inst) {
                            continue;
                        }
                        let hit = Hit {
                            severity: Severity::High,
                            confidence,
                            message: format!("the block freed by `{freed}` is {how}"),
                            path: vec![step(
                                ctx,
                                Some(a),
                                StepKind::Source,
                                format!("freed by `{freed}`"),
                            )],
                            note: "the memory may already belong to another allocation".into(),
                        };
                        out.push(finding(
                            ctx,
                            if second_free { &rule_double } else { &rule },
                            b,
                            hit,
                        ));
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------ size overflow

/// A size that is a product which may wrap around (CWE-190).
pub struct AllocationOverflow;

/// (allocator, index of the size). `calloc` checks its product, so it is not here.
const SIZED: &[(&str, usize)] = &[
    ("malloc", 0),
    ("xmalloc", 0),
    ("g_malloc", 0),
    ("valloc", 0),
    ("realloc", 1),
    ("memalign", 1),
    ("aligned_alloc", 1),
];

impl AllocationOverflow {
    fn meta() -> RuleMeta {
        RuleMeta {
            id: "allocation-overflow".into(),
            name: "Integer overflow in the size of an allocation".into(),
            cwe: 190,
            severity: Severity::High,
            description: "the size passed to malloc is a product of values nothing bounds, so it can wrap around to a small block".into(),
        }
    }
}

/// A mask that keeps the low 32 bits (or all but the lowest few: the size is aligned).
fn keeps_low_32(k: i128) -> bool {
    (0xFFFF_FF00..=0xFFFF_FFFF).contains(&k)
}

/// The `mul` / `shl` that makes `v`, through the copies and casts in between, and whether the
/// product is cut to 32 bits on the way.
fn product<'a>(ctx: &IrContext<'a>, v: &Value, depth: usize) -> Option<(&'a Inst, bool)> {
    let Value::Local(n) = v else { return None };
    if depth == 0 {
        return None;
    }
    let def = ctx.def(n)?;
    match &def.op {
        Op::Copy(x) | Op::Cast { v: x, .. } => product(ctx, x, depth - 1),
        Op::Bin { op, a, b } if op == "and" => match (a, b) {
            (x, Value::Int(k)) | (Value::Int(k), x) if keeps_low_32(*k) => {
                product(ctx, x, depth - 1).map(|(m, _)| (m, true))
            }
            _ => None,
        },
        Op::Bin { op, .. } if op == "mul" || op == "shl" => Some((def, false)),
        _ => None,
    }
}

/// What `v` is, with the copies, casts and 32-bit masks taken off.
fn stripped(ctx: &IrContext<'_>, v: &Value) -> Option<String> {
    let Value::Local(mut n) = v.clone() else {
        return None;
    };
    for _ in 0..DEPTH {
        match ctx.def(&n).map(|d| &d.op) {
            Some(Op::Copy(Value::Local(x)))
            | Some(Op::Cast {
                v: Value::Local(x), ..
            }) => n = x.clone(),
            Some(Op::Bin {
                op,
                a: Value::Local(x),
                b: Value::Int(k),
            }) if op == "and" && keeps_low_32(*k) => n = x.clone(),
            _ => break,
        }
    }
    Some(n)
}

/// A value that is at most 32 bits wide.
fn narrow(ctx: &IrContext<'_>, v: &Value) -> bool {
    match v {
        Value::Int(k) => (0..=i128::from(u32::MAX)).contains(k),
        Value::Local(n) => ctx.def(n).is_some_and(|d| {
            matches!(&d.op, Op::Cast { op, .. } if op == "zext")
                && matches!(d.opty, Ty::Int(b) | Ty::UInt(b) if b <= 32)
        }),
        _ => false,
    }
}

impl Detector for AllocationOverflow {
    fn info(&self) -> RuleMeta {
        Self::meta()
    }

    fn check_ir(&self, ctx: &IrContext<'_>, out: &mut Vec<Finding>) {
        let rule = Self::meta();
        let insts = || ctx.ir.blocks.iter().flat_map(|b| &b.insts);
        // the compiler's own overflow checks mean the program looks
        let checked = calls(ctx).any(|(_, name, _)| name.contains("with.overflow"));
        if checked {
            return;
        }
        for (inst, name, args) in calls(ctx) {
            let Some(callee) = base(&name, |n| SIZED.iter().any(|s| s.0 == n)) else {
                continue;
            };
            let &(_, at) = SIZED.iter().find(|s| s.0 == callee).unwrap();
            let Some(size) = args.get(at) else { continue };
            let Some((mul, cut)) = product(ctx, size, DEPTH) else {
                continue;
            };
            let Op::Bin { op, a, b } = &mul.op else {
                continue;
            };
            // a product of two values that have 32 bits each fits in 64
            if mul.ty == Ty::Int(64) && !cut && narrow(ctx, a) && narrow(ctx, b) {
                continue;
            }
            // the variable factor
            let factor = match (a, b) {
                (Value::Int(_), x) | (x, Value::Int(_)) => x,
                (x, _) => x,
            };
            if matches!(factor, Value::Int(_)) {
                continue;
            }
            let (origin, path) = path_of(ctx, factor);
            let t = origin.iter().map(taint).fold(0.0, f32::max);
            if t == 0.0 {
                continue;
            }
            let short = cut || mul.ty == Ty::Int(32);
            // a 64-bit product wraps only for sizes that no machine can hold, unless the count
            // comes from outside; a 32-bit one wraps for sizes that are common
            let mut confidence = if short {
                (0.45 + 0.4 * t).min(0.9)
            } else {
                0.15 + 0.35 * t
            };
            // the program compares the factor with something before it multiplies
            let root = stripped(ctx, factor);
            if root.is_some()
                && insts().any(|i| {
                    matches!(&i.op, Op::Icmp { a, b, .. }
                        if stripped(ctx, a) == root || stripped(ctx, b) == root)
                })
            {
                confidence *= 0.5;
            }
            let what = if op == "shl" { "shifted" } else { "multiplied" };
            let hit = Hit {
                severity: Severity::High,
                confidence,
                message: format!(
                    "the size passed to `{callee}` is {what} from a value that nothing bounds ({} bits)",
                    if short { 32 } else { 64 }
                ),
                path,
                note: "a product that wraps around gives a small block, and the writes that follow go past it".into(),
            };
            out.push(finding(ctx, &rule, inst, hit));
        }
    }
}
