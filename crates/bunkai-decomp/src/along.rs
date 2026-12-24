//! Parameters a function does not have, although it hands their registers on.
//!
//! The lifter passes every argument register to a call through a pointer, as nothing says how
//! many the callee takes. A function that makes such a call then seems to take them all itself:
//!
//! ```text
//! void f(long rdi, long rsi, long rdx) { while (..) (*handler)(1, 2, rdx); }
//! ```
//!
//! When some caller of the function leaves a register unset, the function has no parameter there
//! ([`crate::Options::passed_along`]). What it hands on in its own position is then nothing, and
//! the call takes fewer arguments.

use crate::ir::{Func, Op, Term, Value};
use crate::structure::ArityEnv;
use std::collections::HashSet;

/// `f` without the parameters that only go on, in their own position, to calls that need not
/// take them (`None`: it has none).
pub(crate) fn without(f: &Func, env: &ArityEnv) -> Option<Func> {
    let from = env.passed_along?;
    let mut gone: HashSet<String> = HashSet::new();
    for at in from..f.params.len() {
        if !crate::structure::is_float(&f.params[at].1)
            && let Some(values) = only_along(f, at, env)
        {
            gone.extend(values.into_iter().map(str::to_string));
        }
    }
    if gone.is_empty() {
        return None;
    }
    let mut f = f.clone();
    for b in &mut f.blocks {
        b.insts
            .retain(|i| !matches!(&i.dest, Some(d) if gone.contains(d)));
        for i in &mut b.insts {
            let args = match &mut i.op {
                Op::Call { args, .. } => args.iter_mut().collect(),
                Op::Dbg { v, .. } => vec![v],
                _ => vec![],
            };
            for v in args {
                if matches!(v, Value::Local(n) if gone.contains(n)) {
                    *v = Value::Undef;
                }
            }
        }
    }
    Some(f)
}

/// The parameter at `at` and the merges it goes into, if nothing takes any of them.
fn only_along<'a>(f: &'a Func, at: usize, env: &ArityEnv) -> Option<HashSet<&'a str>> {
    let insts = || f.blocks.iter().flat_map(|b| &b.insts);
    let has = |values: &HashSet<&str>, v: &Value| matches!(v, Value::Local(n) if values.contains(n.as_str()));
    let mut values = HashSet::from([f.params[at].0.as_str()]);
    loop {
        let before = values.len();
        for i in insts() {
            if let (Some(d), Op::Phi { incoming }) = (&i.dest, &i.op)
                && incoming.iter().any(|(v, _)| has(&values, v))
            {
                values.insert(d);
            }
        }
        if values.len() == before {
            break;
        }
    }
    let takes = |callee: &Value, k: usize| match callee {
        Value::Global(g) if *g == f.name => k != at,
        // an operation, not a function: `llvm.va_start` takes the last parameter
        Value::Global(g) if g.starts_with("llvm.") => true,
        Value::Global(g) => (env.known)(g).map_or(k != at, |n| k < n),
        _ => k != at,
    };
    let mut handed_on = false;
    let taken = insts().any(|i| match &i.op {
        Op::Phi { .. } => false,
        Op::Call { callee, args } => {
            let mut at = args.iter().enumerate().filter(|(_, a)| has(&values, a));
            handed_on |= at.clone().next().is_some();
            has(&values, callee) || at.any(|(k, _)| takes(callee, k))
        }
        op => op.values().into_iter().any(|v| has(&values, v)),
    });
    let ends = f.blocks.iter().any(|b| match &b.term {
        Term::CondBr(v, ..) | Term::Ret(Some(v)) | Term::Switch { v, .. } => has(&values, v),
        _ => false,
    });
    (handed_on && !taken && !ends).then_some(values)
}
