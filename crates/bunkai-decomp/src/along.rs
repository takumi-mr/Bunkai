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
use crate::split::term_value;
use crate::structure::ArityEnv;
use std::collections::{HashMap, HashSet};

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

/// `f` without the integer arguments its calls hand to callees that take fewer (`takes`), and
/// without what was only computed for them (`None`: it has none).
pub(crate) fn untaken(f: &Func, takes: &dyn Fn(&str) -> Option<usize>) -> Option<Func> {
    let float: HashSet<&str> = {
        let insts = f.blocks.iter().flat_map(|b| &b.insts);
        let made = insts.filter_map(|i| Some((i.dest.as_deref()?, &i.ty)));
        made.chain(f.params.iter().map(|p| (p.0.as_str(), &p.1)))
            .filter(|(_, t)| crate::structure::is_float(t))
            .map(|(n, _)| n)
            .collect()
    };
    let mut new = f.clone();
    let mut any = false;
    for i in new.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Op::Call {
            callee: Value::Global(g),
            args,
        } = &mut i.op
            && let Some(n) = takes(g)
        {
            for a in args.iter_mut().skip(n) {
                if matches!(a, Value::Local(v) if !float.contains(v.as_str())) {
                    *a = Value::Undef;
                    any = true;
                }
            }
        }
    }
    any.then(|| {
        sweep(&mut new);
        new
    })
}

/// Leave out the values that nothing needs.
pub(crate) fn sweep(f: &mut Func) {
    let idle = |op: &Op| match op {
        Op::Load { .. } | Op::Store { .. } | Op::Other(_) | Op::Dbg { .. } => false,
        // what a register held on entry
        Op::Call { callee, .. } => {
            matches!(callee, Value::Global(g) if g.starts_with("__bunkai_reg_"))
        }
        _ => true,
    };
    let mut needed: HashSet<String> = HashSet::new();
    let mut todo: Vec<String> = vec![];
    let name = |v: &Value| match v {
        Value::Local(n) => Some(n.clone()),
        _ => None,
    };
    let mut from: HashMap<String, Vec<String>> = HashMap::new();
    for b in &mut f.blocks {
        for i in &b.insts {
            let read = i.op.values().into_iter().filter_map(name);
            match &i.dest {
                Some(d) if idle(&i.op) => {
                    from.insert(d.clone(), read.collect());
                }
                _ => todo.extend(read),
            }
        }
        todo.extend(term_value(&mut b.term).and_then(|v| name(v)));
    }
    while let Some(n) = todo.pop() {
        if needed.insert(n.clone()) {
            todo.extend(from.remove(&n).unwrap_or_default());
        }
    }
    // what is left was not reached
    for b in &mut f.blocks {
        b.insts.retain_mut(|i| {
            if let Op::Dbg { v, .. } = &mut i.op
                && matches!(v, Value::Local(n) if from.contains_key(n))
            {
                *v = Value::Undef;
            }
            !matches!(&i.dest, Some(d) if from.contains_key(d))
        });
    }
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
