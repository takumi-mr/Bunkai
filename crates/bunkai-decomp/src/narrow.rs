//! Values of 32 bits that the machine code keeps in 64-bit registers.
//!
//! The lifter gives every parameter, argument and result the width of a register. Where nothing
//! ever looks at the upper half, the value is an `int`:
//!
//! ```text
//! long f(long rdi) {                      int f(int rdi) {
//!     if ((unsigned int)rdi == 0) ..          if (rdi == 0) ..
//!     return (unsigned int)g((int)rdi);       return g(rdi);
//! ```
//!
//! Whether a parameter is one depends on the functions it is handed on to, and whether a result
//! is one on all callers, so [`solve`] decides them for the whole program at once: it starts from
//! all being narrow, and takes back what some function contradicts.

use crate::ast::Ty;
use crate::datamodel::DataModel;
use crate::ir::{Func, Inst, Op, Term, Value};
use crate::proto;
use crate::split::{each_value, term_value};
use std::collections::{BTreeSet, HashMap, HashSet};

/// The parameters and the results of functions of the binary that are 32 bits wide.
#[derive(Debug, Clone, Default)]
pub struct Narrow {
    /// function -> which of its parameters
    params: HashMap<String, Vec<bool>>,
    /// functions whose result is
    results: HashSet<String>,
    /// see [`solve`]
    sign_extends: bool,
}

const LOW: i128 = 0xffff_ffff;

/// What is known about the functions around the one looked at.
struct Around<'a> {
    program: Option<&'a Narrow>,
    model: &'a DataModel,
}

impl Around<'_> {
    /// Does `callee` take only the low 32 bits of its integer argument `k`, or nothing of it?
    fn takes(&self, callee: &str, k: usize) -> bool {
        if let Some(own) = self.program.and_then(|p| p.params.get(callee)) {
            return own.get(k).copied().unwrap_or(false);
        }
        proto::lookup(callee, self.model).is_some_and(|p| {
            match integer(&p, k) {
                Some(t) => is_int(t),
                // it takes no such argument
                None => !p.variadic,
            }
        })
    }

    fn returns(&self, function: &str) -> bool {
        self.program.is_some_and(|p| p.results.contains(function))
    }
}

/// The type of the integer parameter `k`.
fn integer(p: &proto::Proto, k: usize) -> Option<&Ty> {
    let mut integers = p.params.iter().filter(|t| !crate::structure::is_float(t));
    integers.nth(k)
}

fn is_int(t: &Ty) -> bool {
    matches!(t, Ty::Int(n) | Ty::UInt(n) if *n <= 32)
}

/// Decides for all functions of a program. `unique`: the name stands for one function.
/// `sign_extends`: an `int` fills its register with its sign (RISC-V), where other CPUs clear or
/// ignore the upper half. A result that is extended in the other way was made a `long`.
pub fn solve(
    functions: &[&Func],
    unique: &dyn Fn(&str) -> bool,
    sign_extends: bool,
    model: &DataModel,
) -> Narrow {
    let mut n = Narrow {
        sign_extends,
        ..Narrow::default()
    };
    if model.pointer != 64 {
        return n;
    }
    let mut callers: HashMap<&str, BTreeSet<usize>> = HashMap::new();
    let named: HashMap<&str, usize> = (functions.iter().enumerate())
        .map(|(i, f)| (f.name.as_str(), i))
        .collect();
    for (i, f) in functions.iter().enumerate() {
        if unique(&f.name) {
            let wide = |t: &Ty| *t == Ty::Int(64);
            let params = f.params.iter().map(|p| wide(&p.1)).collect();
            n.params.insert(f.name.clone(), params);
            let known = proto::lookup(&f.name, model);
            if wide(&f.ret) && known.is_none_or(|p| is_int(&p.ret)) {
                n.results.insert(f.name.clone());
            }
        }
        for b in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Op::Call {
                callee: Value::Global(g),
                ..
            } = &b.op
            {
                callers.entry(g).or_default().insert(i);
            }
        }
    }
    let mut pending: BTreeSet<usize> = (0..functions.len()).collect();
    while let Some(i) = pending.pop_first() {
        let f = functions[i];
        let around = Around {
            program: Some(&n),
            model,
        };
        let values = Values::of(f, &around);
        let own_result = n.results.contains(&f.name);
        let keeps_result = own_result && values.returns_narrow(&around);
        let wide_results: Vec<&str> = values
            .calls()
            .filter(|(d, g)| n.results.contains(*g) && !values.narrow.contains(*d))
            .map(|(_, g)| g)
            .collect();
        let params: Vec<bool> = f
            .params
            .iter()
            .map(|(p, _)| values.narrow.contains(p.as_str()) || values.unused.contains(p.as_str()))
            .collect();
        let mut changed: BTreeSet<&str> = BTreeSet::new();
        for g in wide_results {
            n.results.remove(g);
            changed.insert(g);
        }
        if own_result && !keeps_result {
            n.results.remove(&f.name);
            changed.insert(&f.name);
        }
        if let Some(old) = n.params.get_mut(&f.name)
            && old.iter().zip(&params).any(|(a, b)| *a && !*b)
        {
            old.iter_mut().zip(&params).for_each(|(a, b)| *a &= *b);
            changed.insert(&f.name);
        }
        for g in changed {
            pending.extend(callers.get(g).into_iter().flatten());
            pending.extend(named.get(g));
        }
    }
    n
}

/// The values of a function of which only the low 32 bits matter.
struct Values<'a> {
    f: &'a Func,
    defs: HashMap<&'a str, &'a Inst>,
    narrow: HashSet<&'a str>,
    /// parameters that nothing says the width of
    unused: HashSet<&'a str>,
}

/// Operations whose low 32 bits come from the low 32 bits of their operands.
fn low_from_low(op: &str) -> bool {
    matches!(op, "add" | "sub" | "mul" | "and" | "or" | "xor")
}

impl<'a> Values<'a> {
    fn of(f: &'a Func, around: &Around) -> Self {
        let insts = || f.blocks.iter().flat_map(|b| &b.insts);
        let defs: HashMap<&str, &Inst> = insts()
            .filter_map(|i| Some((i.dest.as_deref()?, i)))
            .collect();
        let number = |v: &Value| matches!(v, Value::Local(_) | Value::Int(_) | Value::Undef);
        // a function of the library is what its prototype says
        let own = proto::lookup(&f.name, around.model);
        let mut narrow: HashSet<&str> = f
            .params
            .iter()
            .filter(|p| p.1 == Ty::Int(64))
            .enumerate()
            .filter(|(k, _)| {
                let known = own.as_ref().and_then(|p| integer(p, *k));
                known.is_none_or(is_int)
            })
            .map(|(_, p)| p.0.as_str())
            .collect();
        narrow.extend(
            defs.iter()
                .filter(|(_, i)| i.ty == Ty::Int(64))
                .filter(|(_, i)| match &i.op {
                    Op::Phi { incoming } => incoming.iter().all(|(v, _)| number(v)),
                    Op::Select { a, b, .. } => number(a) && number(b),
                    Op::Bin { op, a, b } => low_from_low(op) && number(a) && number(b),
                    Op::Cast { op, .. } => {
                        matches!(op.as_str(), "zext" | "sext") && i.opty.bits() <= 32
                    }
                    Op::Call {
                        callee: Value::Global(g),
                        ..
                    } => !g.starts_with("llvm.") && !g.starts_with("__bunkai"),
                    _ => false,
                })
                .map(|(d, _)| *d),
        );
        let result = around.returns(&f.name);
        loop {
            let mut wide: Vec<&str> = vec![];
            {
                let mut uses = |v: &'a Value, low: bool| {
                    if let Value::Local(n) = v
                        && !low
                        && narrow.contains(n.as_str())
                    {
                        wide.push(n);
                    }
                };
                for i in insts() {
                    let into = i.dest.as_deref().is_some_and(|d| narrow.contains(d));
                    match &i.op {
                        Op::Cast { op, v } => uses(v, op == "trunc" && i.ty.bits() <= 32),
                        Op::Phi { incoming } => incoming.iter().for_each(|(v, _)| uses(v, into)),
                        Op::Select { c, a, b } => {
                            uses(c, false);
                            uses(a, into);
                            uses(b, into);
                        }
                        Op::Bin { op, a, b } => {
                            let low = into && low_from_low(op);
                            let masked = |by: &Value| {
                                op == "and" && matches!(by, Value::Int(n) if (0..=LOW).contains(n))
                            };
                            let shifted =
                                op == "shl" && matches!(b, Value::Int(n) if (32..64).contains(n));
                            uses(a, low || masked(b) || shifted);
                            uses(b, low || masked(a));
                        }
                        Op::Call { callee, args } => {
                            uses(callee, false);
                            for (k, a) in args.iter().enumerate() {
                                let low = matches!(callee, Value::Global(g) if around.takes(g, k));
                                uses(a, low);
                            }
                        }
                        // says only where a variable of the source is
                        Op::Dbg { .. } => {}
                        op => op.values().into_iter().for_each(|v| uses(v, false)),
                    }
                }
                for b in &f.blocks {
                    match &b.term {
                        Term::CondBr(v, ..) | Term::Switch { v, .. } => uses(v, false),
                        Term::Ret(Some(v)) => uses(v, result),
                        _ => {}
                    }
                }
            }
            if wide.is_empty() {
                break;
            }
            wide.iter().for_each(|n| {
                narrow.remove(n);
            });
        }
        let used: HashSet<&str> = insts()
            .flat_map(|i| i.op.values())
            .chain(f.blocks.iter().filter_map(|b| match &b.term {
                Term::Ret(v) => v.as_ref(),
                _ => None,
            }))
            .filter_map(|v| match v {
                Value::Local(n) => Some(n.as_str()),
                _ => None,
            })
            .collect();
        let params = f.params.iter().map(|p| p.0.as_str());
        let unused: HashSet<&str> = params.filter(|p| !used.contains(p)).collect();
        narrow.retain(|n| !unused.contains(n));
        Values {
            f,
            defs,
            narrow,
            unused,
        }
    }

    /// The results of direct calls, with the callee.
    fn calls(&self) -> impl Iterator<Item = (&'a str, &'a str)> + '_ {
        self.defs.iter().filter_map(|(d, i)| match &i.op {
            Op::Call {
                callee: Value::Global(g),
                ..
            } => Some((*d, g.as_str())),
            _ => None,
        })
    }

    /// Does the function return nothing but 32-bit values?
    fn returns_narrow(&self, around: &Around) -> bool {
        let signed = around.program.is_some_and(|p| p.sign_extends);
        let natural = match signed {
            true => i128::from(i32::MIN)..=i128::from(i32::MAX),
            false => 0..=LOW,
        };
        let mut seen: HashSet<&str> = HashSet::new();
        let mut todo: Vec<&Value> = vec![];
        for b in &self.f.blocks {
            if let Term::Ret(Some(v)) = &b.term {
                todo.push(v);
            }
        }
        // a number alone may be an address
        let (mut values, mut addresses) = (false, false);
        while let Some(v) = todo.pop() {
            match v {
                Value::Undef => {}
                Value::Int(n) if natural.contains(n) => {
                    values = true;
                    addresses |= (0x10000..LOW - 0x10000).contains(n);
                }
                Value::Local(n) => {
                    if !seen.insert(n) {
                        continue;
                    }
                    let Some(i) = self.defs.get(n.as_str()) else {
                        return false;
                    };
                    match &i.op {
                        Op::Phi { incoming } => todo.extend(incoming.iter().map(|(v, _)| v)),
                        Op::Select { a, b, .. } => todo.extend([a, b]),
                        Op::Copy(v) => todo.push(v),
                        Op::Cast { op, .. }
                            if i.opty.bits() < 32 && op == "zext"
                                || i.opty.bits() == 32
                                    && op == if signed { "sext" } else { "zext" } =>
                        {
                            values = true;
                        }
                        Op::Bin { op, a, b }
                            if op == "and"
                                && [a, b].iter().any(
                                    |v| matches!(v, Value::Int(n @ 0..) if natural.contains(n)),
                                ) =>
                        {
                            values = true;
                        }
                        Op::Call {
                            callee: Value::Global(g),
                            ..
                        } if around.returns(g)
                            || !around.program.is_some_and(|p| p.params.contains_key(g))
                                && proto::lookup(g, around.model)
                                    .is_some_and(|p| is_int(&p.ret)) =>
                        {
                            values = true;
                        }
                        _ => return false,
                    }
                }
                _ => return false,
            }
        }
        values && !addresses
    }
}

/// `f` with the values that need no more than 32 bits as wide as that.
pub(crate) fn apply(f: &Func, program: Option<&Narrow>, model: &DataModel) -> Option<Func> {
    if model.pointer != 64 {
        return None;
    }
    let around = Around { program, model };
    let values = Values::of(f, &around);
    let result = around.returns(&f.name);
    if values.narrow.is_empty() && !result {
        return None;
    }
    let mut r = Rewrite {
        narrow: values.narrow.iter().map(|n| n.to_string()).collect(),
        wide: values.defs.keys().map(|n| n.to_string()).collect(),
        made: 0,
    };
    r.wide.extend(f.params.iter().map(|p| p.0.clone()));
    r.wide.retain(|n| !r.narrow.contains(n));
    let shifted = shifts(f, &r.narrow);
    let mut new = f.clone();
    if result {
        new.ret = Ty::Int(32);
    }
    for p in &mut new.params {
        if r.narrow.contains(&p.0) {
            p.1 = Ty::Int(32);
        }
    }
    let mut at_end: HashMap<String, Vec<Inst>> = HashMap::new();
    for b in &mut new.blocks {
        let mut out = Vec::with_capacity(b.insts.len());
        for mut i in std::mem::take(&mut b.insts) {
            r.inst(&mut i, &shifted, &mut out, &mut at_end);
            out.push(i);
        }
        if result && let Term::Ret(Some(v)) = &mut b.term {
            r.low(v, &mut out);
        }
        b.insts = out;
    }
    for b in &mut new.blocks {
        b.insts.extend(at_end.remove(&b.label).unwrap_or_default());
    }
    compare(&mut new);
    clean(&mut new);
    Some(new)
}

/// Leave out the copies, and the widenings that nothing needs any more.
fn clean(f: &mut Func) {
    let mut same: HashMap<String, Value> = HashMap::new();
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        if let (Some(d), Op::Copy(v)) = (&i.dest, &i.op) {
            same.insert(d.clone(), v.clone());
        }
    }
    let replace = |v: &mut Value| {
        while let Value::Local(n) = &*v
            && let Some(of) = same.get(n)
        {
            *v = of.clone();
        }
    };
    for b in &mut f.blocks {
        b.insts
            .retain(|i| !(i.dest.is_some() && matches!(i.op, Op::Copy(_))));
        for i in &mut b.insts {
            each_value(&mut i.op, &mut |v| replace(v));
        }
        if let Some(v) = term_value(&mut b.term) {
            replace(v);
        }
    }
    crate::along::sweep(f);
}

/// `shl v, 32` of a narrow value, by its name: the two steps of a widening.
fn shifts(f: &Func, narrow: &HashSet<String>) -> HashMap<String, Value> {
    let insts = f.blocks.iter().flat_map(|b| &b.insts);
    insts
        .filter_map(|i| match &i.op {
            Op::Bin {
                op,
                a: a @ Value::Local(n),
                b: Value::Int(32),
            } if op == "shl" && narrow.contains(n) => Some((i.dest.clone()?, a.clone())),
            _ => None,
        })
        .collect()
}

struct Rewrite {
    narrow: HashSet<String>,
    /// the other values
    wide: HashSet<String>,
    made: usize,
}

impl Rewrite {
    fn new_value(&mut self, ty: Ty, opty: Ty, op: Op, loc: Option<u32>) -> (Inst, Value) {
        self.made += 1;
        let dest = format!("nw.{}", self.made);
        let i = Inst {
            dest: Some(dest.clone()),
            ty,
            opty,
            op,
            loc,
        };
        (i, Value::Local(dest))
    }

    /// The low half of the operand `v`, which is 64 bits wide in the original.
    fn low(&mut self, v: &mut Value, out: &mut Vec<Inst>) {
        match v {
            Value::Int(n) => *n = i128::from(*n as i32),
            Value::Local(n) if self.wide.contains(n) => {
                let op = Op::Cast {
                    op: "trunc".into(),
                    v: v.clone(),
                };
                let (i, new) = self.new_value(Ty::Int(32), Ty::Int(64), op, None);
                out.push(i);
                *v = new;
            }
            _ => {}
        }
    }

    fn is_narrow(&self, v: &Value) -> bool {
        matches!(v, Value::Local(n) if self.narrow.contains(n))
    }

    fn widen(&mut self, op: &str, v: Value, loc: Option<u32>) -> (Inst, Value) {
        let op = Op::Cast { op: op.into(), v };
        self.new_value(Ty::Int(64), Ty::Int(32), op, loc)
    }

    fn inst(
        &mut self,
        i: &mut Inst,
        shifted: &HashMap<String, Value>,
        out: &mut Vec<Inst>,
        at_end: &mut HashMap<String, Vec<Inst>>,
    ) {
        let loc = i.loc;
        if i.dest.as_ref().is_some_and(|d| self.narrow.contains(d)) {
            i.ty = Ty::Int(32);
            match &mut i.op {
                Op::Phi { incoming } => {
                    for (v, from) in incoming {
                        self.low(v, at_end.entry(from.clone()).or_default());
                    }
                }
                Op::Select { a, b, .. } => {
                    self.low(a, out);
                    self.low(b, out);
                }
                Op::Bin { op, a, b } => {
                    self.low(a, out);
                    self.low(b, out);
                    i.opty = Ty::Int(32);
                    if op == "and" && *b == Value::Int(-1) {
                        i.op = Op::Copy(a.clone());
                    }
                }
                Op::Cast { v, .. } if i.opty.bits() == 32 => i.op = Op::Copy(v.clone()),
                _ => {}
            }
            // the arguments of a call are no different
            return;
        }
        match &mut i.op {
            Op::Cast { op, v } if op == "trunc" && self.is_narrow(v) => {
                if i.ty.bits() == 32 {
                    i.op = Op::Copy(v.clone());
                }
                i.opty = Ty::Int(32);
            }
            Op::Bin { op, a, b } if op == "and" && (self.is_narrow(a) || self.is_narrow(b)) => {
                if self.is_narrow(b) {
                    std::mem::swap(a, b);
                }
                let mut value = a.clone();
                if !matches!(b, Value::Int(LOW)) {
                    let mask = Op::Bin {
                        op: "and".into(),
                        a: a.clone(),
                        b: b.clone(),
                    };
                    let (masked, new) = self.new_value(Ty::Int(32), Ty::Int(32), mask, loc);
                    out.push(masked);
                    value = new;
                }
                i.opty = Ty::Int(32);
                i.op = Op::Cast {
                    op: "zext".into(),
                    v: value,
                };
            }
            Op::Bin { op, a, .. } if op == "shl" && self.is_narrow(a) => {
                let (wide, new) = self.widen("zext", a.clone(), loc);
                out.push(wide);
                *a = new;
            }
            Op::Bin {
                op,
                a: Value::Local(x),
                b: Value::Int(k @ 0..64),
            } if matches!(op.as_str(), "ashr" | "lshr") && shifted.contains_key(x) => {
                // the shift to the left and back widens
                let (k, op) = (*k, op.clone());
                let extend = if op == "ashr" { "sext" } else { "zext" };
                let v = shifted[x].clone();
                if k == 32 {
                    i.opty = Ty::Int(32);
                    i.op = Op::Cast {
                        op: extend.into(),
                        v,
                    };
                } else {
                    let (wide, new) = self.widen(extend, v, loc);
                    out.push(wide);
                    let (op, by) = match k > 32 {
                        true => (op, k - 32),
                        false => ("shl".to_string(), 32 - k),
                    };
                    i.op = Op::Bin {
                        op,
                        a: new,
                        b: Value::Int(by),
                    };
                }
            }
            _ => {}
        }
    }
}

/// Comparisons of two values that were widened the same way, as those of 32 bits they are.
fn compare(f: &mut Func) {
    let mut widened: HashMap<String, (bool, Value)> = HashMap::new();
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        if let (Some(d), Op::Cast { op, v }) = (&i.dest, &i.op)
            && i.ty == Ty::Int(64)
            && i.opty == Ty::Int(32)
            && matches!(op.as_str(), "zext" | "sext")
        {
            widened.insert(d.clone(), (op == "sext", v.clone()));
        }
    }
    let of = |v: &Value| match v {
        Value::Local(n) => widened.get(n).cloned(),
        _ => None,
    };
    for i in f.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        let Op::Icmp { pred, a, b } = &mut i.op else {
            continue;
        };
        if i.opty != Ty::Int(64) {
            continue;
        }
        let Some((signed, x)) = of(a) else { continue };
        let y = match &*b {
            Value::Int(n) if signed && i128::from(*n as i32) == *n => b.clone(),
            Value::Int(n) if !signed && (0..=LOW).contains(n) => Value::Int(i128::from(*n as i32)),
            b => match of(b) {
                Some((s, y)) if s == signed => y,
                _ => continue,
            },
        };
        if !signed && let Some(p) = pred.strip_prefix('s') {
            // neither is negative
            *pred = format!("u{p}");
        }
        (*a, *b) = (x, y);
        i.opty = Ty::Int(32);
    }
}
