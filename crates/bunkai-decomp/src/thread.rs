//! Variables that each thread has its own of, by name.
//!
//! An executable knows how far its own variables are from the thread pointer when it is linked,
//! and a library asks `__tls_get_addr` where they are:
//!
//! ```text
//! *(int *)(__builtin_thread_pointer() - 4)     counter
//! *(int *)__tls_get_addr(&data_3fd0)           counter
//! ```

use crate::ir::{Func, Inst, Op, Value};
use crate::split::{each_value, term_value};
use std::collections::{HashMap, HashSet};

/// A variable, and how far into it.
pub type Place = (String, i64);

/// What a pair of slots given to `__tls_get_addr` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    Variable(String),
    /// the data of this file, whose variables are at fixed distances from its start
    Start,
}

/// Where the variables are.
pub struct Threads<'a> {
    /// what is this far from the thread pointer
    pub from_pointer: &'a dyn Fn(i64) -> Option<Place>,
    /// what is this far from the start of the data of the file
    pub from_start: &'a dyn Fn(i64) -> Option<Place>,
    /// what the slots at the place of this name are for
    pub asked: &'a dyn Fn(&str) -> Option<Asked>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Base {
    Pointer,
    Start,
    /// what `__tls_get_addr` gives, by the name of the value
    Variable,
}

/// A sum with an address: `base + off + rest`.
struct Sum {
    base: (Base, String),
    off: i64,
    rest: Vec<Value>,
}

/// How deep a sum is looked into.
const DEPTH: u32 = 8;

struct Found<'a> {
    threads: &'a Threads<'a>,
    /// each value with the size of what it counts in, in bytes
    defs: HashMap<String, (Op, u32)>,
}

impl Found<'_> {
    fn asked(&self, op: &Op) -> Option<Asked> {
        let Op::Call {
            callee: Value::Global(g),
            args,
        } = op
        else {
            return None;
        };
        match args.first() {
            Some(Value::Global(slot)) if g == "__tls_get_addr" => (self.threads.asked)(slot),
            _ => None,
        }
    }

    /// The terms of `v`, if one of them is a base.
    fn sum(&self, v: &Value, depth: u32) -> Option<Sum> {
        let Value::Local(n) = v else { return None };
        let (op, scale) = self.defs.get(n).filter(|_| depth > 0)?;
        let of = |base| {
            Some(Sum {
                base: (base, n.clone()),
                off: 0,
                rest: vec![],
            })
        };
        match op {
            Op::Call {
                callee: Value::Global(g),
                ..
            } if g == "__builtin_thread_pointer" => of(Base::Pointer),
            Op::Call { .. } => match self.asked(op)? {
                Asked::Variable(_) => of(Base::Variable),
                Asked::Start => of(Base::Start),
            },
            Op::Cast { op, v } if matches!(op.as_str(), "ptrtoint" | "inttoptr") => {
                self.sum(v, depth - 1)
            }
            Op::Bin { op, a, b } if op == "add" => self.add(a, b, 1, depth),
            Op::Gep { ptr, idx } => match &idx[..] {
                [i] => self.add(ptr, i, *scale, depth),
                _ => None,
            },
            _ => None,
        }
    }

    /// `a + b * scale`
    fn add(&self, a: &Value, b: &Value, scale: u32, depth: u32) -> Option<Sum> {
        let (mut sum, other) = match self.sum(a, depth - 1) {
            Some(s) => (s, b),
            None if scale == 1 => (self.sum(b, depth - 1)?, a),
            None => return None,
        };
        // `i - 0x48`
        let split = |n: &String| match self.defs.get(n) {
            Some((Op::Bin { op, a, b }, _)) if op == "add" => {
                let Value::Int(k) = b else { return None };
                Some((Some(a.clone()), *k))
            }
            _ => None,
        };
        let (other, by) = match other {
            Value::Int(k) => (None, *k),
            Value::Local(n) => split(n).unwrap_or((Some(other.clone()), 0)),
            _ => (Some(other.clone()), 0),
        };
        if other.is_some() && scale != 1 {
            return None;
        }
        let by = i64::try_from(by.checked_mul(i128::from(scale))?).ok()?;
        sum.off = sum.off.checked_add(by)?;
        sum.rest.extend(other);
        Some(sum)
    }

    /// The variable `off` bytes from `base`.
    fn variable(&self, (base, value): &(Base, String), off: i64) -> Option<Value> {
        let (name, by) = match base {
            Base::Pointer => (self.threads.from_pointer)(off)?,
            Base::Start => (self.threads.from_start)(off)?,
            Base::Variable => match self.asked(&self.defs.get(value)?.0)? {
                Asked::Variable(name) => (name, off),
                Asked::Start => return None,
            },
        };
        Some(match by {
            0 => Value::Global(name),
            by => Value::GlobalOff(name, by),
        })
    }
}

/// Write the addresses of thread-local variables in `f` as such. Gives their names.
pub fn name(f: &mut Func, threads: &Threads) -> HashSet<String> {
    let mut names = HashSet::new();
    let asks = |i: &Inst| {
        matches!(&i.op, Op::Call { callee: Value::Global(g), .. }
            if matches!(g.as_str(), "__builtin_thread_pointer" | "__tls_get_addr"))
    };
    if !f.blocks.iter().flat_map(|b| &b.insts).any(asks) {
        return names;
    }
    let defs = (f.blocks.iter().flat_map(|b| &b.insts))
        .filter_map(|i| {
            let scale = i.opty.bits().div_ceil(8);
            Some((i.dest.clone()?, (i.op.clone(), scale)))
        })
        .collect();
    let found = Found { threads, defs };
    // the values that are the address of a variable
    let mut named: HashMap<String, Value> = HashMap::new();
    for i in f.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        let Some(d) = &i.dest else { continue };
        let Some(sum) = found.sum(&Value::Local(d.clone()), DEPTH) else {
            continue;
        };
        let Some(v) = found.variable(&sum.base, sum.off) else {
            continue;
        };
        let (Value::Global(n) | Value::GlobalOff(n, _)) = &v else {
            continue;
        };
        match (&sum.rest[..], &mut i.op) {
            ([], _) => {
                names.insert(n.clone());
                named.insert(d.clone(), v);
            }
            ([x], Op::Bin { a, b, .. }) => {
                names.insert(n.clone());
                (*a, *b) = (v, x.clone());
            }
            ([x], Op::Gep { ptr, idx }) if i.opty.bits() == 8 => {
                names.insert(n.clone());
                (*ptr, *idx) = (v, vec![x.clone()]);
            }
            _ => {}
        }
    }
    if names.is_empty() {
        return names;
    }
    let of = |v: &mut Value| {
        if let Value::Local(n) = v
            && let Some(g) = named.get(n)
        {
            *v = g.clone();
        }
    };
    for b in &mut f.blocks {
        for i in &mut b.insts {
            each_value(&mut i.op, &mut |v| of(v));
        }
        if let Some(v) = term_value(&mut b.term) {
            of(v);
        }
    }
    drop_unread(f, &found);
    names
}

/// Drop the parts of the sums that nothing reads any more.
fn drop_unread(f: &mut Func, found: &Found) {
    loop {
        let mut read: HashSet<String> = HashSet::new();
        for b in &mut f.blocks {
            for i in &mut b.insts {
                if let Op::Other(text) = &i.op {
                    let ends = |c: char| !(c.is_ascii_alphanumeric() || "._-$".contains(c));
                    let names = text.split('%').skip(1);
                    read.extend(names.filter_map(|n| Some(n.split(ends).next()?.to_string())));
                }
                each_value(&mut i.op, &mut |v| {
                    if let Value::Local(n) = v {
                        read.insert(n.clone());
                    }
                });
            }
            if let Some(Value::Local(n)) = term_value(&mut b.term) {
                read.insert(n.clone());
            }
        }
        let part = |op: &Op| match op {
            Op::Bin { op, .. } => op == "add",
            Op::Cast { .. } | Op::Gep { .. } => true,
            Op::Call { callee, .. } => {
                matches!(callee, Value::Global(g) if g == "__builtin_thread_pointer")
                    || found.asked(op).is_some()
            }
            _ => false,
        };
        let mut dropped = false;
        for b in &mut f.blocks {
            b.insts.retain(|i| {
                let keep = i.dest.as_ref().is_none_or(|d| read.contains(d)) || !part(&i.op);
                dropped |= !keep;
                keep
            });
        }
        if !dropped {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::parse_module;

    fn named(body: &str) -> (Vec<String>, HashSet<String>) {
        let text = format!("define i64 @f(i64 %i, i64 %v) {{\nentry:\n{body}\n}}\n");
        let mut f = parse_module(&text).unwrap().remove(0);
        let within = |off: i64| match off {
            0..4 => Some(("counter".to_string(), off)),
            16..80 => Some(("buf".to_string(), off - 16)),
            _ => None,
        };
        let names = name(
            &mut f,
            &Threads {
                from_pointer: &|off| within(off + 80),
                from_start: &within,
                asked: &|slot| match slot {
                    "g_10" => Some(Asked::Variable("other".into())),
                    "g_20" => Some(Asked::Start),
                    _ => None,
                },
            },
        );
        let ops = (f.blocks[0].insts.iter())
            .map(|i| format!("{:?}", i.op))
            .collect();
        (ops, names)
    }

    #[test]
    fn a_distance_from_the_thread_pointer_is_a_variable() {
        let (ops, names) = named(
            "  %tp = call i64 @__builtin_thread_pointer()
  %a = add i64 %tp, -80
  %p = inttoptr i64 %a to ptr
  store i64 %v, ptr %p
  %q = inttoptr i64 %tp to ptr
  %j = add i64 %i, -64
  %e = getelementptr i8, ptr %q, i64 %j
  store i64 %v, ptr %e
  ret i64 0",
        );
        assert_eq!(names.len(), 2, "{names:?}");
        assert_eq!(ops.len(), 3, "{ops:?}");
        assert!(ops[0].contains(r#"ptr: Global("counter")"#), "{ops:?}");
        assert!(
            ops[1].contains(r#"Global("buf"), idx: [Local("i")]"#),
            "{ops:?}"
        );
    }

    #[test]
    fn what_a_library_asks_for_is_a_variable() {
        let (ops, names) = named(
            "  %a = call i64 @__tls_get_addr(i64 ptrtoint (ptr @g_10 to i64))
  %b = call i64 @__tls_get_addr(i64 ptrtoint (ptr @g_20 to i64))
  %c = add i64 %b, 20
  %d = call i64 @__tls_get_addr(i64 ptrtoint (ptr @g_30 to i64))
  %s = mul i64 %a, %c
  %t = add i64 %s, %d
  ret i64 %t",
        );
        assert!(
            names.contains("other") && names.contains("buf"),
            "{names:?}"
        );
        // the one that is not known is still asked for
        assert_eq!(ops.len(), 3, "{ops:?}");
        assert!(ops[1].contains(r#"GlobalOff("buf", 4)"#), "{ops:?}");
    }

    #[test]
    fn another_use_of_the_thread_pointer_stays() {
        let (ops, names) = named(
            "  %tp = call i64 @__builtin_thread_pointer()
  %a = add i64 %tp, 40
  %p = inttoptr i64 %a to ptr
  %x = load i64, ptr %p
  ret i64 %x",
        );
        assert!(names.is_empty());
        assert_eq!(ops.len(), 4, "{ops:?}");
    }
}
