//! Integers of widths C has no type for.
//!
//! LLVM joins neighbouring reads and writes of a value it only moves (`i24`, `i56`, `i80`: the
//! ten bytes of a `long double`), and keeps no more bits than are needed. Such a value is held in
//! the next larger type here, with the bits above it clear, and read and written in pieces:
//!
//! ```text
//! *(int80_t *)p = 0;        *(long *)p = 0;
//!                           *(short *)(p + 8) = 0;
//! ```
//!
//! A `long double` of the x87 that is only moved as a number stays a `long double`; one whose bits
//! the code looks at goes through `__x87_bits` and `__x87_from_bits`.

use crate::ast::Ty;
use crate::ir::{Func, Inst, Op, Term, Value};
use std::collections::{HashMap, HashSet};

/// The width of `t` and the one it is held in, if C has no such type.
fn odd(t: &Ty) -> Option<(u32, u32)> {
    let (Ty::Int(n) | Ty::UInt(n)) = *t else {
        return None;
    };
    let held = n.next_power_of_two().max(8);
    (n > 1 && held != n && held <= 128).then_some((n, held))
}

/// `f` with nothing but integers C has types for (`None`: as it is, or something in it is not
/// understood).
pub(crate) fn widen(f: &Func) -> Option<Func> {
    let moved = moved_whole(f);
    let f = moved.as_ref().unwrap_or(f);
    widen_rest(f).or(moved)
}

/// The type of ten bytes that are a `long double` in `t`.
fn is_long(t: &Ty) -> bool {
    matches!(t, Ty::Other(s) if s == "x86_fp80")
}

/// `f` with the ten bytes that are only read, merged, written and taken for a `long double` typed
/// as one.
fn moved_whole(f: &Func) -> Option<Func> {
    let insts = || f.blocks.iter().flat_map(|b| &b.insts);
    let ten = |i: &Inst| i.ty == Ty::Int(80);
    let mut whole: HashSet<&str> = insts()
        .filter(|i| ten(i))
        .filter_map(|i| i.dest.as_deref())
        .collect();
    if whole.is_empty() {
        return None;
    }
    loop {
        let before = whole.len();
        let is = |whole: &HashSet<&str>, v: &Value| match v {
            Value::Local(n) => whole.contains(n.as_str()),
            v => *v == Value::Undef,
        };
        let mut out: Vec<&str> = vec![];
        for i in insts() {
            let own = i.dest.as_deref().filter(|d| whole.contains(d));
            let merged = |values: &[&Value]| values.iter().all(|v| is(&whole, v));
            // whether it makes one, and the operands that it only moves
            let (makes, moves): (bool, Vec<&Value>) = match &i.op {
                Op::Load { .. } => (true, vec![]),
                Op::Store { val, .. } => (false, vec![val]),
                Op::Dbg { v, .. } => (false, vec![v]),
                Op::Cast { op, v } if op == "bitcast" => (is_long(&i.opty), vec![v]),
                Op::Copy(v) => (merged(&[v]), vec![v]),
                Op::Select { a, b, .. } => (merged(&[a, b]), vec![a, b]),
                Op::Phi { incoming } => {
                    let all: Vec<&Value> = incoming.iter().map(|x| &x.0).collect();
                    (merged(&all), all)
                }
                _ => (false, vec![]),
            };
            // merged with something else, it stays a number
            let moves = match own.is_some() || !ten(i) {
                true if own.is_none() || makes => moves,
                _ => vec![],
            };
            out.extend(own.filter(|_| !makes));
            for v in i.op.values() {
                if let Value::Local(n) = v
                    && !moves.contains(&v)
                {
                    out.extend(whole.get(n.as_str()));
                }
            }
        }
        for b in &f.blocks {
            if let Term::Ret(Some(Value::Local(n)))
            | Term::Switch {
                v: Value::Local(n), ..
            } = &b.term
            {
                out.extend(whole.get(n.as_str()));
            }
        }
        for n in out {
            whole.remove(n);
        }
        if whole.len() == before {
            break;
        }
    }
    if whole.is_empty() {
        return None;
    }
    let mut new = f.clone();
    let long = Ty::Other("x86_fp80".into());
    let is = |v: &Value| matches!(v, Value::Local(n) if whole.contains(n.as_str()));
    for i in new.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        let own = i.dest.as_deref().is_some_and(|d| whole.contains(d));
        match &i.op {
            Op::Cast { v, .. } if own || is(v) => {
                i.op = Op::Copy(v.clone());
                (i.ty, i.opty) = (long.clone(), long.clone());
            }
            Op::Store { val, .. } if is(val) => i.opty = long.clone(),
            _ if own => (i.ty, i.opty) = (long.clone(), long.clone()),
            _ => {}
        }
    }
    Some(new)
}

fn widen_rest(f: &Func) -> Option<Func> {
    let insts = || f.blocks.iter().flat_map(|b| &b.insts);
    let of_odd: HashSet<&str> = insts()
        .filter(|i| odd(&i.ty).is_some())
        .filter_map(|i| i.dest.as_deref())
        .collect();
    if of_odd.is_empty() && !insts().any(|i| odd(&i.opty).is_some()) {
        return None;
    }
    // the ten bytes of a `long double`, read as a number and also as what they are
    let loads: HashSet<&str> = insts()
        .filter(|i| matches!(i.op, Op::Load { .. }) && odd(&i.ty).is_some())
        .filter_map(|i| i.dest.as_deref())
        .collect();
    let read_as = |i: &Inst| match &i.op {
        Op::Cast {
            op,
            v: Value::Local(n),
        } if op == "bitcast" && loads.contains(n.as_str()) => Some(n.clone()),
        _ => None,
    };
    let bits_of_long = |i: &Inst| {
        matches!(&i.op, Op::Cast { op, .. } if op == "bitcast")
            && (is_long(&i.ty) && i.opty == Ty::Int(80) || is_long(&i.opty) && i.ty == Ty::Int(80))
    };
    let mut other: HashMap<String, Ty> = HashMap::new();
    for i in insts() {
        if let Some(n) = read_as(i)
            && *other.entry(n).or_insert(i.ty.clone()) != i.ty
        {
            return None;
        }
    }
    let is_odd = |v: &Value| matches!(v, Value::Local(n) if of_odd.contains(n.as_str()));
    let understood = insts().all(|i| match &i.op {
        Op::Cast { op, .. } => {
            matches!(op.as_str(), "zext" | "sext" | "trunc")
                || odd(&i.ty).is_none() && odd(&i.opty).is_none()
                || read_as(i).is_some()
                || bits_of_long(i)
        }
        Op::Load { .. } => odd(&i.ty).is_none_or(|(n, _)| n % 8 == 0),
        Op::Store { .. } => odd(&i.opty).is_none_or(|(n, _)| n % 8 == 0),
        Op::Call { args, .. } => odd(&i.ty).is_none() && !args.iter().any(is_odd),
        Op::Other(_) => odd(&i.ty).is_none(),
        _ => true,
    }) && f.blocks.iter().all(|b| match &b.term {
        Term::Switch { v, .. } | Term::Ret(Some(v)) => !is_odd(v),
        _ => true,
    });
    if !understood {
        return None;
    }
    let mut new = f.clone();
    let mut made = 0;
    for b in &mut new.blocks {
        let mut out = Vec::with_capacity(b.insts.len());
        for mut i in std::mem::take(&mut b.insts) {
            if let Some(n) = read_as(&i) {
                i.op = Op::Copy(Value::Local(format!("{n}.as")));
                i.opty = i.ty.clone();
            }
            if let Some(d) = &i.dest
                && let Some(ty) = other.get(d)
            {
                out.push(Inst {
                    dest: Some(format!("{d}.as")),
                    ty: ty.clone(),
                    opty: ty.clone(),
                    ..i.clone()
                });
            }
            let mut w = Writer {
                loc: i.loc,
                out: &mut out,
                made: &mut made,
            };
            w.inst(i);
        }
        b.insts = out;
    }
    crate::narrow::clean(&mut new);
    Some(new)
}

struct Writer<'a> {
    loc: Option<u32>,
    out: &'a mut Vec<Inst>,
    made: &'a mut usize,
}

impl Writer<'_> {
    fn push(&mut self, dest: Option<String>, ty: Ty, opty: Ty, op: Op) {
        self.out.push(Inst {
            dest,
            ty,
            opty,
            op,
            loc: self.loc,
        });
    }

    fn value(&mut self, ty: Ty, opty: Ty, op: Op) -> Value {
        *self.made += 1;
        let name = format!("odd.{}", self.made);
        self.push(Some(name.clone()), ty, opty, op);
        Value::Local(name)
    }

    fn bin(&mut self, bits: u32, op: &str, a: Value, b: Value) -> Value {
        let op = Op::Bin {
            op: op.into(),
            a,
            b,
        };
        self.value(Ty::Int(bits), Ty::Int(bits), op)
    }

    fn cast(&mut self, op: &str, from: u32, to: u32, v: Value) -> Value {
        if from == to {
            return v;
        }
        let op = Op::Cast { op: op.into(), v };
        self.value(Ty::Int(to), Ty::Int(from), op)
    }

    /// The low `n` bits of `v`, the others filled with zeros or with the sign.
    fn extended(&mut self, v: Value, (n, held): (u32, u32), signed: bool) -> Value {
        if let Value::Int(k) = v {
            let up = 128 - n;
            return Value::Int(if signed {
                k << up >> up
            } else {
                (((k as u128) << up) >> up) as i128
            });
        }
        if !matches!(v, Value::Local(_)) {
            return v;
        }
        if !signed && n <= 64 {
            return self.bin(held, "and", v, Value::Int((1i128 << n) - 1));
        }
        let by = Value::Int(i128::from(held - n));
        let v = self.bin(held, "shl", v, by.clone());
        self.bin(held, if signed { "ashr" } else { "lshr" }, v, by)
    }

    /// The pieces of `n` bits, lowest first: where each starts, and its width.
    fn pieces(n: u32) -> Vec<(u32, u32)> {
        let mut at = 0;
        let mut out = vec![];
        for bits in [64, 32, 16, 8] {
            if n - at >= bits {
                out.push((at, bits));
                at += bits;
            }
        }
        out
    }

    fn place(&mut self, ptr: &Value, at: u32) -> Value {
        if at == 0 {
            return ptr.clone();
        }
        let op = Op::Gep {
            ptr: ptr.clone(),
            idx: vec![Value::Int(i128::from(at / 8))],
        };
        self.value(Ty::Ptr, Ty::Int(8), op)
    }

    fn inst(&mut self, mut i: Inst) {
        let (to, from) = (odd(&i.ty), odd(&i.opty));
        match i.op {
            Op::Load { ref ptr } if to.is_some() => {
                let (n, held) = to.expect("checked");
                let mut all: Option<Value> = None;
                for (at, bits) in Self::pieces(n) {
                    let ptr = self.place(ptr, at);
                    let v = self.value(Ty::Int(bits), Ty::Int(bits), Op::Load { ptr });
                    let mut v = self.cast("zext", bits, held, v);
                    if at > 0 {
                        v = self.bin(held, "shl", v, Value::Int(i128::from(at)));
                    }
                    all = Some(match all {
                        Some(low) => self.bin(held, "or", v, low),
                        None => v,
                    });
                }
                i.op = Op::Copy(all.expect("at least one byte"));
                (i.ty, i.opty) = (Ty::Int(held), Ty::Int(held));
            }
            Op::Store { ref val, ref ptr } if from.is_some() => {
                let (n, held) = from.expect("checked");
                for (at, bits) in Self::pieces(n) {
                    let ptr = self.place(ptr, at);
                    let val = match val {
                        Value::Int(k) => Value::Int(k >> at << (128 - bits) >> (128 - bits)),
                        Value::Local(_) => {
                            let mut v = val.clone();
                            if at > 0 {
                                v = self.bin(held, "lshr", v, Value::Int(i128::from(at)));
                            }
                            self.cast("trunc", held, bits, v)
                        }
                        v => v.clone(),
                    };
                    self.push(None, Ty::Void, Ty::Int(bits), Op::Store { val, ptr });
                }
                return;
            }
            Op::Cast { ref op, ref v }
                if op == "bitcast" && (is_long(&i.ty) || is_long(&i.opty)) =>
            {
                let name = match is_long(&i.ty) {
                    true => "__x87_from_bits",
                    false => "__x87_bits",
                };
                i.op = Op::Call {
                    callee: Value::Global(name.into()),
                    args: vec![v.clone()],
                };
                if !is_long(&i.ty) {
                    i.ty = Ty::Int(128);
                }
                i.opty = i.ty.clone();
            }
            Op::Cast { ref op, ref v } if to.is_some() || from.is_some() => {
                let source = from.map_or(i.opty.bits(), |x| x.1);
                let target = to.map_or(i.ty.bits(), |x| x.1);
                let mut v = v.clone();
                let clear = i.opty.bits() > i.ty.bits() || op == "sext";
                if op == "sext"
                    && let Some(x) = from
                {
                    v = self.extended(v, x, true);
                }
                let op = match source.cmp(&target) {
                    std::cmp::Ordering::Less => op.as_str(),
                    std::cmp::Ordering::Equal => "",
                    std::cmp::Ordering::Greater => "trunc",
                };
                let boolean = i.opty == Ty::Bool || i.ty == Ty::Bool;
                if boolean {
                    // to or from a truth value, which is no number of one bit
                    i.opty = from.map_or(i.opty, |x| Ty::Int(x.1));
                    i.ty = to.map_or(i.ty, |x| Ty::Int(x.1));
                    if let Op::Cast { v: old, .. } = &mut i.op {
                        *old = v;
                    }
                    self.out.push(i);
                    return;
                }
                if !op.is_empty() {
                    v = self.cast(op, source, target, v);
                }
                if let Some(x) = to.filter(|_| clear) {
                    v = self.extended(v, x, false);
                }
                i.op = Op::Copy(v);
                i.ty = Ty::Int(target);
                i.opty = i.ty.clone();
            }
            Op::Bin { ref op, a, b } if to.is_some() => {
                let x = to.expect("checked");
                let signed = matches!(op.as_str(), "ashr" | "sdiv" | "srem");
                let mut side = |v: Value, signed: bool| match v {
                    Value::Local(_) if !signed => v,
                    v => self.extended(v, x, signed),
                };
                let (a, b) = (side(a, signed), side(b, signed && op != "ashr"));
                let kept = matches!(op.as_str(), "and" | "or" | "xor" | "lshr" | "udiv" | "urem");
                let v = self.bin(x.1, op, a, b);
                i.op = Op::Copy(if kept { v } else { self.extended(v, x, false) });
                (i.ty, i.opty) = (Ty::Int(x.1), Ty::Int(x.1));
            }
            Op::Icmp { pred, a, b } if from.is_some() => {
                let x = from.expect("checked");
                let signed = pred.starts_with('s');
                let mut side = |v: Value| match v {
                    Value::Local(_) if !signed => v,
                    v => self.extended(v, x, signed),
                };
                let (a, b) = (side(a), side(b));
                i.op = Op::Icmp { pred, a, b };
                i.opty = Ty::Int(x.1);
            }
            ref mut op => {
                if let Some(x) = to {
                    // numbers and other such values are merged
                    crate::split::each_value(op, &mut |v| {
                        if matches!(v, Value::Int(_)) {
                            *v = self.extended(v.clone(), x, false);
                        }
                    });
                    i.ty = Ty::Int(x.1);
                }
                if let Some(x) = from {
                    i.opty = Ty::Int(x.1);
                }
            }
        }
        self.out.push(i);
    }
}
