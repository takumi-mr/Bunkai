//! Arithmetic on 32 bits that LLVM does in the upper half of a 64-bit register.
//!
//! To add to the low half of a register and extend the sum, LLVM shifts once instead of twice:
//!
//! ```text
//! p[(long)(((unsigned long)(unsigned int)n << 0x20) + 0x100000000) >> 0x20] = 0;
//! p[(long)(int)(n + 1)] = 0;
//! ```
//!
//! The sum is written on the 32 bits it is about. Shifted by less than 32 it is also multiplied,
//! as the index of an array is.

use crate::ast::Ty;
use crate::ir::{Func, Inst, Op, Value};
use std::collections::HashMap;

type Defs = HashMap<String, Op>;

fn def<'a>(v: &Value, defs: &'a Defs) -> Option<&'a Op> {
    match v {
        Value::Local(n) => defs.get(n),
        _ => None,
    }
}

/// `x` of `x << 32`, also where every way to a block makes the same one.
fn shifted(v: &Value, defs: &Defs) -> Option<Value> {
    match def(v, defs)? {
        Op::Bin {
            op,
            a,
            b: Value::Int(32),
        } if op == "shl" => Some(a.clone()),
        Op::Phi { incoming } => {
            let mut all = incoming.iter().map(|(v, _)| match def(v, defs)? {
                Op::Phi { .. } => None,
                _ => shifted(v, defs),
            });
            let first = all.next()??;
            all.all(|x| x.as_ref() == Some(&first)).then_some(first)
        }
        _ => None,
    }
}

/// `x` and `c` of `(x << 32) + (c << 32)`.
fn sum(v: &Value, defs: &Defs) -> Option<(Value, i32)> {
    let Op::Bin {
        op,
        a,
        b: Value::Int(k),
    } = def(v, defs)?
    else {
        return None;
    };
    let k = match op.as_str() {
        "add" => *k,
        "sub" => -*k,
        _ => return None,
    };
    if k & 0xffff_ffff != 0 {
        return None;
    }
    Some((shifted(a, defs)?, (k >> 32) as i32))
}

/// What is done with such a sum.
enum Use {
    /// shifted down by so much, with its sign or without
    Down(i128, bool),
    /// compared with a constant, of which this is the upper half
    Compared(String, i32),
}

fn half(i: &Inst, defs: &Defs) -> Option<(Value, i32, Use)> {
    let (v, how) = match &i.op {
        Op::Bin {
            op,
            a,
            b: Value::Int(k),
        } if i.ty.bits() == 64
            && ((op == "ashr" && (1..=32).contains(k)) || (op == "lshr" && *k == 32)) =>
        {
            (a, Use::Down(*k, op == "ashr"))
        }
        Op::Icmp {
            pred,
            a,
            b: Value::Int(k),
        } if i.opty.bits() == 64 && k & 0xffff_ffff == 0 => {
            (a, Use::Compared(pred.clone(), (k >> 32) as i32))
        }
        _ => return None,
    };
    let (x, c) = sum(v, defs)?;
    Some((x, c, how))
}

/// `f` with those sums on 32 bits, if there are any.
pub(crate) fn lower(f: &Func) -> Option<Func> {
    let insts = || f.blocks.iter().flat_map(|b| &b.insts);
    let defs: Defs = insts()
        .filter_map(|i| Some((i.dest.clone()?, i.op.clone())))
        .collect();
    if !insts().any(|i| half(i, &defs).is_some()) {
        return None;
    }
    // what is 32 bits wide already
    let narrow: HashMap<&str, &Value> = insts()
        .filter(|i| i.opty.bits() == 32)
        .filter_map(|i| match &i.op {
            Op::Cast { op, v } if op == "zext" || op == "sext" => Some((i.dest.as_deref()?, v)),
            _ => None,
        })
        .collect();
    let mut made = 0;
    let mut new = f.clone();
    for b in &mut new.blocks {
        let mut out = Vec::with_capacity(b.insts.len());
        for i in std::mem::take(&mut b.insts) {
            let Some((x, c, how)) = half(&i, &defs) else {
                out.push(i);
                continue;
            };
            made += 1;
            let name = |what: &str| format!("half.{made}.{what}");
            let mut push = |dest: String, to: u32, from: u32, op: Op| {
                out.push(Inst {
                    dest: Some(dest.clone()),
                    ty: Ty::Int(to),
                    opty: Ty::Int(from),
                    op,
                    loc: i.loc,
                });
                Value::Local(dest)
            };
            let bin = |op: &str, a: Value, b: i128| Op::Bin {
                op: op.into(),
                a,
                b: Value::Int(b),
            };
            let cast = |op: &str, v: Value| Op::Cast { op: op.into(), v };
            let low = match &x {
                Value::Local(n) if narrow.contains_key(n.as_str()) => narrow[n.as_str()].clone(),
                _ => push(name("low"), 32, 64, cast("trunc", x)),
            };
            let total = push(name("sum"), 32, 32, bin("add", low, c.into()));
            let dest = i.dest.clone().unwrap_or_else(|| name("result"));
            match how {
                Use::Down(by, signed) => {
                    let extend = cast(if signed { "sext" } else { "zext" }, total);
                    if by == 32 {
                        push(dest, 64, 32, extend);
                    } else {
                        let wide = push(name("wide"), 64, 32, extend);
                        push(dest, 64, 64, bin("shl", wide, 32 - by));
                    }
                }
                Use::Compared(pred, k) => out.push(Inst {
                    opty: Ty::Int(32),
                    op: Op::Icmp {
                        pred,
                        a: total,
                        b: Value::Int(k.into()),
                    },
                    ..i
                }),
            }
        }
        b.insts = out;
    }
    crate::along::sweep(&mut new);
    Some(new)
}
