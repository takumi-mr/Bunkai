//! Values that are put together only to be written at once, and read at once to be taken apart.
//!
//! Compilers move two fields of a structure with one instruction. The fields are written and
//! read on their own again:
//!
//! ```text
//! *(int128_u *)(p + 8) = (unsigned __int128)a << 0x40 | b;    *(long *)(p + 8) = b;
//!                                                             *(long *)(p + 0x10) = a;
//! v1 = *(uint128_u *)q;                                       v1 = *q;
//! f((long)(v1 >> 0x40), (long)v1);                            v2 = q[1];
//!                                                             f(v2, v1);
//! ```

use crate::ast::Ty;
use crate::ir::{Func, Inst, Op, Value};
use crate::quotient::drop_unused;
use std::collections::{BTreeMap, HashMap, HashSet};

/// How deep the expressions are that parts are looked for in.
const DEPTH: u32 = 8;

/// The low or the high half of a value.
#[derive(Debug, Clone, PartialEq)]
enum Part {
    Zero,
    /// a value of so many bits, with zeros above it
    Value(Value, u32),
    /// what is `u32` bytes into the memory that a load reads
    Load(String, u32),
}

struct Pass<'a> {
    defs: HashMap<&'a str, &'a Inst>,
    /// loads that are needed as they are
    whole: HashSet<String>,
}

fn constant(k: i128, bits: u32) -> Part {
    let k = if bits == 64 {
        i128::from(k as i64)
    } else {
        i128::from(k as i32)
    };
    if k == 0 {
        Part::Zero
    } else {
        Part::Value(Value::Int(k), bits)
    }
}

impl Pass<'_> {
    fn def(&self, v: &Value) -> Option<&Inst> {
        match v {
            Value::Local(n) => self.defs.get(n.as_str()).copied(),
            _ => None,
        }
    }

    /// The low or the high half of the `n` bits of `v`.
    fn part(&self, v: &Value, n: u32, high: bool, depth: u32) -> Option<Part> {
        let half = n / 2;
        if let Value::Int(k) = v {
            return Some(constant(if high { k >> half } else { *k }, half));
        }
        let i = self.def(v).filter(|_| depth > 0)?;
        let next = |v: &Value, high: bool| self.part(v, n, high, depth - 1);
        match &i.op {
            Op::Cast { op, v } => {
                let bits = i.opty.bits();
                match op.as_str() {
                    "zext" if high && bits <= half => Some(Part::Zero),
                    "zext" if bits > 1 && bits <= half => Some(Part::Value(v.clone(), bits)),
                    "sext" if !high && bits == half => Some(Part::Value(v.clone(), bits)),
                    _ => None,
                }
            }
            Op::Bin {
                op,
                a,
                b: Value::Int(k),
            } => match op.as_str() {
                "shl" if *k == half.into() => {
                    if high {
                        next(a, false)
                    } else {
                        Some(Part::Zero)
                    }
                }
                "lshr" if *k == half.into() => {
                    if high {
                        Some(Part::Zero)
                    } else {
                        next(a, true)
                    }
                }
                "and" => match constant(if high { k >> half } else { *k }, half) {
                    Part::Zero => Some(Part::Zero),
                    Part::Value(Value::Int(-1), _) => next(a, high),
                    _ => None,
                },
                "or" => match constant(if high { k >> half } else { *k }, half) {
                    Part::Zero => next(a, high),
                    c => (next(a, high)? == Part::Zero).then_some(c),
                },
                _ => None,
            },
            Op::Bin { op, a, b } if op == "or" => match (next(a, high)?, next(b, high)?) {
                (Part::Zero, p) | (p, Part::Zero) => Some(p),
                _ => None,
            },
            // the halves change places
            Op::Call {
                callee: Value::Global(g),
                args,
            } if n == 128 && matches!(g.as_str(), "llvm.fshl.i128" | "llvm.fshr.i128") => {
                let [a, b, Value::Int(64)] = args.as_slice() else {
                    return None;
                };
                if high { next(a, false) } else { next(b, true) }
            }
            Op::Load { .. } if n == 128 && i.ty == Ty::Int(128) => {
                let dest = i.dest.clone().filter(|d| !self.whole.contains(d))?;
                Some(Part::Load(dest, if high { half / 8 } else { 0 }))
            }
            _ => None,
        }
    }

    /// What `v`, of which `n` bits are written, is made of: the parts, their widths and offsets.
    fn parts(&self, v: &Value, n: u32) -> Vec<(Part, u32, u32)> {
        let mut out = vec![];
        let both = |v: &Value, n: u32| {
            let (low, high) = (
                self.part(v, n, false, DEPTH)?,
                self.part(v, n, true, DEPTH)?,
            );
            // a copy, or a number that is wider than what it came from
            let joined = match (&low, &high) {
                (Part::Load(a, 0), Part::Load(b, 8)) => a != b,
                (Part::Zero, Part::Zero) => false,
                _ if n == 64 => {
                    matches!((&low, &high), (Part::Value(..), Part::Value(..)))
                        && !matches!(v, Value::Int(_))
                }
                _ => true,
            };
            joined.then_some((low, high))
        };
        let halves = |p: Part, n: u32, at: u32| -> Vec<(Part, u32, u32)> {
            if n == 64
                && let Part::Value(v, 64) = &p
                && let Some((low, high)) = both(v, 64)
            {
                return vec![(low, 32, at), (high, 32, at + 4)];
            }
            vec![(p, n, at)]
        };
        match (n, both(v, n)) {
            (128, Some((low, high))) => {
                out.extend(halves(low, 64, 0));
                out.extend(halves(high, 64, 8));
            }
            (64, Some((low, high))) => out.extend([(low, 32, 0), (high, 32, 4)]),
            _ => {}
        }
        out
    }
}

/// Makes the instructions that take the place of one.
struct Maker<'a> {
    of: &'a Inst,
    name: String,
    /// loads whose parts are used -> which
    loads: &'a mut BTreeMap<String, HashSet<u32>>,
    out: Vec<Inst>,
}

fn part_name(load: &str, at: u32) -> String {
    format!("{load}.at{at}")
}

impl Maker<'_> {
    fn push(&mut self, what: &str, ty: Ty, opty: Ty, op: Op) -> Value {
        let dest = format!("{}.{what}", self.name);
        self.out.push(Inst {
            dest: Some(dest.clone()),
            ty,
            opty,
            op,
            loc: self.of.loc,
        });
        Value::Local(dest)
    }

    /// `p` as a value of `n` bits.
    fn value(&mut self, p: Part, n: u32, at: u32) -> Value {
        let (v, bits) = match p {
            Part::Zero => return Value::Int(0),
            Part::Value(v, bits) => (v, bits),
            Part::Load(load, at) => {
                self.loads.entry(load.clone()).or_default().insert(at);
                (Value::Local(part_name(&load, at)), 64)
            }
        };
        let op = match bits.cmp(&n) {
            std::cmp::Ordering::Equal => return v,
            std::cmp::Ordering::Less => "zext",
            std::cmp::Ordering::Greater => "trunc",
        };
        let op = Op::Cast { op: op.into(), v };
        self.push(&format!("v{at}"), Ty::Int(n), Ty::Int(bits), op)
    }

    fn place(&mut self, ptr: &Value, at: u32) -> Value {
        if at == 0 {
            return ptr.clone();
        }
        let op = Op::Gep {
            ptr: ptr.clone(),
            idx: vec![Value::Int(at.into())],
        };
        self.push(&format!("p{at}"), Ty::Ptr, Ty::Int(8), op)
    }
}

/// `f` with its parts moved on their own, where `whole` are the loads that stay.
fn moved(f: &Func, whole: &HashSet<String>) -> Option<(Func, BTreeMap<String, HashSet<u32>>)> {
    let all = || f.blocks.iter().flat_map(|b| &b.insts);
    let pass = Pass {
        defs: all()
            .filter_map(|i| Some((i.dest.as_deref()?, i)))
            .collect(),
        whole: whole.clone(),
    };
    let mut loads = BTreeMap::new();
    let mut new = f.clone();
    let mut found = false;
    for (b, old) in new.blocks.iter_mut().zip(&f.blocks) {
        b.insts.clear();
        for (k, i) in old.insts.iter().enumerate() {
            let mut make = Maker {
                of: i,
                name: format!("part.{}.{k}", old.label),
                loads: &mut loads,
                out: vec![],
            };
            match &i.op {
                Op::Store { val, ptr } if matches!(i.opty, Ty::Int(64 | 128)) => {
                    for (p, n, at) in pass.parts(val, i.opty.bits()) {
                        let val = make.value(p, n, at);
                        let ptr = make.place(ptr, at);
                        make.out.push(Inst {
                            opty: Ty::Int(n),
                            op: Op::Store { val, ptr },
                            ..i.clone()
                        });
                    }
                }
                Op::Cast { op, v }
                    if op == "trunc" && i.opty == Ty::Int(128) && i.ty.bits() <= 64 =>
                {
                    if let Some(p @ Part::Load(..)) = pass.part(v, 128, false, DEPTH) {
                        let v = make.value(p, 64, 0);
                        let same = i.ty.bits() == 64;
                        make.out.push(Inst {
                            opty: Ty::Int(64),
                            op: if same {
                                Op::Copy(v)
                            } else {
                                Op::Cast {
                                    op: "trunc".into(),
                                    v,
                                }
                            },
                            ..i.clone()
                        });
                    }
                }
                _ => {}
            }
            if make.out.is_empty() {
                b.insts.push(i.clone());
            } else {
                found = true;
                b.insts.append(&mut make.out);
            }
        }
    }
    found.then_some((new, loads))
}

/// `f` with the parts of its values moved on their own (`None`: there are none).
pub(crate) fn separate(f: &Func) -> Option<Func> {
    let wide = |i: &Inst| match &i.op {
        Op::Store { .. } => matches!(i.opty, Ty::Int(64 | 128)),
        Op::Load { .. } => i.ty == Ty::Int(128),
        _ => false,
    };
    if !f.blocks.iter().flat_map(|b| &b.insts).any(wide) {
        return None;
    }
    let mut whole: HashSet<String> = HashSet::new();
    loop {
        let (mut new, loads) = moved(f, &whole)?;
        drop_unused(&mut new);
        // a load that something needs in one piece stays one
        let mut used: HashSet<&str> = HashSet::new();
        for v in new
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .flat_map(|i| i.op.values())
        {
            if let Value::Local(n) = v {
                used.insert(n);
            }
        }
        let before = whole.len();
        whole.extend(loads.keys().filter(|l| used.contains(l.as_str())).cloned());
        if whole.len() > before {
            continue;
        }
        for b in &mut new.blocks {
            let mut out = Vec::with_capacity(b.insts.len());
            for i in b.insts.drain(..) {
                if let Op::Dbg {
                    v: Value::Local(n), ..
                } = &i.op
                    && loads.contains_key(n)
                {
                    continue;
                }
                let parts = i.dest.as_ref().and_then(|d| Some((d, loads.get(d)?)));
                let (Some((load, parts)), Op::Load { ptr }) = (parts, &i.op) else {
                    out.push(i);
                    continue;
                };
                for at in [0, 8].into_iter().filter(|at| parts.contains(at)) {
                    let mut place = ptr.clone();
                    let name = part_name(load, at);
                    if at > 0 {
                        let to = format!("{name}.p");
                        out.push(Inst {
                            dest: Some(to.clone()),
                            ty: Ty::Ptr,
                            opty: Ty::Int(8),
                            op: Op::Gep {
                                ptr: place,
                                idx: vec![Value::Int(at.into())],
                            },
                            loc: i.loc,
                        });
                        place = Value::Local(to);
                    }
                    out.push(Inst {
                        dest: Some(name),
                        ty: Ty::Int(64),
                        opty: Ty::Int(64),
                        op: Op::Load { ptr: place },
                        loc: i.loc,
                    });
                }
            }
            b.insts = out;
        }
        return Some(new);
    }
}
