//! Variables of the stack frame, written as variables of their own.
//!
//! What the lifter could not turn into SSA values stays in a byte array (`frame`), read
//! and written at fixed offsets through casts:
//!
//! ```text
//! v151 = (char *)frame + 0x28;            frame_28 = v150;
//! *(long *)v151 = v150;                   v152 = (char *)frame_28;
//! v152 = (char *)*(long *)v151;
//! ```
//!
//! A piece of the array becomes a variable when it is only ever read and written whole,
//! at its offset, as one type, directly or through a variable that only holds its
//! address. A callee that is given an address of the array may write anything after
//! it, so only the pieces below every address that leaves this way are taken.
//!
//! The analyses keep reading the array: this is done on a copy when the C text is printed.

use crate::ast::{BinOp, Expr, Function, Stmt, Ty};
use std::collections::{HashMap, HashSet};

/// Give the pieces of each byte array of `f` that are read and written as one type a
/// variable of their own.
pub fn split(f: &mut Function) {
    let arrays: Vec<(String, u64)> = f
        .locals
        .iter()
        .filter_map(|(n, t)| Some((n.clone(), byte_array(t)?)))
        .collect();
    for (array, size) in arrays {
        split_one(f, &array, size);
    }
}

/// The length of `uint8_t [n]`.
fn byte_array(t: &Ty) -> Option<u64> {
    let Ty::Other(s) = t else { return None };
    s.strip_prefix("uint8_t [")?.strip_suffix(']')?.parse().ok()
}

/// How a piece is read or written: the type, and whether it is a read.
#[derive(Clone, PartialEq)]
struct Access {
    ty: Ty,
    read: bool,
}

#[derive(Default)]
struct Uses {
    /// offset -> the accesses there
    at: HashMap<i128, Vec<Access>>,
    /// offsets whose address goes somewhere else
    escapes: Vec<i128>,
    /// variable -> the offsets it is set to (`v = frame + k`)
    set_to: HashMap<String, Vec<i128>>,
    /// variable -> the accesses through it (`*(long *)v`)
    through: HashMap<String, Vec<Access>>,
    /// variables read otherwise, or set to something else
    other: HashSet<String>,
}

/// The type a read gives: `*(unsigned char *)p` reads a `uint8_t`.
pub(crate) fn read_ty(ty: &Ty, signed: bool) -> Ty {
    match ty {
        Ty::Int(n) if !signed => Ty::UInt(*n),
        t => t.clone(),
    }
}

impl Uses {
    /// The offset into `array` that `e` is the address of.
    fn offset(e: &Expr, array: &str) -> Option<i128> {
        match e {
            Expr::Var(v) if v == array => Some(0),
            Expr::PtrAdd(p, k) | Expr::Bin(BinOp::Add, p, k) => match &**k {
                Expr::Int(k) => Some(Self::offset(p, array)? + k),
                _ => None,
            },
            Expr::Cast {
                e,
                ty: Ty::Ptr | Ty::Other(_),
                ..
            } => Self::offset(e, array),
            _ => None,
        }
    }

    fn expr(&mut self, e: &Expr, array: &str) {
        match e {
            Expr::Deref { ty, signed, ptr } => {
                let access = Access {
                    ty: read_ty(ty, *signed),
                    read: true,
                };
                if let Some(k) = Self::offset(ptr, array) {
                    self.at.entry(k).or_default().push(access);
                    return;
                }
                if let Expr::Var(v) = &**ptr {
                    self.through.entry(v.clone()).or_default().push(access);
                    return;
                }
                self.expr(ptr, array);
            }
            Expr::Index(p, i) if matches!(&**p, Expr::Var(v) if v == array) => match &**i {
                Expr::Int(k) => self.at.entry(*k).or_default().push(Access {
                    ty: Ty::UInt(8),
                    read: true,
                }),
                i => {
                    self.escapes.push(0);
                    self.expr(i, array);
                }
            },
            e if Self::offset(e, array).is_some() => {
                self.escapes.push(Self::offset(e, array).unwrap_or(0));
            }
            Expr::Var(v) => {
                if v == array {
                    self.escapes.push(0);
                }
                self.other.insert(v.clone());
            }
            e => each_child(e, &mut |x| self.expr(x, array)),
        }
    }

    fn stmts(&mut self, body: &[Stmt], array: &str) {
        for s in body {
            match s {
                Stmt::Store { ty, ptr, val } => {
                    let access = Access {
                        ty: ty.clone(),
                        read: false,
                    };
                    if let Some(k) = Self::offset(ptr, array) {
                        self.at.entry(k).or_default().push(access);
                    } else if let Expr::Var(v) = ptr {
                        self.through.entry(v.clone()).or_default().push(access);
                    } else {
                        self.expr(ptr, array);
                    }
                    self.expr(val, array);
                }
                Stmt::Assign(v, e) => match Self::offset(e, array) {
                    Some(k) => self.set_to.entry(v.clone()).or_default().push(k),
                    None => {
                        self.other.insert(v.clone());
                        self.expr(e, array);
                    }
                },
                s => {
                    if let Stmt::Results(vs, _) = s {
                        self.other.extend(vs.iter().cloned());
                    }
                    s.each_expr_shallow(&mut |e| self.expr(e, array));
                    let mut nested = s.clone();
                    for b in nested.blocks_mut() {
                        self.stmts(b, array);
                    }
                }
            }
        }
    }
}

/// Call `f` on each expression `e` is made of.
pub(crate) fn each_child(e: &Expr, f: &mut dyn FnMut(&Expr)) {
    match e {
        Expr::Un(_, a)
        | Expr::Cast { e: a, .. }
        | Expr::Deref { ptr: a, .. }
        | Expr::Member(a, _)
        | Expr::InstanceOf(a, _)
        | Expr::AddrOf(a)
        | Expr::Assign(_, a)
        | Expr::Field(a, _) => f(a),
        Expr::Bin(_, a, b) | Expr::PtrAdd(a, b) | Expr::Index(a, b) => {
            f(a);
            f(b);
        }
        Expr::Call { callee, args } => {
            f(callee);
            args.iter().for_each(f);
        }
        Expr::ObjcMessage { receiver, args, .. } => {
            f(receiver);
            args.iter().for_each(f);
        }
        Expr::Cond(a, b, c) => {
            f(a);
            f(b);
            f(c);
        }
        _ => {}
    }
}

fn split_one(f: &mut Function, array: &str, size: u64) {
    let mut uses = Uses::default();
    uses.stmts(&f.body, array);
    let params: HashSet<&String> = f.params.iter().map(|(n, _)| n).collect();
    // variables that only hold the address of one piece
    let mut aliases: HashMap<String, i128> = HashMap::new();
    for (v, ks) in &uses.set_to {
        let one = ks.iter().all(|k| *k == ks[0]);
        if one && !uses.other.contains(v) && !params.contains(v) {
            aliases.insert(v.clone(), ks[0]);
        } else {
            uses.escapes.extend(ks);
        }
    }
    let mut at = uses.at.clone();
    for (v, k) in &aliases {
        at.entry(*k)
            .or_default()
            .extend(uses.through.get(v).cloned().unwrap_or_default());
    }
    let lowest = uses.escapes.iter().copied().min().unwrap_or(i128::MAX);
    let width = |acc: &[Access]| {
        acc.iter()
            .map(|a| i128::from(a.ty.bits() / 8))
            .max()
            .unwrap_or(0)
    };
    let mut pieces: HashMap<i128, Ty> = HashMap::new();
    for (&k, acc) in &at {
        let Some(first) = acc.iter().find(|a| a.read).or(acc.first()) else {
            continue;
        };
        let w = i128::from(first.ty.bits() / 8);
        // whole, inside the array, and below every address that leaves
        let fits = k >= 0 && w > 0 && k + w <= i128::from(size) && k + w <= lowest;
        // one type: reads as that type, writes of its width
        let one = acc
            .iter()
            .all(|a| a.ty.bits() == first.ty.bits() && (!a.read || a.ty == first.ty));
        // nothing else touches its bytes
        let alone = at
            .iter()
            .all(|(&o, other)| o == k || o + width(other) <= k || o >= k + w);
        if fits && one && alone {
            pieces.insert(k, first.ty.clone());
        }
    }
    if pieces.is_empty() {
        return;
    }
    let taken: HashSet<String> = f
        .params
        .iter()
        .chain(&f.locals)
        .map(|(n, _)| n.clone())
        .collect();
    let mut names: HashMap<i128, String> = HashMap::new();
    let mut keys: Vec<i128> = pieces.keys().copied().collect();
    keys.sort();
    for k in &keys {
        let mut n = format!("{array}_{k:x}");
        while taken.contains(&n) {
            n.push('_');
        }
        names.insert(*k, n);
    }
    let name_at = |e: &Expr| -> Option<String> {
        let k = Uses::offset(e, array).or_else(|| match e {
            Expr::Var(v) => aliases.get(v).copied(),
            _ => None,
        })?;
        names.get(&k).cloned()
    };
    rewrite(&mut f.body, &name_at);
    // the new variables, and none for what no longer is read
    let mut read: HashSet<String> = HashSet::new();
    for s in &f.body {
        s.walk(&mut |x| {
            x.each_expr_shallow(&mut |e| {
                e.walk(&mut |y| {
                    if let Expr::Var(v) = y {
                        read.insert(v.clone());
                    }
                });
            });
            read.extend(x.defines().cloned());
        });
    }
    f.locals
        .retain(|(n, _)| !(n == array || aliases.contains_key(n)) || read.contains(n));
    for k in keys {
        f.locals.push((names[&k].clone(), pieces[&k].clone()));
    }
}

fn rewrite(body: &mut Vec<Stmt>, name_at: &dyn Fn(&Expr) -> Option<String>) {
    let mut out = Vec::with_capacity(body.len());
    for mut s in body.drain(..) {
        for b in s.blocks_mut() {
            rewrite(b, name_at);
        }
        match s {
            Stmt::Store { ptr, mut val, ty } => {
                fix(&mut val, name_at);
                match name_at(&ptr) {
                    Some(n) => out.push(Stmt::Assign(n, val)),
                    None => {
                        let mut ptr = ptr;
                        fix(&mut ptr, name_at);
                        out.push(Stmt::Store { ty, ptr, val });
                    }
                }
            }
            // the address of a piece that is a variable now
            Stmt::Assign(v, e)
                if name_at(&Expr::Var(v.clone())).is_some() && name_at(&e).is_some() => {}
            mut s => {
                s.each_expr_mut(&mut |e| fix(e, name_at));
                out.push(s);
            }
        }
    }
    *body = out;
}

/// Reads of the pieces in `e`, as their variables.
fn fix(e: &mut Expr, name_at: &dyn Fn(&Expr) -> Option<String>) {
    e.walk_mut(&mut |x| {
        let n = match x {
            Expr::Deref { ptr, .. } => name_at(ptr),
            Expr::Index(p, i) if matches!(**i, Expr::Int(_)) => {
                name_at(&Expr::PtrAdd(p.clone(), i.clone()))
            }
            _ => None,
        };
        if let Some(n) = n {
            *x = Expr::Var(n);
        }
    });
}
