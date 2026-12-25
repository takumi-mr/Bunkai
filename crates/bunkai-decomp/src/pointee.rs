//! Variables that only hold an address, declared as pointers to what is read there.
//!
//! A variable the code only reads and writes through, always as one type, is an integer
//! to the lifter, and each access casts it:
//!
//! ```text
//! long v1;                                unsigned char *v1;
//! v1 = *(long *)&bash_input;              v1 = (unsigned char *)*(long *)&bash_input;
//! if (*(unsigned char *)v1 == 0x2d) {     if (*v1 == 0x2d) {
//!     *(unsigned char *)v1 = 0;               *v1 = 0;
//! ```
//!
//! Declared as a pointer to that type, the accesses need no cast, and each assignment
//! needs one instead; a variable is declared so when that leaves fewer casts. Anything
//! else done with it (arithmetic, passing it to a call, returning it) would need it to
//! be an integer again, so such variables stay as they are; comparing it with 0 is the
//! only other use taken.
//!
//! A variable that is a pointer already (`int *v = __errno_location()`) is read and
//! written as `*v` where the type matches.
//!
//! This is done on a copy when the C text is printed, after `stack::split`.

use crate::ast::{BinOp, Expr, Function, Stmt, Ty};
use crate::stack::{each_child, read_ty};
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct Uses {
    /// variable -> the types read or written through it
    through: HashMap<String, Vec<Ty>>,
    /// variable -> the values it is set to
    set_to: HashMap<String, Vec<Expr>>,
    /// variables used in any other way
    other: HashSet<String>,
    additions: HashSet<String>,
}

impl Uses {
    fn memory(&mut self, ptr: &Expr, ty: Ty) {
        if let Some((v, _)) = access(ptr, &ty) {
            if matches!(ptr, Expr::Bin(..)) {
                self.additions.insert(v.clone());
            }
            self.through.entry(v.clone()).or_default().push(ty);
        } else {
            if let Expr::PtrAdd(v, _) = ptr
                && let Expr::Var(v) = &**v
                && ty.bits() == 8
            {
                self.through.entry(v.clone()).or_default().push(ty);
            }
            self.expr(ptr);
        }
    }

    fn expr(&mut self, e: &Expr) {
        match e {
            Expr::Deref { ty, signed, ptr } => self.memory(ptr, read_ty(ty, *signed)),
            Expr::Bin(BinOp::Eq | BinOp::Ne, a, b)
                if matches!(
                    (&**a, &**b),
                    (Expr::Var(_), Expr::Int(0)) | (Expr::Int(0), Expr::Var(_))
                ) => {}
            Expr::Var(v) => {
                self.other.insert(v.clone());
            }
            e => each_child(e, &mut |x| self.expr(x)),
        }
    }

    fn stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Store { ty, ptr, val } => {
                self.memory(ptr, read_ty(ty, ty.bits() > 8));
                self.expr(val);
            }
            Stmt::Assign(v, e) => {
                self.set_to.entry(v.clone()).or_default().push(e.clone());
                self.expr(e);
            }
            s => {
                self.other.extend(s.defines().cloned());
                s.each_expr_shallow(&mut |e| self.expr(e));
            }
        }
    }
}

/// The C type of a pointer to `t`, if it is one a variable can be declared with.
fn pointer_to(t: &Ty) -> Option<String> {
    let c = match t {
        // (the type of an aligned one: see `ast::unaligned`)
        Ty::Int(128) | Ty::UInt(128) => return None,
        Ty::Int(_) | Ty::UInt(_) | Ty::Bool | Ty::Ptr => t.c(true),
        Ty::Other(s)
            if s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ' ') =>
        {
            t.c(true)
        }
        _ => return None,
    };
    Some(if c.ends_with('*') {
        format!("{c}*")
    } else {
        format!("{c} *")
    })
}

/// A conversion to an integer as wide as a pointer, or to a pointer: assigned to a
/// pointer variable, it converts to that instead.
fn is_word_cast(t: &Ty) -> bool {
    matches!(t, Ty::Int(64) | Ty::UInt(64) | Ty::Ptr)
}

/// An assignment of `e` to a pointer variable needs no cast of its own.
fn has_cast(e: &Expr) -> bool {
    match e {
        Expr::Int(0) => true,
        Expr::Cast { ty, .. } => is_word_cast(ty),
        _ => false,
    }
}

/// Declare the variables of `f` that are only read and written through, as one type, as
/// pointers to it, where that leaves fewer casts, and write what is read and written
/// through any pointer variable as the type it points to as `*v`.
pub fn declare(f: &mut Function) {
    let mut uses = Uses::default();
    for s in &f.body {
        s.walk(&mut |x| uses.stmt(x));
    }
    // variable -> the type read through it as `*v`
    let mut pointee = HashMap::new();
    // variable -> the pointer type it is declared with now
    let mut declared: HashMap<String, String> = HashMap::new();
    for (v, t) in f.params.iter().chain(&f.locals) {
        let Some(acc) = uses.through.get(v) else {
            continue;
        };
        if let Ty::Other(s) = t
            && s.ends_with('*')
        {
            // a pointer already: what is read as the type it points to
            let c = t.c(true);
            if let Some(a) = acc.iter().find(|a| pointer_to(a).is_some_and(|p| p == c)) {
                pointee.insert(
                    v.clone(),
                    Pointee {
                        ty: a.clone(),
                        integer_base: false,
                    },
                );
            }
            continue;
        }
        let local = f.locals.iter().any(|(n, _)| n == v);
        if !local
            || !is_word_cast(t)
            || uses.other.contains(v)
            || (*t == Ty::Ptr && uses.additions.contains(v))
        {
            continue;
        }
        if !acc.iter().all(|a| *a == acc[0]) {
            continue;
        }
        let Some(ptr) = pointer_to(&acc[0]) else {
            continue;
        };
        let casts = uses
            .set_to
            .get(v)
            .map_or(0, |es| es.iter().filter(|e| !has_cast(e)).count());
        if acc.len() > casts {
            pointee.insert(
                v.clone(),
                Pointee {
                    ty: acc[0].clone(),
                    integer_base: matches!(t, Ty::Int(_) | Ty::UInt(_)),
                },
            );
            declared.insert(v.clone(), ptr);
        }
    }
    if pointee.is_empty() {
        return;
    }
    rewrite(&mut f.body, &pointee, &declared);
    for (v, t) in &mut f.locals {
        if let Some(p) = declared.get(v) {
            *t = Ty::Other(p.clone());
        }
    }
}

/// `v + i` read or written as the bytes `v` points to.
fn byte_at(ptr: &Expr, ty: &Ty, pointee: &HashMap<String, Pointee>) -> Option<Expr> {
    let Expr::PtrAdd(v, i) = ptr else { return None };
    let Expr::Var(name) = &**v else { return None };
    let p = pointee.get(name)?;
    (p.ty == *ty && ty.bits() == 8 && !p.integer_base).then(|| Expr::Index(v.clone(), i.clone()))
}

/// The access width must be known in bytes. PtrAdd is always byte-based;
/// an ordinary addition is byte-based only before an integer becomes a pointer.
fn access<'a>(ptr: &'a Expr, ty: &Ty) -> Option<(&'a String, i128)> {
    if let Expr::Var(v) = ptr {
        return Some((v, 0));
    }
    let (Expr::PtrAdd(base, offset) | Expr::Bin(BinOp::Add, base, offset)) = ptr else {
        return None;
    };
    let (Expr::Var(v), Expr::Int(bytes)) = (&**base, &**offset) else {
        return None;
    };
    let (Ty::Int(bits @ (8 | 16 | 32 | 64)) | Ty::UInt(bits @ (8 | 16 | 32 | 64))) = ty else {
        return None;
    };
    let width = i128::from(*bits / 8);
    (bytes % width == 0).then_some((v, bytes / width))
}

struct Pointee {
    ty: Ty,
    integer_base: bool,
}

fn through(ptr: &Expr, ty: &Ty, pointee: &HashMap<String, Pointee>) -> Option<Expr> {
    let Some((v, index)) = access(ptr, ty) else {
        return byte_at(ptr, ty, pointee);
    };
    let p = pointee.get(v)?;
    if &p.ty != ty || (!p.integer_base && matches!(ptr, Expr::Bin(..))) {
        return None;
    }
    let base = Box::new(Expr::Var(v.clone()));
    Some(if index == 0 {
        Expr::Pointee(base)
    } else {
        Expr::Index(base, Box::new(Expr::Int(index)))
    })
}

fn rewrite(
    body: &mut [Stmt],
    pointee: &HashMap<String, Pointee>,
    declared: &HashMap<String, String>,
) {
    for s in body.iter_mut() {
        for b in s.blocks_mut() {
            rewrite(b, pointee, declared);
        }
        match s {
            Stmt::Store { ty, ptr, val } => {
                if let Some(place) = through(ptr, &read_ty(ty, ty.bits() > 8), pointee) {
                    *ptr = Expr::AddrOf(Box::new(place));
                } else {
                    fix(ptr, pointee);
                }
                fix(val, pointee);
            }
            Stmt::Assign(v, e) if declared.contains_key(v) => {
                fix(e, pointee);
                let ty = Ty::Other(declared[v].clone());
                match e {
                    Expr::Int(0) => {}
                    Expr::Cast { ty: t, .. } if is_word_cast(t) => *t = ty,
                    e => {
                        let inner = std::mem::replace(e, Expr::Undef);
                        *e = Expr::Cast {
                            ty,
                            signed: true,
                            e: Box::new(inner),
                        };
                    }
                }
            }
            Stmt::Assign(_, e)
            | Stmt::Results(_, e)
            | Stmt::Expr(e)
            | Stmt::Defer(e)
            | Stmt::If { cond: e, .. }
            | Stmt::While { cond: e, .. }
            | Stmt::DoWhile { cond: e, .. }
            | Stmt::Switch { value: e, .. }
            | Stmt::Synchronized { lock: e, .. }
            | Stmt::Return(Some(e))
            | Stmt::Throw(e) => fix(e, pointee),
            _ => {}
        }
    }
}

/// Reads through the pointer variables in `e`, as `*v`.
fn fix(e: &mut Expr, pointee: &HashMap<String, Pointee>) {
    e.walk_mut(&mut |x| {
        if let Expr::Deref { ty, signed, ptr } = x
            && let Some(place) = through(ptr, &read_ty(ty, *signed), pointee)
        {
            *x = place;
        }
    });
}
