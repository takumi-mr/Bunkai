//! Pieces of the stack frame that hold addresses, declared as pointers to what is there.
//!
//! The types of the variables are chosen before the frame is taken apart (see
//! [`crate::pointers`]), so what is kept in a stack slot is a number until then:
//!
//! ```text
//! long frame_18;                          char *frame_18;
//! frame_18 = (long)v1;                    frame_18 = v1;
//! n = strlen((char *)frame_18);           n = strlen(frame_18);
//! ```
//!
//! What a piece holds shows in the casts around it. It is declared as the pointer that most of
//! them name, where they are more than the casts back to a number that the other uses then need.
//! Nothing else changes: a use the type does not fit reads the piece as the number it was.
//!
//! Like the pieces, this is made on a copy when the C text is printed.

use crate::ast::{BinOp, Expr, Function, Stmt, Ty, UnOp};
use crate::proto::is_pointer;
use crate::stack::read_ty;
use std::collections::{BTreeMap, HashMap, HashSet};

/// How often the pieces are looked at: one may be copied to another.
const ROUNDS: usize = 3;

type Types = HashMap<String, Ty>;

/// The name of a piece: a variable, or a field of the frame.
fn name(e: &Expr) -> Option<String> {
    match e {
        Expr::Var(v) => Some(v.clone()),
        Expr::Member(a, field) => match &**a {
            Expr::Var(a) => Some(format!("{a}.{field}")),
            _ => None,
        },
        _ => None,
    }
}

/// An integer as wide as an address.
fn word(t: &Ty) -> bool {
    matches!(t, Ty::Int(64) | Ty::UInt(64))
}

/// A type that a piece can be declared with.
fn declarable(t: &Ty) -> bool {
    *t == Ty::Ptr || matches!(t, Ty::Other(s) if s.ends_with('*') && !s.contains('('))
}

fn same(a: &Ty, b: &Ty) -> bool {
    a.c(true) == b.c(true)
}

/// The pointer that `ty` is read or written through.
fn pointer_to(ty: &Ty) -> Option<Ty> {
    match ty {
        Ty::Int(8 | 16 | 32 | 64) | Ty::UInt(8 | 16 | 32 | 64) => {
            Some(Ty::Other(format!("{} *", ty.c(true))))
        }
        _ => None,
    }
}

/// `p`, or `p + k` in bytes, where `k` is a number of whole `ty`: the place and the element.
fn element<'a>(ptr: &'a Expr, ty: &Ty) -> Option<(&'a Expr, i128)> {
    match ptr {
        Expr::Bin(BinOp::Add, p, k) => match **k {
            Expr::Int(k) if k % i128::from(ty.bits() / 8) == 0 => {
                Some((p, k / i128::from(ty.bits() / 8)))
            }
            _ => None,
        },
        p => Some((p, 0)),
    }
}

/// What the uses of one piece say.
#[derive(Default)]
struct Votes {
    /// the pointers they name, by their C text
    named: BTreeMap<String, (usize, Ty)>,
    /// uses that a pointer of any type saves a cast
    any: usize,
    /// uses as a number, which will need a cast
    number: usize,
}

struct Count<'a> {
    pieces: &'a HashSet<String>,
    vars: &'a Types,
    votes: HashMap<String, Votes>,
}

impl Count<'_> {
    fn piece(&mut self, e: &Expr) -> Option<&mut Votes> {
        let n = name(e).filter(|n| self.pieces.contains(n))?;
        Some(self.votes.entry(n).or_default())
    }

    fn vote(v: &mut Votes, t: &Ty) {
        if declarable(t) {
            let e = v.named.entry(t.c(true)).or_insert((0, t.clone()));
            e.0 += 1;
        }
    }

    /// `ty` is read or written through `ptr`; true if that is a piece.
    fn through(&mut self, ptr: &Expr, ty: &Ty) -> bool {
        let Some(t) = pointer_to(ty) else {
            // `*(double *)p` is the same with a pointer
            return self.piece(ptr).is_some();
        };
        let Some((p, k)) = element(ptr, ty) else {
            return false;
        };
        let Some(v) = self.piece(p) else { return false };
        Self::vote(v, &t);
        // where another type is chosen, the sum is one of numbers
        v.number += usize::from(k != 0);
        true
    }

    /// `e` goes where a number is wanted, or `test`: only whether it is 0.
    fn expr(&mut self, e: &Expr, test: bool) {
        if let Some(v) = self.piece(e) {
            v.number += usize::from(!test);
            return;
        }
        match e {
            Expr::Cast { ty, e: x, .. } => {
                if let Some(v) = self.piece(x) {
                    if is_pointer(ty) {
                        Self::vote(v, ty);
                    } else {
                        v.number += usize::from(!word(ty));
                    }
                    return;
                }
                if let Expr::AddrOf(p) = &**x
                    && self.piece(p).is_some()
                {
                    return;
                }
                self.expr(x, false);
            }
            Expr::Deref { ty, signed, ptr } => {
                if !self.through(ptr, &read_ty(ty, *signed)) {
                    self.expr(ptr, false);
                }
            }
            Expr::Call { callee, args } => {
                self.expr(callee, false);
                for a in args {
                    if let Expr::Cast { ty: Ty::Ptr, e, .. } = a
                        && let Some(v) = self.piece(e)
                    {
                        v.any += 1;
                    } else {
                        self.expr(a, false);
                    }
                }
            }
            // printed as `(char *)p + k`
            Expr::PtrAdd(p, k) => {
                if self.piece(p).is_none() {
                    self.expr(p, false);
                }
                self.expr(k, false);
            }
            Expr::Un(UnOp::LNot, a) => self.expr(a, true),
            Expr::Cond(c, a, b) => {
                self.expr(c, true);
                self.expr(a, false);
                self.expr(b, false);
            }
            Expr::Bin(op @ (BinOp::LAnd | BinOp::LOr | BinOp::Eq | BinOp::Ne), a, b) => {
                let logic = matches!(op, BinOp::LAnd | BinOp::LOr);
                for (a, b) in [(a, b), (b, a)] {
                    if let Some(t) = self.address(b)
                        && !logic
                        && let Some(v) = self.piece(a)
                    {
                        Self::vote(v, &t);
                    } else {
                        self.expr(a, logic || **b == Expr::Int(0));
                    }
                }
            }
            e => crate::stack::each_child(e, &mut |x| self.expr(x, false)),
        }
    }

    /// The type of the pointer that `e` says the number of.
    fn address(&self, e: &Expr) -> Option<Ty> {
        match e {
            Expr::Cast { ty, e, .. } if word(ty) => pointer(e, self.vars),
            _ => None,
        }
    }

    fn set(&mut self, place: &Expr, val: &Expr) {
        let t = self.address(val);
        if let Some(v) = self.piece(place) {
            match t {
                Some(t) => {
                    Self::vote(v, &t);
                }
                None if *val == Expr::Int(0) || is_address(val) => {}
                None => v.number += 1,
            }
        }
    }

    fn stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Assign(v, e) => {
                self.set(&Expr::Var(v.clone()), e);
                self.expr(e, false);
            }
            Stmt::Store { ty, ptr, val } => {
                match ptr {
                    Expr::AddrOf(p) if self.piece(p).is_some() => {
                        if word(ty) {
                            self.set(p, val);
                        } else if let Some(v) = self.piece(p) {
                            v.number += 1;
                        }
                    }
                    ptr => {
                        if !self.through(ptr, &read_ty(ty, ty.bits() > 8)) {
                            self.expr(ptr, false);
                        }
                    }
                }
                self.expr(val, false);
            }
            Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::DoWhile { cond, .. } => {
                self.expr(cond, true);
            }
            s => {
                for v in s.defines() {
                    if let Some(v) = self.piece(&Expr::Var(v.clone())) {
                        // set together with others
                        v.number = usize::MAX / 2;
                    }
                }
                s.each_expr_shallow(&mut |e| self.expr(e, false));
            }
        }
    }
}

/// The type of the pointer `e`, where it is known.
fn pointer(e: &Expr, vars: &Types) -> Option<Ty> {
    match e {
        Expr::Str(_) => Some(Ty::Other("char *".into())),
        e => vars.get(&name(e)?).filter(|t| is_pointer(t)).cloned(),
    }
}

/// `&x`, printed so for a global variable or a function as well.
fn place(e: &Expr) -> bool {
    matches!(e, Expr::AddrOf(_) | Expr::Global(_))
}

/// `(long)&x`: the number of an address, whose type may change.
fn is_address(e: &Expr) -> bool {
    matches!(e, Expr::Cast { ty, e, .. } if word(ty) && place(e))
}

fn cast(ty: Ty, e: Expr) -> Expr {
    Expr::Cast {
        ty,
        signed: true,
        e: Box::new(e),
    }
}

fn take(e: &mut Expr) -> Expr {
    std::mem::replace(e, Expr::Undef)
}

struct Rewrite<'a> {
    /// the pieces that are pointers now
    new: &'a Types,
    vars: &'a Types,
}

impl Rewrite<'_> {
    fn piece(&self, e: &Expr) -> Option<&Ty> {
        self.new.get(&name(e)?)
    }

    /// `*p` or `p[k]`, if that reads `ty`.
    fn through(&self, ptr: &Expr, ty: &Ty) -> Option<Expr> {
        let t = pointer_to(ty)?;
        let (p, k) = element(ptr, ty)?;
        self.piece(p).filter(|n| same(n, &t))?;
        let p = Box::new(p.clone());
        Some(if k == 0 {
            Expr::Pointee(p)
        } else {
            Expr::Index(p, Box::new(Expr::Int(k)))
        })
    }

    fn expr(&self, e: &mut Expr, test: bool) {
        if self.piece(e).is_some() {
            if !test {
                *e = cast(Ty::Int(64), take(e));
            }
            return;
        }
        match e {
            Expr::Cast { ty, e: x, .. } => {
                if let Some(t) = self.piece(x) {
                    if same(t, ty) {
                        *e = take(x);
                    } else if !is_pointer(ty) && !word(ty) {
                        self.expr(x, false);
                    }
                    return;
                }
                if let Expr::AddrOf(p) = &**x
                    && self.piece(p).is_some()
                {
                    return;
                }
                self.expr(x, false);
            }
            Expr::Deref { ty, signed, ptr } => {
                if let Some(place) = self.through(ptr, &read_ty(ty, *signed)) {
                    *e = place;
                } else if self.piece(ptr).is_none() {
                    self.expr(ptr, false);
                }
            }
            // a pointer to the piece keeps the type it had
            Expr::AddrOf(p) if self.piece(p).is_some() => {
                *e = cast(Ty::Other(format!("{} *", Ty::Int(64).c(true))), take(e));
            }
            Expr::Call { callee, args } => {
                self.expr(callee, false);
                for a in args {
                    match a {
                        // C converts to `void *` by itself
                        Expr::Cast { ty: Ty::Ptr, e, .. } if self.piece(e).is_some() => {
                            *a = take(e);
                        }
                        a => self.expr(a, false),
                    }
                }
            }
            Expr::PtrAdd(p, k) => {
                if self.piece(p).is_none() {
                    self.expr(p, false);
                }
                self.expr(k, false);
            }
            Expr::Un(UnOp::LNot, a) => self.expr(a, true),
            Expr::Cond(c, a, b) => {
                self.expr(c, true);
                self.expr(a, false);
                self.expr(b, false);
            }
            Expr::Bin(op @ (BinOp::LAnd | BinOp::LOr | BinOp::Eq | BinOp::Ne), a, b) => {
                let logic = matches!(op, BinOp::LAnd | BinOp::LOr);
                if !logic && (self.agree(a, b) || self.agree(b, a)) {
                    return;
                }
                let (left, right) = (**a == Expr::Int(0), **b == Expr::Int(0));
                self.expr(a, logic || right);
                self.expr(b, logic || left);
            }
            e => e.children_mut(&mut |x| self.expr(x, false)),
        }
    }

    /// `p == (long)q` with pointers of one type.
    fn agree(&self, a: &Expr, b: &mut Expr) -> bool {
        if let Some(t) = self.piece(a)
            && let Expr::Cast { ty, e, .. } = &mut *b
            && word(ty)
            && let Some(q) = pointer(e, self.vars)
            && same(t, &q)
        {
            *b = take(e);
            return true;
        }
        false
    }

    /// `val` goes into a piece that is a `t` now.
    fn set(&self, t: &Ty, val: &mut Expr) {
        self.expr(val, false);
        match val {
            Expr::Int(0) => {}
            Expr::Cast { ty, e, .. } if word(ty) => match pointer(e, self.vars) {
                Some(p) if same(&p, t) || *t == Ty::Ptr || p == Ty::Ptr => *val = take(e),
                Some(_) => *ty = t.clone(),
                None if place(e) => *ty = t.clone(),
                None => *val = cast(t.clone(), take(val)),
            },
            val => *val = cast(t.clone(), take(val)),
        }
    }

    fn stmts(&self, body: &mut [Stmt]) {
        for s in body {
            for b in s.blocks_mut() {
                self.stmts(b);
            }
            match s {
                Stmt::Assign(v, e) => match self.new.get(v) {
                    Some(t) => self.set(t, e),
                    None => self.expr(e, false),
                },
                Stmt::Store { ty, ptr, val } => {
                    let to = match ptr {
                        Expr::AddrOf(p) => self.piece(p),
                        _ => None,
                    };
                    if let Some(t) = to {
                        self.set(t, val);
                        continue;
                    }
                    if let Some(place) = self.through(ptr, &read_ty(ty, ty.bits() > 8)) {
                        *ptr = Expr::AddrOf(Box::new(place));
                    } else if self.piece(ptr).is_none() {
                        self.expr(ptr, false);
                    }
                    self.expr(val, false);
                }
                Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::DoWhile { cond, .. } => {
                    self.expr(cond, true);
                }
                s => s.each_expr_shallow_mut(&mut |e| self.expr(e, false)),
            }
        }
    }
}

/// Give the `pieces` of `body` that hold addresses a pointer type, and say which have one.
/// `vars` has the types of the variables.
pub(crate) fn choose(body: &mut [Stmt], pieces: HashSet<String>, vars: &Types) -> Types {
    let mut pieces = pieces;
    let mut vars = vars.clone();
    let mut chosen = Types::new();
    for _ in 0..ROUNDS {
        if pieces.is_empty() {
            break;
        }
        let mut count = Count {
            pieces: &pieces,
            vars: &vars,
            votes: HashMap::new(),
        };
        for s in body.iter() {
            s.walk(&mut |s| count.stmt(s));
        }
        let mut new = Types::new();
        for (n, v) in count.votes {
            // on a tie the more specific one, `void *` last
            let best = v
                .named
                .into_values()
                .max_by_key(|(n, t)| (*n, *t != Ty::Ptr));
            if let Some((saved, t)) = best
                && saved + v.any > v.number
            {
                new.insert(n, t);
            }
        }
        if new.is_empty() {
            break;
        }
        pieces.retain(|p| !new.contains_key(p));
        vars.extend(new.iter().map(|(n, t)| (n.clone(), t.clone())));
        Rewrite {
            new: &new,
            vars: &vars,
        }
        .stmts(body);
        chosen.extend(new);
    }
    chosen
}

/// The types of the variables and parameters of `f`.
pub(crate) fn variables(f: &Function) -> Types {
    f.params.iter().chain(&f.locals).cloned().collect()
}

/// Declare the variables of `f` that hold addresses, but are numbers so far, as pointers.
pub fn declare(f: &mut Function) {
    let vars = variables(f);
    let pieces: HashSet<String> = f
        .locals
        .iter()
        .filter(|(_, t)| word(t))
        .map(|(n, _)| n.clone())
        .collect();
    let chosen = choose(&mut f.body, pieces, &vars);
    for (n, t) in &mut f.locals {
        if let Some(new) = chosen.get(n) {
            *t = new.clone();
        }
    }
}
