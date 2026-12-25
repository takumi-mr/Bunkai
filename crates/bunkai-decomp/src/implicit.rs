//! Leave out the integer casts that C makes by itself.
//!
//! The structurer writes every change of width the machine code makes. C converts the operands
//! of an operator to one type, and an assigned value, an argument and a result to the type of
//! where they go, so many of those casts say nothing:
//!
//! ```text
//! v2 = (long)v1;                       v2 = v1;
//! if ((unsigned int)strcmp(a, b) == 0)     if (strcmp(a, b) == 0)
//! ```
//!
//! A cast goes only when the types of all that takes part are known and the value and the type of
//! the result stay what they were. One that cuts a value off stays, even where C would do the
//! same: the reader should see it.

use crate::ast::{BinOp, Expr, Function, Stmt, Ty, UnOp};
use crate::legalize::{Env, Kind, Pass, common, kind};

/// The type of an integer: unsigned or not, and its width.
type Int = (bool, u32);

/// Is every value of `from` one of `to`?
fn fits(from: Int, to: Int) -> bool {
    match (from.0, to.0) {
        (false, true) => false,
        (true, false) => from.1 < to.1,
        _ => from.1 <= to.1,
    }
}

impl Pass<'_> {
    fn promote(&self, t: Int) -> Int {
        let int = self.env.model.int;
        if t.1 < int { (false, int) } else { t }
    }

    /// The integer that a type is, if it is one whose sign is known.
    fn integer(&self, t: &Ty) -> Option<Int> {
        match t {
            Ty::Int(b) => Some((false, *b)),
            Ty::UInt(b) => Some((true, *b)),
            Ty::Other(s) => {
                let Kind::Int(bits) = kind(t, &self.env.model) else {
                    return None;
                };
                let unsigned = match s.trim() {
                    "size_t" | "uintptr_t" => true,
                    "short" | "int" | "long" | "long long" | "signed char" | "ssize_t"
                    | "off_t" | "time_t" | "intptr_t" => false,
                    s if s.starts_with("unsigned") || s.starts_with("uint") => true,
                    s if s.starts_with("int") => false,
                    _ => return None,
                };
                Some((unsigned, bits))
            }
            _ => None,
        }
    }

    /// The type C gives the integer `e`, as far as it is known.
    fn type_of(&self, e: &Expr) -> Option<Int> {
        use BinOp::*;
        let int = (false, self.env.model.int);
        let with = |t: &Ty, signed: bool| match t {
            Ty::Int(b) => Some((!signed, *b)),
            t => self.integer(t),
        };
        Some(match e {
            Expr::Var(v) => self.integer(self.vars.get(v)?)?,
            Expr::Int(v) if int.1 == 32 => match *v {
                v if i32::try_from(v).is_ok() => int,
                // they are written in hexadecimal
                v if u32::try_from(v).is_ok() => (true, 32),
                v if (0..1 << 63).contains(&v) => (false, 64),
                v if u64::try_from(v).is_ok() => (true, 64),
                _ => return None,
            },
            Expr::Cast { ty, signed, .. } => with(ty, *signed)?,
            Expr::Deref { ty, signed, ptr } => match &**ptr {
                Expr::Field(base, name) => self.integer(&self.field(base, name)?)?,
                // a byte that is a variable is unsigned, and one that is a field is not
                Expr::AddrOf(x) => self.integer(&self.global_place(x)?).filter(|t| t.1 > 8)?,
                _ => with(ty, *signed)?,
            },
            Expr::Pointee(p) | Expr::Index(p, _) => {
                if let Some(t) = self.pointed_to(p) {
                    return self.integer(&t);
                }
                let Expr::Var(v) = &**p else { return None };
                let Ty::Other(t) = self.vars.get(v)? else {
                    return None;
                };
                self.integer(&Ty::Other(t.strip_suffix('*')?.trim_end().into()))?
            }
            Expr::Un(UnOp::Neg | UnOp::Not, a) => self.promote(self.type_of(a)?),
            Expr::Un(UnOp::LNot, _) => int,
            Expr::Bin(op, a, b) => match op {
                Shl | LShr | AShr => self.promote(self.type_of(a)?),
                Add | Sub | Mul | SDiv | UDiv | SRem | URem | And | Or | Xor => common(
                    self.promote(self.type_of(a)?),
                    self.promote(self.type_of(b)?),
                ),
                _ => int,
            },
            Expr::Cond(_, a, b) => common(
                self.promote(self.type_of(a)?),
                self.promote(self.type_of(b)?),
            ),
            Expr::Call { callee, .. } => match &**callee {
                Expr::Global(g) => self.integer(&(self.env.signature)(g)?.ret)?,
                _ => return None,
            },
            _ => return None,
        })
    }

    /// The types of a cast of an integer to an integer, and of what is cast.
    fn conversion(&self, e: &Expr) -> Option<(Int, Int)> {
        let Expr::Cast {
            ty,
            signed,
            e: from,
        } = e
        else {
            return None;
        };
        let to = match ty {
            Ty::Int(b) => (!signed, *b),
            t => self.integer(t)?,
        };
        // to a `bool` is a comparison
        (to.1 >= 8).then_some((to, self.type_of(from).filter(|t| t.1 >= 8)?))
    }

    /// `e` goes where an integer of type `to` is wanted.
    fn converted(&self, e: &mut Expr, to: Int) {
        while let Some((cast, from)) = self.conversion(e)
            && from.1 <= to.1
            && (cast.1 >= to.1 || fits(from, cast))
        {
            strip(e);
        }
        self.low_bits(e, to.1);
    }

    /// Only the low `bits` of `e` count: those of a sum are the same whatever the signs of its
    /// operands. The sum becomes an unsigned one at most, which is allowed to wrap.
    fn low_bits(&self, e: &mut Expr, bits: u32) {
        use BinOp::*;
        let Expr::Bin(Add | Sub | Mul | And | Or | Xor, a, b) = e else {
            return;
        };
        let promoted = |e: &Expr| self.type_of(e).map(|t| self.promote(t));
        let (Some(x), Some(y)) = (promoted(a), promoted(b)) else {
            return;
        };
        let width = common(x, y).1;
        if bits > width {
            return;
        }
        let strip_next_to = |a: &mut Expr, b: &Expr| {
            while let Some((cast, from)) = self.conversion(a)
                && cast.1 == width
                && from.1 == width
                && promoted(b).is_some_and(|b| common(from, b) == (true, width))
            {
                strip(a);
            }
        };
        strip_next_to(a, b);
        strip_next_to(b, a);
        self.low_bits(a, width);
        self.low_bits(b, width);
    }

    /// `e` goes where only its value counts, and not its type.
    fn valued(&self, e: &mut Expr) {
        while let Some((cast, from)) = self.conversion(e)
            && fits(from, cast)
        {
            strip(e);
        }
    }

    /// `e` goes where any type is taken as it is after promotion.
    fn promoted_operand(&self, e: &mut Expr) {
        while let Some((cast, from)) = self.conversion(e)
            && fits(from, cast)
            && self.promote(from) == self.promote(cast)
        {
            strip(e);
        }
    }

    /// `a` is an operand of `op`, next to `b`.
    fn operand(&self, op: BinOp, a: &mut Expr, b: &Expr) {
        use BinOp::*;
        let Some(other) = self.type_of(b).map(|t| self.promote(t)) else {
            return;
        };
        while let Some((cast, from)) = self.conversion(a) {
            let old = common(self.promote(cast), other);
            let new = common(self.promote(from), other);
            let same = old == new || matches!(op, Eq | Ne) && old.1 == new.1;
            if !same || !(cast.1 >= old.1 || fits(from, cast)) {
                return;
            }
            strip(a);
        }
    }

    /// `a & m`, where a cast of `a` cuts off nothing that the mask leaves.
    fn masked(&self, a: &mut Expr, m: &Expr) {
        let Expr::Int(m) = *m else { return };
        while let Some((cast, from)) = self.conversion(a)
            && m >= 0
            && m >> (cast.1 - u32::from(!cast.0)).min(126) == 0
            && self.promote(cast) == self.promote(from)
        {
            strip(a);
        }
    }

    fn simplify(&self, e: &mut Expr) {
        use BinOp::*;
        e.children_mut(&mut |x| self.simplify(x));
        let pointer = |x: &Expr| self.address(x);
        match e {
            Expr::Bin(op, a, b) => match *op {
                Shl | LShr | AShr => {
                    self.promoted_operand(a);
                    self.valued(b);
                }
                Add | Sub if pointer(a) => self.valued(b),
                Add if pointer(b) => self.valued(a),
                LAnd | LOr => {
                    self.valued(a);
                    self.valued(b);
                }
                FLt | FLe | FGt | FGe => {}
                op => {
                    if op == And {
                        self.masked(a, b);
                    }
                    self.operand(op, a, b);
                    self.operand(op, b, a);
                }
            },
            Expr::Un(UnOp::LNot, a) => self.valued(a),
            Expr::Un(_, a) => self.promoted_operand(a),
            Expr::PtrAdd(_, k) | Expr::Index(_, k) => self.valued(k),
            Expr::Cond(c, ..) => self.valued(c),
            Expr::Cast { ty, signed, e } => match ty {
                Ty::Int(b) if *b >= 8 => self.converted(e, (!*signed, *b)),
                t => {
                    if let Some(to) = self.integer(t) {
                        self.converted(e, to);
                    }
                }
            },
            Expr::Call { callee, args } => {
                if let Expr::Global(g) = &**callee
                    && let Some(s) = (self.env.signature)(g)
                {
                    for (a, t) in args.iter_mut().zip(&s.params) {
                        if let Some(to) = self.integer(t) {
                            self.converted(a, to);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Is `e` an address, to which C adds a number of any type?
    fn address(&self, e: &Expr) -> bool {
        match e {
            Expr::Var(v) => self
                .vars
                .get(v)
                .is_some_and(|t| matches!(kind(t, &self.env.model), Kind::Ptr(_))),
            Expr::Cast { ty, .. } => matches!(kind(ty, &self.env.model), Kind::Ptr(_)),
            Expr::PtrAdd(..) | Expr::Global(_) | Expr::Str(_) => true,
            Expr::Bin(BinOp::Add, a, b) => self.address(a) || self.address(b),
            Expr::Bin(BinOp::Sub, a, b) => self.address(a) && !self.address(b),
            _ => false,
        }
    }

    pub(crate) fn leave_out(&self, body: &mut [Stmt], ret: &Ty) {
        for s in body {
            s.each_expr_shallow_mut(&mut |e| self.simplify(e));
            match s {
                Stmt::Assign(v, e) => {
                    if let Some(to) = self.vars.get(v).and_then(|t| self.integer(t)) {
                        self.converted(e, to);
                    }
                }
                Stmt::Store { ty, ptr, val } => {
                    let place = match ptr {
                        Expr::Field(base, name) => self.field(base, name),
                        Expr::AddrOf(x) => self.global_place(x),
                        _ => None,
                    };
                    if let Some(to) = self.integer(place.as_ref().unwrap_or(ty)) {
                        self.converted(val, to);
                    }
                }
                Stmt::Return(Some(e)) => {
                    if let Some(to) = self.integer(ret) {
                        self.converted(e, to);
                    }
                }
                Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::DoWhile { cond, .. } => {
                    self.valued(cond);
                }
                Stmt::Switch { value, .. } => self.promoted_operand(value),
                _ => {}
            }
            for b in s.blocks_mut() {
                self.leave_out(b, ret);
            }
        }
    }
}

fn strip(e: &mut Expr) {
    if let Expr::Cast { e: inner, .. } = e {
        *e = std::mem::replace(&mut **inner, Expr::Undef);
    }
}

/// Leave out what C converts by itself. To be called last, on a function whose types agree
/// (see [`crate::legalize`]).
pub fn leave_out(f: &mut Function, env: &Env) {
    let mut body = std::mem::take(&mut f.body);
    let mut locals = std::mem::take(&mut f.locals);
    let mut pass = Pass::new(f, env);
    pass.vars.extend(locals.iter().cloned());
    pass.leave_out(&mut body, &f.ret);
    crate::signs::choose(&mut pass, &mut body, &mut locals, &f.ret);
    f.locals = locals;
    // what was only computed for an argument that is gone
    let before = crate::tidy::variables(&body);
    crate::structure::remove_dead(&mut body);
    let left = crate::tidy::variables(&body);
    f.locals
        .retain(|(v, _)| left.contains(v) || !before.contains(v));
    f.body = body;
}
