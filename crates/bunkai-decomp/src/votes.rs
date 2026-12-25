//! What the pointer-sized fields of structures hold.
//!
//! A field that is loaded and stored whole is an integer to the lifter, and every use of it says
//! again what it is an address of:
//!
//! ```text
//! struct s1 { long field_0; };            struct s1 { char *field_0; };
//! n = strlen((char *)v1->field_0);        n = strlen(v1->field_0);
//! ```
//!
//! The uses in all functions vote: what is read and written through the value, the parameters of
//! library functions it is handed to, the results of library functions it is set to, and the
//! arithmetic only numbers are used for. No choice changes what a function does: where the type
//! does not fit, [`crate::legalize`] puts a cast.

use crate::ast::{BinOp, Expr, Stmt, Ty, UnOp};
use crate::pointers::terms;
use crate::stack::read_ty;

/// What one use of a value says of it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Held {
    /// a pointer of this type
    To(Ty),
    /// an address, of something unknown
    Address,
    Number,
}

/// The uses of one value, counted.
#[derive(Debug, Clone, Default)]
pub(crate) struct Votes {
    types: Vec<(Ty, usize)>,
    /// what library functions give that is stored there
    written: Vec<Ty>,
    addresses: usize,
    numbers: usize,
}

/// The pointers to single bytes, which C mixes freely.
fn bytes(t: &Ty) -> bool {
    matches!(t, Ty::Other(s) if matches!(s.as_str(), "char *" | "signed char *" | "unsigned char *"))
}

impl Votes {
    pub(crate) fn add(&mut self, held: &Held) {
        match held {
            Held::To(Ty::Ptr) | Held::Address => self.addresses += 1,
            Held::To(Ty::Other(t)) if t.starts_with("const ") => {
                self.count(&Ty::Other(t.replace("const ", "")), 1);
            }
            Held::To(t) => self.count(t, 1),
            Held::Number => self.numbers += 1,
        }
    }

    fn count(&mut self, t: &Ty, n: usize) {
        match self.types.iter_mut().find(|x| x.0 == *t) {
            Some(x) => x.1 += n,
            None => self.types.push((t.clone(), n)),
        }
    }

    /// A pointer of type `t` is stored there.
    pub(crate) fn write(&mut self, t: Ty) {
        self.count(&t, 1);
        if !self.written.contains(&t) {
            self.written.push(t);
        }
    }

    pub(crate) fn merge(&mut self, other: &Votes) {
        for (t, n) in &other.types {
            self.count(t, *n);
        }
        self.addresses += other.addresses;
        self.numbers += other.numbers;
    }

    /// The type most uses agree on: `void *` for an address of different things, `None` for a
    /// number.
    pub(crate) fn decide(&self) -> Option<Ty> {
        let typed: usize = self.types.iter().map(|t| t.1).sum();
        if typed + self.addresses <= self.numbers {
            return None;
        }
        let of_bytes: usize = self.types.iter().filter(|t| bytes(&t.0)).map(|t| t.1).sum();
        let text = Ty::Other("char *".into());
        let mut all: Vec<(&Ty, usize)> = self
            .types
            .iter()
            .filter(|t| !bytes(&t.0))
            .map(|t| (&t.0, t.1))
            .collect();
        if of_bytes > 0 {
            // the library says `char *` of a text, whose bytes are read without a sign
            let read = self
                .types
                .iter()
                .filter(|t| bytes(&t.0))
                .max_by_key(|t| (t.0 == text, t.1));
            all.extend(read.map(|t| (&t.0, of_bytes)));
        }
        // the spelling decides between two, so that the order of the functions does not
        let best = all.into_iter().max_by_key(|t| (t.1, t.0.c(true)));
        match best {
            Some((t, n)) if 2 * n > typed && self.written.len() < 2 => Some(t.clone()),
            _ => Some(Ty::Ptr),
        }
    }
}

/// The pointer to what is read or written as `t`.
fn to(t: &Ty) -> Held {
    match t {
        Ty::Int(8) => Held::To(Ty::Other("signed char *".into())),
        Ty::Int(16 | 32 | 64) | Ty::UInt(8 | 16 | 32 | 64) => {
            Held::To(Ty::Other(format!("{} *", t.c(true))))
        }
        Ty::Other(s) if matches!(s.as_str(), "float" | "double") => {
            Held::To(Ty::Other(format!("{s} *")))
        }
        _ => Held::Address,
    }
}

/// `e` without the casts that keep all of an address.
fn whole(mut e: &Expr, pointer: u32) -> &Expr {
    while let Expr::Cast { ty, e: x, .. } = e
        && (crate::proto::is_pointer(ty) || ty.bits() >= pointer)
    {
        e = x;
    }
    e
}

/// Is `e` a number, whatever becomes of it?
pub(crate) fn number(e: &Expr, pointer: u32) -> bool {
    match e {
        Expr::Int(k) => *k != 0,
        Expr::Cast { ty, e, .. } => {
            matches!(ty, Ty::Int(b) | Ty::UInt(b) if *b < pointer) || number(e, pointer)
        }
        Expr::Deref { ty, .. } => matches!(ty, Ty::Int(b) | Ty::UInt(b) if *b < pointer),
        Expr::Bin(op, a, b) => match op {
            BinOp::Add | BinOp::Sub => number(a, pointer) && number(b, pointer),
            _ => true,
        },
        Expr::Un(..) => true,
        _ => false,
    }
}

/// Tell `met` what `s` says of the values that `source` knows.
pub(crate) fn of<S>(
    s: &Stmt,
    pointer: u32,
    source: &dyn Fn(&Expr) -> Option<S>,
    met: &mut dyn FnMut(S, Held),
) {
    let place = |ptr: &Expr, ty: &Ty, met: &mut dyn FnMut(S, Held)| {
        let mut all = vec![];
        terms(ptr, &mut all);
        let mut found = None;
        let (mut constant, mut indexed) = (0, false);
        for t in all {
            match whole(t, pointer) {
                Expr::Int(k) => constant += k,
                // the address is that of something else
                Expr::Global(_) | Expr::Str(_) | Expr::AddrOf(_) | Expr::Name(_) => return,
                Expr::Cast { .. } => indexed = true,
                x => match source(x) {
                    // which of the two is the index is unknown
                    Some(_) if found.is_some() => return,
                    Some(s) => found = Some(s),
                    None => indexed = true,
                },
            }
        }
        if let Some(s) = found {
            let element = constant == 0 || indexed;
            met(s, if element { to(ty) } else { Held::Address });
        }
    };
    if let Stmt::Store { ty, ptr, .. } = s {
        // a byte is written as one of a text
        place(ptr, &read_ty(ty, ty.bits() > 8), met);
    }
    s.each_expr_shallow(&mut |e| {
        e.walk(&mut |x| {
            let mut counts = |e: &Expr| {
                let e = whole(e, pointer);
                if !matches!(e, Expr::Cast { .. })
                    && let Some(s) = source(e)
                {
                    met(s, Held::Number);
                }
            };
            match x {
                Expr::Deref { ty, signed, ptr } => place(ptr, &read_ty(ty, *signed), met),
                Expr::Cast {
                    ty: Ty::Int(b) | Ty::UInt(b),
                    e,
                    ..
                } if *b < pointer => counts(e),
                Expr::Un(UnOp::Neg | UnOp::Not, e) => counts(e),
                Expr::Bin(op, a, b) => match op {
                    BinOp::Add | BinOp::Sub | BinOp::LAnd | BinOp::LOr => {}
                    BinOp::Eq | BinOp::Ne | BinOp::ULt | BinOp::ULe | BinOp::UGt | BinOp::UGe => {
                        for (a, b) in [(a, b), (b, a)] {
                            if number(b, pointer) {
                                counts(a);
                            }
                        }
                    }
                    _ => {
                        counts(a);
                        counts(b);
                    }
                },
                _ => {}
            }
        });
    });
}
