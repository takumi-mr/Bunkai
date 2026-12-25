//! Characters, written as such.
//!
//! Machine code knows only numbers, but what a byte is compared with is mostly text:
//!
//! ```text
//! if (*(unsigned char *)rdi == 0x2f) {     if (*rdi == '/') {
//! case 0x61:                               case 'a':
//! strchr(v1, 0x3d)                         strchr(v1, '=')
//! ```
//!
//! A constant is a character where the other side is a byte, a variable that holds nothing but
//! bytes that were read, or the result of a function that gives characters. In C such a constant
//! is an `int` of the same value, so nothing changes.
//!
//! A byte read through a `char *` only to see whether it is one of the values below 0x80 is the
//! same with a sign and without, so the cast goes. Where the sign counts, it is the character
//! that is converted and not the pointer: `(unsigned char)*v1`, and `*v1 = 0` needs neither.
//!
//! This is done on a copy when the C text is printed, after [`crate::pointee`].

use crate::ast::{BinOp, Expr, Function, Stmt, Ty};
use std::collections::{HashMap, HashSet};

/// Functions of the C library that give a character (or -1).
const GIVE: &[&str] = &[
    "fgetc",
    "fgetc_unlocked",
    "getc",
    "getc_unlocked",
    "getchar",
    "getchar_unlocked",
    "getopt",
    "getopt_long",
    "getopt_long_only",
    "tolower",
    "toupper",
    "ungetc",
];

/// Functions of the C library that take a character, and as which argument.
const TAKE: &[(&str, usize)] = &[
    ("__overflow", 1),
    ("fputc", 0),
    ("fputc_unlocked", 0),
    ("index", 1),
    ("memccpy", 2),
    ("memchr", 1),
    ("memrchr", 1),
    ("putc", 0),
    ("putc_unlocked", 0),
    ("putchar", 0),
    ("putchar_unlocked", 0),
    ("rawmemchr", 1),
    ("rindex", 1),
    ("strchr", 1),
    ("strchrnul", 1),
    ("strrchr", 1),
    ("tolower", 0),
    ("toupper", 0),
    ("ungetc", 0),
];

/// Can a variable that is compared with `labels` hold nothing but characters? They are ones,
/// or what goes along with them (none, the end, a mark), and neither sizes nor a numbering.
fn speaks_for_text(labels: &[i128]) -> bool {
    let shown: Vec<i128> = labels
        .iter()
        .copied()
        .filter(|v| (0x20..0x7f).contains(v))
        .collect();
    let sign = |v: i128| !u8::try_from(v).is_ok_and(|c| c.is_ascii_alphanumeric());
    let numbered = |v: &i128| (0..4).all(|k| shown.contains(&(v + k)) && sign(v + k));
    shown.len() >= 2
        && labels
            .iter()
            .all(|v| shown.contains(v) || matches!(v, -1..=1 | 9 | 10 | 13 | 0x7f))
        && shown.iter().any(|v| v % 4 != 0)
        && !shown.iter().any(numbered)
}

/// The character constant for `v`.
pub(crate) fn literal(v: i128) -> Option<String> {
    let c = char::from(u8::try_from(v).ok()?);
    Some(match c {
        '\n' => "'\\n'".into(),
        '\r' => "'\\r'".into(),
        '\t' => "'\\t'".into(),
        '\'' | '\\' => format!("'\\{c}'"),
        ' '..='~' => format!("'{c}'"),
        _ => return None,
    })
}

fn callee(e: &Expr) -> Option<&str> {
    match e {
        Expr::Global(g) => Some(g),
        _ => None,
    }
}

fn is_byte(t: &Ty) -> bool {
    matches!(t, Ty::Int(8) | Ty::UInt(8))
}

/// Is `t` a pointer to bytes?
fn to_bytes(t: &Ty) -> bool {
    matches!(t, Ty::Other(s) if matches!(
        s.as_str(),
        "char *" | "const char *" | "unsigned char *" | "signed char *" | "uint8_t *" | "int8_t *"
    ))
}

struct Chars {
    types: HashMap<String, Ty>,
    /// variables that hold characters
    held: HashSet<String>,
}

impl Chars {
    fn points_to_bytes(&self, p: &Expr) -> bool {
        matches!(p, Expr::Var(v) if self.types.get(v).is_some_and(to_bytes))
    }

    /// Is `e` a character?
    fn is(&self, e: &Expr) -> bool {
        match e {
            Expr::Var(v) => self.held.contains(v),
            Expr::Deref { ty, .. } => is_byte(ty),
            Expr::Pointee(p) | Expr::Index(p, _) => self.points_to_bytes(p),
            Expr::Cast { ty, e, .. } => {
                is_byte(ty) || matches!(ty, Ty::Int(_) | Ty::UInt(_)) && self.is(e)
            }
            Expr::Assign(_, e) => self.is(e),
            Expr::Call { callee: c, .. } => callee(c).is_some_and(|n| GIVE.contains(&n)),
            Expr::Cond(_, a, b) => match (&**a, &**b) {
                (Expr::Int(_), x) | (x, Expr::Int(_)) => self.is(x),
                (a, b) => self.is(a) && self.is(b),
            },
            _ => false,
        }
    }

    /// A member of a structure is as often a small number as it is a character.
    fn is_member(e: &Expr) -> bool {
        match e {
            Expr::Cast { e, .. } | Expr::Assign(_, e) => Self::is_member(e),
            Expr::Deref { ptr, .. } => match &**ptr {
                Expr::Field(..) => true,
                Expr::AddrOf(x) => matches!(**x, Expr::Member(..)),
                _ => false,
            },
            Expr::Member(..) => true,
            _ => false,
        }
    }

    /// Write `n` as a character, `e` being what it is compared with or put in.
    fn constant(&self, e: &Expr, n: &mut Expr) {
        if let Expr::Int(v) = n
            && (*v >= 0x20 || !Self::is_member(e))
            && let Some(c) = literal(*v)
        {
            *n = Expr::Name(c);
        }
    }

    /// The `char *` that `e` reads a byte through, extended or not, as it is in C.
    fn read(&self, e: &Expr) -> Option<Expr> {
        match e {
            Expr::Cast {
                ty: Ty::Int(32 | 64) | Ty::UInt(32 | 64),
                e,
                ..
            } => self.read(e),
            Expr::Deref { ty, ptr, .. } if is_byte(ty) => {
                let (p, at) = match &**ptr {
                    Expr::PtrAdd(p, i) => (p, Some(i.clone())),
                    Expr::AddrOf(x) => match &**x {
                        Expr::Index(p, i) => (p, Some(i.clone())),
                        _ => return None,
                    },
                    Expr::Var(_) => (ptr, None),
                    _ => return None,
                };
                let Expr::Var(v) = &**p else { return None };
                let char = matches!(self.types.get(v), Some(Ty::Other(t)) if t == "char *");
                char.then(|| match at {
                    Some(i) => Expr::Index(p.clone(), i),
                    None => Expr::Pointee(p.clone()),
                })
            }
            _ => None,
        }
    }

    fn node(&self, x: &mut Expr) {
        match x {
            Expr::Bin(op, a, b) => {
                let equal = matches!(op, BinOp::Eq | BinOp::Ne);
                if equal {
                    match (&**a, &**b) {
                        (_, Expr::Int(0..=0x7f)) => {
                            if let Some(r) = self.read(a) {
                                **a = r;
                            }
                        }
                        _ => {
                            if let (Some(p), Some(q)) = (self.read(a), self.read(b)) {
                                (**a, **b) = (p, q);
                            }
                        }
                    }
                }
                // an order is one of characters only at the ends of their ranges
                let bound = |e: &Expr| {
                    matches!(e, Expr::Int(v) if u8::try_from(*v)
                        .is_ok_and(|c| b"09azAZ ~".contains(&c)))
                };
                let ordered = matches!(
                    op,
                    BinOp::SLt
                        | BinOp::SLe
                        | BinOp::SGt
                        | BinOp::SGe
                        | BinOp::ULt
                        | BinOp::ULe
                        | BinOp::UGt
                        | BinOp::UGe
                );
                // `c - '0'`
                let from = *op == BinOp::Sub
                    && matches!(**b, Expr::Int(0x30 | 0x41 | 0x61))
                    && !Self::is_member(a);
                if (equal || ordered && bound(b) || from) && self.is(a) {
                    self.constant(a, b);
                } else if (equal || ordered && bound(a)) && self.is(b) {
                    self.constant(b, a);
                }
            }
            Expr::Call { callee: c, args } => {
                if let Some((_, k)) = callee(c).and_then(|n| TAKE.iter().find(|t| t.0 == n))
                    && let Some(a) = args.get_mut(*k)
                {
                    self.constant(&Expr::Undef, a);
                }
            }
            _ => {}
        }
    }

    /// The byte at `ptr` as an element of the variable that points to bytes.
    fn place(&self, ptr: &Expr) -> Option<Expr> {
        let (v, i) = self.element(ptr)?;
        let v = Box::new(v.clone());
        Some(match i {
            Some(i) => Expr::Index(v, Box::new(i)),
            None => Expr::Pointee(v),
        })
    }

    /// Is `e` a number for C too, and no pointer?
    fn number(&self, e: &Expr) -> bool {
        let int = |t: &Ty| matches!(t, Ty::Int(_) | Ty::UInt(_));
        match e {
            Expr::Int(_) => true,
            Expr::Var(v) => self.types.get(v).is_some_and(int),
            Expr::Cast { ty, .. } | Expr::Deref { ty, .. } => int(ty),
            Expr::Bin(BinOp::Add | BinOp::Sub, a, b) => self.number(a) && self.number(b),
            Expr::Bin(..) => true,
            _ => false,
        }
    }

    /// Is `e` a number of 64 bits, so that a sum with it is one?
    fn wide(&self, e: &Expr) -> bool {
        match e {
            Expr::Var(v) => {
                (self.types.get(v)).is_some_and(|t| matches!(t, Ty::Int(64) | Ty::UInt(64)))
            }
            Expr::Cast { ty, .. } => matches!(ty, Ty::Int(64) | Ty::UInt(64)),
            Expr::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul, a, b) => self.wide(a) || self.wide(b),
            _ => false,
        }
    }

    /// The variable that the sum `e` starts from, and what is added to it. An `int` that would
    /// be added to another first could pass its limits, which the address does not.
    fn element<'a>(&self, e: &'a Expr) -> Option<(&'a Expr, Option<Expr>)> {
        match e {
            Expr::Var(_) => self.points_to_bytes(e).then_some((e, None)),
            Expr::PtrAdd(a, b) | Expr::Bin(BinOp::Add, a, b) if self.number(b) => {
                let (v, i) = self.element(a)?;
                let b = (**b).clone();
                Some(match i {
                    None => (v, Some(b)),
                    Some(i) if self.wide(&i) || self.wide(&b) => {
                        (v, Some(Expr::bin(BinOp::Add, i, b)))
                    }
                    Some(_) => return None,
                })
            }
            Expr::Bin(BinOp::Sub, a, b) if self.number(b) => {
                let (v, i) = self.element(a)?;
                Some(match (i, &**b) {
                    (Some(i), b) if self.wide(&i) || self.wide(b) => {
                        (v, Some(Expr::bin(BinOp::Sub, i, b.clone())))
                    }
                    (None, Expr::Int(k)) => (v, Some(Expr::Int(-k))),
                    _ => return None,
                })
            }
            _ => None,
        }
    }

    /// Read and write the bytes behind pointers to bytes as such, whatever their sign.
    fn bytes(&self, body: &mut [Stmt]) {
        for s in body {
            for b in s.blocks_mut() {
                self.bytes(b);
            }
            s.each_expr_shallow_mut(&mut |e| {
                e.walk_mut(&mut |x| {
                    if let Expr::Deref { ty, signed, ptr } = x
                        && is_byte(ty)
                        && let Some(place) = self.place(ptr)
                    {
                        *x = Expr::Cast {
                            ty: ty.clone(),
                            signed: *signed,
                            e: Box::new(place),
                        };
                    }
                });
            });
            if let Stmt::Store { ty, ptr, .. } = s
                && is_byte(ty)
                && let Some(place) = self.place(ptr)
            {
                *ptr = Expr::AddrOf(Box::new(place));
            }
        }
    }

    fn stmts(&self, body: &mut [Stmt]) {
        for s in body {
            for b in s.blocks_mut() {
                self.stmts(b);
            }
            s.each_expr_shallow_mut(&mut |e| e.walk_mut(&mut |x| self.node(x)));
            match s {
                Stmt::Store { ty, ptr, val } if is_byte(ty) => {
                    let to = Expr::Deref {
                        ty: ty.clone(),
                        signed: false,
                        ptr: Box::new(ptr.clone()),
                    };
                    self.constant(&to, val);
                }
                Stmt::Assign(v, e) if self.held.contains(v) => self.constant(&Expr::Undef, e),
                Stmt::Switch { value, cases } => {
                    let labels = || cases.iter().flat_map(|c| &c.values);
                    if labels().all(|v| (0..0x80).contains(v))
                        && let Some(r) = self.read(value)
                    {
                        *value = r;
                    }
                    let shown = labels().filter(|v| (0x20..0x7f).contains(*v)).count();
                    let all: Vec<i128> = labels().copied().collect();
                    if self.is(value) && shown * 2 >= all.len() || speaks_for_text(&all) {
                        cases.iter_mut().for_each(|c| c.chars = true);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Write the constants of `f` that are characters as such.
pub fn name(f: &mut Function) {
    let mut c = Chars {
        types: f.params.iter().chain(&f.locals).cloned().collect(),
        held: HashSet::new(),
    };
    c.held = c
        .types
        .iter()
        .filter(|(_, t)| is_byte(t))
        .map(|(v, _)| v.clone())
        .collect();
    let mut set: HashMap<String, Vec<Expr>> = HashMap::new();
    let mut other: HashSet<String> = f.params.iter().map(|p| p.0.clone()).collect();
    for s in &f.body {
        s.walk(&mut |s| match s {
            Stmt::Assign(v, e) => set.entry(v.clone()).or_default().push(e.clone()),
            s => other.extend(s.defines().cloned()),
        });
    }
    set.retain(|v, _| {
        !other.contains(v) && matches!(c.types.get(v), Some(Ty::Int(_) | Ty::UInt(_)))
    });
    // a variable that others are copied to is looked at again for them
    loop {
        let more: Vec<String> = set
            .iter()
            .filter(|(v, es)| {
                !c.held.contains(*v)
                    && es.iter().any(|e| c.is(e))
                    && es.iter().all(|e| matches!(e, Expr::Int(_)) || c.is(e))
            })
            .map(|(v, _)| v.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        c.held.extend(more);
    }
    c.stmts(&mut f.body);
    c.bytes(&mut f.body);
}
