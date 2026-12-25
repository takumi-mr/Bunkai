//! `isalpha` and the like, which the headers of glibc write as a look into a table:
//!
//! ```text
//! if ((*(unsigned char *)(*(long *)__ctype_b_loc() + (c << 1) + 1) & 4) == 0)
//! if (!isalpha(c))
//! ```
//!
//! The table has 16 bits for each character, one for each class. `__ctype_b_loc` is declared to
//! return the same address each time, so a compiler calls it once and keeps the table in a
//! variable: what is read through that variable is the same test. `tolower` and `toupper` have
//! a table of `int` each.

use crate::ast::{BinOp, Expr, Function, Stmt, Ty, UnOp};
use std::collections::{HashMap, HashSet};

/// The function that tests a bit of the table (on a little-endian machine).
fn class(bits: i128) -> Option<&'static str> {
    Some(match bits {
        0x1 => "isblank",
        0x2 => "iscntrl",
        0x4 => "ispunct",
        0x8 => "isalnum",
        0x100 => "isupper",
        0x200 => "islower",
        0x400 => "isalpha",
        0x800 => "isdigit",
        0x1000 => "isxdigit",
        0x2000 => "isspace",
        0x4000 => "isprint",
        0x8000 => "isgraph",
        _ => return None,
    })
}

fn is_word(ty: &Ty) -> bool {
    matches!(ty, Ty::Ptr | Ty::Int(32 | 64) | Ty::UInt(32 | 64))
}

/// The functions that tell where a table is, with the function that looks into it (none, where it
/// depends on the bit).
const TABLES: [(&str, Option<&str>); 3] = [
    ("__ctype_b_loc", None),
    ("__ctype_tolower_loc", Some("tolower")),
    ("__ctype_toupper_loc", Some("toupper")),
];

/// The variables that hold a table, and those that hold where it is found.
struct Tables {
    found_by: &'static str,
    held: HashSet<String>,
    places: HashSet<String>,
}

impl Tables {
    fn is_place(&self, e: &Expr) -> bool {
        match e {
            Expr::Call { callee, .. } => {
                matches!(&**callee, Expr::Global(g) if g == self.found_by)
            }
            Expr::Var(v) => self.places.contains(v),
            Expr::Cast { ty, e, .. } => is_word(ty) && self.is_place(e),
            _ => false,
        }
    }

    fn is_table(&self, e: &Expr) -> bool {
        match e {
            Expr::Deref { ty, ptr, .. } => is_word(ty) && self.is_place(ptr),
            Expr::Var(v) => self.held.contains(v),
            Expr::Cast { ty, e, .. } => is_word(ty) && self.is_table(e),
            _ => false,
        }
    }

    fn find(f: &Function, found_by: &'static str) -> Tables {
        let mut sets: HashMap<String, Vec<Expr>> = HashMap::new();
        let mut other: HashSet<String> = f.params.iter().map(|p| p.0.clone()).collect();
        other.extend(f.slots.iter().map(|s| s.0.clone()));
        for s in &f.body {
            s.walk(&mut |s| match s {
                Stmt::Assign(v, e) => sets.entry(v.clone()).or_default().push(e.clone()),
                s => other.extend(s.defines().cloned()),
            });
        }
        sets.retain(|v, _| !other.contains(v));
        let mut t = Tables {
            found_by,
            held: HashSet::new(),
            places: HashSet::new(),
        };
        loop {
            let before = t.held.len() + t.places.len();
            for (v, all) in &sets {
                if all.iter().all(|e| t.is_place(e)) {
                    t.places.insert(v.clone());
                } else if all.iter().all(|e| t.is_table(e)) {
                    t.held.insert(v.clone());
                }
            }
            if t.held.len() + t.places.len() == before {
                return t;
            }
        }
    }

    /// What is read at `ptr`, in a table with elements of `size` bytes: the character, and the
    /// byte of the element.
    fn element(&self, ptr: &Expr, size: i128) -> Option<(Expr, i128)> {
        let mut terms = vec![];
        crate::pointers::terms(ptr, &mut terms);
        let table = terms.iter().position(|t| self.is_table(t))?;
        terms.remove(table);
        let (mut at, mut index) = (0, None);
        for t in terms {
            match t {
                Expr::Int(k) => at += k,
                t => {
                    let t = crate::pointers::elements(t, size)?;
                    index = Some(match index {
                        Some(i) => Expr::bin(BinOp::Add, i, t),
                        None => t,
                    });
                }
            }
        }
        let index = match (index.unwrap_or(Expr::Int(0)), at.div_euclid(size)) {
            (Expr::Int(0), k) => Expr::Int(k),
            (i, 0) => character(i),
            (i, k) if k < 0 => Expr::bin(BinOp::Sub, i, Expr::Int(-k)),
            (i, k) => Expr::bin(BinOp::Add, i, Expr::Int(k)),
        };
        Some((index, at.rem_euclid(size)))
    }

    /// A read of the classes: the character, how many bits are read, and by how much they are
    /// shifted down in the element.
    fn read(&self, e: &Expr) -> Option<(Expr, u32, u32)> {
        match e {
            Expr::Cast {
                ty: Ty::Int(to) | Ty::UInt(to),
                e,
                ..
            } => {
                let (c, bits, shift) = self.read(e)?;
                Some((c, bits.min(*to), shift))
            }
            Expr::Deref {
                ty: Ty::Int(bits @ (8 | 16)) | Ty::UInt(bits @ (8 | 16)),
                ptr,
                ..
            } => {
                let (c, byte) = self.element(ptr, 2)?;
                let shift = byte as u32 * 8;
                (shift + bits <= 16).then_some((c, *bits, shift))
            }
            _ => None,
        }
    }

    /// `e`, which is zero or not as the character is of a class, as the call that tells.
    fn test(&self, e: &Expr) -> Option<Expr> {
        let Expr::Bin(BinOp::And, a, m) = e else {
            return None;
        };
        let Expr::Int(m) = **m else { return None };
        let (a, by) = match &**a {
            Expr::Bin(BinOp::LShr | BinOp::AShr, x, k) => match **k {
                Expr::Int(k @ 0..16) => (&**x, k as u32),
                _ => return None,
            },
            a => (a, 0),
        };
        let (c, bits, shift) = self.read(a)?;
        // the copies of the sign are no bits of the table
        if !(1..1 << 16).contains(&m) || m << by >= 1 << bits {
            return None;
        }
        Some(call(class(m << by << shift)?, c))
    }

    /// The test in the comparison `e`, and whether `e` is true where the character is of the class.
    fn compared(&self, e: &Expr) -> Option<(Expr, bool)> {
        let Expr::Bin(op, a, b) = e else { return None };
        let Expr::Int(b) = **b else { return None };
        let of_class = match (op, b) {
            (BinOp::Eq, 0) => return Some((self.test(a)?, false)),
            (BinOp::Ne, 0) => return Some((self.test(a)?, true)),
            // the topmost bit
            (BinOp::SLt, 0) | (BinOp::SLe, -1) => true,
            (BinOp::SGe, 0) | (BinOp::SGt, -1) => false,
            _ => return None,
        };
        let mut read = &**a;
        while let Expr::Cast {
            signed: true, e, ..
        } = read
        {
            read = e;
        }
        if !matches!(read, Expr::Deref { signed: true, .. }) {
            return None;
        }
        let (c, bits, shift) = self.read(a)?;
        Some((call(class(1 << (bits - 1) << shift)?, c), of_class))
    }

    fn value(&self, e: &mut Expr) {
        if let Some((test, of_class)) = self.compared(e) {
            *e = if of_class {
                Expr::bin(BinOp::Ne, test, Expr::Int(0))
            } else {
                Expr::Un(UnOp::LNot, Box::new(test))
            };
        } else if let Expr::Bin(BinOp::LShr, a, k) = e
            && let Expr::Int(k @ 1..16) = **k
            && let Some((c, bits, shift)) = self.read(a)
            // the topmost bit is all that is left
            && k as u32 + 1 == bits
            && let Some(name) = class(1 << k << shift)
        {
            *e = Expr::bin(BinOp::Ne, call(name, c), Expr::Int(0));
        } else if let Expr::Bin(BinOp::And, _, m) = e
            && matches!(**m, Expr::Int(1))
            && let Some(test) = self.test(e)
        {
            *e = Expr::bin(BinOp::Ne, test, Expr::Int(0));
        }
    }

    /// The other case of a character, or its low byte.
    fn converted(&self, e: &mut Expr, name: &str) {
        if let Expr::Deref { ty, signed, ptr } = e
            && matches!(ty, Ty::Int(8 | 32) | Ty::UInt(8 | 32))
            && let Some((c, 0)) = self.element(ptr, 4)
        {
            let new = call(name, c);
            *e = match (&*ty, *signed) {
                (Ty::Int(32), true) => new,
                (ty, signed) => Expr::Cast {
                    ty: ty.clone(),
                    signed,
                    e: Box::new(new),
                },
            };
        }
    }
}

fn call(name: &str, c: Expr) -> Expr {
    Expr::Call {
        callee: Box::new(Expr::Global(name.into())),
        args: vec![c],
    }
}

/// The index of a character without what only makes it as wide as an address.
fn character(e: Expr) -> Expr {
    match e {
        Expr::Cast {
            ty: Ty::Int(64) | Ty::UInt(64),
            signed,
            e: inner,
        } if matches!(&*inner, Expr::Cast { ty, signed: s, .. }
            if *s == signed && matches!(ty, Ty::Int(8 | 16 | 32) | Ty::UInt(8 | 16 | 32))) =>
        {
            *inner
        }
        e => e,
    }
}

/// `isalpha(c) != 0` as a condition: `isalpha(c)`.
fn condition(e: &mut Expr) {
    match e {
        Expr::Bin(BinOp::LAnd | BinOp::LOr, a, b) => {
            condition(a);
            condition(b);
        }
        Expr::Bin(BinOp::Ne, a, b)
            if **b == Expr::Int(0)
                && matches!(&**a, Expr::Call { callee, .. }
                    if matches!(&**callee, Expr::Global(g)
                        if (0..16).any(|k| class(1 << k) == Some(g)))) =>
        {
            *e = std::mem::replace(a, Expr::Undef);
        }
        _ => {}
    }
}

pub fn apply(f: &mut Function) {
    for (found_by, name) in TABLES {
        look(f, found_by, name);
    }
}

fn look(f: &mut Function, found_by: &'static str, name: Option<&str>) {
    let mut found = false;
    for s in &f.body {
        s.each_expr(&mut |e| {
            e.walk(&mut |x| found |= matches!(x, Expr::Global(g) if g == found_by));
        });
    }
    if !found {
        return;
    }
    let tables = Tables::find(f, found_by);
    for s in &mut f.body {
        s.each_expr_mut(&mut |e| {
            e.walk_mut(&mut |x| match name {
                Some(name) => tables.converted(x, name),
                None => tables.value(x),
            });
        });
    }
    conditions(&mut f.body);
    // what nobody reads any more: the table, and then where it was found
    drop_reads(&mut f.body, &tables);
    for all in [&tables.held, &tables.places] {
        let mut read = HashSet::new();
        for s in &f.body {
            s.each_expr(&mut |e| {
                e.walk(&mut |x| {
                    if let Expr::Var(v) = x {
                        read.insert(v.clone());
                    }
                });
            });
        }
        let gone = |v: &String| all.contains(v) && !read.contains(v);
        crate::tidy::drop_assignments(&mut f.body, &gone);
        f.locals.retain(|(v, _)| !gone(v));
    }
}

fn drop_reads(body: &mut Vec<Stmt>, tables: &Tables) {
    body.retain(|s| !matches!(s, Stmt::Expr(e) if tables.is_place(e) || tables.is_table(e)));
    for b in body.iter_mut().flat_map(Stmt::blocks_mut) {
        drop_reads(b, tables);
    }
}

fn conditions(body: &mut [Stmt]) {
    for s in body {
        if let Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::DoWhile { cond, .. } = s {
            condition(cond);
        }
        s.blocks_mut().into_iter().for_each(|b| conditions(b));
    }
}
