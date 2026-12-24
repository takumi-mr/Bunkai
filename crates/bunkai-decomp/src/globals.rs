//! The types of global variables, from how all functions read and write them.
//!
//! The lifter knows the address of a global variable and the width of each access, and gives
//! only those a type that are always read and written whole (`bunkai-llvm`, `globals`). The
//! others are places in memory that every access says the type of:
//!
//! ```text
//! *(int *)((char *)&cache + 0xc) = n;     cache.field_c = n;
//! v = *(long *)((char *)&table + (i << 3));   v = table[i];
//! ```
//!
//! What all functions together do with a variable makes it an integer or a floating-point
//! number, an array, or a structure with the fields that are used. As for the stack frame
//! ([`crate::frame`]), an access that does not fit stays a cast at the same place, so nothing
//! depends on the choice but how the text reads.

use crate::ast::{Expr, Function, Stmt, Struct, Ty};
use crate::frame::{At, Field, Site, Use, Walk, layout, scalar, target};
use crate::pointers::elements;
use crate::stack::read_ty;
use std::collections::{BTreeMap, HashMap};

/// What one function does with global variables: the name, the offset, the type of the access,
/// whether that says the sign, and whether an index is added.
pub type Facts = Vec<(String, i128, Ty, bool, bool)>;

/// What a global variable is declared as.
#[derive(Debug, Clone)]
enum Shape {
    One(Ty),
    Array(Ty),
    Fields(BTreeMap<i128, Field>),
}

/// The global variables of a program that have a type.
#[derive(Debug, Default)]
pub struct Table(HashMap<String, Shape>);

fn name_of(e: &Expr) -> Option<String> {
    match e {
        Expr::Global(g) => Some(crate::ast::global_name(g)),
        _ => None,
    }
}

/// The name of the structure that the variable `name` is.
fn tag(name: &str) -> String {
    format!("{name}_s")
}

/// The accesses `f` makes to global variables.
pub fn facts(f: &Function) -> Facts {
    let mut out = Facts::new();
    let mut body = f.body.clone();
    Walk {
        root: &name_of,
        place: &mut |s: Site| {
            let (ty, sure) = match s.what {
                Use::Read(ty, signed) => (read_ty(&ty, signed), true),
                Use::Write(ty) => (read_ty(&ty, ty.bits() > 8), false),
                Use::Address(_) => return None,
            };
            if scalar(&ty).is_some() {
                out.push((s.root, s.offset, ty, sure, s.rest.is_some()));
            }
            None
        },
    }
    .stmts(&mut body);
    out
}

/// Decide what each variable is. `size` gives how far one reaches, if that is known, and `None`
/// for a name that is no variable, or one that has a type already.
pub fn solve(facts: impl IntoIterator<Item = Facts>, size: &dyn Fn(&str) -> Option<u64>) -> Table {
    let mut all: HashMap<String, BTreeMap<i128, At>> = HashMap::new();
    for (name, offset, ty, sure, index) in facts.into_iter().flatten() {
        let at = all.entry(name).or_default().entry(offset).or_default();
        at.array |= index;
        at.direct |= !index;
        at.add(ty, sure);
    }
    let mut table = HashMap::new();
    for (name, at) in all {
        let Some(size) = size(&name) else { continue };
        let fields = layout(&at, i128::from(size));
        let shape = match fields.first_key_value() {
            None => continue,
            Some((0, f)) if fields.len() == 1 => match f.len {
                None => Shape::One(f.ty.clone()),
                Some(_) => Shape::Array(f.ty.clone()),
            },
            _ => Shape::Fields(fields),
        };
        table.insert(name, shape);
    }
    Table(table)
}

impl Table {
    /// The type `name` is declared with (`int64_t []` for an array).
    pub fn type_of(&self, name: &str) -> Option<Ty> {
        Some(match self.0.get(&crate::ast::global_name(name))? {
            Shape::One(ty) => ty.clone(),
            Shape::Array(ty) => Ty::Other(format!("{} []", exact(ty))),
            Shape::Fields(_) => Ty::Other(format!("struct {}", tag(name))),
        })
    }

    /// The place `k` bytes, and `rest` more, into the variable `name`, and its type.
    fn place(&self, name: &str, k: i128, rest: Option<&Expr>) -> Option<(Expr, Ty)> {
        let variable = || Expr::Name(name.to_string());
        let element = |of: Expr, k: i128, ty: &Ty| {
            let n = scalar(ty)?;
            if k % n != 0 {
                return None;
            }
            let k = k / n;
            let index = match rest {
                None => Expr::Int(k),
                Some(r) => match (elements(r, n)?, k) {
                    (i, 0) => i,
                    (i, k) => Expr::bin(crate::ast::BinOp::Add, i, Expr::Int(k)),
                },
            };
            Some((Expr::Index(Box::new(of), Box::new(index)), ty.clone()))
        };
        match self.0.get(name)? {
            Shape::One(ty) => (k == 0 && rest.is_none()).then(|| (variable(), ty.clone())),
            Shape::Array(ty) => element(variable(), k, ty),
            Shape::Fields(fields) => {
                let (&start, f) = fields.range(..=k).next_back()?;
                let member = Expr::Member(Box::new(variable()), format!("field_{start:x}"));
                match f.len {
                    None => (k == start && rest.is_none()).then(|| (member, f.ty.clone())),
                    Some(_) if k < f.end(start) => element(member, k - start, &f.ty),
                    Some(_) => None,
                }
            }
        }
    }

    /// Write what `f` reads and writes of the variables as what they are, and add the
    /// structures among them, with the fields it uses.
    pub fn apply(&self, f: &mut Function) {
        let mut used: BTreeMap<String, Vec<i128>> = BTreeMap::new();
        let known = |e: &Expr| name_of(e).filter(|n| self.0.contains_key(n));
        let mut body = std::mem::take(&mut f.body);
        Walk {
            root: &known,
            place: &mut |s: Site| {
                let (e, ty) = self.place(&s.root, s.offset, s.rest.as_ref())?;
                let e = match s.what {
                    Use::Read(read, signed) => {
                        if read_ty(&read, signed) != ty {
                            return None;
                        }
                        Expr::Deref {
                            ty: read,
                            signed,
                            ptr: Box::new(Expr::AddrOf(Box::new(e))),
                        }
                    }
                    Use::Write(written) => {
                        let number = |t: &Ty| matches!(t, Ty::Int(_) | Ty::UInt(_));
                        if written.bits() != ty.bits() || number(&written) != number(&ty) {
                            return None;
                        }
                        Expr::AddrOf(Box::new(e))
                    }
                    Use::Address(to) => {
                        // the address of the whole is written `&g`, unless `g` is an array
                        let array = matches!(e, Expr::Index(..));
                        if s.offset == 0 && s.rest.is_none() && !array {
                            return None;
                        }
                        let address = Expr::AddrOf(Box::new(e));
                        match to {
                            Some(to) if target(&to).as_ref() != Some(&ty) => Expr::Cast {
                                ty: to,
                                signed: true,
                                e: Box::new(address),
                            },
                            _ if scalar(&ty) == Some(1) || s.whole => address,
                            // something is added to it, in bytes
                            _ => Expr::Cast {
                                ty: Ty::Other("char *".into()),
                                signed: true,
                                e: Box::new(address),
                            },
                        }
                    }
                };
                if let Some(Shape::Fields(fields)) = self.0.get(&s.root) {
                    let start = fields.range(..=s.offset).next_back().map(|(&k, _)| k);
                    used.entry(s.root).or_default().extend(start);
                }
                Some(e)
            },
        }
        .stmts(&mut body);
        f.body = body;
        // named without any of the fields
        for s in &f.body {
            s.walk(&mut |x: &Stmt| {
                x.each_expr_shallow(&mut |e| {
                    e.walk(&mut |y| {
                        if let Some(n) = known(y)
                            && matches!(self.0[&n], Shape::Fields(_))
                        {
                            used.entry(n).or_default();
                        }
                    });
                });
            });
        }
        for (name, mut starts) in used {
            let Shape::Fields(fields) = &self.0[&name] else {
                continue;
            };
            starts.sort_unstable();
            starts.dedup();
            if starts.is_empty() {
                starts = fields.keys().copied().collect();
            }
            f.structs.push(Struct {
                id: Struct::FIXED,
                name: tag(&name),
                packed: false,
                fields: starts.into_iter().map(|k| field(k, &fields[&k])).collect(),
            });
        }
    }
}

fn exact(ty: &Ty) -> String {
    match ty {
        Ty::Int(b) => format!("int{b}_t"),
        Ty::UInt(b) => format!("uint{b}_t"),
        t => t.c(true),
    }
}

fn field(offset: i128, f: &Field) -> crate::ast::Field {
    crate::ast::Field {
        offset: offset as u64,
        bits: ((f.end(offset) - offset) * 8) as u32,
        name: format!("field_{offset:x}"),
        ty: match f.len {
            Some(n) => Ty::Other(format!("{} [{n:#x}]", exact(&f.ty))),
            None => f.ty.clone(),
        },
    }
}
