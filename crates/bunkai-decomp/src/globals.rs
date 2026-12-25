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
//! number, an array, a structure with the fields that are used, or an array of such structures:
//! where an index is multiplied by more than what is read (`&table + i * 24 + 8`). As for the stack frame
//! ([`crate::frame`]), an access that does not fit stays a cast at the same place, so nothing
//! depends on the choice but how the text reads.

use crate::ast::{BinOp, Expr, Function, Stmt, Struct, Ty};
use crate::frame::{At, Field, Site, Use, Walk, layout, scalar, target};
use crate::pointers::elements;
use crate::stack::read_ty;
use std::collections::{BTreeMap, HashMap, HashSet};

/// What one function does with global variables: the name, the offset, the type of the access,
/// whether that says the sign, and by how many bytes the next element is away, if an index is
/// added (1: not known).
pub type Facts = Vec<(String, i128, Ty, bool, Option<i128>)>;

/// One of [`Facts`], without the name.
type Access = (i128, Ty, bool, Option<i128>);

/// How many bytes a variable has at most, and the width of one that is always read whole.
pub type Extent = (u64, Option<Ty>);

/// What a global variable is declared as.
#[derive(Debug, Clone)]
enum Shape {
    One(Ty),
    Array(Ty),
    Fields(BTreeMap<i128, Field>),
    /// structures of so many bytes, one after the other
    Rows(i128, BTreeMap<i128, Field>),
}

/// The global variables of a program that have a type.
#[derive(Debug, Default)]
pub struct Table {
    shapes: HashMap<String, Shape>,
    /// arrays of which the first element was taken for a variable of its own
    first: HashSet<String>,
}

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
                // which element it is, and of what
                Use::Address(Some(to)) if s.rest.is_some() => match target(&to) {
                    Some(ty) if ty.bits() > 8 => (ty, false),
                    _ => return None,
                },
                Use::Address(_) => return None,
            };
            if scalar(&ty).is_some() {
                let index = s.rest.as_ref().map(crate::scale::stride);
                out.push((s.root, s.offset, ty, sure, index));
            }
            None
        },
    }
    .stmts(&mut body);
    out
}

fn is_int(t: &Ty) -> bool {
    matches!(t, Ty::Int(_) | Ty::UInt(_))
}

/// What a variable of `size` bytes is an array of, when an index is multiplied by the `stride`
/// that is read there, and nothing reads across two elements.
fn element(accesses: &[Access], stride: i128, size: i128) -> Option<Ty> {
    if stride < 2 || size < 2 * stride {
        return None;
    }
    let mut all = At::default();
    let mut indexed = false;
    for (offset, ty, sure, index) in accesses {
        let (width, start) = (scalar(ty)?, offset.rem_euclid(stride));
        if width == stride && start == 0 {
            all.add(ty.clone(), *sure);
            indexed |= index.is_some();
        } else if !is_int(ty) || start + width > stride {
            return None;
        }
    }
    all.ty().map(|t| t.0).filter(|_| indexed)
}

/// Decide what each variable is. `extent` gives how far one reaches, if that is known, and the
/// width of one that is always read whole where its name says which it is; `None` for a name that
/// is no variable.
pub fn solve(
    facts: impl IntoIterator<Item = Facts>,
    extent: &dyn Fn(&str) -> Option<Extent>,
) -> Table {
    let mut all: HashMap<String, Vec<Access>> = HashMap::new();
    for (name, offset, ty, sure, index) in facts.into_iter().flatten() {
        all.entry(name).or_default().push((offset, ty, sure, index));
    }
    let mut table = Table::default();
    for (name, accesses) in all {
        let Some((size, whole)) = extent(&name) else {
            continue;
        };
        let size = i128::from(size);
        // an index in a variable of its own does not say what it was multiplied by
        let known: Vec<i128> = accesses.iter().filter_map(|a| a.3).collect();
        let multiplied = || known.iter().copied().filter(|s| *s > 1);
        let stride = match multiplied().reduce(crate::scale::gcd) {
            Some(s) if 2 * multiplied().count() >= known.len() => Some(s),
            _ => known.first().map(|_| 1),
        };
        if let Some(whole) = whole {
            // a variable by itself, unless others follow it
            let width = i128::from(whole.bits() / 8);
            if stride.is_some_and(|s| s == width) && size >= 2 * width {
                let ty = match whole {
                    Ty::Int(8) => Ty::UInt(8),
                    ty => ty,
                };
                table.first.insert(name.clone());
                table.shapes.insert(name, Shape::Array(ty));
            }
            continue;
        }
        let shape = stride.and_then(|s| {
            let array = || Some(Shape::Array(element(&accesses, s, size)?));
            array().or_else(|| rows(&accesses, s, size))
        });
        if let Some(shape) = shape {
            table.shapes.insert(name, shape);
            continue;
        }
        let mut at: BTreeMap<i128, At> = BTreeMap::new();
        for (offset, ty, sure, index) in accesses {
            let at = at.entry(offset).or_default();
            at.array |= index.is_some();
            at.direct |= index.is_none();
            at.add(ty, sure);
        }
        let fields = layout(&at, size);
        let shape = match fields.first_key_value() {
            None => continue,
            Some((0, f)) if fields.len() == 1 => match f.len {
                None => Shape::One(f.ty.clone()),
                Some(_) => Shape::Array(f.ty.clone()),
            },
            _ => Shape::Fields(fields),
        };
        table.shapes.insert(name, shape);
    }
    table
}

/// A variable of `size` bytes as structures of `stride` bytes.
fn rows(accesses: &[Access], stride: i128, size: i128) -> Option<Shape> {
    const LARGEST: i128 = 1 << 12;
    if !(2..=LARGEST).contains(&stride) || size < 2 * stride {
        return None;
    }
    let mut at: BTreeMap<i128, At> = BTreeMap::new();
    for (offset, ty, sure, _) in accesses {
        let at = at.entry(offset.rem_euclid(stride)).or_default();
        at.direct = true;
        at.add(ty.clone(), *sure);
    }
    let fields = layout(&at, stride);
    let widest = fields.values().map(Field::size).max()?;
    // as large as the compiler makes it
    let fits = stride % widest == 0;
    let whole = fields.get(&0).is_some_and(|f| f.size() == stride);
    (fits && !whole).then_some(Shape::Rows(stride, fields))
}

impl Table {
    /// The type `name` is declared with (`int64_t []` for an array).
    pub fn type_of(&self, name: &str) -> Option<Ty> {
        Some(match self.shapes.get(&crate::ast::global_name(name))? {
            Shape::One(ty) => ty.clone(),
            Shape::Array(ty) => Ty::Other(format!("{} []", exact(ty))),
            Shape::Fields(_) => Ty::Other(format!("struct {}", tag(name))),
            Shape::Rows(..) => Ty::Other(format!("struct {} []", tag(name))),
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
                    (i, k) => Expr::bin(BinOp::Add, i, Expr::Int(k)),
                },
            };
            Some((Expr::Index(Box::new(of), Box::new(index)), ty.clone()))
        };
        match self.shapes.get(name)? {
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
            Shape::Rows(stride, fields) => {
                let (row, start) = (k.div_euclid(*stride), k.rem_euclid(*stride));
                let f = fields.get(&start)?;
                let index = match (rest, row) {
                    (None, row) => Expr::Int(row),
                    (Some(r), 0) => elements(r, *stride)?,
                    (Some(r), row) => {
                        let i = elements(r, *stride)?;
                        Expr::bin(BinOp::Add, i, Expr::Int(row))
                    }
                };
                let row = Expr::Index(Box::new(variable()), Box::new(index));
                Some((
                    Expr::Member(Box::new(row), format!("field_{start:x}")),
                    f.ty.clone(),
                ))
            }
        }
    }

    /// The first elements of arrays that `body` reads and writes as variables.
    fn first_elements(&self, body: &mut [Stmt]) {
        for s in body {
            for b in s.blocks_mut() {
                self.first_elements(b);
            }
            s.each_expr_shallow_mut(&mut |e| {
                e.walk_mut(&mut |x| {
                    if let Expr::AddrOf(g) = x
                        && matches!(&**g, Expr::Name(n) if self.first.contains(n))
                    {
                        let name = std::mem::replace(&mut **g, Expr::Undef);
                        **g = Expr::Index(Box::new(name), Box::new(Expr::Int(0)));
                    }
                });
            });
        }
    }

    /// Note the field that is used at `s`.
    fn note(&self, s: &Site, used: &mut BTreeMap<String, Vec<i128>>) {
        match self.shapes.get(&s.root) {
            Some(Shape::Fields(fields)) => {
                let start = fields.range(..=s.offset).next_back().map(|(&k, _)| k);
                used.entry(s.root.clone()).or_default().extend(start);
            }
            Some(Shape::Rows(..)) => {
                used.entry(s.root.clone()).or_default();
            }
            _ => {}
        }
    }

    /// Write what `f` reads and writes of the variables as what they are, and add the
    /// structures among them, with the fields it uses.
    /// `held` gives the type of the pointer that a variable holds at an offset.
    pub fn apply(&self, f: &mut Function, held: &dyn Fn(&str, u64) -> Option<Ty>) {
        let mut used: BTreeMap<String, Vec<i128>> = BTreeMap::new();
        let known = |e: &Expr| name_of(e).filter(|n| self.shapes.contains_key(n));
        let mut body = std::mem::take(&mut f.body);
        if !self.first.is_empty() {
            self.first_elements(&mut body);
        }
        Walk {
            root: &known,
            place: &mut |s: Site| {
                // where the element starts that a part is read of
                let inside = match (self.shapes.get(&s.root), &s.what) {
                    (Some(Shape::Array(ty)), Use::Read(read, _)) if is_int(ty) && is_int(read) => {
                        let at = s.offset.rem_euclid(i128::from(ty.bits() / 8));
                        if at * 8 + i128::from(read.bits()) > i128::from(ty.bits()) {
                            return None;
                        }
                        at
                    }
                    _ => 0,
                };
                let (e, ty) = self.place(&s.root, s.offset - inside, s.rest.as_ref())?;
                let e = match s.what.clone() {
                    Use::Read(read, signed) => {
                        let part = is_int(&read) && is_int(&ty) && read.bits() <= ty.bits();
                        if part && read_ty(&read, signed) != ty {
                            self.note(&s, &mut used);
                            // the low part comes first; or it is the same with another sign
                            let (bits, sign) = (ty.bits(), matches!(ty, Ty::Int(_)));
                            let mut value = Expr::Deref {
                                ty: Ty::Int(bits),
                                signed: sign,
                                ptr: Box::new(Expr::AddrOf(Box::new(e))),
                            };
                            if inside > 0 {
                                let shift = if sign { BinOp::AShr } else { BinOp::LShr };
                                value = Expr::bin(shift, value, Expr::Int(inside * 8));
                            }
                            return Some(Expr::Cast {
                                ty: read,
                                signed,
                                e: Box::new(value),
                            });
                        }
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
                        if written.bits() != ty.bits() || is_int(&written) != is_int(&ty) {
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
                self.note(&s, &mut used);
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
                            && matches!(self.shapes[&n], Shape::Fields(_) | Shape::Rows(..))
                        {
                            used.entry(n).or_default();
                        }
                    });
                });
            });
        }
        for (name, mut starts) in used {
            let (fields, size) = match &self.shapes[&name] {
                Shape::Fields(fields) => (fields, None),
                Shape::Rows(size, fields) => (fields, Some(*size)),
                _ => continue,
            };
            starts.sort_unstable();
            starts.dedup();
            if starts.is_empty() {
                starts = fields.keys().copied().collect();
            }
            let mut fields: Vec<_> = starts.into_iter().map(|k| field(k, &fields[&k])).collect();
            for f in fields.iter_mut().filter(|_| size.is_none()) {
                if matches!(f.ty, Ty::Int(64) | Ty::UInt(64))
                    && let Some(ty) = held(&name, f.offset)
                {
                    f.ty = ty;
                }
            }
            let end = fields
                .last()
                .map_or(0, |f| f.offset + u64::from(f.bits / 8));
            // the next one starts where the last field does not reach
            if let Some(rest) = size
                .and_then(|s| (s as u64).checked_sub(end))
                .filter(|r| *r > 0)
            {
                fields.push(crate::ast::Field {
                    offset: end,
                    bits: rest as u32 * 8,
                    name: format!("gap_{end:x}"),
                    ty: Ty::Other(format!("uint8_t [{rest:#x}]")),
                });
            }
            f.structs.push(Struct {
                id: Struct::FIXED,
                name: tag(&name),
                packed: false,
                size: None,
                fields,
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
