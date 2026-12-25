//! Recover structures from the way pointers are used.
//!
//! A variable that is dereferenced at several constant offsets (`*(p + 8)`,
//! `*(p + 0x10)`) most likely points to a structure. Such a variable gets a
//! synthesized `struct` type and its accesses become `p->field_8`.
//!
//! Functions share structures: a pointer handed to a function that reaches into
//! it, or received from a function that returns such a pointer, has the same type
//! there, with the fields of both. The work is in three steps, so that a caller
//! can collect the evidence of a whole program before deciding:
//!
//! 1. [`facts`]: what one function does with its pointers,
//! 2. [`solve`]: which of them point to the same structure,
//! 3. [`Table::apply`]: rewrite a function, with the user's names and types ([`Edit`]).
//!
//! An index that is multiplied by more than what is read (`p + i * 24 + 8`), or a pointer that
//! goes on by as much, says the size of a structure: `p` points to an array of them, and the
//! access is `p[i].field_8`.
//!
//! Anything that looks like an array of numbers (another variable index, a run of bytes or
//! words) leaves the code as it was. Accesses that overlap are parts of the widest, which is how
//! compilers test and set the flags of a number (all lifted targets are little-endian), unless
//! both halves are fields of their own that are moved at once. What fits no field stays a cast at
//! the same place, so that nothing but the text depends on the layout. A type
//! only travels through a call whose callee reaches into the pointer, so that
//! functions which merely pass pointers on do not bring unrelated types together.
//!
//! `p + 0x18 + i * 4` is an element of an array inside the structure (`p->field_18[i]`), when
//! something else in it shows that the whole is not one array: a field of another width. The
//! array goes on to the next field.
//!
//! It runs last, after the language idioms, which expect plain offsets.

use crate::ast::{BinOp, Expr, Field, Function, Stmt, Struct, Ty};
use crate::catalog::{self, StructDef};
use crate::datamodel::DataModel;
use crate::extent::Ends;
use crate::pointers::elements;
use crate::proto;
use crate::stack::{Uses as FrameUses, byte_array, each_child};
use crate::votes::{self, Held, Votes};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Offsets beyond this are more likely addresses than field offsets.
const MAX_OFFSET: i128 = 0x8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Signed,
    Unsigned,
    Float,
}

/// Offset -> (width in bits, kind of number).
type Layout = BTreeMap<u64, (u32, Kind)>;

/// Offset -> the array there.
type Rows = BTreeMap<u64, Numbers>;

/// An array of numbers inside a structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Numbers {
    /// of an element
    bits: u32,
    kind: Kind,
    /// `None`: nothing comes after it
    count: Option<u64>,
}

/// (offset, width, what a read says of the number)
type Access = (i128, u32, Read);

#[derive(Debug, Clone, Copy)]
struct Read {
    /// `None`: a write
    signed: Option<bool>,
    /// read or written as a floating-point number
    float: bool,
}

fn is_float(ty: &Ty) -> bool {
    matches!(ty, Ty::Other(s) if matches!(s.as_str(), "float" | "double"))
}

/// `v`, `v + k`: the variable and the constant offset an address is made of.
fn split(e: &Expr) -> Option<(&str, i128)> {
    match e {
        Expr::Var(v) => Some((v, 0)),
        Expr::Bin(BinOp::Add, a, b) | Expr::PtrAdd(a, b) => match (&**a, &**b) {
            (Expr::Var(v), Expr::Int(k)) => Some((v, *k)),
            _ => None,
        },
        _ => None,
    }
}

/// An element of an array that a variable points to: `v + rest + offset`, where `rest` is a
/// multiple of `stride`.
struct Row {
    var: String,
    rest: Expr,
    stride: i128,
    offset: i128,
}

/// The largest size of an element that is looked for.
const LARGEST: i128 = 1 << 12;

/// `e` as a place in an array that one of the variables `base` knows points to.
fn row(mut e: &Expr, base: &dyn Fn(&str) -> bool) -> Option<Row> {
    let mut offset = 0;
    while let Expr::Bin(BinOp::Sub, a, b) = e
        && let Expr::Int(k) = **b
    {
        offset -= k;
        e = a;
    }
    let mut all = vec![];
    crate::pointers::terms(e, &mut all);
    let mut var = None;
    let mut rest: Option<Expr> = None;
    for t in all {
        match t {
            Expr::Int(k) => offset += k,
            Expr::Var(v) if base(v) => {
                // two pointers are not added: which of them is an index is unknown
                if var.replace(v).is_some() {
                    return None;
                }
            }
            t => {
                rest = Some(match rest {
                    Some(r) => Expr::bin(BinOp::Add, r, t.clone()),
                    None => t.clone(),
                });
            }
        }
    }
    let (var, rest) = (var?, rest?);
    let stride = crate::scale::stride(&rest);
    let fits = (2..=LARGEST).contains(&stride) && (-stride..stride).contains(&offset);
    (fits && elements(&rest, stride).is_some()).then(|| Row {
        var: var.clone(),
        rest,
        stride,
        offset,
    })
}

/// An element of an array inside the structure that a variable points to: `var + offset + rest`.
struct Inner {
    var: String,
    offset: u64,
    rest: Expr,
}

/// `e` as an address in an array inside a structure. `base` knows the variables that may point
/// to one, `firm` those that do point to something: one more is the index of a byte.
fn inner(e: &Expr, base: &dyn Fn(&str) -> bool, firm: &dyn Fn(&str) -> bool) -> Option<Inner> {
    fn split_off(e: &Expr, offset: &mut i128) -> Expr {
        match e {
            Expr::Bin(BinOp::Sub, a, b) if let Expr::Int(k) = **b => {
                *offset -= k;
                split_off(a, offset)
            }
            e => e.clone(),
        }
    }
    let mut offset = 0;
    let e = split_off(e, &mut offset);
    let mut all = vec![];
    crate::pointers::terms(&e, &mut all);
    let of = |all: &[&Expr], is: &dyn Fn(&str) -> bool| {
        let mut found = all
            .iter()
            .filter_map(|t| match t {
                Expr::Var(v) if base(v) && is(v) => Some(v.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        (found.len() == 1).then(|| found.remove(0))
    };
    let var = of(&all, &|_| true).or_else(|| of(&all, firm))?;
    let mut rest: Option<Expr> = None;
    let mut taken = false;
    for t in all {
        match t {
            Expr::Int(k) => offset += k,
            Expr::Var(v) if *v == var && !taken => taken = true,
            // the address of something else
            Expr::Global(_) | Expr::Str(_) | Expr::AddrOf(_) | Expr::Name(_) => return None,
            t => {
                rest = Some(match rest {
                    Some(r) => Expr::bin(BinOp::Add, r, t.clone()),
                    None => t.clone(),
                });
            }
        }
    }
    (0 < offset && offset < MAX_OFFSET).then_some(Inner {
        offset: offset as u64,
        rest: rest?,
        var,
    })
}

fn uncast(e: &Expr) -> &Expr {
    match e {
        Expr::Cast { e, .. } => uncast(e),
        e => e,
    }
}

/// The global variable that is read or written whole at `ptr`, and the offset in it.
fn global_place(ptr: &Expr) -> Option<(String, u64)> {
    let mut all = vec![];
    crate::pointers::terms(ptr, &mut all);
    let (mut name, mut offset) = (None, 0);
    for t in all {
        match uncast(t) {
            Expr::Int(k) => offset += k,
            Expr::Global(g) if name.is_none() => name = Some(crate::ast::global_name(g)),
            Expr::AddrOf(x) if name.is_none() => match &**x {
                Expr::Name(n) => name = Some(n.clone()),
                _ => return None,
            },
            _ => return None,
        }
    }
    let known = (0..MAX_OFFSET).contains(&offset) && offset % 8 == 0;
    known.then_some((name?, offset as u64))
}

/// The function a call names.
fn called(e: &Expr) -> Option<(&str, &[Expr])> {
    match uncast(e) {
        Expr::Call { callee, args } => match &**callee {
            Expr::Global(g) => Some((g, args)),
            _ => None,
        },
        _ => None,
    }
}

// ------------------------------------------------------------------ facts

/// Where a pointer handed to a call comes from.
#[derive(Debug, Clone)]
enum Source {
    /// a group of variables
    Group(usize),
    /// read from a field of the structure a group points to
    Field(usize, u64),
}

#[derive(Debug, Clone)]
enum FieldWrite {
    Call(String),
    Other,
}

/// What one function does with its pointer-sized variables. Variables copied into
/// each other form a group, and the rest speaks of groups.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// the function of the C library that it is, if it is one
    library: Option<String>,
    /// candidate variables and their group, in declaration order
    vars: Vec<(String, usize)>,
    groups: usize,
    /// the group of each parameter (`None`: not a candidate)
    params: Vec<Option<usize>>,
    accesses: Vec<(usize, Access)>,
    /// (group, bytes): it points to an array of elements of this size
    strides: Vec<(usize, u64)>,
    /// (group, bytes): it goes on by this much, as it does from one element to the next
    steps: Vec<(usize, u64)>,
    /// groups that go on by one byte, as a pointer into a text does
    texts: HashSet<usize>,
    /// (group, offset, what is read there): it has an array at the offset
    rows: Vec<(usize, Access)>,
    /// the same, where only a pointer to an element says so
    guessed: Vec<(usize, Access)>,
    /// (group, offset, bytes): it has an array there with elements of a divisor of this size
    inside: Vec<(usize, u64, u64)>,
    /// groups that are read or written without an index
    direct: HashSet<usize>,
    /// groups that are computed with, so no structure pointers
    other: HashSet<usize>,
    /// (callee, argument index, what is handed over)
    args: Vec<(String, usize, Source)>,
    /// (group, callee whose result it receives)
    results: Vec<(usize, String)>,
    /// groups the function returns
    returned: Vec<usize>,
    /// callees whose result the function returns
    returned_calls: Vec<String>,
    /// (group, offset, group): the field holds a pointer of that group
    links: Vec<(usize, u64, usize)>,
    /// (group, byte offset, origin) of each non-null, pointer-sized store.
    writes: Vec<(usize, u64, FieldWrite)>,
    /// global variables that hold pointers, as if each were what a pointer points to: its name
    /// and a group of its own
    globals: Vec<(String, usize)>,
    /// what the uses of a value say that it is
    held: Vec<(Source, Held)>,
    frames: Vec<FrameFacts>,
}

/// What a function does with an array on its stack frame.
#[derive(Debug, Clone)]
struct FrameFacts {
    /// (callee, argument, offset): it is given the address
    args: Vec<(String, usize, i128)>,
    accesses: Vec<(i128, u32, Kind)>,
}

impl FrameFacts {
    fn all(f: &Function, pointer: u32) -> Vec<FrameFacts> {
        let arrays = f.locals.iter().filter(|(_, t)| byte_array(t).is_some());
        let of = |(name, _): &(String, Ty)| {
            let uses = FrameUses::of(f, name);
            let mut accesses: Vec<_> = uses
                .accesses()
                .map(|(k, ty)| {
                    let kind = match ty {
                        ty if is_float(ty) => Kind::Float,
                        Ty::UInt(_) => Kind::Unsigned,
                        _ => Kind::Signed,
                    };
                    (k, access_width(ty, pointer), kind)
                })
                .collect();
            accesses.sort();
            accesses.dedup();
            FrameFacts {
                args: uses.args,
                accesses,
            }
        };
        arrays.map(of).filter(|f| !f.args.is_empty()).collect()
    }
}

impl Facts {
    /// The function is the one of the C library with this name: the catalog knows what it
    /// takes and gives.
    pub fn of_library(mut self, name: &str) -> Facts {
        self.library = Some(name.to_string());
        self
    }
}

/// Collects the accesses by variable, before the groups are known.
#[derive(Default)]
struct Uses {
    /// variable -> its index
    var: HashMap<String, usize>,
    parent: Vec<usize>,
    accesses: Vec<(usize, Access)>,
    strides: Vec<(usize, u64)>,
    rows: Vec<(usize, Access)>,
    guessed: Vec<(usize, Access)>,
    inside: Vec<(usize, u64, u64)>,
    /// variables that are read or written through at a constant offset
    firm: HashSet<String>,
    direct: HashSet<usize>,
    other: HashSet<usize>,
}

impl Uses {
    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }

    fn access(&mut self, ptr: &Expr, bits: u32, read: Read) {
        if let Some((v, k)) = split(ptr)
            && let Some(&x) = self.var.get(v)
        {
            self.accesses.push((x, (k, bits, read)));
            self.direct.insert(x);
        }
    }

    fn row(&self, e: &Expr) -> Option<Row> {
        row(e, &|v| self.var.contains_key(v))
    }

    fn inner(&self, e: &Expr) -> Option<Inner> {
        let firm = |v: &str| self.firm.contains(v);
        inner(e, &|v| self.var.contains_key(v), &firm)
    }

    /// The address `ptr`, of a place that is read or written.
    fn address(&mut self, ptr: &Expr, bits: u32, read: Read, pointer: u32) {
        if let Some(r) = self.row(ptr) {
            let x = self.var[&r.var];
            let at = r.offset.rem_euclid(r.stride);
            self.accesses.push((x, (at, bits, read)));
            self.strides.push((x, r.stride as u64));
            return self.expr(&r.rest, pointer);
        }
        let bytes = u64::from(bits / 8);
        if let Some(r) = self.inner(ptr)
            && matches!(bytes, 1 | 2 | 4 | 8)
            && (bytes > 1 || self.firm.contains(&r.var))
            && r.offset.is_multiple_of(bytes)
            && elements(&r.rest, bytes.into()).is_some()
        {
            let x = self.var[&r.var];
            self.rows.push((x, (r.offset.into(), bits, read)));
            return self.expr(&r.rest, pointer);
        }
        self.access(ptr, bits, read);
        self.expr(ptr, pointer);
    }

    fn expr(&mut self, e: &Expr, pointer: u32) {
        match e {
            Expr::Deref { ty, signed, ptr } => {
                let read = Read {
                    signed: Some(*signed),
                    float: is_float(ty),
                };
                return self.address(ptr, access_width(ty, pointer), read, pointer);
            }
            Expr::Bin(BinOp::Add | BinOp::Sub, ..) | Expr::PtrAdd(..)
                if let Some(r) = self.row(e) =>
            {
                self.strides.push((self.var[&r.var], r.stride as u64));
                return self.expr(&r.rest, pointer);
            }
            Expr::Bin(BinOp::Add | BinOp::Sub, ..) | Expr::PtrAdd(..)
                if let Some(r) = self.inner(e)
                    && self.firm.contains(&r.var) =>
            {
                let stride = crate::scale::stride(&r.rest).unsigned_abs() as u64;
                self.inside.push((self.var[&r.var], r.offset, stride));
                return self.expr(&r.rest, pointer);
            }
            Expr::Bin(op, a, b) => {
                let constant_offset = matches!(op, BinOp::Add | BinOp::Sub)
                    && matches!((&**a, &**b), (Expr::Var(_), Expr::Int(_)));
                let arithmetic = matches!(
                    op,
                    BinOp::Add
                        | BinOp::Sub
                        | BinOp::Mul
                        | BinOp::SDiv
                        | BinOp::UDiv
                        | BinOp::And
                        | BinOp::Or
                        | BinOp::Xor
                        | BinOp::Shl
                );
                if arithmetic && !constant_offset {
                    self.computed(a);
                    self.computed(b);
                }
            }
            Expr::PtrAdd(a, b) if !matches!(**b, Expr::Int(_)) => self.computed(a),
            Expr::Index(a, _) => self.computed(a),
            _ => {}
        }
        each_child(e, &mut |x| self.expr(x, pointer));
    }

    /// Learn of arrays from the variables that point to their elements: `v = p + 0x18 + i * 4`
    /// and `v = p + 0x18; v = v + 4` say so where only `*v` is read.
    fn elements(&mut self, statements: &[Stmt]) {
        // variable -> what is read and written there, `None` for more than one thing
        let mut seen: HashMap<usize, Option<Access>> = HashMap::new();
        for &(x, (offset, bits, read)) in &self.accesses {
            let known = seen.entry(x).or_insert(Some((offset, bits, read)));
            let same = known.is_some_and(|k| offset == 0 && (k.0, k.1) == (offset, bits));
            *known = known
                .filter(|k| same && k.2.float == read.float)
                .map(|k| match k.2.signed {
                    None => (offset, bits, read),
                    Some(_) => k,
                });
        }
        let mut found = vec![];
        for s in statements {
            let Stmt::Assign(v, e) = s else { continue };
            let Some(&x) = self.var.get(v) else { continue };
            let Some(&Some((_, bits, read))) = seen.get(&x) else {
                continue;
            };
            let bytes = i128::from(bits / 8);
            let walks = || {
                statements.iter().any(|s| {
                    matches!(s, Stmt::Assign(w, e) if w == v
                        && split(e).is_some_and(|(of, k)| of == v && k == bytes))
                })
            };
            let start = match (split(e), self.inner(e)) {
                (Some((p, k)), _) if p != v && k > 0 && walks() => Some((p.to_string(), k)),
                (None, Some(r)) if elements(&r.rest, bytes).is_some() => {
                    Some((r.var, r.offset.into()))
                }
                _ => None,
            };
            if let Some((p, k)) = start
                && matches!(bytes, 1 | 2 | 4 | 8)
                && k % bytes == 0
                && let Some(&p) = self.var.get(&p)
                && p != x
            {
                found.push((p, (k, bits, read)));
            }
        }
        self.guessed = found;
    }

    fn computed(&mut self, e: &Expr) {
        if let Expr::Var(v) = uncast(e)
            && let Some(&x) = self.var.get(v)
        {
            self.other.insert(x);
        }
    }
}

fn candidate(t: &Ty, pointer: u32) -> bool {
    // a `struct stat *` from the catalog is a pointer to a structure, not an opaque one
    let catalog_struct = matches!(t, Ty::Other(s) if s.starts_with("struct ") && s.ends_with('*'));
    matches!(t, Ty::Ptr) || catalog_struct || matches!(t, Ty::Int(b) | Ty::UInt(b) if *b == pointer)
}

fn access_width(ty: &Ty, pointer: u32) -> u32 {
    if *ty == Ty::Ptr { pointer } else { ty.bits() }
}

/// Trace copies of a call result through locals with one definition. A null
/// store leaves the field unconstrained. Any other store needs its own evidence.
fn field_write<'a>(
    mut value: &'a Expr,
    definitions: &HashMap<&str, Option<&'a Expr>>,
    pointer: u32,
) -> Option<FieldWrite> {
    for _ in 0..=definitions.len() {
        while let Expr::Cast { ty, e, .. } = value {
            if !proto::is_pointer(ty)
                && !matches!(ty, Ty::Int(bits) | Ty::UInt(bits) if *bits == pointer)
            {
                return Some(FieldWrite::Other);
            }
            value = e;
        }
        match value {
            Expr::Int(0) => return None,
            Expr::Var(name) => match definitions.get(name.as_str()).copied().flatten() {
                Some(e) => value = e,
                None => break,
            },
            Expr::Call { callee, .. } => {
                if let Expr::Global(name) = &**callee {
                    return Some(FieldWrite::Call(name.clone()));
                }
                break;
            }
            _ => break,
        }
    }
    Some(FieldWrite::Other)
}

/// What `f` does with its pointers. `pointer` is the width of an address in bits.
pub fn facts(f: &Function, pointer: u32) -> Facts {
    let mut uses = Uses::default();
    let mut names = vec![];
    for (n, t) in f.params.iter().chain(&f.locals) {
        if candidate(t, pointer) && !uses.var.contains_key(n) {
            uses.var.insert(n.clone(), names.len());
            uses.parent.push(names.len());
            names.push(n.clone());
        }
    }
    let mut statements = vec![];
    for s in &f.body {
        s.walk(&mut |x| statements.push(x.clone()));
    }
    for s in &statements {
        let mut met = |ptr: &Expr| {
            if let Some((v, _)) = split(ptr) {
                uses.firm.insert(v.to_string());
            }
        };
        if let Stmt::Store { ptr, .. } = s {
            met(ptr);
        }
        s.each_expr_shallow(&mut |e| {
            e.walk(&mut |x| {
                if let Expr::Deref { ptr, .. } = x {
                    met(ptr);
                }
            });
        });
    }
    // Parameters have an incoming value in addition to any assignment in the body.
    let mut definitions: HashMap<&str, Option<&Expr>> = f
        .params
        .iter()
        .map(|(name, _)| (name.as_str(), None))
        .collect();
    for s in &statements {
        if let Stmt::Store { ty, ptr, .. } = s {
            let write = Read {
                signed: None,
                float: is_float(ty),
            };
            uses.address(ptr, access_width(ty, pointer), write, pointer);
        }
        for name in s.defines() {
            let value = match s {
                Stmt::Assign(_, e) => Some(e),
                Stmt::Results(names, e) if names.first() == Some(name) => Some(e),
                _ => None,
            };
            definitions
                .entry(name)
                .and_modify(|known| *known = None)
                .or_insert(value);
        }
        match s {
            Stmt::Store { val, .. } => uses.expr(val, pointer),
            s => s.each_expr_shallow(&mut |e| uses.expr(e, pointer)),
        }
    }
    uses.elements(&statements);
    // A copy joins two variables only if one of them is dereferenced or meets a call:
    // a chain of plain copies (a merged result) often brings unrelated pointers together.
    let mut anchored: HashSet<usize> = uses.accesses.iter().map(|a| a.0).collect();
    anchored.extend(uses.strides.iter().map(|s| s.0));
    anchored.extend(uses.rows.iter().map(|s| s.0));
    for s in &statements {
        if let Stmt::Assign(v, e) = s
            && called(e).is_some()
            && let Some(&x) = uses.var.get(v)
        {
            anchored.insert(x);
        }
        s.each_expr_shallow(&mut |e| {
            e.walk(&mut |y| {
                if let Some((_, args)) = called(y) {
                    for a in args {
                        if let Expr::Var(v) = uncast(a)
                            && let Some(&x) = uses.var.get(v)
                        {
                            anchored.insert(x);
                        }
                    }
                }
            });
        });
    }
    for s in &statements {
        // `v = &p[i]` points to the same kind of thing as `p`
        let from = |e: &Expr| match e {
            Expr::Var(b) => Some(b.clone()),
            e => uses.row(e).filter(|r| r.offset == 0).map(|r| r.var),
        };
        if let Stmt::Assign(a, e) = s
            && let Some(b) = from(e)
            && let (Some(&x), Some(&y)) = (uses.var.get(a), uses.var.get(&b))
            && (anchored.contains(&x) || anchored.contains(&y))
        {
            let (x, y) = (uses.find(x), uses.find(y));
            uses.parent[x] = y;
        }
    }

    // number the groups in the order their first variable is declared
    let mut number: HashMap<usize, usize> = HashMap::new();
    let group: Vec<usize> = (0..names.len())
        .map(|x| {
            let root = uses.find(x);
            let next = number.len();
            *number.entry(root).or_insert(next)
        })
        .collect();
    let var = std::mem::take(&mut uses.var);
    let of = |v: &str| var.get(v).map(|&x| group[x]);
    let mut globals: Vec<(String, usize)> = vec![];
    let mut held_there: Vec<(usize, Access)> = vec![];
    if pointer == 64 {
        let mut meet = |ty: &Ty, ptr: &Expr| {
            if access_width(ty, pointer) == pointer
                && !is_float(ty)
                && let Some((name, offset)) = global_place(ptr)
            {
                let next = number.len() + globals.len();
                let known = globals.iter().find(|g| g.0 == name).map(|g| g.1);
                let g = known.unwrap_or_else(|| {
                    globals.push((name, next));
                    next
                });
                let read = Read {
                    signed: Some(true),
                    float: false,
                };
                held_there.push((g, (offset.into(), pointer, read)));
            }
        };
        for s in &statements {
            if let Stmt::Store { ty, ptr, .. } = s {
                meet(ty, ptr);
            }
            s.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| {
                    if let Expr::Deref { ty, ptr, .. } = x {
                        meet(ty, ptr);
                    }
                });
            });
        }
    }
    // the field, or the global variable, at an address
    let place = |ptr: &Expr| -> Option<(usize, u64)> {
        if let Some((v, offset)) = split(ptr) {
            return Some((of(v)?, u64::try_from(offset).ok()?));
        }
        let (name, offset) = global_place(ptr)?;
        Some((globals.iter().find(|g| g.0 == name)?.1, offset))
    };
    let source = |e: &Expr| match uncast(e) {
        Expr::Var(v) => of(v).map(Source::Group),
        Expr::Deref { ty, ptr, .. } if access_width(ty, pointer) == pointer => {
            let (owner, offset) = place(ptr)?;
            Some(Source::Field(owner, offset))
        }
        _ => None,
    };

    // the variables that a library function has given a type
    let typed: HashMap<&str, &Ty> = f
        .params
        .iter()
        .chain(&f.locals)
        .filter(|(_, t)| proto::is_pointer(t) && !candidate(t, pointer))
        .map(|(n, t)| (n.as_str(), t))
        .collect();
    let as_declared = |v: &str| Some(Held::To((*typed.get(v)?).clone()));
    let mut held = vec![];
    for s in &statements {
        votes::of(s, pointer, &source, &mut |s, h| held.push((s, h)));
        if let Stmt::Assign(v, e) = s
            && let Some(held_there) = as_declared(v)
            && let Some(from) = source(e)
        {
            held.push((from, held_there));
        }
        if let Stmt::Store { ptr, val, .. } = s
            && let Some((owner, offset)) = place(ptr)
        {
            let what = match uncast(val) {
                Expr::Str(_) => Held::To(Ty::Other("char *".into())),
                Expr::Global(_) => Held::Address,
                Expr::Var(v) if let Some(t) = as_declared(v) => t,
                _ if votes::number(val, pointer) => Held::Number,
                _ => continue,
            };
            held.push((Source::Field(owner, offset), what));
        }
    }

    let mut out = Facts {
        held,
        groups: number.len() + globals.len(),
        params: f.params.iter().map(|(n, _)| of(n)).collect(),
        accesses: (uses.accesses.iter())
            .map(|&(x, a)| (group[x], a))
            .chain(held_there)
            .collect(),
        strides: uses.strides.iter().map(|&(x, n)| (group[x], n)).collect(),
        rows: uses.rows.iter().map(|&(x, a)| (group[x], a)).collect(),
        guessed: (uses.guessed.iter()).map(|&(x, a)| (group[x], a)).collect(),
        inside: (uses.inside.iter())
            .map(|&(x, o, n)| (group[x], o, n))
            .collect(),
        direct: uses.direct.iter().map(|&x| group[x]).collect(),
        other: uses.other.iter().map(|&x| group[x]).collect(),
        vars: names
            .into_iter()
            .zip(group.iter().copied())
            .collect::<Vec<_>>(),
        ..Facts::default()
    };
    out.frames = FrameFacts::all(f, pointer);
    for s in &statements {
        s.each_expr_shallow(&mut |e| {
            e.walk(&mut |y| {
                if let Expr::Call { .. } = y
                    && let Some((callee, args)) = called(y)
                {
                    for (i, a) in args.iter().enumerate() {
                        // `f(g())`: the result is a pointer of its own, with no variable
                        let from = source(a).or_else(|| {
                            let (inner, _) = called(a)?;
                            let g = out.groups;
                            out.groups += 1;
                            out.results.push((g, inner.to_string()));
                            Some(Source::Group(g))
                        });
                        if let Some(from) = from {
                            out.args.push((callee.to_string(), i, from));
                        }
                    }
                }
            });
        });
        match s {
            Stmt::Assign(v, e) => {
                if let Some(g) = of(v) {
                    if let Expr::Bin(BinOp::Add | BinOp::Sub, b, k) = e
                        && let (Expr::Var(b), Expr::Int(1 | -1)) = (&**b, &**k)
                        && let Some(b) = of(b)
                    {
                        out.texts.extend([g, b]);
                    }
                    if let Expr::Bin(BinOp::Add | BinOp::Sub, b, k) = e
                        && let (Expr::Var(b), Expr::Int(k)) = (&**b, &**k)
                        && of(b) == Some(g)
                        && (2..=LARGEST).contains(&k.abs())
                    {
                        out.steps.push((g, k.unsigned_abs() as u64));
                    }
                    if let Some((callee, _)) = called(e) {
                        out.results.push((g, callee.to_string()));
                    } else if let Expr::Deref { ptr, .. } = e
                        && let Some((owner, offset)) = place(ptr)
                    {
                        out.links.push((owner, offset, g));
                    }
                }
            }
            Stmt::Store { ptr, val, ty } => {
                if let Some((owner, offset)) = place(ptr) {
                    if let Expr::Var(v) = val
                        && let Some(g) = of(v)
                    {
                        out.links.push((owner, offset, g));
                    }
                    if access_width(ty, pointer) == pointer
                        && let Some(write) = field_write(val, &definitions, pointer)
                    {
                        out.writes.push((owner, offset, write));
                    }
                }
            }
            Stmt::Return(Some(e)) => match uncast(e) {
                Expr::Var(v) => out.returned.extend(of(v)),
                e => out
                    .returned_calls
                    .extend(called(e).map(|(c, _)| c.to_string())),
            },
            _ => {}
        }
    }
    out.globals = globals;
    out
}

// ------------------------------------------------------------------ solve

/// The accesses at one offset.
#[derive(Debug, Clone, Copy)]
struct Seen {
    /// the widest of them
    bits: u32,
    /// is any read of that width signed (`None`: none seen)
    signed: Option<bool>,
    /// is any access of that width one of a floating-point number
    float: bool,
    /// the narrowest write
    written: bool,
}

impl Seen {
    fn number(&self) -> (u32, Kind) {
        let kind = match self.signed.unwrap_or(self.bits > 8) {
            _ if self.float => Kind::Float,
            true => Kind::Signed,
            false => Kind::Unsigned,
        };
        (self.bits, kind)
    }

    fn join(&mut self, other: Seen) {
        if other.bits > self.bits {
            self.bits = other.bits;
            self.signed = other.signed;
            self.float = other.float;
            self.written = other.written;
        } else if other.bits == self.bits {
            self.float |= other.float;
            if let Some(s) = other.signed {
                self.signed = Some(self.signed.unwrap_or(false) | s);
            }
            self.written |= other.written;
        }
    }

    fn end(&self, offset: u64) -> u64 {
        offset + u64::from(self.bits / 8)
    }
}

/// What is known about the thing a set of pointers points to.
#[derive(Debug, Clone, Default)]
struct Shape {
    /// (offset, width) -> what is read and written like that
    all: BTreeMap<(u64, u32), Seen>,
    /// those of `all` that are fields: the others read and write a part of one, or several
    fields: BTreeMap<u64, Seen>,
    /// the sizes that an index is multiplied by
    strides: BTreeSet<u64>,
    /// how far the pointer goes from one to the next
    steps: BTreeSet<u64>,
    /// offset -> what is read and written there with an index
    rows: BTreeMap<u64, Seen>,
    /// those of `rows` that only a pointer to an element speaks of: they give way to fields
    guessed: BTreeSet<u64>,
    /// (offset, bytes) of addresses in an array
    inside: BTreeSet<(u64, u64)>,
    /// read or written without an index
    direct: bool,
    /// it is a global variable, and no pointer leads here
    global: bool,
    /// the accesses contradict each other, or the pointer is computed with
    broken: bool,
}

impl Shape {
    fn add(&mut self, access: Access) {
        self.see(access, false);
    }

    fn see(&mut self, (offset, bits, Read { signed, float }): Access, row: bool) {
        let bytes = i128::from(bits / 8);
        if !matches!(bits, 8 | 16 | 32 | 64 | 128) || !(0..MAX_OFFSET).contains(&offset) {
            self.broken = true;
            return;
        }
        // several fields that are moved at once
        if !row && (bits == 128 || bits == 64 && offset % 8 == 4) {
            return;
        }
        if bits == 128 || offset % bytes != 0 {
            self.broken = true;
            return;
        }
        let seen = Seen {
            bits,
            signed,
            float,
            written: signed.is_none(),
        };
        let offset = offset as u64;
        if row {
            let row = self.rows.entry(offset).or_insert(seen);
            row.join(seen);
        } else {
            let one = self.all.entry((offset, bits)).or_insert(seen);
            one.join(seen);
        }
    }

    /// Decide which of the accesses are those of whole fields. The widest are, unless two
    /// fields were moved at once: then each half is read or written as well.
    fn settle(&mut self) {
        self.fields.clear();
        let mut end = 0;
        // each is aligned to its width, so that two of them are apart or one is in the other
        let mut open: Vec<(u64, u32)> = self.all.keys().copied().collect();
        open.sort_by_key(|&(offset, bits)| (offset, std::cmp::Reverse(bits)));
        for (offset, bits) in open {
            if offset < end {
                continue;
            }
            let seen = self.all[&(offset, bits)];
            let after = seen.end(offset);
            let half = offset + u64::from(bits / 16);
            let inside = self.all.range((offset, 0)..(after, 0));
            let (mut low, mut high, mut set) = (false, false, false);
            for (&(at, width), part) in inside.filter(|p| p.0.1 < bits) {
                let counts = width * 2 == bits && (bits == 64 || seen.signed.is_none());
                low |= counts && at < half;
                high |= counts && at >= half;
                set |= counts && part.written;
            }
            // what is only cleared is not read as one
            if low && high || (low || high) && set && seen.signed.is_none() {
                continue;
            }
            self.fields.insert(offset, seen);
            end = after;
        }
    }

    /// The fields that are no elements of an array, and the arrays: an array goes on to the
    /// next field that is not one of its elements. `None`: they contradict each other.
    fn apart(&self) -> Option<(BTreeMap<u64, Seen>, Rows)> {
        let mut fields = self.fields.clone();
        let mut rows: BTreeMap<u64, Seen> = BTreeMap::new();
        for (&at, &seen) in &self.rows {
            let bytes = u64::from(seen.bits / 8);
            // `p->list[i + 1]` starts later
            if let Some((&start, row)) = rows.iter_mut().next_back()
                && row.bits == seen.bits
                && (at - start).is_multiple_of(bytes)
                && fields.range(start..at).next().is_none()
            {
                row.join(seen);
                continue;
            }
            let before = fields.clone();
            let mut row = seen;
            let mut end = at;
            while let Some(f) = fields.get(&end).copied()
                && f.bits == seen.bits
            {
                row.join(f);
                fields.remove(&end);
                end += bytes;
            }
            let within = |(&o, f): (&u64, &Seen)| o < at + bytes && at < o + u64::from(f.bits / 8);
            if row.bits != seen.bits || fields.iter().any(within) {
                if self.guessed.contains(&at) {
                    fields = before;
                    continue;
                }
                return None;
            }
            rows.insert(at, row);
        }
        let ends = fields.keys().chain(rows.keys()).copied();
        let ends: Vec<u64> = ends.chain(self.size()).collect();
        let rows: Rows = rows
            .into_iter()
            .map(|(at, seen)| {
                let end = ends.iter().copied().filter(|&e| e > at).min();
                let (bits, kind) = seen.number();
                let count = end.map(|e| (e - at) / u64::from(bits / 8));
                (at, Numbers { bits, kind, count })
            })
            .collect();
        let known = |&(at, stride): &(u64, u64)| {
            let row = rows.range(..=at).next_back();
            row.is_some_and(|(o, r)| {
                let bytes = u64::from(r.bits / 8);
                stride.is_multiple_of(bytes)
                    && (at - o).is_multiple_of(bytes)
                    && r.count.is_none_or(|n| (at - o) / bytes < n)
            })
        };
        self.inside.iter().all(known).then_some((fields, rows))
    }

    /// Is there an array, which may as well be the later elements of the only one?
    fn uncertain(&self) -> bool {
        self.rows
            .iter()
            .any(|(_, r)| self.fields.values().all(|f| f.bits == r.bits))
    }

    /// Does `other` have a field that this one has none for? A part of a field that is only
    /// read, as the flags of a number are, does not count, but the first character of a text is
    /// no part of an address.
    fn contradicts(&self, other: &Shape) -> bool {
        let part = |f: &Seen, g: &Seen, moved: bool| {
            f.written || moved && f.bits > 8 || !moved && f.bits == 8 && g.bits == 64
        };
        other.fields.iter().any(|(&offset, f)| {
            let near = self.fields.range(..f.end(offset)).rev();
            let mut near = near.take_while(|(o, g)| g.end(**o) > offset);
            near.any(|(&o, g)| {
                (o, g.bits) != (offset, f.bits)
                    && match f.bits < g.bits {
                        true => part(f, g, o != offset),
                        false => part(g, f, o != offset),
                    }
            })
        })
    }

    /// Where the last field ends.
    fn end(&self) -> u64 {
        let all = self.fields.iter().chain(&self.rows);
        let ends = all.map(|(&o, f)| o + u64::from(f.bits / 8));
        ends.max().unwrap_or(0)
    }

    /// The indexes do not agree on the size, or a field is beyond it.
    fn misfits(&self) -> bool {
        let end = self.end();
        self.strides.len() > 1 || self.strides.iter().any(|&n| n < end)
    }

    /// Can elements of `size` bytes be structures with these fields?
    fn fits(&self, size: u64) -> bool {
        let widths = || self.fields.values().map(|f| u64::from(f.bits / 8));
        let (Some(widest), Some(narrowest)) = (widths().max(), widths().min()) else {
            return false;
        };
        // two numbers can be copied as one that is wider than the structure is aligned to
        if size < self.end() || !size.is_multiple_of(widest.min(4)) {
            return false;
        }
        let count = self.fields.len() as u64;
        if count == 1 {
            return widest >= 4 && size > widest;
        }
        // a loop that does several numbers at once goes over them like this
        let run = widest == narrowest && count * widest == size && count.is_power_of_two();
        !run || (self.direct && !self.strides.is_empty())
    }

    /// The size of the structure, if it is one of an array.
    fn size(&self) -> Option<u64> {
        let of = |set: &BTreeSet<u64>| match set.len() {
            1 => set.first().copied().filter(|&n| self.fits(n)),
            _ => None,
        };
        match self.strides.is_empty() {
            true => of(&self.steps),
            false => of(&self.strides),
        }
    }

    /// Are the fields such that no array of numbers is read and written like this?
    fn distinct(&self) -> bool {
        // the pages of the stack are touched one after the other
        let read = self.all.values().any(|f| f.signed.is_some());
        let widths: BTreeSet<u32> = self.fields.values().map(|f| f.bits).collect();
        let bytes: u64 = self.fields.values().map(|f| u64::from(f.bits / 8)).sum();
        read && self.fields.len() >= 2 && (widths.len() > 1 || bytes < self.end())
    }

    /// Both together, if they can describe one thing.
    fn merged(&self, other: &Shape) -> Option<Shape> {
        if self.broken || other.broken {
            return None;
        }
        let mut s = self.clone();
        for (&at, &seen) in &other.all {
            s.all.entry(at).and_modify(|f| f.join(seen)).or_insert(seen);
        }
        s.settle();
        s.strides.extend(&other.strides);
        s.steps.extend(&other.steps);
        for (&offset, &seen) in &other.rows {
            s.rows
                .entry(offset)
                .and_modify(|f| f.join(seen))
                .or_insert(seen);
        }
        // what one of them is sure of is no guess
        let sure = |s: &Shape, o: &u64| s.rows.contains_key(o) && !s.guessed.contains(o);
        s.guessed = (self.guessed.union(&other.guessed).copied())
            .filter(|o| !sure(self, o) && !sure(other, o))
            .collect();
        s.inside.extend(&other.inside);
        s.direct |= other.direct;
        s.global |= other.global;
        (!self.contradicts(other) && !s.misfits() && s.apart().is_some()).then_some(s)
    }

    /// Are most of the fields of the smaller one those of the other?
    fn resembles(&self, other: &Shape) -> bool {
        let same = |(o, f): (&u64, &Seen)| self.fields.get(o).is_some_and(|g| g.bits == f.bits);
        let common = other.fields.iter().filter(|f| same(*f)).count();
        2 * common >= self.fields.len().min(other.fields.len())
    }

    /// Says more than "points to a value": worth handing on to a caller.
    fn reaches_in(&self) -> bool {
        !self.broken
            && (self.fields.len() >= 2
                || self.fields.keys().any(|&o| o > 0)
                || self.size().is_some())
    }

    /// The layout, if this is a structure.
    fn layout(&self) -> Option<(Layout, Rows)> {
        let size = self.size();
        if self.broken
            || self.uncertain()
            || (self.fields.len() + self.rows.len() < 2 && size.is_none())
            || (!self.strides.is_empty() && size.is_none())
        {
            return None;
        }
        // a few characters of a string are no structure
        let first = self.fields.values().next()?.bits;
        let alike = self.fields.values().all(|f| f.bits == first);
        let bytes = self.rows.values().all(|r| r.bits == 8);
        if first <= 16 && alike && size.is_none() && bytes {
            return None;
        }
        self.settled()
    }

    /// The fields as they are, for a pointer that is known to point to a structure.
    fn plain(&self) -> Option<(Layout, Rows)> {
        let sizes = self.strides.is_empty() || self.size().is_some();
        if self.broken || !sizes {
            return None;
        }
        self.settled()
    }

    /// Settle the signedness, so that structures that read alike compare equal.
    fn settled(&self) -> Option<(Layout, Rows)> {
        let (fields, rows) = self.apart()?;
        Some((fields.iter().map(|(&o, f)| (o, f.number())).collect(), rows))
    }
}

struct Sets {
    parent: Vec<usize>,
    shape: Vec<Shape>,
}

impl Sets {
    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }

    fn unite(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        if a != b
            && let Some(s) = self.shape[a].merged(&self.shape[b])
        {
            self.parent[b] = a;
            self.shape[a] = s;
        }
    }
}

/// How many calls the type of a pointer is handed on through.
const HANDED_ON: usize = 4;

/// How often the structures that fields point to are joined, as that joins more fields.
const JOINED: usize = 8;

impl Sets {
    /// The pointers that one field holds point to one kind of structure, of which each function
    /// uses a part. `links` tells which pointers a field holds (owner, offset, pointer); the
    /// `hinted` ones are of a structure the catalog knows.
    fn one_for_each_field(
        &mut self,
        links: &[(usize, u64, usize)],
        hinted: &[(usize, StructHint)],
        pointer: u32,
    ) {
        for _ in 0..JOINED {
            let known: HashSet<usize> = hinted.iter().map(|h| self.find(h.0)).collect();
            let mut held: BTreeMap<(usize, u64), BTreeSet<usize>> = BTreeMap::new();
            for &(owner, offset, value) in links {
                let (owner, value) = (self.find(owner), self.find(value));
                let whole = |s: &Shape| s.fields.get(&offset).is_some_and(|f| f.bits == pointer);
                let place = &self.shape[owner];
                if (place.global || place.reaches_in())
                    && whole(&self.shape[owner])
                    && !self.shape[value].fields.is_empty()
                {
                    held.entry((owner, offset)).or_default().insert(value);
                }
            }
            let mut changed = false;
            for all in held.into_values() {
                let roots: BTreeSet<usize> = all.into_iter().map(|v| self.find(v)).collect();
                if roots.len() < 2 || roots.iter().any(|r| known.contains(r)) {
                    continue;
                }
                // from the one that is known best
                let mut order: Vec<usize> = roots.into_iter().collect();
                order.sort_by_key(|&r| std::cmp::Reverse(self.shape[r].fields.len()));
                let mut whole = self.shape[order[0]].clone();
                let one = whole.reaches_in()
                    && order[1..].iter().all(|&r| {
                        let part = &self.shape[r];
                        let joined = whole.resembles(part).then(|| whole.merged(part));
                        joined.flatten().map(|s| whole = s).is_some()
                    });
                if one {
                    for &r in &order[1..] {
                        self.unite(order[0], r);
                    }
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }
}

// Pointer facts are collected before the target layout is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StructHint {
    Catalog(&'static str),
    DarwinStat(&'static str),
}

impl StructHint {
    fn param(name: &str, index: usize) -> Option<Self> {
        if let Some((base, arch)) = proto::darwin_stat(name) {
            proto::struct_param(base, index)?;
            return Some(Self::DarwinStat(arch));
        }
        proto::struct_param(name, index).map(Self::Catalog)
    }

    fn tag(self, layouts: crate::datamodel::Layouts) -> Option<&'static str> {
        match self {
            Self::Catalog(tag) => Some(tag),
            Self::DarwinStat(arch) => {
                (layouts.library == "darwin" && arch == layouts.arch).then_some("stat")
            }
        }
    }

    /// Its definition for the target.
    fn known(self, model: &DataModel) -> Option<Definition<'_>> {
        Definition::find(self.tag(model.layouts?)?, model)
    }
}

/// A structure of the catalog for one target.
#[derive(Clone, Copy)]
struct Definition<'a> {
    def: &'static StructDef,
    model: &'a DataModel,
}

/// A number or a pointer in a structure of the catalog.
struct Leaf {
    field: Field,
    signed: Option<bool>,
    /// the bytes of the array it is in, from this element on
    row: u64,
}

impl<'a> Definition<'a> {
    fn find(tag: &str, model: &'a DataModel) -> Option<Self> {
        let layouts = model.layouts?;
        let def = catalog::find_struct(
            layouts.library,
            Some(layouts.arch),
            layouts.version_text().as_deref(),
            tag,
        )?;
        Some(Definition { def, model })
    }

    /// The structure `hint` speaks of, if what is read and written are its fields. A
    /// `struct sockaddr *` is the address of one of the kinds of network.
    fn fitting(
        hint: StructHint,
        layout: &Layout,
        rows: &Rows,
        size: Option<u64>,
        model: &'a DataModel,
    ) -> Option<Self> {
        let fits = |d: &Self, exact: bool| {
            size.is_none_or(|n| n == d.def.size)
                && layout.iter().all(|(&o, f)| d.holds(o, f.0, exact))
                && rows.iter().all(|(&o, r)| {
                    d.leaf(o)
                        .is_some_and(|l| l.field.name.ends_with(']') && l.field.bits == r.bits)
                })
        };
        let known = hint.known(model)?;
        if known.def.name != "sockaddr" {
            return Some(known).filter(|d| fits(d, false));
        }
        Some(known).filter(|d| fits(d, true)).or_else(|| {
            let kinds = ["sockaddr_in", "sockaddr_in6", "sockaddr_un"];
            let mut all = kinds.iter().filter_map(|k| Definition::find(k, model));
            all.find(|d| fits(d, false))
        })
    }

    /// Is an access of `bits` at `offset` one of a field? More than one field can be copied
    /// at once, unless it has to be `exact`.
    fn holds(&self, offset: u64, bits: u32, exact: bool) -> bool {
        let Some(leaf) = self.leaf(offset) else {
            return false;
        };
        let bytes = u64::from(bits / 8);
        match leaf.field.name.ends_with(']') {
            true => bits == leaf.field.bits || (!exact && bytes == leaf.row),
            false => bits == leaf.field.bits || (!exact && offset + bytes <= self.def.size),
        }
    }

    /// What is at `offset`.
    fn leaf(&self, offset: u64) -> Option<Leaf> {
        let i = self.def.fields.partition_point(|f| f.offset <= offset);
        let d = self.def.fields.get(i.checked_sub(1)?)?;
        let mut leaf = self.inside(d, offset - d.offset)?;
        leaf.field.offset = offset;
        Some(leaf)
    }

    fn inside(&self, d: &catalog::FieldDef, at: u64) -> Option<Leaf> {
        if let Some((element, dim)) = d.ty.strip_suffix(']').and_then(|t| t.split_once('[')) {
            let n: u64 = dim.parse().ok()?;
            let (ty, bits, signed) = number(element, self.model)?;
            let size = u64::from(bits / 8);
            let k = at / size;
            return (at.is_multiple_of(size) && k < n).then(|| Leaf {
                field: Field {
                    offset: 0,
                    bits,
                    name: format!("{}[{k}]", d.name),
                    ty,
                },
                signed,
                row: (n - k) * size,
            });
        }
        if let Some(tag) = d.ty.strip_prefix("struct ").filter(|t| !t.ends_with('*'))
            && let Some(of) = Definition::find(tag, self.model)
        {
            let mut leaf = of.leaf(at).filter(|l| !l.field.name.contains('.'))?;
            leaf.field.name = format!("{}.{}", d.name, leaf.field.name);
            return Some(leaf);
        }
        if at != 0 {
            return None;
        }
        let end = self.def.fields.iter().map(|f| f.offset);
        let end = end.filter(|&o| o > d.offset).min();
        let width = end.unwrap_or(self.def.size) - d.offset;
        let (ty, bits, signed) = number(&d.ty, self.model).unwrap_or_else(|| {
            let bytes = Ty::Other(format!("uint8_t [{width}]"));
            (bytes, width as u32 * 8, None)
        });
        Some(Leaf {
            field: Field {
                offset: 0,
                bits,
                name: d.name.clone(),
                ty,
            },
            signed,
            row: width,
        })
    }

    /// Every field, with those of the structures inside.
    fn fields(&self) -> Vec<Field> {
        let mut out: Vec<Field> = vec![];
        let mut at = 0;
        while at < self.def.size {
            let Some(Leaf { mut field, row, .. }) = self.leaf(at) else {
                // padding
                at += 1;
                continue;
            };
            at += u64::from(field.bits / 8).max(1);
            if let Some(array) = field.name.strip_suffix("[0]") {
                let element = match &field.ty {
                    Ty::Int(8) => "char".into(),
                    ty => ty.c(true),
                };
                field.ty = Ty::Other(format!("{element} [{}]", row / u64::from(field.bits / 8)));
                field.name = array.into();
                field.bits = row as u32 * 8;
                at = field.offset + row;
            }
            out.push(field);
        }
        out
    }

    /// The definition, as C declares it.
    fn whole(&self, id: usize) -> Struct {
        let fields = self.fields();
        // `struct epoll_event` of x86-64 has no padding
        let apart = |f: &Field| {
            let width = number_width(f);
            !f.offset.is_multiple_of(width) || !self.def.size.is_multiple_of(width)
        };
        Struct {
            id,
            name: self.def.name.clone(),
            packed: fields.iter().any(apart),
            size: Some(self.def.size),
            fields,
        }
    }
}

/// The bytes of a field, of one element if it is an array.
fn number_width(f: &Field) -> u64 {
    let array = matches!(&f.ty, Ty::Other(t) if t.contains('['));
    if array {
        1
    } else {
        u64::from(f.bits / 8).max(1)
    }
}

/// A type of the catalog that is a number or a pointer.
fn number(text: &str, model: &DataModel) -> Option<(Ty, u32, Option<bool>)> {
    let (text, bits, signed) = field_type_of(text, model).ok()?;
    let ty = match signed {
        _ if text == "char" => Ty::Int(8),
        Some(true) => Ty::Int(bits),
        Some(false) => Ty::UInt(bits),
        None if text == "void *" => Ty::Ptr,
        None => Ty::Other(text),
    };
    Some((ty, bits, signed))
}

#[derive(Debug, Clone)]
struct Class {
    layout: Layout,
    rows: Rows,
    /// of an element of an array, in bytes
    size: Option<u64>,
    /// how far the functions go that take a pointer to one
    reach: Option<u64>,
    /// the catalog structure that a library function takes a pointer to (`stat`)
    hint: Option<StructHint>,
    /// offset of a pointer field -> the structure it points to
    links: BTreeMap<u64, usize>,
    pointer_fields: BTreeMap<u64, Ty>,
    /// the variables that point to it
    sites: Vec<Site>,
}

/// A variable of a function: its address and the C name of the variable.
pub type Site = (u64, String);

/// The structures of the functions that were solved together.
#[derive(Debug, Clone, Default)]
pub struct Table {
    classes: Vec<Class>,
    vars: HashMap<u64, HashMap<String, usize>>,
    returns: HashMap<u64, usize>,
    /// function -> the structure that each parameter points to
    params: HashMap<u64, Vec<Option<usize>>>,
    /// global variable -> what the pointers in it point to, by offset
    globals: HashMap<String, BTreeMap<u64, To>>,
}

/// What a pointer points to.
#[derive(Debug, Clone)]
enum To {
    Class(usize),
    /// the type of the pointer
    Type(Ty),
}

/// Decide which pointers of `functions` (address, facts) point to the same structure.
/// `resolve` gives the address of the function a call names.
pub fn solve(
    functions: &[(u64, Facts)],
    resolve: &dyn Fn(&str) -> Option<u64>,
    model: &DataModel,
) -> Table {
    solve_inner(functions, resolve, model, true)
}

/// Recover one function's structures on their own. Use known call targets only
/// to distinguish local functions from catalog functions.
pub fn solve_one(
    address: u64,
    facts: Facts,
    resolve: &dyn Fn(&str) -> Option<u64>,
    model: &DataModel,
) -> Table {
    solve_inner(&[(address, facts)], resolve, model, false)
}

fn solve_inner(
    functions: &[(u64, Facts)],
    resolve: &dyn Fn(&str) -> Option<u64>,
    model: &DataModel,
    share_calls: bool,
) -> Table {
    let pointer = model.pointer;
    let mut functions: Vec<&(u64, Facts)> = functions.iter().collect();
    functions.sort_by_key(|f| f.0);
    functions.dedup_by_key(|f| f.0);
    // nodes: the groups of each function, then its return value
    let mut base = HashMap::new();
    let mut count = 0;
    for (k, (addr, f)) in functions.iter().enumerate() {
        base.insert(*addr, (count, k));
        count += f.groups + 1;
    }
    let mut sets = Sets {
        parent: (0..count).collect(),
        shape: vec![Shape::default(); count],
    };
    for (addr, f) in &functions {
        let b = base[addr].0;
        for &(g, a) in &f.accesses {
            sets.shape[b + g].add(a);
        }
        for (_, g) in &f.globals {
            sets.shape[b + g].global = true;
        }
        for &(g, n) in &f.strides {
            sets.shape[b + g].strides.insert(n);
        }
        for &(g, a) in &f.rows {
            sets.shape[b + g].see(a, true);
        }
        for &(g, a) in &f.guessed {
            let shape = &mut sets.shape[b + g];
            if !shape.rows.contains_key(&(a.0 as u64)) {
                shape.guessed.insert(a.0 as u64);
            }
            shape.see(a, true);
        }
        for &(g, offset, n) in &f.inside {
            sets.shape[b + g].inside.insert((offset, n));
        }
        for &(g, n) in &f.steps {
            sets.shape[b + g].steps.insert(n);
        }
        for &g in &f.direct {
            sets.shape[b + g].direct = true;
        }
        for &g in &f.other {
            let shape = &mut sets.shape[b + g];
            shape.settle();
            shape.broken |= !shape.distinct();
        }
        for &g in &f.texts {
            let shape = &mut sets.shape[b + g];
            shape.broken |= shape.all.contains_key(&(0, 8));
        }
        // the library says that it is a text
        let text = |t: &Ty| matches!(t, Ty::Other(t) if t == "char *" || t == "const char *");
        let given = f.args.iter().filter_map(|(name, i, from)| {
            let Source::Group(g) = *from else { return None };
            let known = resolve(name)
                .is_none()
                .then(|| proto::parameter(name, *i))??;
            matches!(known, Held::To(t) if text(&t)).then_some(g)
        });
        let got = f.results.iter().filter_map(|(g, name)| {
            let known = resolve(name)
                .is_none()
                .then(|| proto::typed_pointer_result(name))??;
            text(&known).then_some(*g)
        });
        for g in given.chain(got) {
            let shape = &mut sets.shape[b + g];
            shape.settle();
            shape.broken |= !shape.distinct();
        }
    }
    for s in &mut sets.shape {
        s.settle();
        // an array of numbers is no structure
        let numbers = !s.strides.is_empty() && !s.fields.is_empty() && s.size().is_none();
        s.broken |= numbers || s.misfits();
        s.broken = s.broken || (s.inside.is_empty() && s.apart().is_none());
    }

    // a global variable is the same one everywhere
    let mut global: BTreeMap<&str, usize> = BTreeMap::new();
    for (addr, f) in functions.iter().filter(|_| share_calls) {
        for (name, g) in &f.globals {
            let node = base[addr].0 + g;
            let first = *global.entry(name).or_insert(node);
            sets.unite(first, node);
        }
    }

    // callee side of a call: a parameter's group, or the return value
    let callee = |name: &str| {
        if !share_calls {
            return None;
        }
        let (b, k) = *base.get(&resolve(name)?)?;
        Some((b, &functions[k].1))
    };
    // the library's own `malloc` and `free` look into what is of another type for the others
    let any_param = |c: &Facts, i: usize| {
        let own = c.library.as_deref();
        own.is_some_and(|name| proto::parameter(name, i) == Some(Held::To(Ty::Ptr)))
    };
    let any_result = |c: &Facts| c.library.as_deref().is_some_and(proto::gives_memory);
    // (user, definer): the user's pointer has the definer's type
    let mut edges: Vec<(usize, usize)> = vec![];
    let mut field_args: Vec<(usize, u64, usize)> = vec![];
    for (addr, f) in &functions {
        let b = base[addr].0;
        let ret = b + f.groups;
        for (name, i, from) in &f.args {
            if let Some((cb, c)) = callee(name)
                && !any_param(c, *i)
                && let Some(Some(p)) = c.params.get(*i)
            {
                match *from {
                    Source::Group(g) => edges.push((b + g, cb + p)),
                    Source::Field(g, offset) => field_args.push((b + g, offset, cb + p)),
                }
            }
        }
        for (g, name) in &f.results {
            if let Some((cb, c)) = callee(name).filter(|c| !any_result(c.1)) {
                edges.push((b + g, cb + c.groups));
            }
        }
        edges.extend(f.returned.iter().map(|g| (ret, b + g)));
        for name in &f.returned_calls {
            if let Some((cb, c)) = callee(name).filter(|c| !any_result(c.1)) {
                edges.push((ret, cb + c.groups));
            }
        }
    }

    // a pointer that a library function takes or gives as a structure of its own
    let mut hinted: Vec<(usize, StructHint)> = vec![];
    for (addr, f) in &functions {
        let b = base[addr].0;
        if let Some(own) = &f.library {
            for (i, p) in f.params.iter().enumerate() {
                if let Some(g) = p
                    && let Some(hint) = StructHint::param(own, i)
                {
                    hinted.push((b + g, hint));
                }
            }
            if let Some(tag) = proto::struct_result(own) {
                hinted.push((b + f.groups, StructHint::Catalog(tag)));
            }
        }
        for (name, i, from) in &f.args {
            if let (Source::Group(g), None) = (from, resolve(name))
                && let Some(hint) = StructHint::param(name, *i)
            {
                hinted.push((b + g, hint));
            }
        }
        for (g, name) in &f.results {
            if resolve(name).is_none()
                && let Some(tag) = proto::struct_result(name)
            {
                hinted.push((b + g, StructHint::Catalog(tag)));
            }
        }
        for name in &f.returned_calls {
            if resolve(name).is_none()
                && let Some(tag) = proto::struct_result(name)
            {
                hinted.push((b + f.groups, StructHint::Catalog(tag)));
            }
        }
    }

    // which pointers lead to a function that reaches into them
    let mut typed: Vec<bool> = sets.shape.iter().map(Shape::reaches_in).collect();
    for (n, hint) in &hinted {
        typed[*n] |= !sets.shape[*n].broken && hint.known(model).is_some();
    }
    let mut users: Vec<Vec<usize>> = vec![vec![]; count];
    for &(u, d) in &edges {
        users[d].push(u);
    }
    let mut queue: Vec<usize> = (0..count).filter(|&n| typed[n]).collect();
    while let Some(d) = queue.pop() {
        for &u in &users[d] {
            if !typed[u] && !sets.shape[u].broken {
                typed[u] = true;
                queue.push(u);
            }
        }
    }
    for &(u, d) in &edges {
        if typed[d] {
            sets.unite(u, d);
        }
    }
    let links: Vec<(usize, u64, usize)> = functions
        .iter()
        .flat_map(|(addr, f)| {
            let b = base[addr].0;
            f.links.iter().map(move |&(o, at, g)| (b + o, at, b + g))
        })
        .chain(field_args.iter().copied())
        .collect();
    sets.one_for_each_field(&links, &hinted, pointer);

    // two different structures for one pointer: neither is known
    let mut hints: HashMap<usize, Option<StructHint>> = HashMap::new();
    for (n, tag) in hinted {
        let hint = hints.entry(sets.find(n)).or_insert(Some(tag));
        if *hint != Some(tag) {
            *hint = None;
        }
    }
    // two pointers of one function used alike point to the same kind of thing, unless a
    // library function says what one of them is: a list also has two words
    for (addr, f) in &functions {
        let b = base[addr].0;
        let mut seen: Vec<((Layout, Rows), usize)> = vec![];
        for g in 0..f.groups {
            let root = sets.find(b + g);
            if hints.contains_key(&root) || sets.shape[root].global {
                continue;
            }
            let Some(l) = sets.shape[root].layout() else {
                continue;
            };
            match seen.iter().find(|s| s.0 == l) {
                Some(&(_, first)) => sets.unite(first, root),
                None => seen.push((l, root)),
            }
        }
    }

    // name the structures in the order their variables appear
    let mut table = Table::default();
    let mut class_of: HashMap<usize, usize> = HashMap::new();
    for (addr, f) in &functions {
        let b = base[addr].0;
        for (name, g) in &f.vars {
            let root = sets.find(b + g);
            // the catalog says that it is a structure, however little is read of it
            let known = || {
                let hint = hints.get(&root).copied().flatten()?;
                let (layout, rows) = sets.shape[root].plain()?;
                Definition::fitting(hint, &layout, &rows, sets.shape[root].size(), model)?;
                Some((layout, rows))
            };
            let Some((layout, rows)) = sets.shape[root].layout().or_else(known) else {
                continue;
            };
            let k = *class_of.entry(root).or_insert_with(|| {
                table.classes.push(Class {
                    layout,
                    rows,
                    size: sets.shape[root].size(),
                    reach: None,
                    hint: None,
                    links: BTreeMap::new(),
                    pointer_fields: BTreeMap::new(),
                    sites: vec![],
                });
                table.classes.len() - 1
            });
            table.classes[k].sites.push((*addr, name.clone()));
            table.vars.entry(*addr).or_default().insert(name.clone(), k);
        }
    }
    // the global variables are among them as long as the pointers in them are looked for
    let recovered = table.classes.len();
    for node in global.values() {
        let root = sets.find(*node);
        let fields = sets.shape[root].fields.iter();
        let k = table.classes.len();
        class_of.insert(root, k);
        table.classes.push(Class {
            layout: fields.map(|(&o, f)| (o, f.number())).collect(),
            rows: Rows::new(),
            size: None,
            reach: None,
            hint: None,
            links: BTreeMap::new(),
            pointer_fields: BTreeMap::new(),
            sites: vec![],
        });
    }
    for (addr, f) in &functions {
        let root = sets.find(base[addr].0 + f.groups);
        if let Some(&k) = class_of.get(&root) {
            table.returns.insert(*addr, k);
        }
        let of = |g: &Option<usize>| {
            let root = sets.find(base[addr].0 + (*g)?);
            class_of.get(&root).copied()
        };
        let params = f.params.iter().map(of).collect();
        table.params.insert(*addr, params);
    }

    for (root, hint) in hints {
        if let (Some(&k), Some(tag)) = (class_of.get(&root), hint) {
            table.classes[k].hint = Some(tag);
        }
    }

    // a pointer-sized field that holds one of these pointers points to that structure
    let mut targets: BTreeMap<(usize, u64), BTreeSet<usize>> = BTreeMap::new();
    for (owner, offset, value) in links.iter().copied() {
        let (owner, value) = (sets.find(owner), sets.find(value));
        if let (Some(&o), Some(&v)) = (class_of.get(&owner), class_of.get(&value))
            && table.classes[o]
                .layout
                .get(&offset)
                .is_some_and(|f| f.0 == pointer)
        {
            targets.entry((o, offset)).or_default().insert(v);
        }
    }
    // the others hold what most of their uses say
    let mut votes: Vec<Votes> = vec![Votes::default(); count];
    let mut fields: BTreeMap<(usize, u64), Votes> = BTreeMap::new();
    let field = |sets: &mut Sets, owner: usize, offset: u64| {
        let class = *class_of.get(&sets.find(owner))?;
        let at = table.classes[class].layout.get(&offset)?;
        (at.0 == pointer && !targets.contains_key(&(class, offset))).then_some((class, offset))
    };
    for (addr, f) in &functions {
        let b = base[addr].0;
        let handed = f.args.iter().filter_map(|(name, i, from)| {
            let held = resolve(name)
                .is_none()
                .then(|| proto::parameter(name, *i))??;
            Some((from, held))
        });
        for (from, held) in f.held.iter().map(|(s, h)| (s, h.clone())).chain(handed) {
            match *from {
                Source::Group(g) => votes[b + g].add(&held),
                Source::Field(g, offset) => {
                    if let Some(key) = field(&mut sets, b + g, offset) {
                        fields.entry(key).or_default().add(&held);
                    }
                }
            }
        }
        for (owner, offset, write) in &f.writes {
            if let FieldWrite::Call(name) = write
                && resolve(name).is_none()
                && let Some(ty) = proto::typed_pointer_result(name)
                && let Some(key) = field(&mut sets, b + owner, *offset)
            {
                fields.entry(key).or_default().write(ty);
            }
        }
    }
    // what a function does with it that it is handed to, or that gives it, counts as one use
    let own = votes.clone();
    for _ in 0..HANDED_ON {
        let known: Vec<Option<Ty>> = votes.iter().map(Votes::decide).collect();
        votes.clone_from(&own);
        for &(user, definer) in &edges {
            if let Some(t) = &known[definer] {
                votes[user].add(&Held::To(t.clone()));
            }
        }
    }
    for &(owner, offset, value) in &links {
        if let Some(key) = field(&mut sets, owner, offset) {
            fields.entry(key).or_default().merge(&votes[value]);
        }
    }
    for ((class, offset), votes) in fields {
        if let Some(ty) = votes.decide() {
            table.classes[class].pointer_fields.insert(offset, ty);
        }
    }
    for ((owner, offset), t) in targets {
        // a field that holds different things has no one type
        if t.len() == 1 {
            table.classes[owner]
                .links
                .extend(t.first().map(|&v| (offset, v)));
        }
    }
    let of_globals = table.classes.split_off(recovered);
    for (name, class) in global.keys().zip(of_globals) {
        let to = class.links.into_iter().map(|(o, k)| (o, To::Class(k)));
        let types = class.pointer_fields.into_iter();
        let all = to.chain(types.map(|(o, t)| (o, To::Type(t))));
        table.globals.insert(name.to_string(), all.collect());
    }
    table
}

// ------------------------------------------------------------------ edits

/// What the user says about one structure.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Edit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// by offset
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<u64, FieldEdit>,
    /// the variables that pointed to it: how the structure is found again
    pub sites: BTreeSet<Site>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FieldEdit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub ty: Option<String>,
    /// A user-declared field that does not require a recovered access.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub added: bool,
}

/// Whether the new field has a representable byte range free of other fields.
pub fn field_fits<'a>(offset: u64, bits: u32, fields: impl IntoIterator<Item = &'a Field>) -> bool {
    let Some(end) = offset.checked_add(u64::from(bits.div_ceil(8))) else {
        return false;
    };
    fields.into_iter().all(|field| {
        end <= field.offset
            || offset
                >= field
                    .offset
                    .saturating_add(u64::from(field.bits.div_ceil(8)))
    })
}

/// A field type as the user wrote it: its tidied spelling, width in bits, and
/// signedness (`None`: not an integer).
pub fn field_type_of(text: &str, model: &DataModel) -> Result<(String, u32, Option<bool>), String> {
    let stars = text.matches('*').count();
    let words: Vec<&str> = text
        .split(|c: char| c == '*' || c.is_whitespace())
        .filter(|w| !w.is_empty())
        .collect();
    let identifier = |w: &&str| {
        w.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
            && !w.starts_with(|c: char| c.is_ascii_digit())
    };
    if words.is_empty() || !words.iter().all(identifier) {
        return Err(format!("not a type: `{text}`"));
    }
    let joined = words.join(" ");
    if stars > 0 {
        if !text.trim_end().ends_with('*') {
            return Err(format!("not a type: `{text}`"));
        }
        return Ok((
            format!("{joined} {}", "*".repeat(stars)),
            model.pointer,
            None,
        ));
    }
    let (bits, signed) = match joined.strip_prefix("const ").unwrap_or(&joined) {
        "bool" => (8, Some(false)),
        "char" => (8, Some(model.char_signed)),
        "signed char" | "int8_t" => (8, Some(true)),
        "unsigned char" | "uint8_t" => (8, Some(false)),
        "short" | "int16_t" => (16, Some(true)),
        "unsigned short" | "uint16_t" => (16, Some(false)),
        "wchar_t" => (model.wchar * 8, Some(false)),
        "int" => (model.int, Some(true)),
        "unsigned" | "unsigned int" => (model.int, Some(false)),
        "long" => (model.long, Some(true)),
        "unsigned long" => (model.long, Some(false)),
        "long long" => (model.long_long, Some(true)),
        "unsigned long long" => (model.long_long, Some(false)),
        "int32_t" => (32, Some(true)),
        "uint32_t" => (32, Some(false)),
        "int64_t" => (64, Some(true)),
        "uint64_t" => (64, Some(false)),
        "size_t" | "uintptr_t" => (model.pointer, Some(false)),
        "ssize_t" | "intptr_t" => (model.pointer, Some(true)),
        "float" => (32, None),
        "double" => (64, None),
        _ => {
            return Err(format!(
                "unknown type `{text}` (use a C number type or a pointer)"
            ));
        }
    };
    Ok((joined, bits, signed))
}

// ------------------------------------------------------------------ apply

/// The field an address points to.
struct Found {
    /// the variable that points to the structure, or an element of the array it points to
    base: Expr,
    name: String,
    /// the signedness of its declared type (`None`: not an integer)
    signed: Option<bool>,
    float: bool,
    bits: u32,
    /// of an address
    pointer: u32,
}

impl Found {
    fn address(self) -> Expr {
        match self.base {
            of @ Expr::Index(..) => Expr::AddrOf(Box::new(Expr::Member(Box::new(of), self.name))),
            of => Expr::Field(Box::new(of), self.name),
        }
    }

    /// What is there.
    fn whole(self) -> Expr {
        Expr::Deref {
            ty: Ty::Int(self.bits),
            signed: self.signed == Some(true),
            ptr: Box::new(self.address()),
        }
    }

    /// Whether an access as `ty` must read or write the bits as they are, instead of
    /// converting the number: `*(int *)&p->field_8`.
    fn reinterprets(&self, ty: &Ty) -> bool {
        self.float != is_float(ty)
            || (self.float && self.bits != ty.bits())
            || access_width(ty, self.pointer) > self.bits
    }

    /// The address as one of another type.
    fn address_as(self, ty: &Ty) -> Expr {
        Expr::Cast {
            ty: Ty::Other(format!("{} *", ty.c(true))),
            signed: true,
            e: Box::new(self.address()),
        }
    }
}

/// The field that a number is a part of, and how many bits of it come before.
type Part = (Found, u32);

fn default_field(offset: u64) -> String {
    format!("field_{offset:x}")
}

impl Numbers {
    /// Is an access as `ty` one of an element?
    fn is(&self, ty: &Ty, pointer: u32) -> bool {
        self.bits == access_width(ty, pointer) && is_float(ty) == (self.kind == Kind::Float)
    }

    /// The address of the element `of`, to read or write it as `ty`.
    fn address(&self, of: Expr, ty: &Ty, pointer: u32) -> Expr {
        let of = Expr::AddrOf(Box::new(of));
        match self.is(ty, pointer) {
            true => of,
            false => Expr::Cast {
                ty: Ty::Other(format!("{} *", ty.c(true))),
                signed: true,
                e: Box::new(of),
            },
        }
    }
}

impl Table {
    /// How many elements the array at `offset` of structure `k` has, as far as it is known.
    fn count(&self, k: usize, offset: u64) -> Option<u64> {
        let class = &self.classes[k];
        let row = class.rows.get(&offset)?;
        let next = class.layout.range(offset + 1..).next().map(|(&o, _)| o);
        let end = next.or(class.reach);
        let rest = end.map(|e| e.saturating_sub(offset) / u64::from(row.bits / 8));
        rest.into_iter().chain(row.count).filter(|&n| n > 0).min()
    }

    /// Learn from `ends`, how far each function goes from its parameters, how large the
    /// structures are at least, and from those that the callers keep on their stack frames
    /// which fields they have besides.
    pub fn enlarge(
        &mut self,
        functions: &[(u64, Facts)],
        ends: &HashMap<u64, Ends>,
        resolve: &dyn Fn(&str) -> Option<u64>,
        model: &DataModel,
    ) {
        for (addr, params) in &self.params {
            let Some(ends) = ends.get(addr) else { continue };
            for (k, end) in params.iter().zip(ends) {
                if let (Some(k), Some(n)) = (k, end) {
                    let reach = &mut self.classes[*k].reach;
                    *reach = (*reach).max(Some(*n));
                }
            }
        }
        let known: Vec<bool> = (0..self.classes.len())
            .map(|k| self.known(k, model).is_some())
            .collect();
        for (class, known) in self.classes.iter_mut().zip(known) {
            let fields = class.layout.iter();
            let end = fields.map(|(o, f)| o + u64::from(f.0 / 8)).max();
            class.reach = class
                .reach
                .max(end)
                .filter(|_| !known && class.size.is_none());
        }
        for (_, f) in functions {
            for frame in &f.frames {
                for (callee, i, start) in &frame.args {
                    let of = || {
                        let addr = resolve(callee)?;
                        (*ends.get(&addr)?.get(*i)?)?;
                        *self.params.get(&addr)?.get(*i)?
                    };
                    let Some(k) = of() else { continue };
                    let Some(size) = self.classes[k].reach else {
                        continue;
                    };
                    let class = &mut self.classes[k];
                    let (layout, rows) = (&mut class.layout, &class.rows);
                    for &(at, bits, kind) in &frame.accesses {
                        let n = u64::from(bits / 8);
                        let Ok(at) = u64::try_from(at - start) else {
                            continue;
                        };
                        let free = layout
                            .iter()
                            .all(|(&o, f)| o + u64::from(f.0 / 8) <= at || at + n <= o)
                            && rows.range(..at + n).next_back().is_none_or(|(o, r)| {
                                r.count.is_some_and(|n| o + n * u64::from(r.bits / 8) <= at)
                            });
                        if matches!(bits, 8 | 16 | 32 | 64)
                            && at.is_multiple_of(n)
                            && at + n <= size
                            && free
                        {
                            layout.insert(at, (bits, kind));
                        }
                    }
                }
            }
        }
    }

    /// Give each structure on the stack frame of `f` that is handed to a function of the
    /// program a variable of its own. So far that stands for its address, as a pointer does.
    fn place(
        &self,
        f: &mut Function,
        resolve: &dyn Fn(&str) -> Option<u64>,
        names: &dyn Fn(usize) -> String,
    ) -> Vec<(String, usize)> {
        let mut out: Vec<(String, usize)> = vec![];
        let arrays: Vec<(String, i128)> = f
            .locals
            .iter()
            .filter_map(|(n, t)| Some((n.clone(), i128::from(byte_array(t)?))))
            .collect();
        for (array, whole) in arrays {
            let uses = FrameUses::of(f, &array);
            // offset -> the structure there, `None` for more than one
            let mut starts: BTreeMap<i128, Option<usize>> = BTreeMap::new();
            for (callee, i, start) in &uses.args {
                let class = resolve(callee).and_then(|a| *self.params.get(&a)?.get(*i)?);
                if let Some(k) = class {
                    let of = starts.entry(*start).or_insert(Some(k));
                    *of = of.filter(|old| *old == k);
                }
            }
            let mut found: Vec<(i128, i128, usize)> = starts
                .into_iter()
                .filter_map(|(start, k)| {
                    let end = start + i128::from(self.classes[k?].reach?);
                    Some((start, end, k?))
                })
                .filter(|&(start, end, _)| start >= 0 && end <= whole && uses.apart(start, end))
                .collect();
            // one inside another is a part of it
            found.sort_by_key(|&(start, end, _)| (start - end, start));
            let mut taken: Vec<(i128, i128, String)> = vec![];
            for (start, end, k) in found {
                if taken.iter().all(|t| end <= t.0 || t.1 <= start) {
                    let mut name = format!("{}_buf", names(k));
                    let used = |n: &String| {
                        f.params.iter().chain(&f.locals).any(|(v, _)| v == n)
                            || out.iter().any(|(v, _)| v == n)
                    };
                    while used(&name) {
                        name.push('_');
                    }
                    out.push((name.clone(), k));
                    taken.push((start, end, name));
                }
            }
            if taken.is_empty() {
                continue;
            }
            let address = |e: &Expr| {
                let k = uses.offset(e, &array)?;
                let (start, _, name) = taken.iter().find(|t| (t.0..t.1).contains(&k))?;
                let of = Expr::Var(name.clone());
                Some(match k - start {
                    0 => of,
                    n => Expr::bin(BinOp::Add, of, Expr::Int(n)),
                })
            };
            fn put(e: &mut Expr, array: &str, address: &dyn Fn(&Expr) -> Option<Expr>) {
                if let Some(new) = address(e) {
                    *e = new;
                    return;
                }
                if let Expr::Index(p, i) = e
                    && matches!(&**p, Expr::Var(v) if v == array)
                    && let Some(ptr) = address(&Expr::PtrAdd(p.clone(), i.clone()))
                {
                    *e = Expr::Deref {
                        ty: Ty::Int(8),
                        signed: false,
                        ptr: Box::new(ptr),
                    };
                    return;
                }
                e.children_mut(&mut |x| put(x, array, address));
            }
            for s in &mut f.body {
                s.each_expr_mut(&mut |e| put(e, &array, &address));
            }
            drop_unread(f, &|v| uses.holds_address(v));
        }
        out
    }

    /// The catalog layout of a class's hinted structure, when the target's build is in
    /// the catalog and the class reaches only offsets that the layout has.
    fn known<'a>(&self, k: usize, model: &'a DataModel) -> Option<Definition<'a>> {
        let class = &self.classes[k];
        Definition::fitting(class.hint?, &class.layout, &class.rows, class.size, model)
    }

    /// The structure a variable of `function` points to.
    pub fn class_of(&self, function: u64, var: &str) -> Option<usize> {
        self.vars.get(&function)?.get(var).copied()
    }

    /// The variables that point to structure `class`.
    pub fn sites(&self, class: usize) -> &[Site] {
        self.classes.get(class).map_or(&[], |c| &c.sites)
    }

    /// The pointer type of a variable of `function`, if it points to a structure.
    pub fn type_of(
        &self,
        function: u64,
        var: &str,
        edits: &[Edit],
        model: &DataModel,
    ) -> Option<Ty> {
        let k = self.class_of(function, var)?;
        Some(Ty::Other(format!(
            "struct {} *",
            self.names(edits, model)[k]
        )))
    }

    /// The type of the pointer that the global variable `name` holds at `offset`.
    pub fn held_by(
        &self,
        name: &str,
        offset: u64,
        edits: &[Edit],
        model: &DataModel,
    ) -> Option<Ty> {
        Some(match self.globals.get(name)?.get(&offset)? {
            To::Class(k) => {
                let tag = &self.names(edits, model)[*k];
                Ty::Other(format!("struct {tag} *"))
            }
            To::Type(t) => t.clone(),
        })
    }

    /// The type `function` returns, if that is a pointer to a structure.
    pub fn result_of(
        &self,
        function: u64,
        declared: &Ty,
        edits: &[Edit],
        model: &DataModel,
    ) -> Option<Ty> {
        let k = *self
            .returns
            .get(&function)
            .filter(|_| candidate(declared, model.pointer))?;
        Some(Ty::Other(format!(
            "struct {} *",
            self.names(edits, model)[k]
        )))
    }

    /// The edit that speaks of each structure.
    fn edited<'a>(&self, edits: &'a [Edit]) -> HashMap<usize, &'a Edit> {
        let mut m = HashMap::new();
        for e in edits {
            for (function, var) in &e.sites {
                if let Some(k) = self.class_of(*function, var) {
                    m.entry(k).or_insert(e);
                }
            }
        }
        m
    }

    /// The name of every structure, the user's where there is one.
    pub fn names(&self, edits: &[Edit], model: &DataModel) -> Vec<String> {
        let edited = self.edited(edits);
        let mut used: HashMap<String, usize> = HashMap::new();
        (0..self.classes.len())
            .map(|k| {
                // the user's name, then the catalog's tag for a known layout
                let named = edited
                    .get(&k)
                    .and_then(|e| e.name.clone())
                    .or_else(|| self.known(k, model).map(|s| s.def.name.clone()));
                match named {
                    // the catalog says all of it: there is only one
                    Some(n) if !edited.contains_key(&k) => n,
                    // two structures that took one name keep different names
                    Some(n) => {
                        let seen = used.entry(n.clone()).or_insert(0);
                        *seen += 1;
                        match *seen {
                            1 => n,
                            i => format!("{n}_{i}"),
                        }
                    }
                    None => format!("s{}", k + 1),
                }
            })
            .collect()
    }

    /// Give the structure pointers of `f` (at `function`) their type, and name the
    /// fields they reach. `model` says how wide the user's field types are.
    /// `resolve` gives the address of the function a call names.
    pub fn apply(
        &self,
        f: &mut Function,
        function: u64,
        resolve: &dyn Fn(&str) -> Option<u64>,
        edits: &[Edit],
        model: &DataModel,
    ) {
        let known: RefCell<HashMap<usize, Option<Definition>>> = RefCell::default();
        let takes = |name: &str, i: usize| {
            let k = (*self.params.get(&resolve(name)?)?.get(i)?)?;
            // which `struct sockaddr` it is, and how many there are, is not known here
            let single = |d: &Definition| {
                let tag = d.def.name.as_str();
                !tag.starts_with("sockaddr") && !ARRAYS.contains(&tag)
            };
            let mut known = known.borrow_mut();
            let known = known.entry(k).or_insert_with(|| self.known(k, model));
            known
                .filter(|_| self.classes[k].size.is_none())
                .filter(single)
        };
        frame_structs(f, &takes, model);
        if model.layouts.is_some() {
            read_results(f, model);
        }
        let pointer = model.pointer;
        let mut of_var = self.vars.get(&function).cloned().unwrap_or_default();
        let names: std::cell::OnceCell<Vec<String>> = Default::default();
        let names = || names.get_or_init(|| self.names(edits, model));
        let placed = self.place(f, resolve, &|k| names()[k].clone());
        of_var.extend(placed.iter().cloned());
        let of_var = &of_var;
        let returns = self
            .returns
            .get(&function)
            .copied()
            .filter(|_| candidate(&f.ret, pointer));
        // those of the variables in declaration order, then of the result
        let mut used: Vec<usize> = vec![];
        let declared = f.params.iter().chain(&f.locals);
        for k in declared
            .filter_map(|(n, _)| of_var.get(n).copied())
            .chain(returns)
            .chain(placed.iter().map(|p| p.1))
        {
            if !used.contains(&k) {
                used.push(k);
            }
        }
        if used.is_empty() {
            return;
        }
        let names = names();
        let edited = self.edited(edits);
        let pointer_to = |k: usize| Ty::Other(format!("struct {} *", names[k]));

        let declared = |bits: u32, kind: Kind| match kind {
            Kind::Signed => (Ty::Int(bits), Some(true)),
            Kind::Unsigned => (Ty::UInt(bits), Some(false)),
            Kind::Float => {
                let name = if bits == 32 { "float" } else { "double" };
                (Ty::Other(name.into()), None)
            }
        };
        // offset -> (field, signedness of its declared type)
        let describe = |k: usize| -> BTreeMap<u64, (Field, Option<bool>)> {
            let class = &self.classes[k];
            let user = edited.get(&k);
            let known = self.known(k, model);
            let leaf = |offset: u64| known.and_then(|d| d.leaf(offset));
            let mut taken = HashSet::new();
            let mut fields: BTreeMap<_, _> = class
                .layout
                .iter()
                .map(|(&offset, &(bits, kind))| {
                    let said = user.and_then(|e| e.fields.get(&offset)).filter(|e| {
                        !e.added
                            || e.ty
                                .as_deref()
                                .and_then(|ty| field_type_of(ty, model).ok())
                                .is_some_and(|(_, width, _)| width == bits)
                    });
                    // the user's name, then the catalog's, then the offset
                    let mut name = said
                        .and_then(|s| s.name.clone())
                        .or_else(|| Some(leaf(offset)?.field.name))
                        .unwrap_or_else(|| default_field(offset));
                    if !taken.insert(name.clone()) {
                        name = default_field(offset);
                    }
                    let (ty, signed) = said
                        .and_then(|s| field_type_of(s.ty.as_deref()?, model).ok())
                        .filter(|t| t.1 == bits)
                        .map(|(text, _, signed)| (Ty::Other(text), signed))
                        .or_else(|| {
                            class
                                .pointer_fields
                                .get(&offset)
                                .map(|ty| (ty.clone(), None))
                        })
                        .unwrap_or_else(|| match class.links.get(&offset) {
                            Some(&t) => (pointer_to(t), None),
                            None => declared(bits, kind),
                        });
                    let field = Field {
                        offset,
                        bits,
                        name,
                        ty,
                    };
                    (offset, (field, signed))
                })
                .collect();
            for (&offset, row) in &class.rows {
                let name = user
                    .and_then(|e| e.fields.get(&offset)?.name.clone())
                    .filter(|n| !taken.contains(n))
                    .unwrap_or_else(|| default_field(offset));
                taken.insert(name.clone());
                let (element, signed) = declared(row.bits, row.kind);
                let count = self.count(k, offset);
                let dim = count.map(|n| n.to_string()).unwrap_or_default();
                let field = Field {
                    offset,
                    bits: count.unwrap_or(0) as u32 * row.bits,
                    name,
                    ty: Ty::Other(format!("{} [{dim}]", element.c(true))),
                };
                fields.insert(offset, (field, signed));
            }
            if let Some(user) = user {
                for (&offset, edit) in user.fields.iter().filter(|(_, edit)| edit.added) {
                    let Some((ty, bits, signed)) = edit
                        .ty
                        .as_deref()
                        .and_then(|ty| field_type_of(ty, model).ok())
                    else {
                        continue;
                    };
                    let name = edit.name.clone().unwrap_or_else(|| default_field(offset));
                    if field_fits(offset, bits, fields.values().map(|(f, _)| f))
                        && taken.insert(name.clone())
                    {
                        fields.insert(
                            offset,
                            (
                                Field {
                                    offset,
                                    bits,
                                    name,
                                    ty: Ty::Other(ty),
                                },
                                signed,
                            ),
                        );
                    }
                }
            }
            fields
        };
        let mut described: HashMap<usize, BTreeMap<u64, (Field, Option<bool>)>> =
            used.iter().map(|&k| (k, describe(k))).collect();
        // what the catalog says all of, with the fields that only their address is taken of
        let mut shown: HashMap<usize, Definition> = HashMap::new();
        for &k in used.iter().filter(|k| !edited.contains_key(k)) {
            if let Some(d) = self.known(k, model) {
                let all = described.entry(k).or_default();
                for (&offset, (field, signed)) in all.iter_mut() {
                    if let Some(leaf) = d.leaf(offset) {
                        (*field, *signed) = (leaf.field, leaf.signed);
                    }
                }
                shown.insert(k, d);
            }
        }
        for s in &f.body {
            s.each_expr(&mut |e| {
                e.walk(&mut |x| {
                    if let Some((v, offset)) = split(x)
                        && let Some(k) = of_var.get(v)
                        && let Some(d) = shown.get(k)
                        && let Some(all) = described.get_mut(k)
                        && let Ok(offset) = u64::try_from(offset)
                        && offset != 0
                        && let Some(leaf) = d.leaf(offset)
                    {
                        all.entry(offset).or_insert((leaf.field, leaf.signed));
                    }
                });
            });
        }

        for (n, t) in f.params.iter_mut().chain(&mut f.locals) {
            if let Some(&k) = of_var.get(n) {
                *t = pointer_to(k);
            }
        }
        if let Some(k) = returns {
            f.ret = pointer_to(k);
        }
        // an element of an array of structures, and the offset in it
        let element = |e: &Expr| -> Option<(Expr, usize, i128)> {
            let r = row(e, &|v| of_var.contains_key(v))?;
            let k = of_var[&r.var];
            if self.classes[k].size != Some(r.stride as u64) {
                return None;
            }
            let index = match (elements(&r.rest, r.stride)?, r.offset.div_euclid(r.stride)) {
                (i, 0) => i,
                (i, n) if n < 0 => Expr::bin(BinOp::Sub, i, Expr::Int(-n)),
                (i, n) => Expr::bin(BinOp::Add, i, Expr::Int(n)),
            };
            let of = Expr::Index(Box::new(Expr::Var(r.var)), Box::new(index));
            Some((of, k, r.offset.rem_euclid(r.stride)))
        };
        // `v - 16` is in the element before
        let before = |e: &Expr| -> Option<(Expr, usize, i128)> {
            let Expr::Bin(BinOp::Sub, a, b) = e else {
                return None;
            };
            let (Expr::Var(v), Expr::Int(n)) = (&**a, &**b) else {
                return None;
            };
            let k = *of_var.get(v)?;
            let size = i128::from(self.classes[k].size?);
            let index = Expr::Int((-n).div_euclid(size));
            let of = Expr::Index(a.clone(), Box::new(index));
            Some((of, k, (-n).rem_euclid(size)))
        };
        // the array inside structure `k` that has an element at `offset`, and which it is
        let array = |k: usize, offset: u64| -> Option<(&str, u64, Numbers)> {
            let (&start, row) = self.classes[k].rows.range(..=offset).next_back()?;
            let bytes = u64::from(row.bits / 8);
            let at = (offset - start) / bytes;
            let ends = self.count(k, start);
            if !(offset - start).is_multiple_of(bytes) || ends.is_some_and(|n| at >= n) {
                return None;
            }
            // the catalog has a name for each element
            let name = &described[&k].get(&start)?.0.name;
            Some((name.strip_suffix("[0]").unwrap_or(name), at, *row))
        };
        // `p + 0x18 + i * 4`: the element, and what is known of it
        let item = |ptr: &Expr| -> Option<(Expr, Numbers)> {
            let i = inner(ptr, &|v| of_var.contains_key(v), &|_| false)?;
            let (name, at, row) = array(of_var[&i.var], i.offset)?;
            let index = elements(&i.rest, i128::from(row.bits / 8))?;
            let index = match at {
                0 => index,
                n => Expr::bin(BinOp::Add, index, Expr::Int(n.into())),
            };
            let first = Expr::Field(Box::new(Expr::Var(i.var)), format!("{name}[0]"));
            Some((Expr::Index(Box::new(first), Box::new(index)), row))
        };
        let field = |ptr: &Expr| {
            let (base, k, offset) = match split(ptr) {
                Some((v, offset)) => (Expr::Var(v.to_string()), *of_var.get(v)?, offset),
                None => element(ptr).or_else(|| before(ptr))?,
            };
            let k = &k;
            let offset = u64::try_from(offset).ok()?;
            if let Some((name, at, row)) = array(*k, offset) {
                return Some(Found {
                    base,
                    name: format!("{name}[{at}]"),
                    signed: declared(row.bits, row.kind).1,
                    float: row.kind == Kind::Float,
                    bits: row.bits,
                    pointer,
                });
            }
            if !self.classes[*k].layout.contains_key(&offset) && !shown.contains_key(k) {
                return None;
            }
            let (field, signed) = described[k].get(&offset)?;
            Some(Found {
                base,
                name: field.name.clone(),
                signed: *signed,
                float: is_float(&field.ty),
                bits: field.bits,
                pointer,
            })
        };
        // the field that has the number of `bits` at `ptr` inside, and how many bits come before
        let part = |ptr: &Expr, bits: u32| -> Option<Part> {
            let (v, offset) = split(ptr)?;
            let k = of_var.get(v)?;
            let offset = u64::try_from(offset).ok()?;
            let (&start, _) = self.classes[*k].layout.range(..offset).next_back()?;
            let of = Expr::Var(v.to_string());
            let found = field(&Expr::bin(BinOp::Add, of.clone(), Expr::Int(start.into())))
                .or_else(|| field(&of).filter(|_| start == 0))?;
            let before = u32::try_from(offset - start).ok()?.checked_mul(8)?;
            let fits = found.signed.is_some() && before + bits <= found.bits;
            fits.then_some((found, before))
        };
        let bytes = |e: Expr| Expr::Cast {
            ty: Ty::Other("char *".into()),
            signed: true,
            e: Box::new(e),
        };
        let rewrite = |e: &mut Expr| match e {
            Expr::Deref { ty, signed, ptr } if let Some((of, row)) = item(ptr) => {
                let other = declared(row.bits, row.kind).1.is_some_and(|d| d != *signed);
                let same = row.is(ty, pointer);
                **ptr = row.address(of, ty, pointer);
                if same && other && row.bits < pointer {
                    *e = Expr::Cast {
                        ty: Ty::Int(row.bits),
                        signed: *signed,
                        e: Box::new(e.clone()),
                    };
                }
            }
            Expr::Bin(BinOp::Add | BinOp::Sub, ..) | Expr::PtrAdd(..)
                if let Some((of, _)) = item(e) =>
            {
                *e = Expr::AddrOf(Box::new(of));
            }
            Expr::Deref { ty, signed, ptr } => {
                if let Some(found) = field(ptr) {
                    if found.reinterprets(ty) {
                        **ptr = found.address_as(ty);
                        return;
                    }
                    let (bits, signed) = (ty.bits(), *signed);
                    let (width, declared) = (found.bits, found.signed);
                    **ptr = found.address();
                    // a read of part of the field, or one that extends differently
                    // from the others, says so
                    if bits < width || (bits < pointer && declared.is_some_and(|d| d != signed)) {
                        *e = Expr::Cast {
                            ty: Ty::Int(bits),
                            signed,
                            e: Box::new(e.clone()),
                        };
                    }
                } else if matches!(ty, Ty::Int(_) | Ty::UInt(_))
                    && let Some((found, before)) = part(ptr, ty.bits())
                {
                    let (ty, signed) = (ty.clone(), *signed);
                    let shift = match found.signed {
                        Some(true) => BinOp::AShr,
                        _ => BinOp::LShr,
                    };
                    let (whole, before) = (found.whole(), Expr::Int(before.into()));
                    *e = Expr::Cast {
                        ty: Ty::Int(ty.bits()),
                        signed: signed && !matches!(ty, Ty::UInt(_)),
                        e: Box::new(Expr::bin(shift, whole, before)),
                    };
                }
            }
            // `p + i * 24` outside an access: the address of an element
            Expr::Bin(BinOp::Add | BinOp::Sub, ..) | Expr::PtrAdd(..)
                if let Some((of, k, offset)) = element(e) =>
            {
                let field = u64::try_from(offset).ok();
                let field = field.and_then(|o| described[&k].get(&o));
                *e = match (offset, field) {
                    (0, _) => Expr::AddrOf(Box::new(of)),
                    (_, Some((field, _))) => {
                        Expr::AddrOf(Box::new(Expr::Member(Box::new(of), field.name.clone())))
                    }
                    (n, None) => {
                        Expr::bin(BinOp::Add, bytes(Expr::AddrOf(Box::new(of))), Expr::Int(n))
                    }
                };
            }
            // `p + 8`: the address of a field, or arithmetic in bytes
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b) => {
                let Expr::Var(v) = &**a else { return };
                let Some(&k) = of_var.get(v) else { return };
                if *op == BinOp::Add
                    && let Expr::Int(k) = **b
                    && k != 0
                    && let Some(found) = field(&Expr::Bin(*op, a.clone(), b.clone()))
                {
                    *e = found.address();
                } else if let Expr::Int(n) = **b
                    && let Some(size) = self.classes[k].size.map(i128::from)
                    && n != 0
                    && n % size == 0
                {
                    let n = if *op == BinOp::Add { n } else { -n };
                    let of = Expr::Index(a.clone(), Box::new(Expr::Int(n / size)));
                    *e = Expr::AddrOf(Box::new(of));
                } else {
                    **a = bytes((**a).clone());
                }
            }
            _ => {}
        };
        // stores first need their address, which is not wrapped in a `Deref`
        fn stores(
            body: &mut [Stmt],
            field: &dyn Fn(&Expr) -> Option<Found>,
            item: &dyn Fn(&Expr) -> Option<(Expr, Numbers)>,
            part: &dyn Fn(&Expr, u32) -> Option<Part>,
            pointer: u32,
        ) {
            for s in body {
                // some bits of a field are set, cleared or changed
                if let Stmt::Store { ptr, val, ty } = s
                    && let Expr::Bin(op @ (BinOp::Or | BinOp::And | BinOp::Xor), a, b) = val
                    && let (
                        Expr::Deref {
                            ptr: from, ty: of, ..
                        },
                        Expr::Int(k),
                    ) = (&**a, &**b)
                    && **from == *ptr
                    && of.bits() == ty.bits()
                    && let Some((found, before)) = part(ptr, ty.bits())
                    && found.bits < 64
                {
                    let mask = (1i128 << ty.bits()) - 1;
                    let k = (*k & mask) << before;
                    let k = match op {
                        // the others stay
                        BinOp::And => k | !(mask << before),
                        _ => k,
                    };
                    let op = *op;
                    *ty = Ty::Int(found.bits);
                    let whole = found.whole();
                    let Expr::Deref { ptr: at, .. } = &whole else {
                        continue;
                    };
                    *ptr = (**at).clone();
                    *val = Expr::bin(op, whole, Expr::Int(k));
                    continue;
                }
                if let Stmt::Store { ptr, ty, .. } = s
                    && let Some((of, row)) = item(ptr)
                {
                    *ptr = row.address(of, ty, pointer);
                    continue;
                }
                if let Stmt::Store { ptr, val, ty } = s
                    && let Some(found) = field(ptr)
                {
                    // all bits clear are the number 0 too
                    let same = found.bits == access_width(ty, found.pointer);
                    let zero = matches!(val, Expr::Int(0)) && same;
                    *ptr = if (found.reinterprets(ty) || !same) && !zero {
                        found.address_as(ty)
                    } else {
                        found.address()
                    };
                }
                // `((uint8_t *)&p->field_8)[1]`
                if let Stmt::Store { ptr, ty, .. } = s
                    && matches!(ty, Ty::Int(_) | Ty::UInt(_))
                    && let Some((found, before)) = part(ptr, ty.bits())
                {
                    let index = Expr::Int((before / ty.bits()).into());
                    let of = Expr::Index(Box::new(found.address_as(ty)), Box::new(index));
                    *ptr = Expr::AddrOf(Box::new(of));
                }
                for b in s.blocks_mut() {
                    stores(b, field, item, part, pointer);
                }
            }
        }
        stores(&mut f.body, &field, &item, &part, pointer);
        for s in &mut f.body {
            s.each_expr_mut(&mut |e| e.walk_mut(&mut |x| rewrite(x)));
        }

        // an element that is not read or written as one of its fields
        let own_type = |ty: &Ty, ptr: &mut Expr| {
            if let Expr::AddrOf(x) = ptr
                && let Expr::Index(p, _) = &**x
                && matches!(&**p, Expr::Var(v) if of_var.contains_key(v))
            {
                let of = std::mem::replace(ptr, Expr::Undef);
                *ptr = Expr::Cast {
                    ty: Ty::Other(format!("{} *", ty.c(true))),
                    signed: true,
                    e: Box::new(of),
                };
            }
        };
        fn parts(body: &mut [Stmt], own_type: &dyn Fn(&Ty, &mut Expr)) {
            for s in body {
                if let Stmt::Store { ptr, ty, .. } = s {
                    own_type(ty, ptr);
                }
                for b in s.blocks_mut() {
                    parts(b, own_type);
                }
                s.each_expr_shallow_mut(&mut |e| {
                    e.walk_mut(&mut |x| {
                        if let Expr::Deref { ty, ptr, .. } = x {
                            own_type(ty, ptr);
                        }
                    });
                });
            }
        }
        parts(&mut f.body, &own_type);
        // those on the stack frame are no pointers
        let on_frame = |e: &Expr| matches!(e, Expr::Var(v) if placed.iter().any(|p| p.0 == *v));
        fn settle(e: &mut Expr, on_frame: &dyn Fn(&Expr) -> bool) {
            let member = |ptr: &Expr| match ptr {
                Expr::Field(of, name) if on_frame(of) => {
                    Some(Expr::Member(of.clone(), name.clone()))
                }
                _ => None,
            };
            if let Expr::Deref { ptr, .. } = e
                && let Some(field) = member(ptr)
            {
                *e = field;
                return;
            }
            // the address of a field
            if let Some(field) = member(e) {
                *e = Expr::AddrOf(Box::new(field));
                return;
            }
            match e {
                Expr::Var(v) if on_frame(&Expr::Var(v.clone())) => {
                    *e = Expr::Name(format!("&{v}"));
                }
                e => e.children_mut(&mut |x| settle(x, on_frame)),
            }
        }
        if !placed.is_empty() {
            for s in &mut f.body {
                s.each_expr_mut(&mut |e| settle(e, &on_frame));
            }
        }
        for (name, k) in &placed {
            let ty = Ty::Other(format!("struct {}", names[*k]));
            f.locals.push((name.clone(), ty));
        }

        // those of the catalog in the stack frame (`frame_structs`) stay, unless one of
        // the table has the name
        let recovered = |k: usize| Struct {
            id: k,
            name: names[k].clone(),
            packed: described[&k].values().any(|(field, _)| {
                let width = match self.classes[k].rows.get(&field.offset) {
                    Some(row) => u64::from(row.bits / 8),
                    None => u64::from(field.bits / 8),
                };
                let apart = (self.classes[k].size).is_some_and(|n| !n.is_multiple_of(width));
                apart
                    || !self.classes[k].layout.contains_key(&field.offset)
                        && !self.classes[k].rows.contains_key(&field.offset)
                        && !field.offset.is_multiple_of(width)
            }),
            size: self.classes[k].size.or(self.classes[k].reach),
            fields: described[&k].values().map(|f| f.0.clone()).collect(),
        };
        let mut structs: Vec<Struct> = vec![];
        for &k in &used {
            let s = shown.get(&k).map_or_else(|| recovered(k), |d| d.whole(k));
            if structs.iter().all(|t| t.name != s.name) {
                structs.push(s);
            }
        }
        for s in std::mem::take(&mut f.structs) {
            if s.id == Struct::FIXED && structs.iter().all(|t| t.name != s.name) {
                structs.push(s);
            }
        }
        f.structs = structs;
    }
}

// ------------------------------------------------------------------ stack structures

/// The locals that are the stack frame, and the variables that only ever hold an address in it.
struct Frames {
    names: HashSet<String>,
    kept: HashMap<String, (String, i128)>,
}

impl Frames {
    fn of(f: &Function) -> Option<Frames> {
        let bytes = |t: &Ty| matches!(t, Ty::Other(s) if s.starts_with("uint8_t ["));
        let locals = f.locals.iter().filter(|(_, t)| bytes(t));
        let names: HashSet<String> = locals.map(|(n, _)| n.clone()).collect();
        if names.is_empty() {
            return None;
        }
        let mut found = Frames {
            names,
            kept: HashMap::new(),
        };
        let mut defined: HashMap<&String, Option<&Expr>> =
            f.params.iter().map(|(n, _)| (n, None)).collect();
        let mut all = vec![];
        for st in &f.body {
            st.walk(&mut |s| all.push(s.clone()));
        }
        for s in &all {
            for v in s.defines() {
                let value = match s {
                    Stmt::Assign(_, e) => Some(e),
                    _ => None,
                };
                let twice = defined.contains_key(v);
                defined.insert(v, value.filter(|_| !twice));
            }
        }
        // `v = frame + 8; w = v + 16`
        loop {
            let more: Vec<_> = defined
                .iter()
                .filter(|(v, _)| !found.kept.contains_key(**v))
                .filter_map(|(v, e)| Some(((*v).clone(), frame_address((*e)?, &found)?)))
                .collect();
            if more.is_empty() {
                break;
            }
            found.kept.extend(more);
        }
        Some(found)
    }
}

/// `frame + k`: the stack frame local and the byte offset that an address is made of.
fn frame_address(e: &Expr, frames: &Frames) -> Option<(String, i128)> {
    match e {
        Expr::Var(v) if frames.names.contains(v) => Some((v.clone(), 0)),
        Expr::Var(v) => frames.kept.get(v).cloned(),
        Expr::Cast { e, .. } => frame_address(e, frames),
        Expr::PtrAdd(a, b) | Expr::Bin(BinOp::Add, a, b) => {
            let Expr::Int(k) = **b else { return None };
            let (v, base) = frame_address(a, frames)?;
            Some((v, base + k))
        }
        // AArch64 reaches the frame from its top: `frame + 0x90 - 0x98`
        Expr::Bin(BinOp::Sub, a, b) => {
            let Expr::Int(k) = **b else { return None };
            let (v, base) = frame_address(a, frames)?;
            Some((v, base - k))
        }
        _ => None,
    }
}

/// A structure of the catalog that lives in the stack frame: its address is handed to
/// a library function that takes a pointer to it (`stat(path, frame + 0x18)`).
struct Region<'a> {
    frame: String,
    start: i128,
    def: Definition<'a>,
}

impl Region<'_> {
    fn end(&self) -> i128 {
        self.start + self.def.def.size as i128
    }

    fn holds(&self, frame: &str, offset: i128) -> bool {
        self.frame == frame && (self.start..self.end()).contains(&offset)
    }

    /// Is an access of `bits` at `offset` one of its fields, or of several of them?
    fn reads(&self, offset: i128, bits: u32) -> bool {
        self.def.holds((offset - self.start) as u64, bits, false)
            // the beginning of a field is not the field
            && (self.def.leaf((offset - self.start) as u64))
                .is_some_and(|l| l.field.bits <= bits)
            && offset + i128::from(bits / 8) <= self.end()
    }
}

/// Structures that functions take several of.
const ARRAYS: [&str; 5] = ["pollfd", "iovec", "option", "sembuf", "epoll_event"];

/// How many bytes a library function that fills or copies memory goes over.
fn filled(callee: &Expr, args: &[Expr]) -> Option<i128> {
    let Expr::Global(name) = callee else {
        return None;
    };
    let n = match name.as_str() {
        "memset" | "memcpy" | "memmove" | "__memset_chk" | "__memcpy_chk" | "__memmove_chk" => 2,
        "bzero" | "explicit_bzero" => 1,
        _ => return None,
    };
    match uncast(args.get(n)?) {
        Expr::Int(n) => Some(*n),
        // any amount
        _ => Some(i128::from(u32::MAX)),
    }
}

/// The structure that argument `i` of a call is the address of, when it is one of them. How
/// many a function takes that goes over an array (`poll`) is unknown here, and which kind of
/// address a `struct sockaddr *` is, only its length says.
fn single<'a>(name: &str, args: &[Expr], i: usize, model: &'a DataModel) -> Option<Definition<'a>> {
    let known = StructHint::param(name, i)?.known(model)?;
    match known.def.name.as_str() {
        "sockaddr" => {
            let Expr::Int(length) = uncast(args.get(i + 1)?) else {
                return None;
            };
            let kind = match length {
                16 => "sockaddr_in",
                28 => "sockaddr_in6",
                110 => "sockaddr_un",
                _ => return None,
            };
            Definition::find(kind, model)
        }
        tag if ARRAYS.contains(&tag) => None,
        // the times of the last access and of the last change
        "timeval" | "timespec" if name.contains("utime") => None,
        _ => Some(known),
    }
}

/// The size of the one structure that a library function takes a pointer to as argument `i`.
pub(crate) fn library_size(name: &str, args: &[Expr], i: usize, model: &DataModel) -> Option<u64> {
    Some(single(name, args, i, model)?.def.size)
}

/// Give the catalog structures that sit in the stack frame their own local variable
/// (`struct stat stat_buf;`) and name the fields that the code reads and writes
/// (`stat_buf.st_size`). A region stays as it is when anything touches it that is not a
/// field, or goes over its end.
///
/// `own` is the structure that a function of the program takes a pointer to.
fn frame_structs<'a>(
    f: &mut Function,
    own: &dyn Fn(&str, usize) -> Option<Definition<'a>>,
    model: &'a DataModel,
) {
    let single =
        |name: &str, args: &[Expr], i: usize| own(name, i).or_else(|| single(name, args, i, model));
    if model.layouts.is_none() {
        return;
    }
    let Some(frames) = Frames::of(f) else {
        return;
    };
    // the addresses handed to library functions, and the nodes that explains
    let mut regions: Vec<Region> = vec![];
    let mut covered: HashSet<*const Expr> = HashSet::new();
    let mut touched: Vec<(String, i128, u32)> = vec![];
    let mut filling: Vec<(String, i128, i128)> = vec![];
    let cover = |e: &Expr, covered: &mut HashSet<*const Expr>| {
        e.walk(&mut |x| {
            covered.insert(x as *const Expr);
        });
    };
    for st in &f.body {
        st.walk(&mut |s| {
            if let Stmt::Store { ptr, ty, .. } = s
                && let Some((v, k)) = frame_address(ptr, &frames)
            {
                touched.push((v, k, access_width(ty, model.pointer)));
                cover(ptr, &mut covered);
            }
            // where the variable is used says what for
            if let Stmt::Assign(v, e) = s
                && frames.kept.contains_key(v)
            {
                cover(e, &mut covered);
            }
        });
        st.each_expr(&mut |root| {
            root.walk(&mut |e| match e {
                Expr::Deref { ty, ptr, .. } => {
                    if let Some((v, k)) = frame_address(ptr, &frames) {
                        touched.push((v, k, access_width(ty, model.pointer)));
                        cover(ptr, &mut covered);
                    }
                }
                Expr::Call { callee, args } => {
                    if let Some(n) = filled(callee, args) {
                        for a in args {
                            if let Some((v, k)) = frame_address(a, &frames) {
                                filling.push((v, k, k + n));
                            }
                        }
                    }
                    let Expr::Global(name) = &**callee else {
                        return;
                    };
                    for (i, a) in args.iter().enumerate() {
                        if let Some((frame, start)) = frame_address(a, &frames)
                            && let Some(def) = single(name, args, i)
                        {
                            regions.push(Region { frame, start, def });
                            cover(a, &mut covered);
                        }
                    }
                }
                _ => {}
            });
        });
    }
    // the other addresses
    let mut loose: Vec<(String, i128)> = vec![];
    for st in &f.body {
        st.each_expr(&mut |root| {
            root.walk(&mut |e| {
                if !covered.contains(&(e as *const Expr))
                    && let Some(a) = frame_address(e, &frames)
                {
                    loose.push(a);
                    // its parts (`frame` in `frame + 0x78`) are the same address
                    cover(e, &mut covered);
                }
            });
        });
    }
    // two different structures for one address, or regions that overlap: none is known
    let clash: Vec<bool> = regions
        .iter()
        .enumerate()
        .map(|(i, a)| {
            regions.iter().enumerate().any(|(j, b)| {
                i != j
                    && a.frame == b.frame
                    && (a.start != b.start || a.def.def.name != b.def.def.name)
                    && a.start < b.end()
                    && b.start < a.end()
            })
        })
        .collect();
    let mut taken: Vec<Region> = vec![];
    for (r, clash) in regions.into_iter().zip(clash) {
        let within = |k: i128| r.def.leaf((k - r.start) as u64).is_some();
        let fine = !clash
            && loose.iter().all(|(v, k)| !r.holds(v, *k) || within(*k))
            && touched.iter().all(|(v, k, bits)| {
                let last = k + i128::from(bits.div_ceil(8)) - 1;
                !(r.holds(v, *k) || r.holds(v, last))
                    || (r.holds(v, *k)
                        && matches!(bits, 8 | 16 | 32 | 64 | 128)
                        && r.reads(*k, *bits))
            })
            && filling.iter().all(|(v, a, b)| {
                *v != r.frame || *b <= r.start || r.end() <= *a || (r.start <= *a && *b <= r.end())
            });
        if fine
            && !taken
                .iter()
                .any(|t| t.frame == r.frame && t.start == r.start)
        {
            taken.push(r);
        }
    }
    if taken.is_empty() {
        return;
    }
    // a variable for each, named after the structure
    let mut names: Vec<String> = vec![];
    for r in &taken {
        let mut name = format!("{}_buf", r.def.def.name);
        while f.params.iter().chain(&f.locals).any(|(n, _)| *n == name) || names.contains(&name) {
            name.push('_');
        }
        names.push(name);
    }
    let hit = |e: &Expr| {
        let (v, k) = frame_address(e, &frames)?;
        let i = taken.iter().position(|r| r.holds(&v, k))?;
        let of = Expr::Var(names[i].clone());
        let at = (k - taken[i].start) as u64;
        Some((of, at, taken[i].def.leaf(at)?))
    };
    // the address of what is read or written as `ty`
    let place = |ptr: &Expr, ty: &Ty| {
        let (of, _, leaf) = hit(ptr)?;
        let field = Expr::AddrOf(Box::new(Expr::Member(Box::new(of), leaf.field.name)));
        let same = leaf.field.bits == access_width(ty, model.pointer) && !is_float(ty);
        Some(match same {
            true => field,
            false => Expr::Cast {
                ty: Ty::Other(format!("{} *", ty.c(true))),
                signed: true,
                e: Box::new(field),
            },
        })
    };
    fn stores(body: &mut [Stmt], place: &dyn Fn(&Expr, &Ty) -> Option<Expr>) {
        for s in body {
            if let Stmt::Store { ptr, ty, .. } = s
                && let Some(field) = place(ptr, ty)
            {
                *ptr = field;
            }
            for b in s.blocks_mut() {
                stores(b, place);
            }
        }
    }
    stores(&mut f.body, &place);
    let rewrite = &mut |e: &mut Expr| match e {
        Expr::Deref { ptr, ty, .. } => {
            if let Some(field) = place(ptr, ty) {
                match field {
                    Expr::AddrOf(field) => *e = *field,
                    field => **ptr = field,
                }
            }
        }
        Expr::Call { callee, args } if let Expr::Global(name) = &**callee => {
            let known: Vec<bool> = (0..args.len())
                .map(|i| single(name, args, i).is_some_and(|d| d.def.name != "sockaddr"))
                .collect();
            for (a, known) in args.iter_mut().zip(known) {
                if known && let Some((Expr::Var(of), 0, _)) = hit(a) {
                    *a = Expr::Name(format!("&{of}"));
                }
            }
        }
        // an address that goes elsewhere
        e => {
            if let Some((of, at, leaf)) = hit(e) {
                let place = match at {
                    0 => of,
                    _ => Expr::Member(Box::new(of), leaf.field.name),
                };
                *e = Expr::Cast {
                    ty: Ty::Ptr,
                    signed: true,
                    e: Box::new(Expr::AddrOf(Box::new(place))),
                };
            }
        }
    };
    for st in &mut f.body {
        st.each_expr_mut(&mut |e| e.walk_mut(&mut |x| rewrite(x)));
    }
    drop_unread(f, &|v| frames.kept.contains_key(v));
    for (region, name) in taken.iter().zip(&names) {
        let tag = &region.def.def.name;
        f.locals
            .push((name.clone(), Ty::Other(format!("struct {tag}"))));
        if f.structs.iter().all(|s| s.name != *tag) {
            f.structs.push(region.def.whole(Struct::FIXED));
        }
    }
}

/// Take out the variables of `of` that nothing reads any more.
fn drop_unread(f: &mut Function, of: &dyn Fn(&str) -> bool) {
    let mut read: HashSet<String> = HashSet::new();
    for s in &f.body {
        s.each_expr(&mut |e| {
            e.walk(&mut |x| {
                if let Expr::Var(v) = x {
                    read.insert(v.clone());
                }
            });
        });
    }
    let gone = |v: &String| of(v) && !read.contains(v);
    fn drop(body: &mut Vec<Stmt>, gone: &dyn Fn(&String) -> bool) {
        body.retain(|s| !matches!(s, Stmt::Assign(v, _) if gone(v)));
        for s in body {
            for b in s.blocks_mut() {
                drop(b, gone);
            }
        }
    }
    drop(&mut f.body, &gone);
    f.locals.retain(|(n, _)| !gone(n));
}

/// `localtime(&t)->tm_year`: what is read right from the structure that a library function
/// gives, without a variable for it.
fn read_results(f: &mut Function, model: &DataModel) {
    let mut found: Vec<Definition> = vec![];
    let mut place = |ptr: &Expr, ty: Option<&Ty>| {
        let (call, offset) = match ptr {
            Expr::Bin(BinOp::Add, a, b) | Expr::PtrAdd(a, b) => match **b {
                Expr::Int(k) => (&**a, u64::try_from(k).ok()?),
                _ => return None,
            },
            e => (e, 0),
        };
        let call = uncast(call);
        let def = Definition::find(proto::struct_result(called(call)?.0)?, model)?;
        let leaf = def.leaf(offset)?;
        if found.iter().all(|d| d.def.name != def.def.name) {
            found.push(def);
        }
        let field = Expr::Field(Box::new(call.clone()), leaf.field.name);
        let same = |ty: &&Ty| leaf.field.bits == access_width(ty, model.pointer) && !is_float(ty);
        Some(match ty {
            Some(ty) if !same(&ty) => Expr::Cast {
                ty: Ty::Other(format!("{} *", ty.c(true))),
                signed: true,
                e: Box::new(field),
            },
            _ => field,
        })
    };
    for s in &mut f.body {
        s.each_expr_mut(&mut |e| {
            e.walk_mut(&mut |x| match x {
                Expr::Deref { ty, ptr, .. } => {
                    if let Some(field) = place(ptr, Some(ty)) {
                        **ptr = field;
                    }
                }
                Expr::Bin(BinOp::Add, ..) | Expr::PtrAdd(..) => {
                    if let Some(field) = place(x, None) {
                        *x = field;
                    }
                }
                _ => {}
            });
        });
    }
    for d in found {
        if f.structs.iter().all(|s| s.name != d.def.name) {
            f.structs.push(d.whole(Struct::FIXED));
        }
    }
}

/// Recover the structures of one function on its own.
pub fn recover(f: &mut Function, model: &DataModel) {
    let table = solve_one(
        0,
        facts(f, model.pointer),
        &|name| (name == f.name).then_some(0),
        model,
    );
    let name = f.name.clone();
    table.apply(f, 0, &|n| (n == name).then_some(0), &[], model);
}
