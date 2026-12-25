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
//! The pass is conservative: anything that looks like an array of numbers (another variable
//! index, a run of bytes or words) or contradicts a layout (writes of two widths
//! at one offset, overlapping or misaligned fields) leaves the code as it was.
//! A narrower read at a field's offset is taken as its low part, which is how
//! compilers test the flags of a wider field (all lifted targets are little-endian). A type
//! only travels through a call whose callee reaches into the pointer, so that
//! functions which merely pass pointers on do not bring unrelated types together.
//!
//! It runs last, after the language idioms, which expect plain offsets.

use crate::ast::{BinOp, Expr, Field, Function, Stmt, Struct, Ty};
use crate::catalog::{self, StructDef};
use crate::datamodel::DataModel;
use crate::pointers::elements;
use crate::proto;
use crate::stack::each_child;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Offsets beyond this are more likely addresses than field offsets.
const MAX_OFFSET: i128 = 0x1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Signed,
    Unsigned,
    Float,
}

/// Offset -> (width in bits, kind of number).
type Layout = BTreeMap<u64, (u32, Kind)>;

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

fn uncast(e: &Expr) -> &Expr {
    match e {
        Expr::Cast { e, .. } => uncast(e),
        e => e,
    }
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
}

/// Collects the accesses by variable, before the groups are known.
#[derive(Default)]
struct Uses {
    /// variable -> its index
    var: HashMap<String, usize>,
    parent: Vec<usize>,
    accesses: Vec<(usize, Access)>,
    strides: Vec<(usize, u64)>,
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

    /// The address `ptr`, of a place that is read or written.
    fn address(&mut self, ptr: &Expr, bits: u32, read: Read, pointer: u32) {
        if let Some(r) = self.row(ptr) {
            let x = self.var[&r.var];
            let at = r.offset.rem_euclid(r.stride);
            self.accesses.push((x, (at, bits, read)));
            self.strides.push((x, r.stride as u64));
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
    // A copy joins two variables only if one of them is dereferenced or meets a call:
    // a chain of plain copies (a merged result) often brings unrelated pointers together.
    let mut anchored: HashSet<usize> = uses.accesses.iter().map(|a| a.0).collect();
    anchored.extend(uses.strides.iter().map(|s| s.0));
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
    let source = |e: &Expr| match uncast(e) {
        Expr::Var(v) => of(v).map(Source::Group),
        Expr::Deref { ty, ptr, .. } if access_width(ty, pointer) == pointer => {
            let (v, offset) = split(ptr)?;
            Some(Source::Field(of(v)?, u64::try_from(offset).ok()?))
        }
        _ => None,
    };

    let mut out = Facts {
        groups: number.len(),
        params: f.params.iter().map(|(n, _)| of(n)).collect(),
        accesses: uses.accesses.iter().map(|&(x, a)| (group[x], a)).collect(),
        strides: uses.strides.iter().map(|&(x, n)| (group[x], n)).collect(),
        direct: uses.direct.iter().map(|&x| group[x]).collect(),
        other: uses.other.iter().map(|&x| group[x]).collect(),
        vars: names
            .into_iter()
            .zip(group.iter().copied())
            .collect::<Vec<_>>(),
        ..Facts::default()
    };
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
                        && let (Expr::Var(b), Expr::Int(k)) = (&**b, &**k)
                        && of(b) == Some(g)
                        && (2..=LARGEST).contains(&k.abs())
                    {
                        out.steps.push((g, k.unsigned_abs() as u64));
                    }
                    if let Some((callee, _)) = called(e) {
                        out.results.push((g, callee.to_string()));
                    } else if let Expr::Deref { ptr, .. } = e
                        && let Some((base, offset)) = split(ptr)
                        && let (Some(owner), Ok(offset)) = (of(base), u64::try_from(offset))
                    {
                        out.links.push((owner, offset, g));
                    }
                }
            }
            Stmt::Store { ptr, val, ty } => {
                if let Some((base, offset)) = split(ptr)
                    && let Some(owner) = of(base)
                    && let Ok(offset) = u64::try_from(offset)
                {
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
    written: Option<u32>,
}

impl Seen {
    fn join(&mut self, other: Seen) {
        if other.bits > self.bits {
            self.bits = other.bits;
            self.signed = other.signed;
            self.float = other.float;
        } else if other.bits == self.bits {
            self.float |= other.float;
            if let Some(s) = other.signed {
                self.signed = Some(self.signed.unwrap_or(false) | s);
            }
        }
        self.written = match (self.written, other.written) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
}

/// What is known about the thing a set of pointers points to.
#[derive(Debug, Clone, Default)]
struct Shape {
    fields: BTreeMap<u64, Seen>,
    /// the sizes that an index is multiplied by
    strides: BTreeSet<u64>,
    /// how far the pointer goes from one to the next
    steps: BTreeSet<u64>,
    /// read or written without an index
    direct: bool,
    /// the accesses contradict each other, or the pointer is computed with
    broken: bool,
}

impl Shape {
    fn add(&mut self, (offset, bits, Read { signed, float }): Access) {
        let Some(bytes) = matches!(bits, 8 | 16 | 32 | 64).then(|| i128::from(bits / 8)) else {
            self.broken = true;
            return;
        };
        if !(0..MAX_OFFSET).contains(&offset) || offset % bytes != 0 {
            self.broken = true;
            return;
        }
        let seen = Seen {
            bits,
            signed,
            float,
            written: signed.is_none().then_some(bits),
        };
        self.fields
            .entry(offset as u64)
            .and_modify(|f| f.join(seen))
            .or_insert(seen);
    }

    /// Fields overlap, or part of one is written on its own.
    fn contradicts(fields: &BTreeMap<u64, Seen>) -> bool {
        let mut end = 0;
        fields.iter().any(|(&offset, f)| {
            let bad = offset < end || f.written.is_some_and(|w| w != f.bits);
            end = offset + u64::from(f.bits / 8);
            bad
        })
    }

    /// Where the last field ends.
    fn end(&self) -> u64 {
        let ends = self.fields.iter().map(|(&o, f)| o + u64::from(f.bits / 8));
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

    /// Both together, if they can describe one thing.
    fn merged(&self, other: &Shape) -> Option<Shape> {
        if self.broken || other.broken {
            return None;
        }
        let mut s = self.clone();
        for (&offset, &seen) in &other.fields {
            s.fields
                .entry(offset)
                .and_modify(|f| f.join(seen))
                .or_insert(seen);
        }
        s.strides.extend(&other.strides);
        s.steps.extend(&other.steps);
        s.direct |= other.direct;
        (!Shape::contradicts(&s.fields) && !s.misfits()).then_some(s)
    }

    /// Says more than "points to a value": worth handing on to a caller.
    fn reaches_in(&self) -> bool {
        !self.broken
            && (self.fields.len() >= 2
                || self.fields.keys().any(|&o| o > 0)
                || self.size().is_some())
    }

    /// The layout, if this is a structure.
    fn layout(&self) -> Option<Layout> {
        let size = self.size();
        if self.broken
            || (self.fields.len() < 2 && size.is_none())
            || (!self.strides.is_empty() && size.is_none())
            || Shape::contradicts(&self.fields)
        {
            return None;
        }
        // a few characters of a string are no structure
        let first = self.fields.values().next()?.bits;
        let alike = self.fields.values().all(|f| f.bits == first);
        if first <= 16 && alike && size.is_none() {
            return None;
        }
        // settle the signedness, so that structures that read alike compare equal
        Some(
            self.fields
                .iter()
                .map(|(&o, f)| {
                    let kind = match f.signed.unwrap_or(f.bits > 8) {
                        _ if f.float => Kind::Float,
                        true => Kind::Signed,
                        false => Kind::Unsigned,
                    };
                    (o, (f.bits, kind))
                })
                .collect(),
        )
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
}

#[derive(Debug, Clone)]
struct Class {
    layout: Layout,
    /// of an element of an array, in bytes
    size: Option<u64>,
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
}

/// Decide which pointers of `functions` (address, facts) point to the same structure.
/// `resolve` gives the address of the function a call names.
pub fn solve(
    functions: &[(u64, Facts)],
    resolve: &dyn Fn(&str) -> Option<u64>,
    pointer: u32,
) -> Table {
    solve_inner(functions, resolve, pointer, true)
}

/// Recover one function's structures on their own. Use known call targets only
/// to distinguish local functions from catalog functions.
pub fn solve_one(
    address: u64,
    facts: Facts,
    resolve: &dyn Fn(&str) -> Option<u64>,
    pointer: u32,
) -> Table {
    solve_inner(&[(address, facts)], resolve, pointer, false)
}

fn solve_inner(
    functions: &[(u64, Facts)],
    resolve: &dyn Fn(&str) -> Option<u64>,
    pointer: u32,
    share_calls: bool,
) -> Table {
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
        for &(g, n) in &f.strides {
            sets.shape[b + g].strides.insert(n);
        }
        for &(g, n) in &f.steps {
            sets.shape[b + g].steps.insert(n);
        }
        for &g in &f.direct {
            sets.shape[b + g].direct = true;
        }
        for &g in &f.other {
            sets.shape[b + g].broken = true;
        }
    }
    for s in &mut sets.shape {
        // an array of numbers is no structure
        let numbers = !s.strides.is_empty() && !s.fields.is_empty() && s.size().is_none();
        s.broken |= numbers || s.misfits() || Shape::contradicts(&s.fields);
    }

    // callee side of a call: a parameter's group, or the return value
    let callee = |name: &str| {
        if !share_calls {
            return None;
        }
        let (b, k) = *base.get(&resolve(name)?)?;
        Some((b, &functions[k].1))
    };
    // (user, definer): the user's pointer has the definer's type
    let mut edges: Vec<(usize, usize)> = vec![];
    let mut field_args: Vec<(usize, u64, usize)> = vec![];
    for (addr, f) in &functions {
        let b = base[addr].0;
        let ret = b + f.groups;
        for (name, i, from) in &f.args {
            if let Some((cb, c)) = callee(name)
                && let Some(Some(p)) = c.params.get(*i)
            {
                match *from {
                    Source::Group(g) => edges.push((b + g, cb + p)),
                    Source::Field(g, offset) => field_args.push((b + g, offset, cb + p)),
                }
            }
        }
        for (g, name) in &f.results {
            if let Some((cb, c)) = callee(name) {
                edges.push((b + g, cb + c.groups));
            }
        }
        edges.extend(f.returned.iter().map(|g| (ret, b + g)));
        for name in &f.returned_calls {
            if let Some((cb, c)) = callee(name) {
                edges.push((ret, cb + c.groups));
            }
        }
    }

    // which pointers lead to a function that reaches into them
    let mut typed: Vec<bool> = sets.shape.iter().map(Shape::reaches_in).collect();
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
    // two pointers of one function used alike point to the same kind of thing
    for (addr, f) in &functions {
        let b = base[addr].0;
        let mut seen: Vec<(Layout, usize)> = vec![];
        for g in 0..f.groups {
            let root = sets.find(b + g);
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
            let Some(layout) = sets.shape[root].layout() else {
                continue;
            };
            let k = *class_of.entry(root).or_insert_with(|| {
                table.classes.push(Class {
                    layout,
                    size: sets.shape[root].size(),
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
    for (addr, f) in &functions {
        let root = sets.find(base[addr].0 + f.groups);
        if let Some(&k) = class_of.get(&root) {
            table.returns.insert(*addr, k);
        }
    }

    // a pointer that a library function takes as a structure of its own (`stat`'s buffer)
    let mut hints: HashMap<usize, Option<StructHint>> = HashMap::new();
    for (addr, f) in &functions {
        let b = base[addr].0;
        for (name, i, from) in &f.args {
            let (Source::Group(g), None) = (from, resolve(name)) else {
                continue;
            };
            let Some(tag) = StructHint::param(name, *i) else {
                continue;
            };
            let root = sets.find(b + g);
            // two different structures for one pointer: neither is known
            let hint = hints.entry(root).or_insert(Some(tag));
            if *hint != Some(tag) {
                *hint = None;
            }
        }
    }
    for (root, hint) in hints {
        if let (Some(&k), Some(tag)) = (class_of.get(&root), hint) {
            table.classes[k].hint = Some(tag);
        }
    }

    // a pointer-sized field that holds one of these pointers points to that structure
    let stored = functions.iter().flat_map(|(addr, f)| {
        let b = base[addr].0;
        f.links.iter().map(move |&(o, at, g)| (b + o, at, b + g))
    });
    let mut targets: BTreeMap<(usize, u64), BTreeSet<usize>> = BTreeMap::new();
    for (owner, offset, value) in stored.chain(field_args) {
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
    let mut pointer_fields: BTreeMap<(usize, u64), Option<Ty>> = BTreeMap::new();
    for (addr, f) in &functions {
        let b = base[addr].0;
        for (owner, offset, write) in &f.writes {
            let root = sets.find(b + owner);
            let Some(&class) = class_of.get(&root) else {
                continue;
            };
            let key = (class, *offset);
            if targets.contains_key(&key)
                || !table.classes[class]
                    .layout
                    .get(offset)
                    .is_some_and(|f| f.0 == pointer)
            {
                continue;
            }
            let ty = match write {
                FieldWrite::Call(name) if resolve(name).is_none() => {
                    proto::typed_pointer_result(name)
                }
                _ => None,
            };
            let entry = pointer_fields.entry(key).or_insert_with(|| ty.clone());
            if *entry != ty {
                *entry = None;
            }
        }
    }
    for ((class, offset), ty) in pointer_fields {
        if let Some(ty) = ty {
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
}

impl Found {
    fn address(self) -> Expr {
        match self.base {
            of @ Expr::Index(..) => Expr::AddrOf(Box::new(Expr::Member(Box::new(of), self.name))),
            of => Expr::Field(Box::new(of), self.name),
        }
    }

    /// Whether an access as `ty` must read or write the bits as they are, instead of
    /// converting the number: `*(int *)&p->field_8`.
    fn reinterprets(&self, ty: &Ty) -> bool {
        self.float != is_float(ty) || (self.float && self.bits != ty.bits())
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

fn default_field(offset: u64) -> String {
    format!("field_{offset:x}")
}

impl Table {
    /// The catalog layout of a class's hinted structure, when the target's build is in
    /// the catalog and the class reaches only offsets that the layout has.
    fn known(&self, k: usize, model: &DataModel) -> Option<&'static StructDef> {
        let class = &self.classes[k];
        let layouts = model.layouts?;
        let known = catalog::find_struct(
            layouts.library,
            Some(layouts.arch),
            layouts.version_text().as_deref(),
            class.hint?.tag(layouts)?,
        )?;
        class
            .layout
            .keys()
            .all(|o| known.fields.iter().any(|f| f.offset == *o))
            .then_some(known)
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
                    .or_else(|| self.known(k, model).map(|s| s.name.clone()));
                match named {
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
    pub fn apply(&self, f: &mut Function, function: u64, edits: &[Edit], model: &DataModel) {
        frame_structs(f, model);
        let pointer = model.pointer;
        let none = HashMap::new();
        let of_var = self.vars.get(&function).unwrap_or(&none);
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
        {
            if !used.contains(&k) {
                used.push(k);
            }
        }
        if used.is_empty() {
            return;
        }
        let names = self.names(edits, model);
        let edited = self.edited(edits);
        let pointer_to = |k: usize| Ty::Other(format!("struct {} *", names[k]));

        // offset -> (field, signedness of its declared type)
        let describe = |k: usize| -> BTreeMap<u64, (Field, Option<bool>)> {
            let class = &self.classes[k];
            let user = edited.get(&k);
            let known = self.known(k, model);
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
                        .or_else(|| {
                            let known = known?.fields.iter().find(|f| f.offset == offset)?;
                            Some(known.name.clone())
                        })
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
                            None => match kind {
                                Kind::Signed => (Ty::Int(bits), Some(true)),
                                Kind::Unsigned => (Ty::UInt(bits), Some(false)),
                                Kind::Float => {
                                    let name = if bits == 32 { "float" } else { "double" };
                                    (Ty::Other(name.into()), None)
                                }
                            },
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
        let described: HashMap<usize, BTreeMap<u64, (Field, Option<bool>)>> =
            used.iter().map(|&k| (k, describe(k))).collect();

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
        let field = |ptr: &Expr| {
            let (base, k, offset) = match split(ptr) {
                Some((v, offset)) => (Expr::Var(v.to_string()), *of_var.get(v)?, offset),
                None => element(ptr).or_else(|| before(ptr))?,
            };
            let k = &k;
            let offset = u64::try_from(offset).ok()?;
            self.classes[*k].layout.get(&offset)?;
            let (field, signed) = described[k].get(&offset)?;
            Some(Found {
                base,
                name: field.name.clone(),
                signed: *signed,
                float: is_float(&field.ty),
                bits: field.bits,
            })
        };
        let bytes = |e: Expr| Expr::Cast {
            ty: Ty::Other("char *".into()),
            signed: true,
            e: Box::new(e),
        };
        let rewrite = |e: &mut Expr| match e {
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
        fn stores(body: &mut [Stmt], field: &dyn Fn(&Expr) -> Option<Found>) {
            for s in body {
                if let Stmt::Store { ptr, val, ty } = s
                    && let Some(found) = field(ptr)
                {
                    // all bits clear are the number 0 too
                    let zero = matches!(val, Expr::Int(0)) && found.bits == ty.bits();
                    *ptr = if found.reinterprets(ty) && !zero {
                        found.address_as(ty)
                    } else {
                        found.address()
                    };
                }
                for b in s.blocks_mut() {
                    stores(b, field);
                }
            }
        }
        stores(&mut f.body, &field);
        for s in &mut f.body {
            s.each_expr_mut(&mut |e| e.walk_mut(&mut |x| rewrite(x)));
        }

        // an element that is not read or written as one of its fields
        let part = |ty: &Ty, ptr: &mut Expr| {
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
        fn parts(body: &mut [Stmt], part: &dyn Fn(&Ty, &mut Expr)) {
            for s in body {
                if let Stmt::Store { ptr, ty, .. } = s {
                    part(ty, ptr);
                }
                for b in s.blocks_mut() {
                    parts(b, part);
                }
                s.each_expr_shallow_mut(&mut |e| {
                    e.walk_mut(&mut |x| {
                        if let Expr::Deref { ty, ptr, .. } = x {
                            part(ty, ptr);
                        }
                    });
                });
            }
        }
        parts(&mut f.body, &part);

        // those of the catalog in the stack frame (`frame_structs`) stay, unless one of
        // the table has the name
        let mut structs: Vec<Struct> = used
            .iter()
            .map(|&k| Struct {
                id: k,
                name: names[k].clone(),
                packed: described[&k].values().any(|(field, _)| {
                    let width = u64::from(field.bits / 8);
                    let apart = (self.classes[k].size).is_some_and(|n| !n.is_multiple_of(width));
                    apart
                        || !self.classes[k].layout.contains_key(&field.offset)
                            && !field.offset.is_multiple_of(width)
                }),
                size: self.classes[k].size,
                fields: described[&k].values().map(|f| f.0.clone()).collect(),
            })
            .collect();
        for s in std::mem::take(&mut f.structs) {
            if s.id == Struct::FIXED && structs.iter().all(|t| t.name != s.name) {
                structs.push(s);
            }
        }
        f.structs = structs;
    }
}

// ------------------------------------------------------------------ stack structures

/// `frame + k`: the stack frame local and the byte offset that an address is made of.
fn frame_address(e: &Expr, frames: &HashSet<String>) -> Option<(String, i128)> {
    match e {
        Expr::Var(v) if frames.contains(v) => Some((v.clone(), 0)),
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
struct Region {
    frame: String,
    start: i128,
    def: &'static StructDef,
}

impl Region {
    fn holds(&self, frame: &str, offset: i128) -> bool {
        self.frame == frame && (self.start..self.start + self.def.size as i128).contains(&offset)
    }
}

/// Give the catalog structures that sit in the stack frame their own local variable
/// (`struct stat stat_buf;`) and name the fields that the code reads
/// (`stat_buf.st_size`). A region stays as it is when anything else touches it: a
/// store, an address handed elsewhere, a read that is not a whole field.
pub fn frame_structs(f: &mut Function, model: &DataModel) {
    let Some(layouts) = model.layouts else {
        return;
    };
    let version = layouts.version_text();
    let frames: HashSet<String> = f
        .locals
        .iter()
        .filter(|(_, t)| matches!(t, Ty::Other(s) if s.starts_with("uint8_t [")))
        .map(|(n, _)| n.clone())
        .collect();
    if frames.is_empty() {
        return;
    }
    // the addresses handed to library functions, and the nodes that explains
    let mut regions: Vec<(Region, &'static str)> = vec![];
    let mut covered: HashSet<*const Expr> = HashSet::new();
    let mut reads: Vec<(String, i128, u64)> = vec![];
    let cover = |e: &Expr, covered: &mut HashSet<*const Expr>| {
        e.walk(&mut |x| {
            covered.insert(x as *const Expr);
        });
    };
    for st in &f.body {
        st.each_expr(&mut |root| {
            root.walk(&mut |e| match e {
                Expr::Deref { ty, ptr, .. } => {
                    if let Some((v, k)) = frame_address(ptr, &frames) {
                        reads.push((v, k, u64::from(access_width(ty, model.pointer) / 8)));
                        cover(ptr, &mut covered);
                    }
                }
                Expr::Call { callee, args } => {
                    let Expr::Global(name) = &**callee else {
                        return;
                    };
                    for (i, a) in args.iter().enumerate() {
                        if let Some((v, k)) = frame_address(a, &frames)
                            && let Some(tag) =
                                StructHint::param(name, i).and_then(|h| h.tag(layouts))
                            && let Some(def) = catalog::find_struct(
                                layouts.library,
                                Some(layouts.arch),
                                version.as_deref(),
                                tag,
                            )
                        {
                            regions.push((
                                Region {
                                    frame: v,
                                    start: k,
                                    def,
                                },
                                tag,
                            ));
                            cover(a, &mut covered);
                        }
                    }
                }
                _ => {}
            });
        });
    }
    // an address that nothing above explains (a store, `memset`, a copy) may write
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
        .map(|(i, (a, _))| {
            regions.iter().enumerate().any(|(j, (b, _))| {
                i != j
                    && a.frame == b.frame
                    && (a.start != b.start || a.def.name != b.def.name)
                    && a.start < b.start + b.def.size as i128
                    && b.start < a.start + a.def.size as i128
            })
        })
        .collect();
    let mut taken: Vec<(Region, &'static str)> = vec![];
    for ((r, tag), clash) in regions.into_iter().zip(clash) {
        let touched = |offset: i128| offset >= r.start && offset < r.start + r.def.size as i128;
        let fine = !clash
            && !loose.iter().any(|(v, k)| r.holds(v, *k))
            && reads
                .iter()
                .filter(|(v, k, _)| r.holds(v, *k))
                .all(|(_, k, n)| {
                    let at = (*k - r.start) as u64;
                    let Some(i) = r.def.fields.iter().position(|d| d.offset == at) else {
                        return false;
                    };
                    let end = r.def.fields.get(i + 1).map_or(r.def.size, |d| d.offset);
                    touched(*k) && *n == end - at && !r.def.fields[i].ty.starts_with("struct ")
                });
        if fine
            && !taken
                .iter()
                .any(|(t, _)| t.frame == r.frame && t.start == r.start)
        {
            taken.push((r, tag));
        }
    }
    if taken.is_empty() {
        return;
    }
    // a variable for each, named after the structure
    let mut names: Vec<String> = vec![];
    for (_, tag) in &taken {
        let mut name = format!("{tag}_buf");
        while f.params.iter().chain(&f.locals).any(|(n, _)| *n == name) || names.contains(&name) {
            name.push('_');
        }
        names.push(name);
    }
    let rewrite = &mut |e: &mut Expr| {
        let hit = |e: &Expr| {
            let (v, k) = frame_address(e, &frames)?;
            taken
                .iter()
                .position(|(r, _)| r.holds(&v, k))
                .map(|i| (i, k - taken[i].0.start))
        };
        match e {
            Expr::Deref { ptr, .. } => {
                if let Some((i, at)) = hit(ptr)
                    && let Some(d) = taken[i].0.def.fields.iter().find(|d| d.offset == at as u64)
                {
                    *e = Expr::Member(Box::new(Expr::Var(names[i].clone())), d.name.clone());
                }
            }
            Expr::Call { callee, args } if matches!(&**callee, Expr::Global(_)) => {
                for a in args.iter_mut() {
                    if let Some((i, 0)) = hit(a) {
                        *a = Expr::Name(format!("&{}", names[i]));
                    }
                }
            }
            _ => {}
        }
    };
    for st in &mut f.body {
        st.each_expr_mut(&mut |e| e.walk_mut(&mut |x| rewrite(x)));
    }
    for ((region, tag), name) in taken.iter().zip(&names) {
        f.locals
            .push((name.clone(), Ty::Other(format!("struct {tag}"))));
        if f.structs.iter().all(|s| s.name != *tag) {
            f.structs.push(whole(region.def, model));
        }
    }
}

/// The definition of a structure of the catalog, every byte of it: a field as wide as
/// it reaches (to the next one), as an integer of that width or as bytes.
fn whole(def: &StructDef, model: &DataModel) -> Struct {
    let fields = def
        .fields
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let end = def.fields.get(i + 1).map_or(def.size, |n| n.offset);
            let width = end.saturating_sub(d.offset);
            let signed = field_type_of(&d.ty, model).ok().and_then(|t| t.2);
            let ty = match (width, signed) {
                (1 | 2 | 4 | 8, Some(false)) => Ty::UInt(width as u32 * 8),
                (1 | 2 | 4 | 8, _) => Ty::Int(width as u32 * 8),
                _ => Ty::Other(format!("uint8_t [{width}]")),
            };
            Field {
                offset: d.offset,
                bits: width as u32 * 8,
                name: d.name.clone(),
                ty,
            }
        })
        .collect();
    Struct {
        id: Struct::FIXED,
        name: def.name.clone(),
        packed: false,
        size: None,
        fields,
    }
}

/// Recover the structures of one function on its own.
pub fn recover(f: &mut Function, model: &DataModel) {
    let table = solve_one(
        0,
        facts(f, model.pointer),
        &|name| (name == f.name).then_some(0),
        model.pointer,
    );
    table.apply(f, 0, &[], model);
}
