//! What stays of the stack frame after [`crate::stack::split`], written as a structure.
//!
//! The pieces above an address that a callee is given cannot become variables of their own: the
//! callee may write past the piece it was given. They stay where they are, but with a name and a
//! type:
//!
//! ```text
//! unsigned char frame[0x40];              struct {
//!                                             char field_0[0x30];
//!                                             long field_30;
//!                                             int field_38;
//!                                         } frame;
//! read_line((char *)frame, 0x30);         read_line(frame.field_0, 0x30);
//! *(long *)((char *)frame + 0x30) = 0;    frame.field_30 = 0;
//! init((int *)((char *)frame + 0x38));    init(&frame.field_38);
//! ```
//!
//! A piece whose address is used as that of a structure is one: `((struct s1 *)(frame + 0x30))->x`
//! is `frame.field_30.x`.
//!
//! A place that holds variables of different widths at different times is a union:
//!
//! ```text
//! *(int *)&frame.field_38 = 1;            union {
//!                                             long field_38;
//!                                             int field_38_int;
//!                                         };
//!                                         frame.field_38_int = 1;
//! ```
//!
//! The layout is that of the array, so nothing changes for a callee that goes past a field. What
//! does not fit a field (more than there is up to the next, a place in the middle) is still read
//! through a cast.
//!
//! Like the pieces, this is made on a copy when the C text is printed.

use crate::ast::{BinOp, Expr, Function, Stmt, Struct, Ty};
use crate::pointers::elements;
use crate::stack::{byte_array, fixed_addresses, read_ty};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Write each byte array of `f` that is still there as a structure.
pub fn fields(f: &mut Function) {
    let arrays: Vec<(String, u64)> = f
        .locals
        .iter()
        .filter_map(|(n, t)| Some((n.clone(), byte_array(t)?)))
        .collect();
    for (array, size) in arrays {
        show_addresses(f, &array);
        structure(f, &array, i128::from(size));
    }
}

/// Write the variables that always hold one place in `array` as that place.
fn show_addresses(f: &mut Function, array: &str) {
    let mut fixed = fixed_addresses(f, array);
    fixed.retain(|_, k| *k >= 0);
    if fixed.is_empty() {
        return;
    }
    let types: HashMap<String, Ty> = f.locals.iter().cloned().collect();
    let gone = |v: &String| fixed.contains_key(v);
    crate::tidy::drop_assignments(&mut f.body, &gone);
    for s in &mut f.body {
        s.each_expr_mut(&mut |e| {
            e.walk_mut(&mut |x| {
                if let Expr::Var(v) = x
                    && let Some(&k) = fixed.get(v)
                {
                    let ty = types.get(v).cloned().unwrap_or(Ty::Int(64));
                    let whole = Box::new(Expr::Var(array.to_string()));
                    *x = Expr::Cast {
                        ty,
                        signed: true,
                        e: Box::new(Expr::PtrAdd(whole, Box::new(Expr::Int(k)))),
                    };
                }
            });
        });
    }
    f.locals.retain(|(v, _)| !gone(v));
}

/// What is done with a place.
#[derive(Clone)]
pub(crate) enum Use {
    Read(Ty, bool),
    Write(Ty),
    /// its address goes on, converted to this type
    Address(Option<Ty>),
}

/// A place in the array: `rest` is what is added when the program runs.
pub(crate) struct Site {
    /// which array, or which global variable
    pub(crate) root: String,
    pub(crate) what: Use,
    pub(crate) offset: i128,
    pub(crate) rest: Option<Expr>,
    /// the whole of an argument, of an assigned or of a returned value
    pub(crate) whole: bool,
}

/// What an address starts from, the offset, and what is added when the program runs.
type Address = (String, i128, Option<Expr>);

pub(crate) struct Walk<'a> {
    /// the name of the array, or of the global variable, that an expression is the address of
    pub(crate) root: &'a dyn Fn(&Expr) -> Option<String>,
    /// what a place is replaced with
    pub(crate) place: &'a mut dyn FnMut(Site) -> Option<Expr>,
}

impl Walk<'_> {
    /// The offset of the address `e` and what is added to it when the program runs.
    fn address(&self, e: &Expr) -> Option<Address> {
        if let Some(root) = (self.root)(e) {
            return Some((root, 0, None));
        }
        match e {
            Expr::Cast { ty, e, .. } if bytes(ty) => {
                let mut inner = &**e;
                while let Expr::Cast { ty, e, .. } = inner {
                    if !(bytes(ty) || matches!(ty, Ty::Other(t) if t.ends_with('*'))) {
                        return None;
                    }
                    inner = e;
                }
                self.address(inner)
            }
            Expr::Bin(BinOp::Add, a, b) | Expr::PtrAdd(a, b) => {
                let (root, k, rest, other) = match (self.address(a), self.address(b)) {
                    (Some((root, k, rest)), None) => (root, k, rest, b),
                    (None, Some((root, k, rest))) if matches!(e, Expr::Bin(..)) => {
                        (root, k, rest, a)
                    }
                    _ => return None,
                };
                // `frame + (i + 8)`
                let (constant, other) = apart(other);
                let rest = match (rest, other) {
                    (Some(r), Some(o)) => Some(Expr::bin(BinOp::Add, r, o)),
                    (r, o) => r.or(o),
                };
                Some((root, k + constant, rest))
            }
            Expr::Bin(BinOp::Sub, a, b) => {
                let Expr::Int(b) = **b else { return None };
                let (root, k, rest) = self.address(a)?;
                Some((root, k - b, rest))
            }
            _ => None,
        }
    }

    /// The type of an address that is computed as a number: `(long)p + i`.
    fn number(&self, e: &Expr) -> Option<Ty> {
        match e {
            Expr::Bin(_, a, b) => {
                let base = if self.address(a).is_some() { a } else { b };
                match &**base {
                    Expr::Cast { ty, .. } => {
                        matches!(ty, Ty::Int(32 | 64) | Ty::UInt(32 | 64)).then(|| ty.clone())
                    }
                    base => self.number(base),
                }
            }
            _ => None,
        }
    }

    fn site(&mut self, what: Use, (root, offset, mut rest): Address, whole: bool) -> Option<Expr> {
        if let Some(r) = &mut rest {
            self.expr(r, false);
        }
        (self.place)(Site {
            root,
            what,
            offset,
            rest,
            whole,
        })
    }

    fn expr(&mut self, e: &mut Expr, whole: bool) {
        let found = match &*e {
            Expr::Deref { ty, signed, ptr } => self
                .address(ptr)
                .map(|a| (Use::Read(ty.clone(), *signed), a)),
            Expr::Index(p, i) if matches!(**p, Expr::Var(_)) => (self.root)(p).map(|root| {
                let (k, rest) = apart(i);
                (Use::Read(Ty::Int(8), false), (root, k, rest))
            }),
            Expr::Cast { ty, e: x, .. } => {
                self.address(x).map(|a| (Use::Address(Some(ty.clone())), a))
            }
            x => self.address(x).map(|a| (Use::Address(self.number(x)), a)),
        };
        if let Some((what, at)) = found {
            if let Some(new) = self.site(what, at, whole) {
                *e = new;
            }
            return;
        }
        match e {
            Expr::Un(_, a)
            | Expr::Cast { e: a, .. }
            | Expr::Deref { ptr: a, .. }
            | Expr::Member(a, _)
            | Expr::InstanceOf(a, _)
            | Expr::AddrOf(a)
            | Expr::Assign(_, a)
            | Expr::Pointee(a)
            | Expr::Field(a, _) => self.expr(a, false),
            Expr::Bin(_, a, b) | Expr::PtrAdd(a, b) | Expr::Index(a, b) => {
                self.expr(a, false);
                self.expr(b, false);
            }
            Expr::Call { callee, args } => {
                self.expr(callee, false);
                // what a field holds is called, not a method
                if let Expr::Member(..) = **callee {
                    let e = std::mem::replace(&mut **callee, Expr::Undef);
                    **callee = Expr::Cast {
                        ty: Ty::Ptr,
                        signed: true,
                        e: Box::new(e),
                    };
                }
                args.iter_mut().for_each(|a| self.expr(a, true));
            }
            Expr::ObjcMessage { receiver, args, .. } => {
                self.expr(receiver, false);
                args.iter_mut().for_each(|a| self.expr(a, true));
            }
            Expr::Cond(c, a, b) => {
                self.expr(c, false);
                self.expr(a, false);
                self.expr(b, false);
            }
            _ => {}
        }
    }

    pub(crate) fn stmts(&mut self, body: &mut [Stmt]) {
        for s in body {
            match s {
                Stmt::Store { ty, ptr, val } => {
                    match self.address(ptr) {
                        Some(at) => {
                            if let Some(new) = self.site(Use::Write(ty.clone()), at, false) {
                                *ptr = new;
                            }
                        }
                        None => self.expr(ptr, false),
                    }
                    self.expr(val, true);
                }
                Stmt::Assign(_, e) | Stmt::Return(Some(e)) => self.expr(e, true),
                Stmt::Results(_, e)
                | Stmt::Expr(e)
                | Stmt::Defer(e)
                | Stmt::Throw(e)
                | Stmt::If { cond: e, .. }
                | Stmt::While { cond: e, .. }
                | Stmt::DoWhile { cond: e, .. }
                | Stmt::Switch { value: e, .. }
                | Stmt::Synchronized { lock: e, .. } => self.expr(e, false),
                _ => {}
            }
            for b in s.blocks_mut() {
                self.stmts(b);
            }
        }
    }
}

/// Is adding to a value of this type counted in bytes?
fn bytes(ty: &Ty) -> bool {
    match ty {
        Ty::Ptr | Ty::Int(32 | 64) | Ty::UInt(32 | 64) => true,
        Ty::Other(t) => matches!(t.as_str(), "char *" | "uint8_t *" | "int8_t *"),
        _ => false,
    }
}

/// The constant in the sum `e`, and the rest of it.
fn apart(e: &Expr) -> (i128, Option<Expr>) {
    match e {
        Expr::Int(k) => (*k, None),
        Expr::Bin(BinOp::Add, a, b) => match (&**a, &**b) {
            (x, Expr::Int(k)) | (Expr::Int(k), x) => {
                let (n, rest) = apart(x);
                (n + k, rest)
            }
            _ => (0, Some(e.clone())),
        },
        Expr::Bin(BinOp::Sub, a, b) => match &**b {
            Expr::Int(k) => {
                let (n, rest) = apart(a);
                (n - k, rest)
            }
            _ => (0, Some(e.clone())),
        },
        // `frame + ((i + 2) << 3)`
        Expr::Bin(BinOp::Shl, a, b) => match (&**b, apart(a)) {
            (Expr::Int(s @ 0..32), (n, Some(rest))) if n != 0 => {
                (n << s, Some(Expr::bin(BinOp::Shl, rest, Expr::Int(*s))))
            }
            _ => (0, Some(e.clone())),
        },
        _ => (0, Some(e.clone())),
    }
}

/// A type a field can have, and its size.
pub(crate) fn scalar(ty: &Ty) -> Option<i128> {
    match ty {
        Ty::Int(b @ (8 | 16 | 32 | 64)) | Ty::UInt(b @ (8 | 16 | 32 | 64)) => {
            Some(i128::from(b / 8))
        }
        Ty::Other(t) if t == "float" => Some(4),
        Ty::Other(t) if t == "double" => Some(8),
        _ => None,
    }
}

/// What a pointer type points to, as a field.
pub(crate) fn target(ty: &Ty) -> Option<Ty> {
    let Ty::Other(t) = ty else { return None };
    let to = t.strip_suffix('*')?.trim_end();
    Some(match to {
        "char" | "uint8_t" | "int8_t" | "unsigned char" => Ty::UInt(8),
        "int16_t" | "short" => Ty::Int(16),
        "uint16_t" | "unsigned short" => Ty::UInt(16),
        "int32_t" | "int" => Ty::Int(32),
        "uint32_t" | "unsigned int" => Ty::UInt(32),
        "int64_t" => Ty::Int(64),
        "uint64_t" => Ty::UInt(64),
        "float" | "double" => Ty::Other(to.into()),
        _ => return None,
    })
}

/// What is known of one offset.
#[derive(Default)]
pub(crate) struct At {
    /// (type, whether that says its sign, how often)
    types: Vec<(Ty, bool, usize)>,
    /// something follows it: its address goes on, or an index is added
    pub(crate) array: bool,
    /// an index is added
    indexed: bool,
    /// it is read or written itself
    pub(crate) direct: bool,
}

impl At {
    pub(crate) fn add(&mut self, ty: Ty, sure: bool) {
        match self.types.iter_mut().find(|t| t.0 == ty && t.1 == sure) {
            Some(t) => t.2 += 1,
            None => self.types.push((ty, sure, 1)),
        }
    }

    /// The type most of the uses agree on; a write does not say whether it has a sign.
    pub(crate) fn ty(&self) -> Option<(Ty, usize)> {
        let count = |ty: &Ty| {
            let same = |t: &Ty| {
                scalar(t) == scalar(ty) && matches!(t, Ty::Other(_)) == matches!(ty, Ty::Other(_))
            };
            self.types
                .iter()
                .filter(|t| same(&t.0))
                .map(|t| t.2)
                .sum::<usize>()
        };
        self.types
            .iter()
            .filter(|t| scalar(&t.0).is_some())
            .max_by_key(|t| (count(&t.0), scalar(&t.0), t.1, t.2))
            .map(|t| (t.0.clone(), count(&t.0)))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Field {
    pub(crate) ty: Ty,
    /// the number of elements of an array
    pub(crate) len: Option<i128>,
}

impl Field {
    pub(crate) fn size(&self) -> i128 {
        scalar(&self.ty).unwrap_or(1)
    }
    pub(crate) fn end(&self, start: i128) -> i128 {
        start + self.size() * self.len.unwrap_or(1)
    }
}

/// The fields of an array of `size` bytes with these uses.
pub(crate) fn layout(at: &BTreeMap<i128, At>, size: i128) -> BTreeMap<i128, Field> {
    let mut fields: BTreeMap<i128, Field> = BTreeMap::new();
    let mut wanted: Vec<(i128, Ty, usize)> = at
        .iter()
        .filter(|(k, _)| (0..size).contains(*k))
        .filter_map(|(&k, a)| match a.ty() {
            Some((ty, n)) => Some((k, ty, n)),
            None => a.array.then_some((k, Ty::UInt(8), 0)),
        })
        .collect();
    // where two overlap, the one that is used more
    wanted.sort_by_key(|(k, _, n)| (std::cmp::Reverse(*n), *k));
    for (k, ty, _) in wanted {
        let mut n = scalar(&ty).unwrap_or(1);
        let mut ty = ty;
        if k % n != 0 || k + n > size {
            if !at[&k].array {
                continue;
            }
            (n, ty) = (1, Ty::UInt(8));
        }
        let below = fields.range(..k).next_back();
        let free = below.is_none_or(|(&o, f)| f.end(o) <= k)
            && fields.range(k..).next().is_none_or(|(&o, _)| k + n <= o);
        if free {
            fields.insert(k, Field { ty, len: None });
        }
    }
    // an address reaches as far as the next field, and takes the elements it goes over
    let starts: Vec<i128> = fields.keys().copied().collect();
    let mut end = 0;
    for k in starts {
        let (Some(a), Some(f)) = (at.get(&k), fields.get(&k)) else {
            continue;
        };
        if k < end || !a.array {
            continue;
        }
        let n = f.size();
        // a variable whose address is taken, unless it is a byte or used with an index
        if a.direct && n > 1 && !a.types.is_empty() && !a.types.iter().any(|t| t.2 == 0) {
            continue;
        }
        let ty = f.ty.clone();
        let mut stop = size;
        let mut over = vec![];
        for (&o, g) in fields.range(k + 1..) {
            if g.ty != ty || at[&o].array || (o - k) % n != 0 {
                stop = o;
                break;
            }
            over.push(o);
        }
        for o in over {
            fields.remove(&o);
        }
        let len = (stop - k) / n;
        end = k + len * n;
        if len > 1 {
            fields.insert(k, Field { ty, len: Some(len) });
        }
    }
    fields
}

/// A piece of the frame that is a structure.
struct Piece {
    of: Struct,
    size: i128,
}

/// What `s` takes in C, and what its offset has to be a multiple of. `None`: that is not said.
fn extent(s: &Struct) -> Option<(i128, i128)> {
    let (mut end, mut align) = (0, 1);
    for f in &s.fields {
        if f.bits < 8 {
            return None;
        }
        end = end.max(f.offset + u64::from(f.bits / 8));
        let element = match &f.ty {
            Ty::Other(t) if t.contains('[') => match s.field_type(&format!("{}[0]", f.name))? {
                Ty::Other(t) if t.ends_with('*') => 8,
                t => scalar(&t)?,
            },
            _ => i128::from(f.bits / 8),
        };
        if !matches!(element, 1 | 2 | 4 | 8) {
            return None;
        }
        align = align.max(element);
    }
    let size = i128::from(end.max(s.size.unwrap_or(0)));
    Some(match s.packed {
        true => (size, 1),
        false => ((size + align - 1) / align * align, align),
    })
}

/// The structure that a pointer type points to.
fn tag(ty: &Ty) -> Option<&str> {
    let Ty::Other(t) = ty else { return None };
    let tag = t.strip_prefix("struct ")?.strip_suffix('*')?.trim_end();
    (!tag.contains('*')).then_some(tag)
}

impl Piece {
    /// The field at `k`, or the element of an array there: its name and type.
    fn field(&self, k: i128) -> Option<(String, Ty)> {
        let at = u64::try_from(k).ok()?;
        let f = self.of.fields.iter().rev().find(|f| f.offset <= at)?;
        if !matches!(&f.ty, Ty::Other(t) if t.contains('[')) {
            return (f.offset == at).then(|| (f.name.clone(), f.ty.clone()));
        }
        let ty = self.of.field_type(&format!("{}[0]", f.name))?;
        let bytes = scalar(&ty)? as u64;
        let i = (at - f.offset) / bytes;
        let inside = at < f.offset + u64::from(f.bits / 8) && (at - f.offset) % bytes == 0;
        inside.then(|| (format!("{}[{i}]", f.name), ty))
    }
}

/// The pieces of the frame that are used as a structure: `asked` says how often each is asked
/// for, and `at` what else is done there.
fn pieces(
    structs: &[Struct],
    asked: &BTreeMap<(i128, String), usize>,
    at: &BTreeMap<i128, At>,
    size: i128,
) -> BTreeMap<i128, Piece> {
    let mut wanted: Vec<(i128, Piece, usize)> = asked
        .iter()
        .filter_map(|((k, tag), n)| {
            let of = structs.iter().find(|s| s.name == *tag)?;
            let (bytes, align) = extent(of)?;
            let fits = *k >= 0 && k + bytes <= size && k % align == 0;
            let of = of.clone();
            fits.then_some((*k, Piece { of, size: bytes }, *n))
        })
        .collect();
    // one inside another is a part of it
    wanted.sort_by_key(|(k, p, n)| (std::cmp::Reverse((p.size, *n)), *k));
    let mut out: BTreeMap<i128, Piece> = BTreeMap::new();
    for (k, piece, n) in wanted {
        let end = k + piece.size;
        let apart = out.iter().all(|(o, p)| end <= *o || o + p.size <= k);
        let (mut good, mut bad) = (n, 0);
        for (&o, a) in at.range(k..end) {
            let field = piece.field(o - k);
            for (ty, _, n) in &a.types {
                match &field {
                    Some((_, f)) if f.bits() == ty.bits() => good += n,
                    _ => bad += n,
                }
            }
        }
        if apart && bad <= good && !at.range(k..end).any(|(_, a)| a.indexed) {
            out.insert(k, piece);
        }
    }
    out
}

fn structure(f: &mut Function, array: &str, size: i128) {
    let root = |e: &Expr| matches!(e, Expr::Var(v) if v == array).then(|| array.to_string());
    let mut at: BTreeMap<i128, At> = BTreeMap::new();
    let mut asked: BTreeMap<(i128, String), usize> = BTreeMap::new();
    let mut wide = false;
    let mut body = std::mem::take(&mut f.body);
    Walk {
        root: &root,
        place: &mut |s: Site| {
            let a = at.entry(s.offset).or_default();
            a.array |= s.rest.is_some();
            a.indexed |= s.rest.is_some();
            if let Use::Address(Some(ty)) = &s.what
                && let Some(tag) = tag(ty)
                && s.rest.is_none()
            {
                *asked.entry((s.offset, tag.to_string())).or_default() += 1;
            }
            match s.what {
                Use::Read(ty, signed) => {
                    wide |= ty.bits() > 64;
                    a.direct |= s.rest.is_none();
                    a.add(read_ty(&ty, signed), true);
                }
                Use::Write(ty) => {
                    wide |= ty.bits() > 64;
                    a.direct |= s.rest.is_none();
                    a.add(read_ty(&ty, ty.bits() > 8), false);
                }
                Use::Address(ty) => {
                    a.array = true;
                    if let Some(t) = ty.as_ref().and_then(target)
                        && t != Ty::UInt(8)
                    {
                        a.add(t, true);
                    }
                }
            }
            None
        },
    }
    .stmts(&mut body);
    let pieces = pieces(&f.structs, &asked, &at, size);
    let written: HashSet<(i128, u32)> = (at.iter())
        .flat_map(|(k, a)| a.types.iter().map(move |t| (*k, t)))
        .filter(|(_, t)| !t.1)
        .map(|(k, t)| (k, t.0.bits()))
        .collect();
    // the low part of a number, where nothing else is kept in it
    let is_part = |k: i128, of: &Ty, ty: &Ty| {
        let number = |t: &Ty| matches!(t, Ty::Int(_) | Ty::UInt(_));
        number(of) && number(ty) && ty.bits() < of.bits() && !written.contains(&(k, ty.bits()))
    };
    // the fields between them
    let mut fields = BTreeMap::new();
    let mut from = 0;
    let bounds = pieces.iter().map(|(k, p)| (*k, k + p.size));
    for (start, end) in bounds.chain([(size, size)]) {
        let between = at.split_off(&from);
        at = between;
        let after = at.split_off(&start);
        fields.extend(layout(&at, start));
        at = after;
        from = end;
    }
    // an array of one thing is an array already
    let whole = |(k, f): (&i128, &Field)| *k == 0 && f.end(0) == size;
    if pieces.is_empty() && (fields.is_empty() || fields.iter().all(whole)) {
        f.body = body;
        return;
    }

    let vars = crate::held::variables(f);
    let number = |e: Expr| number(e, &vars);
    let member = |k: i128| {
        Expr::Member(
            Box::new(Expr::Var(array.to_string())),
            format!("field_{k:x}"),
        )
    };
    // `(char *)&frame + k`
    let raw = |k: i128, rest: Option<Expr>| {
        let whole = Box::new(Expr::AddrOf(Box::new(Expr::Var(array.to_string()))));
        let by = match (k, rest.map(number)) {
            (0, Some(r)) => r,
            (k, Some(r)) if k < 0 => Expr::bin(BinOp::Sub, r, Expr::Int(-k)),
            (k, Some(r)) => Expr::bin(BinOp::Add, r, Expr::Int(k)),
            (k, None) => Expr::Int(k),
        };
        Expr::PtrAdd(whole, Box::new(by))
    };
    // the field `k` is in, or the element of it that `rest` more bytes lead to
    let find = |k: i128, rest: Option<&Expr>| -> Option<(Expr, Field)> {
        if let Some((start, piece)) = pieces.range(..=k).next_back()
            && k < start + piece.size
        {
            let (name, ty) = piece.field(k - start).filter(|_| rest.is_none())?;
            let ty = match ty {
                // what holds an address is read and written as a number
                Ty::Other(t) if t.ends_with('*') => Ty::Ptr,
                ty => ty,
            };
            let e = Expr::Member(Box::new(member(*start)), name);
            return Some((e, Field { ty, len: None }));
        }
        let (&start, f) = fields.range(..=k).next_back()?;
        let n = f.size();
        if f.len.is_none() {
            return (k == start && rest.is_none()).then(|| (member(start), f.clone()));
        }
        if k >= f.end(start) || (k - start) % n != 0 {
            return None;
        }
        let k = (k - start) / n;
        let index = match rest.map(|r| elements(r, n)) {
            None => Expr::Int(k),
            Some(None) => return None,
            Some(Some(i)) if k == 0 => number(i),
            Some(Some(i)) => Expr::bin(BinOp::Add, number(i), Expr::Int(k)),
        };
        let e = Expr::Index(Box::new(member(start)), Box::new(index));
        Some((e, f.clone()))
    };
    // the same place as something of another width, where that is free
    let views: RefCell<BTreeMap<(i128, &str), Ty>> = RefCell::default();
    let other = |k: i128, ty: &Ty| -> Option<(Expr, Ty)> {
        fields.get(&k).filter(|f| f.len.is_none())?;
        let (ty, name) = view(ty)?;
        let n = scalar(&ty)?;
        let next = |k: i128| {
            let field = fields.range(k + 1..).next().map(|f| *f.0);
            field
                .into_iter()
                .chain(pieces.range(k + 1..).next().map(|p| *p.0))
        };
        if k % n != 0 || k + n > next(k).min().unwrap_or(size) {
            return None;
        }
        views.borrow_mut().insert((k, name), ty.clone());
        let whole = Box::new(Expr::Var(array.to_string()));
        Some((Expr::Member(whole, format!("field_{k:x}_{name}")), ty))
    };
    let cast = |ty: Ty, e: Expr| Expr::Cast {
        ty,
        signed: true,
        e: Box::new(e),
    };
    Walk {
        root: &root,
        place: &mut |s: Site| {
            if let Use::Address(ty) = &s.what
                && s.rest.is_none()
                && let Some(piece) = pieces.get(&s.offset)
            {
                let address = Expr::AddrOf(Box::new(member(s.offset)));
                return Some(match ty {
                    Some(ty) if tag(ty) == Some(&piece.of.name) => address,
                    Some(Ty::Ptr) if s.whole => address,
                    Some(ty) => cast(ty.clone(), address),
                    None => cast(Ty::Other("char *".into()), address),
                });
            }
            let place = find(s.offset, s.rest.as_ref());
            Some(match s.what {
                Use::Read(ty, signed) => match place {
                    Some((e, f)) if f.ty == read_ty(&ty, signed) => e,
                    // the same bits with the other sign
                    Some((e, f))
                        if (f.ty.bits() == ty.bits() || f.ty == Ty::Ptr && ty.bits() == 64)
                            && !matches!(ty, Ty::Other(_) | Ty::Ptr)
                            && !matches!(f.ty, Ty::Other(_)) =>
                    {
                        Expr::Cast {
                            ty,
                            signed,
                            e: Box::new(e),
                        }
                    }
                    Some((e, f))
                        if s.rest.is_none() && f.len.is_none() && is_part(s.offset, &f.ty, &ty) =>
                    {
                        Expr::Cast {
                            ty,
                            signed,
                            e: Box::new(e),
                        }
                    }
                    Some(_)
                        if s.rest.is_none()
                            && let Some((e, own)) = other(s.offset, &ty) =>
                    {
                        match own == read_ty(&ty, signed) {
                            true => e,
                            false => Expr::Cast {
                                ty,
                                signed,
                                e: Box::new(e),
                            },
                        }
                    }
                    Some((e, _)) if s.rest.is_none() => Expr::Deref {
                        ptr: Box::new(cast(
                            Ty::Other(format!("{} *", ty.c(signed))),
                            Expr::AddrOf(Box::new(e)),
                        )),
                        ty,
                        signed,
                    },
                    _ => Expr::Deref {
                        ty,
                        signed,
                        ptr: Box::new(raw(s.offset, s.rest)),
                    },
                },
                Use::Write(ty) => match place {
                    Some((e, f))
                        if f.ty.bits() == ty.bits()
                            && ty != Ty::Ptr
                            && matches!(ty, Ty::Other(_)) == matches!(f.ty, Ty::Other(_)) =>
                    {
                        Expr::AddrOf(Box::new(e))
                    }
                    Some(_)
                        if s.rest.is_none()
                            && let Some((e, _)) = other(s.offset, &ty) =>
                    {
                        Expr::AddrOf(Box::new(e))
                    }
                    Some((e, _)) if s.rest.is_none() => cast(
                        Ty::Other(format!("{} *", ty.c(ty.bits() > 8))),
                        Expr::AddrOf(Box::new(e)),
                    ),
                    _ => raw(s.offset, s.rest),
                },
                Use::Address(ty) => {
                    // the number of the frame and a pointer variable made a pointer
                    let ty = s.rest.as_ref().and_then(|r| pointer(r, &vars)).or(ty);
                    let (address, of) = match place {
                        // an array stands for its address
                        Some((Expr::Index(a, i), f)) if *i == Expr::Int(0) => (*a, Some(f)),
                        Some((Expr::Index(a, i), f)) if f.size() == 1 && s.rest.is_some() => {
                            (Expr::Bin(BinOp::Add, a, i), Some(f))
                        }
                        Some((e, f)) => (Expr::AddrOf(Box::new(e)), Some(f)),
                        None => (raw(s.offset, s.rest), None),
                    };
                    let points = of.map(|f| f.ty);
                    match ty {
                        Some(Ty::Ptr) if s.whole => address,
                        Some(ty) => {
                            let same = match target(&ty) {
                                Some(t) => points.is_some_and(|p| {
                                    p == t || (scalar(&p) == Some(1) && scalar(&t) == Some(1))
                                }),
                                None => false,
                            };
                            if same && s.whole {
                                address
                            } else {
                                cast(ty, address)
                            }
                        }
                        None => match points {
                            Some(p) if scalar(&p) != Some(1) || !s.whole => {
                                cast(Ty::Other("char *".into()), address)
                            }
                            _ => address,
                        },
                    }
                }
            })
        },
    }
    .stmts(&mut body);
    if !pieces.is_empty() {
        for s in &mut body {
            s.each_expr_mut(&mut |e| e.walk_mut(&mut |x| through(x)));
        }
        // the type of the pointer that a field holds
        let pointer_at = |ptr: &Expr| -> Option<Ty> {
            let Expr::AddrOf(x) = ptr else { return None };
            let Expr::Member(of, name) = &**x else {
                return None;
            };
            let piece = pieces.iter().find(|(k, _)| **of == member(**k))?.1;
            piece.of.field_type(name).filter(crate::proto::is_pointer)
        };
        convert(&mut body, &pointer_at, &vars);
    }
    let views = views.into_inner();
    let single = fields.iter().filter(|(_, f)| f.len.is_none());
    let names = single
        .map(|(k, f)| (format!("{array}.field_{k:x}"), &f.ty))
        .chain((views.iter()).map(|((k, name), ty)| (format!("{array}.field_{k:x}_{name}"), ty)))
        .filter(|(_, ty)| matches!(ty, Ty::Int(64) | Ty::UInt(64)))
        .map(|(name, _)| name)
        .collect();
    let held: HashMap<String, Ty> = crate::held::choose(&mut body, names, &vars)
        .into_iter()
        .collect();
    f.body = body;

    let mut text = String::from(if wide {
        // read and written 16 bytes at a time
        "struct __attribute__((aligned(16))) {\n"
    } else {
        "struct {\n"
    });
    let mut end = 0;
    let mut starts: Vec<i128> = fields.keys().chain(pieces.keys()).copied().collect();
    starts.sort_unstable();
    for k in &starts {
        if *k > end {
            text += &format!("        uint8_t gap_{end:x}[{:#x}];\n", k - end);
        }
        if let Some(piece) = pieces.get(k) {
            text += &format!("        struct {} field_{k:x};\n", piece.of.name);
            end = k + piece.size;
            continue;
        }
        let f = &fields[k];
        let declared = |name: &str, ty: &Ty| {
            let ty = held.get(&format!("{array}.{name}")).unwrap_or(ty).c(true);
            match ty.ends_with('*') {
                true => format!("{ty}{name};\n"),
                false => format!("{ty} {name};\n"),
            }
        };
        end = f.end(*k);
        if let Some(n) = f.len {
            text += &format!("        {} field_{k:x}[{n:#x}];\n", f.ty.c(true));
            continue;
        }
        let mut all = declared(&format!("field_{k:x}"), &f.ty);
        for ((_, name), ty) in views.range((*k, "")..(k + 1, "")) {
            all += &format!(
                "            {}",
                declared(&format!("field_{k:x}_{name}"), ty)
            );
            end = end.max(k + scalar(ty).unwrap_or(1));
        }
        text += &match all.lines().count() {
            1 => format!("        {all}"),
            _ => format!("        union {{\n            {all}        }};\n"),
        };
    }
    if size > end {
        text += &format!("        uint8_t gap_{end:x}[{:#x}];\n", size - end);
    }
    text += "    }";
    for (n, t) in &mut f.locals {
        if n == array {
            *t = Ty::Other(std::mem::take(&mut text));
        }
    }
}

/// Convert what is stored where `pointer_at` says that a pointer is.
fn convert(
    body: &mut [Stmt],
    pointer_at: &dyn Fn(&Expr) -> Option<Ty>,
    vars: &HashMap<String, Ty>,
) {
    for s in body {
        if let Stmt::Store { ptr, val, .. } = s
            && let Some(to) = pointer_at(ptr)
        {
            while let Expr::Cast { ty, e, .. } = val
                && matches!(ty, Ty::Int(64) | Ty::UInt(64) | Ty::Ptr)
            {
                *val = std::mem::replace(&mut **e, Expr::Undef);
            }
            let same = match val {
                Expr::Int(0) => true,
                Expr::Var(v) => vars.get(v).is_some_and(|t| *t == Ty::Ptr || *t == to),
                Expr::Cast { ty, .. } => *ty == to,
                _ => false,
            };
            if !same {
                let e = Box::new(std::mem::replace(val, Expr::Undef));
                let (ty, signed) = (to, true);
                *val = Expr::Cast { ty, signed, e };
            }
        }
        for b in s.blocks_mut() {
            convert(b, pointer_at, vars);
        }
    }
}

/// `(&frame.field_30)->x` is `frame.field_30.x`.
fn through(e: &mut Expr) {
    if let Expr::Field(base, name) = e
        && let Expr::AddrOf(of) = &mut **base
    {
        let of = std::mem::replace(&mut **of, Expr::Undef);
        let member = Expr::Member(Box::new(of), std::mem::take(name));
        *e = Expr::AddrOf(Box::new(member));
    }
}

/// What `ty` is as another member of a union: its type, and how the name ends.
fn view(ty: &Ty) -> Option<(Ty, &'static str)> {
    Some(match ty {
        Ty::Int(8) | Ty::UInt(8) => (Ty::UInt(8), "char"),
        Ty::Int(16) | Ty::UInt(16) => (Ty::Int(16), "short"),
        Ty::Int(32) | Ty::UInt(32) => (Ty::Int(32), "int"),
        Ty::Int(64) | Ty::UInt(64) => (Ty::Int(64), "long"),
        Ty::Other(t) if t == "float" => (ty.clone(), "float"),
        Ty::Other(t) if t == "double" => (ty.clone(), "double"),
        _ => return None,
    })
}

/// The type of the pointer variable that the sum `e` starts from.
fn pointer(e: &Expr, vars: &HashMap<String, Ty>) -> Option<Ty> {
    match e {
        Expr::Var(v) => vars.get(v).filter(|t| crate::proto::is_pointer(t)).cloned(),
        Expr::Bin(BinOp::Add, a, b) => pointer(a, vars).or_else(|| pointer(b, vars)),
        Expr::Bin(BinOp::Sub, a, _) => pointer(a, vars),
        _ => None,
    }
}

/// What is added to the address of the frame, as a number: the variable that counts may be
/// declared as a pointer.
fn number(e: Expr, vars: &HashMap<String, Ty>) -> Expr {
    match e {
        Expr::Var(v) if vars.get(&v).is_some_and(crate::proto::is_pointer) => Expr::Cast {
            ty: Ty::Int(64),
            signed: true,
            e: Box::new(Expr::Var(v)),
        },
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b) => {
            Expr::bin(op, number(*a, vars), number(*b, vars))
        }
        Expr::Cast { ty, e, .. } if crate::proto::is_pointer(&ty) => Expr::Cast {
            ty: Ty::Int(64),
            signed: true,
            e,
        },
        Expr::PtrAdd(a, b) => Expr::bin(BinOp::Add, number(*a, vars), number(*b, vars)),
        e => e,
    }
}
