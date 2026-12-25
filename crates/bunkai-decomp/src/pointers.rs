//! Declare the variables that hold addresses as pointers to what is there.
//!
//! To the lifter an address is a number, and every use of it says again what it is:
//!
//! ```text
//! long v1 = *(long *)(a1 + (i << 3));     char *v1 = a1[i];
//! n = strlen((char *)v1);                 n = strlen(v1);
//! *(unsigned char *)(v1 + n) = 0;         v1[n] = 0;
//! ```
//!
//! Which type a variable has is not written anywhere, but the uses speak for one: what is
//! read and written through it, the variables it is copied from and to, and the parameters
//! and results of the calls it meets. So the type is the one the C text needs the fewest
//! casts with, counted with the casts [`crate::legalize`] puts in. Variables joined by
//! copies are tried together first, as declaring only one of them moves the cast to the copy.
//!
//! No choice changes what the function does: where the type does not fit, a cast stays.
//! C counts in elements and the machine in bytes, so what is added to such a variable is
//! divided by the size of an element, or added to it as a `char *`.
//!
//! The variables that point to structures have their type already (see [`crate::structs`]).

use crate::ast::{BinOp, Expr, Function, Stmt, Ty};
use crate::datamodel::DataModel;
use crate::legalize::{Env, Kind, Pass};
use crate::proto::pointee_size;
use crate::stack::read_ty;
use std::collections::{BTreeSet, HashMap, HashSet};

/// The result of the function, among its variables.
const RESULT: &str = "return";

/// How many types are tried for a variable, those that are asked for most often.
const CANDIDATES: usize = 5;

/// How often all variables are looked at again, as one choice changes the next.
const ROUNDS: usize = 3;

/// `t` spelled with the widths in place of the C names that depend on the target
/// (`const long *` is `int64_t *`), or `None` if it is no pointer to declare a variable with.
fn canonical(t: &Ty, model: &DataModel) -> Option<Ty> {
    let s = match t {
        Ty::Ptr => return Some(Ty::Ptr),
        Ty::Other(s) => s.replace("const ", ""),
        _ => return None,
    };
    let base = s.trim_end_matches(['*', ' ']);
    let stars = s[base.len()..].matches('*').count();
    if stars == 0
        || base == "function"
        || !base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ' ')
    {
        return None;
    }
    if base == "void" && stars == 1 {
        return Some(Ty::Ptr);
    }
    let int = |bits: u32, signed: bool| format!("{}int{bits}_t", if signed { "" } else { "u" });
    let base = match base {
        "signed char" => int(8, true),
        "unsigned char" => int(8, false),
        "short" => int(model.short, true),
        "unsigned short" => int(model.short, false),
        "int" => int(model.int, true),
        "unsigned" | "unsigned int" => int(model.int, false),
        "long" => int(model.long, true),
        "unsigned long" => int(model.long, false),
        "long long" => int(model.long_long, true),
        "unsigned long long" => int(model.long_long, false),
        s => s.to_string(),
    };
    Some(Ty::Other(format!("{base} {}", "*".repeat(stars))))
}

/// The pointer to what is read or written as `t`.
fn pointer_to(t: &Ty, model: &DataModel) -> Option<Ty> {
    let s = match t {
        Ty::Int(b @ (8 | 16 | 32 | 64)) => format!("int{b}_t *"),
        Ty::UInt(b @ (8 | 16 | 32 | 64)) => format!("uint{b}_t *"),
        Ty::Ptr => "void **".into(),
        Ty::Other(s) if matches!(s.as_str(), "float" | "double") => format!("{s} *"),
        Ty::Other(s) if s.ends_with('*') => format!("{s}*"),
        _ => return None,
    };
    canonical(&Ty::Other(s), model)
}

/// What a variable declared as a pointer points to, if its size is known.
#[derive(Clone)]
struct Element {
    ty: Ty,
    bytes: i128,
}

impl Element {
    fn of(t: &Ty, model: &DataModel) -> Option<Element> {
        let bytes = i128::from(pointee_size(t, model)?);
        let Ty::Other(s) = t else { return None };
        let to = s.strip_suffix('*')?.trim_end().trim_start_matches("const ");
        let bits = bytes as u32 * 8;
        let ty = if to == "void *" {
            Ty::Ptr
        } else if to.ends_with('*') || matches!(to, "float" | "double") {
            Ty::Other(to.into())
        } else if to == "char" && !model.char_signed {
            // read as it is only where that does not change with the compiler: recompiled for
            // another target, `char` may have a sign
            Ty::Other("char".into())
        } else if to.starts_with('u') {
            Ty::UInt(bits)
        } else {
            Ty::Int(bits)
        };
        Some(Element { ty, bytes })
    }

    fn is_pointer(&self) -> bool {
        matches!(&self.ty, Ty::Ptr) || matches!(&self.ty, Ty::Other(s) if s.ends_with('*'))
    }

    /// Does a read of `ty` read an element?
    fn read_as(&self, ty: &Ty, signed: bool) -> bool {
        let word = i128::from(ty.bits()) == self.bytes * 8;
        read_ty(ty, signed) == self.ty
            || (self.is_pointer() && word && matches!(ty, Ty::Int(_) | Ty::UInt(_) | Ty::Ptr))
    }

    /// Does a write of `ty` write an element? The sign does not matter.
    fn written_as(&self, ty: &Ty) -> bool {
        let char = self.ty == Ty::Other("char".into()) && ty.bits() == 8;
        char || self.read_as(ty, true) || self.read_as(ty, false)
    }
}

/// The variables that are given a pointer type, with what they point to.
type Typed = HashMap<String, Option<Element>>;

/// The terms of a sum.
pub(crate) fn terms<'a>(e: &'a Expr, out: &mut Vec<&'a Expr>) {
    match e {
        Expr::Bin(BinOp::Add, a, b) | Expr::PtrAdd(a, b) => {
            terms(a, out);
            terms(b, out);
        }
        e => out.push(e),
    }
}

/// `bytes` counted in elements of `size` bytes.
pub(crate) fn elements(bytes: &Expr, size: i128) -> Option<Expr> {
    // the index converts by itself: `v[i]`, not `v[(long)i]`
    let plain = |e: &Expr| match e {
        Expr::Cast {
            ty: Ty::Int(64),
            signed: true,
            e,
        } if matches!(**e, Expr::Var(_)) => (**e).clone(),
        e => e.clone(),
    };
    if size == 1 {
        return Some(bytes.clone());
    }
    let times = |x: &Expr, k: i128| {
        (k % size == 0).then(|| match k / size {
            1 => plain(x),
            n if n.count_ones() == 1 && n > 0 => Expr::bin(
                BinOp::Shl,
                x.clone(),
                Expr::Int(i128::from(n.trailing_zeros())),
            ),
            n => Expr::bin(BinOp::Mul, x.clone(), Expr::Int(n)),
        })
    };
    match bytes {
        Expr::Int(k) => (k % size == 0).then(|| Expr::Int(k / size)),
        Expr::Bin(BinOp::And, x, m) => {
            let Expr::Int(m) = **m else { return None };
            masked(x, m, size)
        }
        Expr::Cast { .. } if let Some(e) = crate::scale::extended_mask(bytes) => elements(e, size),
        e => match (crate::scale::linear(e), e) {
            ((_, 1), Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b)) => {
                Some(Expr::bin(*op, elements(a, size)?, elements(b, size)?))
            }
            ((_, 1), _) => None,
            ((x, k), _) => times(&x, k),
        },
    }
}

/// `x & m` counted in elements of `size` bytes: `i << 2 & 0x3c` is `i & 0xf` of 4.
fn masked(x: &Expr, m: i128, size: i128) -> Option<Expr> {
    if m <= 0 || m % size != 0 || size.count_ones() != 1 {
        return None;
    }
    let by = i128::from(size.trailing_zeros());
    let Expr::Bin(op, y, s) = x else { return None };
    let Expr::Int(s @ 0..32) = **s else {
        return None;
    };
    let index = match op {
        BinOp::Shl if s == by => (**y).clone(),
        BinOp::Shl if s > by => Expr::bin(BinOp::Shl, (**y).clone(), Expr::Int(s - by)),
        BinOp::LShr | BinOp::AShr if s + by < 32 => {
            Expr::bin(*op, (**y).clone(), Expr::Int(s + by))
        }
        _ => return None,
    };
    Some(Expr::bin(BinOp::And, index, Expr::Int(m >> by)))
}

/// `e` as an element of a variable of `typed`: the variable, what it points to and the index.
fn place(e: &Expr, typed: &Typed) -> Option<(String, Element, Expr)> {
    let known = |e: &Expr| match e {
        Expr::Var(v) => typed.get(v).cloned(),
        _ => None,
    };
    match element_in(e, &known)? {
        (Expr::Var(v), element, index) => Some((v, element, index)),
        _ => None,
    }
}

/// `e` as an element of an array: the pointer, what it points to and the index. `known` tells
/// what a pointer points to (`None`: something of unknown size).
fn element_in(
    e: &Expr,
    known: &dyn Fn(&Expr) -> Option<Option<Element>>,
) -> Option<(Expr, Element, Expr)> {
    let mut all = vec![];
    terms(e, &mut all);
    let mut base = None;
    for (i, t) in all.iter().enumerate() {
        if let Some(element) = known(t)
            // two pointers are not added: one of them is an index then, and which is unknown
            && base.replace((i, *t, element)).is_some()
        {
            return None;
        }
    }
    let (at, pointer, element) = base?;
    let element = element?;
    let mut index: Option<Expr> = None;
    let mut constant = 0;
    for (_, t) in all.iter().enumerate().filter(|(i, _)| *i != at) {
        match elements(t, element.bytes)? {
            Expr::Int(k) => constant += k,
            t => {
                index = Some(match index {
                    Some(i) => Expr::bin(BinOp::Add, i, t),
                    None => t,
                });
            }
        }
    }
    let index = match (index, constant) {
        (Some(i), 0) => i,
        (Some(i), k) if k < 0 => Expr::bin(BinOp::Sub, i, Expr::Int(-k)),
        (Some(i), k) => Expr::bin(BinOp::Add, i, Expr::Int(k)),
        (None, k) => Expr::Int(k),
    };
    Some((pointer.clone(), element, index))
}

fn element_at(v: String, index: Expr) -> Expr {
    element_of(Expr::Var(v), index)
}

fn element_of(pointer: Expr, index: Expr) -> Expr {
    let p = Box::new(pointer);
    match index {
        Expr::Int(0) => Expr::Pointee(p),
        i => Expr::Index(p, Box::new(i)),
    }
}

/// Write what is read and written through the pointers that fields and global variables hold and
/// functions return as what they are declared to point to: `*(int *)(v->field_8 + 4)` as
/// `v->field_8[1]`, `*(int *)__errno_location()` as `*__errno_location()`.
fn through_fields(f: &mut Function, env: &Env) {
    let mut body = std::mem::take(&mut f.body);
    {
        let pass = Pass::new(f, env);
        let known = |e: &Expr| {
            let t = pass.pointer_type(e)?;
            crate::proto::is_pointer(&t).then(|| match e {
                Expr::Var(_) => None,
                _ => Element::of(&t, &env.model),
            })
        };
        // a field of the structure that an element of an array of pointers points to
        let field = |ptr: &Expr| {
            let mut all = vec![];
            terms(ptr, &mut all);
            let (at, base) = match all[..] {
                [base] => (0, base),
                [base, Expr::Int(k)] => (u64::try_from(*k).ok()?, base),
                _ => return None,
            };
            if !matches!(base, Expr::Pointee(_) | Expr::Index(..)) {
                return None;
            }
            let name = pass.field_of(&pass.pointer_type(base)?, |st| {
                let f = st.fields.iter().find(|f| f.offset == at)?;
                Some((f.name.clone(), f.bits))
            });
            let (name, bits) = name?;
            Some((Expr::Field(Box::new(base.clone()), name), bits))
        };
        for s in &mut body {
            through(s, &known, &field);
        }
    }
    f.body = body;
}

/// Visit `e` after what it is made of.
fn inner_first(e: &mut Expr, f: &mut dyn FnMut(&mut Expr)) {
    e.children_mut(&mut |x| inner_first(x, f));
    f(e);
}

fn through(
    s: &mut Stmt,
    known: &dyn Fn(&Expr) -> Option<Option<Element>>,
    field: &dyn Fn(&Expr) -> Option<(Expr, u32)>,
) {
    s.each_expr_shallow_mut(&mut |e| {
        inner_first(e, &mut |x| {
            let Expr::Deref { ty, signed, ptr } = x else {
                return;
            };
            if let Some((p, element, index)) = element_in(ptr, known)
                && element.read_as(ty, *signed)
            {
                *x = element_of(p, index);
            } else if let Some((place, bits)) = field(ptr)
                && ty.bits() == bits
            {
                **ptr = place;
            }
        });
    });
    if let Stmt::Store { ty, ptr, .. } = s
        && let Some((p, element, index)) = element_in(ptr, known)
        && element.written_as(ty)
    {
        *ptr = Expr::AddrOf(Box::new(element_of(p, index)));
        *ty = element.ty;
    } else if let Stmt::Store { ty, ptr, .. } = s
        && let Some((place, bits)) = field(ptr)
        && ty.bits() == bits
    {
        *ptr = place;
    }
    for b in s.blocks_mut() {
        b.iter_mut().for_each(|s| through(s, known, field));
    }
}

/// Does `e` stand alone where a pointer to elements would be counted in them?
fn counted(e: &Expr, typed: &Typed) -> bool {
    matches!(e, Expr::Var(v) if matches!(typed.get(v), Some(Some(x)) if x.bytes > 1))
}

fn as_bytes(e: &mut Expr) {
    let inner = std::mem::replace(e, Expr::Undef);
    *e = Expr::Cast {
        ty: Ty::Other("char *".into()),
        signed: true,
        e: Box::new(inner),
    };
}

/// Write one expression node as the types of `typed` allow.
fn node(e: &mut Expr, typed: &Typed, model: &DataModel) {
    let address = |t: &Ty| matches!(t, Ty::Int(b) | Ty::UInt(b) if *b == model.pointer);
    // `(unsigned int)*(int *)p` reads an `unsigned int`
    if let Expr::Cast { ty, signed, e: x } = e
        && let Expr::Deref { ty: read, ptr, .. } = &**x
        && matches!((&*ty, read), (Ty::Int(a), Ty::Int(b)) if a == b)
        && let Some((v, element, index)) = place(ptr, typed)
        && element.read_as(ty, *signed)
    {
        *e = element_at(v, index);
        return;
    }
    match e {
        Expr::Deref { ty, signed, ptr } => {
            if let Some((v, element, index)) = place(ptr, typed)
                && element.read_as(ty, *signed)
            {
                *e = element_at(v, index);
            }
        }
        Expr::Bin(BinOp::Add, ..) | Expr::PtrAdd(..) => {
            if let Some((v, _, index)) = place(e, typed) {
                *e = match index {
                    Expr::Int(0) => Expr::Var(v),
                    Expr::Int(k) if k < 0 => Expr::bin(BinOp::Sub, Expr::Var(v), Expr::Int(-k)),
                    i => Expr::bin(BinOp::Add, Expr::Var(v), i),
                };
            } else if let Expr::Bin(_, a, b) = e {
                for x in [a, b] {
                    if counted(x, typed) {
                        as_bytes(x);
                    }
                }
            }
        }
        Expr::Bin(BinOp::Sub, a, b) => {
            if counted(a, typed) {
                match &mut **b {
                    Expr::Var(_) => as_bytes(a),
                    b => match elements(b, typed_size(a, typed)) {
                        Some(k) => *b = k,
                        None => as_bytes(a),
                    },
                }
            }
        }
        // two addresses are compared as they are
        Expr::Bin(BinOp::ULt | BinOp::ULe | BinOp::UGt | BinOp::UGe, a, b) => {
            let bare = |e: &Expr| match e {
                Expr::Cast { ty, e, .. } if address(ty) => match &**e {
                    Expr::Var(v) if typed.contains_key(v) => Some(v.clone()),
                    _ => None,
                },
                _ => None,
            };
            if let (Some(x), Some(y)) = (bare(a), bare(b)) {
                (**a, **b) = (Expr::Var(x), Expr::Var(y));
            }
        }
        _ => {}
    }
}

fn typed_size(e: &Expr, typed: &Typed) -> i128 {
    match e {
        Expr::Var(v) => typed.get(v).and_then(|x| x.as_ref()).map_or(1, |x| x.bytes),
        _ => 1,
    }
}

/// Write `s` and the statements in it as the types of `typed` allow.
fn rewrite(s: &mut Stmt, typed: &Typed, model: &DataModel) {
    if let Stmt::Store { ty, ptr, .. } = s
        && let Some((v, element, index)) = place(ptr, typed)
        && element.written_as(ty)
    {
        *ptr = Expr::AddrOf(Box::new(element_at(v, index)));
        *ty = element.ty;
    }
    let each = |e: &mut Expr| e.walk_mut(&mut |x| node(x, typed, model));
    match s {
        Stmt::Assign(_, e)
        | Stmt::Results(_, e)
        | Stmt::Expr(e)
        | Stmt::Defer(e)
        | Stmt::If { cond: e, .. }
        | Stmt::While { cond: e, .. }
        | Stmt::DoWhile { cond: e, .. }
        | Stmt::Switch { value: e, .. }
        | Stmt::Synchronized { lock: e, .. }
        | Stmt::Return(Some(e))
        | Stmt::Throw(e) => each(e),
        Stmt::Store { ptr, val, .. } => {
            each(ptr);
            each(val);
        }
        _ => {}
    }
    for b in s.blocks_mut() {
        b.iter_mut().for_each(|s| rewrite(s, typed, model));
    }
}

/// `s` without the statements in it, if it has an expression of its own.
pub(crate) fn shallow(s: &Stmt) -> Option<Stmt> {
    Some(match s {
        Stmt::If { cond: e, .. } | Stmt::While { cond: e, .. } | Stmt::DoWhile { cond: e, .. } => {
            Stmt::While {
                cond: e.clone(),
                body: vec![],
            }
        }
        Stmt::Switch { value, .. } => Stmt::Switch {
            value: value.clone(),
            cases: vec![],
        },
        Stmt::Assign(..)
        | Stmt::Results(..)
        | Stmt::Store { .. }
        | Stmt::Expr(_)
        | Stmt::Return(Some(_)) => s.clone(),
        _ => return None,
    })
}

/// The casts `e` is printed with.
fn casts(e: &Expr) -> usize {
    let mut n = 0;
    e.walk(&mut |x| {
        n += usize::from(match x {
            Expr::Cast { ty, e, .. } => match &**e {
                Expr::Int(_) => false,
                // printed as one
                Expr::Deref { ty: read, ptr, .. } => {
                    ty.bits() != read.bits() || matches!(**ptr, Expr::Field(..))
                }
                _ => true,
            },
            Expr::Deref { ptr, .. } => !matches!(**ptr, Expr::Field(..) | Expr::AddrOf(_)),
            Expr::PtrAdd(..) => true,
            _ => false,
        });
    });
    n
}

pub(crate) fn casts_in(s: &Stmt) -> usize {
    let mut n = match s {
        Stmt::Store { ptr, .. } => usize::from(!matches!(ptr, Expr::Field(..) | Expr::AddrOf(_))),
        _ => 0,
    };
    s.each_expr_shallow(&mut |e| n += casts(e));
    n
}

/// The variable `e` is a place in, or a copy of: the only one in the sum that does not count.
fn base<'a>(e: &'a Expr, counters: &HashSet<String>) -> Option<&'a String> {
    let mut all = vec![];
    terms(e, &mut all);
    let mut found = None;
    for t in all {
        if let Expr::Var(v) = t
            && !counters.contains(v)
            && found.replace(v).is_some()
        {
            return None;
        }
    }
    found
}

/// The variables that count from a constant: `v = 0`, and later `v = v + 1`. They are added
/// to addresses, but are none, and C does not define what adding to a null pointer gives.
fn counters(stmts: &[Stmt]) -> HashSet<String> {
    // variable -> the variables that are set to it (`true`: to a sum with it)
    let mut set_to: HashMap<&str, Vec<(&str, bool)>> = HashMap::new();
    let mut work: Vec<(&str, bool)> = vec![];
    for s in stmts {
        let Stmt::Assign(v, e) = s else { continue };
        let mut sides = vec![e];
        while let Some(e) = sides.pop() {
            match e {
                Expr::Cond(_, x, y) => sides.extend([&**x, &**y]),
                Expr::Int(_) => work.push((v, false)),
                Expr::Var(w) => set_to.entry(w).or_default().push((v, false)),
                Expr::Bin(BinOp::Add | BinOp::Sub, ..) | Expr::PtrAdd(..) => {
                    let mut all = vec![];
                    match e {
                        Expr::Bin(BinOp::Sub, a, _) => terms(a, &mut all),
                        e => terms(e, &mut all),
                    }
                    let mut vars = all.iter().filter_map(|t| match t {
                        Expr::Var(w) => Some(w),
                        _ => None,
                    });
                    // the sum of two variables may be an address and what is added to it
                    if let (Some(w), None) = (vars.next(), vars.next()) {
                        set_to.entry(w).or_default().push((v, true));
                    }
                }
                _ => {}
            }
        }
    }
    let mut seen: HashSet<(&str, bool)> = HashSet::new();
    while let Some((v, counts)) = work.pop() {
        if seen.insert((v, counts)) {
            for &(w, sum) in set_to.get(v).map_or(&[][..], Vec::as_slice) {
                work.push((w, counts || sum));
            }
        }
    }
    seen.into_iter()
        .filter(|x| x.1)
        .map(|x| x.0.to_string())
        .collect()
}

struct Search<'a> {
    pass: Pass<'a>,
    /// the variables a type is looked for, with the type they have without one
    plain: HashMap<String, Ty>,
    /// in the order they are declared
    order: Vec<String>,
    typed: Typed,
    result: Ty,
    counters: HashSet<String>,
    /// the variables that point into the stack frame
    on_frame: HashSet<String>,
    stmts: Vec<Stmt>,
    /// variable -> the statements it is in
    uses: HashMap<String, Vec<usize>>,
    /// the casts of each statement as the types are now
    cost: Vec<usize>,
}

impl Search<'_> {
    fn model(&self) -> DataModel {
        self.pass.env.model
    }

    fn type_of(&self, v: &str) -> &Ty {
        if v == RESULT {
            &self.result
        } else {
            &self.pass.vars[v]
        }
    }

    fn set(&mut self, v: &str, t: Ty) {
        if v == RESULT {
            self.result = t;
            return;
        }
        if t == self.plain[v] {
            self.typed.remove(v);
        } else {
            self.typed
                .insert(v.to_string(), Element::of(&t, &self.pass.env.model));
        }
        self.pass.vars.insert(v.to_string(), t);
    }

    /// Statement `i` as it is with the types of now.
    fn legal(&self, i: usize) -> Vec<Stmt> {
        let mut s = self.stmts[i].clone();
        rewrite(&mut s, &self.typed, &self.model());
        let mut body = vec![s];
        self.pass.stmts(&mut body, &self.result);
        body
    }

    fn cost_of(&self, i: usize) -> usize {
        self.legal(i).iter().map(casts_in).sum()
    }

    /// Take the types of now if they need fewer casts in `stmts`, or as many when `even`.
    fn better(&mut self, stmts: &[usize], even: bool) -> bool {
        let new: Vec<usize> = stmts.iter().map(|&i| self.cost_of(i)).collect();
        let old: usize = stmts.iter().map(|&i| self.cost[i]).sum();
        let sum: usize = new.iter().sum();
        let taken = sum < old || (even && sum == old);
        if taken {
            for (&i, n) in stmts.iter().zip(new) {
                self.cost[i] = n;
            }
        }
        taken
    }

    /// The types the uses of `v` ask for, most often asked for first, and whether each is
    /// one read or written through it.
    fn candidates(&self, v: &str) -> Vec<(Ty, bool)> {
        let model = self.model();
        let mut found: Vec<(Ty, usize, bool)> = vec![];
        let mut add = |t: Option<Ty>, access: bool| {
            let Some(t) = t.and_then(|t| canonical(&t, &model)) else {
                return;
            };
            // the pieces of the frame are found later, from what is added to its address: that
            // is to stay in bytes
            if self.on_frame.contains(v) && pointee_size(&t, &model).is_some_and(|n| n > 1) {
                return;
            }
            match found.iter_mut().find(|f| f.0 == t) {
                Some(f) => {
                    f.1 += 1;
                    f.2 |= access;
                }
                None => found.push((t, 1, access)),
            }
        };
        let is_v = |e: &Expr| base(e, &self.counters).is_some_and(|b| b == v);
        for &i in self.uses.get(v).map_or(&[][..], Vec::as_slice) {
            let s = &self.stmts[i];
            if let Stmt::Store { ty, ptr, .. } = s
                && is_v(ptr)
            {
                add(pointer_to(&read_ty(ty, ty.bits() > 8), &model), true);
            }
            s.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| {
                    if let Expr::Deref { ty, signed, ptr } = x
                        && is_v(ptr)
                    {
                        add(pointer_to(&read_ty(ty, *signed), &model), true);
                    }
                });
            });
            // what the other side of a copy, a comparison or a call is
            let pointer = |k: Kind| match k {
                Kind::Ptr(to) if to == "void" => Some(Ty::Ptr),
                Kind::Ptr(to) => Some(Ty::Other(format!("{to} *"))),
                _ => None,
            };
            for s in self.legal(i) {
                if let Stmt::Assign(w, e) = &s
                    && w == v
                {
                    let mut e = uncast(e, model.pointer).clone();
                    add(pointer(self.pass.value(&mut e)), false);
                }
                if let Stmt::Return(Some(e)) = &s
                    && v == RESULT
                {
                    let mut e = uncast(e, model.pointer).clone();
                    add(pointer(self.pass.value(&mut e)), false);
                }
                if let Stmt::Store { ty, ptr, val } = &s {
                    // a pointer is stored there
                    let place = match ptr {
                        Expr::AddrOf(x) => match &**x {
                            Expr::Index(p, _) | Expr::Pointee(p) => p,
                            _ => ptr,
                        },
                        p => p,
                    };
                    if ty.bits() == model.pointer && is_v(place) {
                        let mut e = uncast(val, model.pointer).clone();
                        let k = pointer(self.pass.value(&mut e));
                        add(k.and_then(|t| pointer_to(&t, &model)), false);
                    }
                }
                s.each_expr_shallow(&mut |e| {
                    e.walk(&mut |x| match x {
                        Expr::Cast { ty, e, .. } => match &**e {
                            Expr::Var(w) if w == v => add(Some(ty.clone()), false),
                            Expr::Deref { ptr: p, .. } | Expr::Index(p, _) | Expr::Pointee(p)
                                if is_v(p) =>
                            {
                                add(pointer_to(ty, &model), false);
                            }
                            _ => {}
                        },
                        Expr::Bin(op, a, b) if op.negated().is_some() => {
                            for (a, b) in [(a, b), (b, a)] {
                                if matches!(uncast(a, model.pointer), Expr::Var(w) if w == v) {
                                    let mut e = uncast(b, model.pointer).clone();
                                    add(pointer(self.pass.value(&mut e)), false);
                                }
                            }
                        }
                        _ => {}
                    });
                });
            }
        }
        found.sort_by_key(|f| std::cmp::Reverse(f.1));
        found.truncate(CANDIDATES);
        found.into_iter().map(|(t, _, a)| (t, a)).collect()
    }

    /// The sets of variables that are copied to each other.
    fn groups(&self) -> Vec<Vec<String>> {
        let number: HashMap<&str, usize> = self
            .order
            .iter()
            .enumerate()
            .map(|(i, v)| (v.as_str(), i))
            .collect();
        let mut parent: Vec<usize> = (0..self.order.len()).collect();
        fn find(parent: &mut [usize], mut x: usize) -> usize {
            while parent[x] != x {
                parent[x] = parent[parent[x]];
                x = parent[x];
            }
            x
        }
        let mut join = |a: &str, b: &Expr| {
            let mut sides = vec![b];
            while let Some(e) = sides.pop() {
                if let Expr::Cond(_, x, y) = e {
                    sides.extend([&**x, &**y]);
                } else if let Some(w) = base(e, &self.counters)
                    && let (Some(&x), Some(&y)) = (number.get(a), number.get(w.as_str()))
                {
                    let (x, y) = (find(&mut parent, x), find(&mut parent, y));
                    parent[x.max(y)] = x.min(y);
                }
            }
        };
        for s in &self.stmts {
            match s {
                Stmt::Assign(v, e) => join(v, e),
                Stmt::Return(Some(e)) => join(RESULT, e),
                _ => {}
            }
            s.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| {
                    if let Expr::Bin(op, a, b) = x
                        && op.negated().is_some()
                        && let Expr::Var(v) = uncast(a, self.pass.env.model.pointer)
                    {
                        join(v, uncast(b, self.pass.env.model.pointer));
                    }
                });
            });
        }
        let mut out: Vec<Vec<String>> = vec![vec![]; self.order.len()];
        for (i, v) in self.order.iter().enumerate() {
            out[find(&mut parent, i)].push(v.clone());
        }
        out.retain(|g| g.len() > 1);
        out
    }

    /// Give the variables of `group` one type if that leaves fewer casts.
    fn together(&mut self, group: &[String]) {
        let mut asked: Vec<(Ty, usize)> = vec![];
        for v in group {
            for (t, _) in self.candidates(v) {
                match asked.iter_mut().find(|a| a.0 == t) {
                    Some(a) => a.1 += 1,
                    None => asked.push((t, 1)),
                }
            }
        }
        asked.sort_by_key(|a| std::cmp::Reverse(a.1));
        let stmts: Vec<usize> = group
            .iter()
            .filter_map(|v| self.uses.get(v))
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let wide = |t: &Ty| pointee_size(t, &self.pass.env.model).is_some_and(|n| n > 1);
        if group.iter().any(|v| self.on_frame.contains(v)) {
            asked.retain(|a| !wide(&a.0));
        }
        for (t, _) in asked.into_iter().take(CANDIDATES) {
            let before: Vec<Ty> = group.iter().map(|v| self.type_of(v).clone()).collect();
            let costs: Vec<usize> = stmts.iter().map(|&i| self.cost[i]).collect();
            for v in group {
                self.set(v, t.clone());
            }
            for &i in &stmts {
                self.cost[i] = self.cost_of(i);
            }
            // those that are better off as they were
            for (v, old) in group.iter().zip(&before) {
                if *old != t {
                    self.set(v, old.clone());
                    let own = self.uses.get(v).cloned().unwrap_or_default();
                    if !self.better(&own, false) {
                        self.set(v, t.clone());
                    }
                }
            }
            let new: usize = stmts.iter().map(|&i| self.cost[i]).sum();
            if new >= costs.iter().sum() {
                for (v, old) in group.iter().zip(before) {
                    self.set(v, old);
                }
                for (&i, n) in stmts.iter().zip(costs) {
                    self.cost[i] = n;
                }
            }
        }
    }

    /// Give `v` the type that leaves the fewest casts.
    fn alone(&mut self, v: &str) {
        let own = self.uses.get(v).cloned().unwrap_or_default();
        let mut types = self.candidates(v);
        types.push((self.plain[v].clone(), false));
        for (t, access) in types {
            let old = self.type_of(v).clone();
            if t == old {
                continue;
            }
            // what is there is worth saying even if the cast only moves
            let even = access && old == self.plain[v];
            self.set(v, t);
            if !self.better(&own, even) {
                self.set(v, old);
            }
        }
    }

    fn run(&mut self) {
        let groups = self.groups();
        // the variables whose uses changed since they were looked at
        let mut open: HashSet<String> = self.order.iter().cloned().collect();
        for _ in 0..ROUNDS {
            let before = self.pass.vars.clone();
            let result = self.result.clone();
            for g in groups.iter().filter(|g| g.iter().any(|v| open.contains(v))) {
                self.together(g);
            }
            for v in self.order.clone() {
                if open.contains(&v) {
                    self.alone(&v);
                }
            }
            open.clear();
            for v in &self.order {
                let same = if v == RESULT {
                    result == self.result
                } else {
                    before[v] == self.pass.vars[v]
                };
                for &i in self.uses.get(v).filter(|_| !same).into_iter().flatten() {
                    open.extend(self.stmts[i].defines().cloned());
                    self.stmts[i].each_expr_shallow(&mut |e| {
                        e.walk(&mut |x| {
                            if let Expr::Var(w) = x {
                                open.insert(w.clone());
                            }
                        });
                    });
                    if matches!(self.stmts[i], Stmt::Return(_)) {
                        open.insert(RESULT.into());
                    }
                }
            }
            if open.is_empty() {
                break;
            }
        }
    }
}

/// `e` without the casts that leave an address as it is: half of one is a number.
fn uncast(mut e: &Expr, pointer: u32) -> &Expr {
    while let Expr::Cast { e: x, ty, .. } = e
        && (crate::proto::is_pointer(ty) || ty.bits() >= pointer)
    {
        e = x;
    }
    e
}

/// Look for the types of the variables `chosen` picks by name.
fn search<'a>(f: &'a Function, env: &'a Env<'a>, chosen: &dyn Fn(&str) -> bool) -> Search<'a> {
    let address = |t: &Ty| matches!(t, Ty::Int(b) | Ty::UInt(b) if *b == env.model.pointer);
    let mut stmts: Vec<Stmt> = vec![];
    for s in &f.body {
        s.walk(&mut |x| stmts.extend(shallow(x)));
    }
    let counters = counters(&stmts);
    let frame = crate::stack::addresses(f);
    let mut plain = HashMap::new();
    let mut order = vec![];
    for (v, t) in f.params.iter().chain(&f.locals) {
        if chosen(v)
            && !counters.contains(v)
            // one place in the frame, which is shown in place of the variable
            && frame.get(v) != Some(&true)
            && (address(t) || *t == Ty::Ptr)
            && plain.insert(v.clone(), t.clone()).is_none()
        {
            order.push(v.clone());
        }
    }
    if chosen(RESULT) && address(&f.ret) {
        plain.insert(RESULT.into(), f.ret.clone());
        order.push(RESULT.into());
    }
    let mut uses: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, s) in stmts.iter().enumerate() {
        let mut add = |v: &String| {
            if plain.contains_key(v) {
                let u = uses.entry(v.clone()).or_default();
                if u.last() != Some(&i) {
                    u.push(i);
                }
            }
        };
        s.defines().for_each(&mut add);
        s.each_expr_shallow(&mut |e| {
            e.walk(&mut |x| {
                if let Expr::Var(v) = x {
                    add(v);
                }
            });
        });
        if matches!(s, Stmt::Return(Some(_))) {
            add(&RESULT.to_string());
        }
    }
    let mut search = Search {
        pass: Pass::new(f, env),
        plain,
        order,
        typed: HashMap::new(),
        result: f.ret.clone(),
        cost: vec![],
        counters,
        on_frame: frame.into_keys().collect(),
        stmts,
        uses,
    };
    if !search.order.is_empty() {
        search.cost = (0..search.stmts.len()).map(|i| search.cost_of(i)).collect();
        search.run();
    }
    search
}

/// The types `f` is declared with when its own code is all that is known: of its result,
/// and of each parameter (`None`: as it is).
pub fn signature(f: &Function, env: &Env) -> (Option<Ty>, Vec<Option<Ty>>) {
    let s = search(f, env, &|_| true);
    let new = |v: &str| {
        let plain = s.plain.get(v)?;
        let t = s.type_of(v);
        (t != plain).then(|| t.clone())
    };
    (new(RESULT), f.params.iter().map(|(v, _)| new(v)).collect())
}

/// Declare the variables of `f` as pointers where that leaves fewer casts, with its result
/// and parameters as [`signature`] chose them. To be followed by [`crate::legalize`].
pub fn declare(f: &mut Function, signature: &(Option<Ty>, Vec<Option<Ty>>), env: &Env) {
    declare_variables(f, signature, env);
    through_fields(f, env);
}

fn declare_variables(f: &mut Function, signature: &(Option<Ty>, Vec<Option<Ty>>), env: &Env) {
    let address =
        |t: &Ty| *t == Ty::Ptr || matches!(t, Ty::Int(b) | Ty::UInt(b) if *b == env.model.pointer);
    let mut typed = Typed::new();
    for ((v, t), new) in f.params.iter_mut().zip(&signature.1) {
        if let Some(new) = new
            // it may point to a structure
            && address(t)
        {
            *t = new.clone();
            typed.insert(v.clone(), Element::of(new, &env.model));
        }
    }
    if let Some(t) = &signature.0
        && address(&f.ret)
    {
        f.ret = t.clone();
    }
    for s in &mut f.body {
        rewrite(s, &typed, &env.model);
    }
    let locals: Vec<String> = f.locals.iter().map(|l| l.0.clone()).collect();
    let (vars, typed) = {
        let s = search(f, env, &|v| locals.iter().any(|l| l == v));
        (s.pass.vars, s.typed)
    };
    if typed.is_empty() {
        return;
    }
    for (v, t) in &mut f.locals {
        if typed.contains_key(v) {
            *t = vars[v].clone();
        }
    }
    for s in &mut f.body {
        rewrite(s, &typed, &env.model);
    }
}
