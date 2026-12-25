//! Make the types of a function agree, so that its C compiles.
//!
//! The structurer types variables from how they are used, and machine code uses
//! one register as an address here and as a number there. C refuses to mix the
//! two without a cast, so the casts are put in where it does: assignments,
//! arguments, results and operators. Nothing else changes.
//!
//! Pointer arithmetic needs care, because C counts in elements and the machine
//! in bytes. `p + k` is already in elements only where `p` is a variable of a
//! pointer type of known element size (see `retype` in `structure`); every other
//! pointer is taken as bytes.

use crate::ast::{BinOp, Expr, Function, Stmt, Struct, Ty, UnOp};
use crate::datamodel::DataModel;
use crate::proto::{self, Proto};
use crate::varargs;
use std::cell::RefCell;
use std::collections::HashMap;

/// What C makes of a value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Kind {
    Int(u32),
    /// a pointer, with what it points to (`char` for all kinds of bytes, `void`,
    /// `struct s1`, `char *`, ...)
    Ptr(String),
    Void,
    /// nothing is known; leave it alone
    Unknown,
}

/// The pointee of byte pointers, which C compilers mix freely.
const BYTES: &str = "char";

fn pointee(spelled: &str, model: &DataModel) -> String {
    let s = spelled.replace("const ", "");
    // one name for each type: `long` is `int64_t` where it has 64 bits
    let int = |bits: u32, u: &str| format!("{u}int{bits}_t");
    match s.trim() {
        "char" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" => BYTES.into(),
        "short" => int(model.short, ""),
        "unsigned short" => int(model.short, "u"),
        "int" => int(model.int, ""),
        "unsigned" | "unsigned int" => int(model.int, "u"),
        "long" => int(model.long, ""),
        "unsigned long" => int(model.long, "u"),
        "long long" => int(model.long_long, ""),
        "unsigned long long" => int(model.long_long, "u"),
        s => s.replace("* *", "**"),
    }
}

pub(crate) fn kind(t: &Ty, model: &DataModel) -> Kind {
    match t {
        Ty::Void => Kind::Void,
        Ty::Bool => Kind::Int(1),
        Ty::Int(b) | Ty::UInt(b) => Kind::Int(*b),
        Ty::Ptr => Kind::Ptr("void".into()),
        Ty::Other(s) => {
            let s = s.trim();
            // a comment the language profiles put in front of a type
            let s = s.rsplit_once("*/").map_or(s, |(_, rest)| rest.trim());
            if let Some(to) = s.strip_suffix('*') {
                Kind::Ptr(pointee(to.trim_end(), model))
            } else if let Some((element, _)) = s.split_once(" [") {
                // an array stands for the address of its first element
                Kind::Ptr(pointee(element, model))
            } else if proto::is_pointer(t) {
                Kind::Ptr("void".into())
            } else {
                match s {
                    varargs::LIST => Kind::Ptr("void".into()),
                    "char" | "int8_t" | "uint8_t" | "unsigned char" | "signed char" => Kind::Int(8),
                    "int16_t" | "uint16_t" => Kind::Int(16),
                    "short" | "unsigned short" => Kind::Int(model.short),
                    "wchar_t" => Kind::Int(model.wchar * 8),
                    "int" | "unsigned" | "unsigned int" => Kind::Int(model.int),
                    "long" | "unsigned long" => Kind::Int(model.long),
                    "wint_t" => Kind::Int(model.wchar * 8),
                    "DWORD" | "UINT" | "LONG" | "BOOL" | "HRESULT" | "int32_t" | "uint32_t" => {
                        Kind::Int(32)
                    }
                    "long long" | "unsigned long long" | "int64_t" | "uint64_t" => Kind::Int(64),
                    "size_t" | "ssize_t" | "off_t" | "time_t" | "clock_t" | "intptr_t"
                    | "uintptr_t" | "WPARAM" | "LPARAM" | "LRESULT" => Kind::Int(model.pointer),
                    _ => Kind::Unknown,
                }
            }
        }
    }
}

/// What the rest of the program says about a name.
pub struct Env<'a> {
    /// the types of a function of the binary or of a library
    pub signature: &'a dyn Fn(&str) -> Option<Proto>,
    /// is a global name a function (and not data)?
    pub is_function: &'a dyn Fn(&str) -> bool,
    /// the type a global variable is declared with, where the program says which
    pub global: &'a dyn Fn(&str) -> Option<Ty>,
    pub model: DataModel,
}

/// What a pointer type points to, if it says so.
pub(crate) fn points_to(t: &Ty) -> Option<Ty> {
    match t {
        Ty::Other(t) => Some(Ty::Other(t.strip_suffix('*')?.trim_end().into())),
        _ => None,
    }
}

pub(crate) struct Pass<'a> {
    pub(crate) env: &'a Env<'a>,
    pub(crate) vars: HashMap<String, Ty>,
    structs: &'a [Struct],
    /// calls without a result found where a value goes, to be made beforehand
    hoisted: RefCell<Vec<Stmt>>,
}

fn zero(e: &Expr) -> bool {
    matches!(e, Expr::Int(0) | Expr::Undef | Expr::Raw(_))
}

fn cast(e: &mut Expr, ty: Ty) {
    let inner = std::mem::replace(e, Expr::Undef);
    *e = Expr::Cast {
        ty,
        signed: true,
        e: Box::new(inner),
    };
}

/// The least `int` where a value of 64 bits goes: `-0x80000000` is an `unsigned int` in C.
fn long_minimum(e: &mut Expr) {
    if *e == Expr::Int(-0x8000_0000) {
        *e = Expr::Name(format!("-0x80000000{}", crate::ast::long_suffix()));
    }
}

/// The type of an operation on operands of two (unsigned, width) types.
pub(crate) fn common(a: (bool, u32), b: (bool, u32)) -> (bool, u32) {
    match a.1.cmp(&b.1) {
        std::cmp::Ordering::Equal => (a.0 || b.0, a.1),
        std::cmp::Ordering::Less => b,
        std::cmp::Ordering::Greater => a,
    }
}

impl<'a> Pass<'a> {
    pub(crate) fn new(f: &'a Function, env: &'a Env<'a>) -> Pass<'a> {
        Pass {
            env,
            vars: f.params.iter().chain(&f.locals).cloned().collect(),
            structs: &f.structs,
            hoisted: RefCell::default(),
        }
    }

    /// `(long)p`
    fn number(&self, e: &mut Expr, have: &Kind) {
        if matches!(have, Kind::Ptr(_)) {
            cast(e, Ty::Int(self.env.model.pointer));
        }
    }

    fn bytes(&self, e: &mut Expr) {
        cast(e, Ty::Other("char *".into()));
    }

    /// Make `e` (of kind `have`) fit where a `want` of type `ty` goes.
    fn coerce(&self, e: &mut Expr, have: &Kind, want: &Kind, ty: &Ty) {
        if *want == Kind::Int(64) {
            long_minimum(e);
        }
        match (want, have) {
            (Kind::Int(_), Kind::Ptr(_)) => self.number(e, have),
            (Kind::Ptr(_), Kind::Int(_)) if !zero(e) => cast(e, ty.clone()),
            (Kind::Ptr(a), Kind::Ptr(b)) if a != b && a != "void" && b != "void" => {
                cast(e, ty.clone());
            }
            _ => {}
        }
    }

    /// The type of the field `base->name`.
    pub(crate) fn field(&self, base: &Expr, name: &str) -> Option<Ty> {
        let tag = match base {
            Expr::Var(v) => {
                let Some(Ty::Other(t)) = self.vars.get(v) else {
                    return None;
                };
                t.strip_prefix("struct ")?.strip_suffix('*')?.trim_end()
            }
            Expr::Call { callee, .. } if let Expr::Global(name) = &**callee => {
                proto::struct_result(name)?
            }
            Expr::Pointee(_) | Expr::Index(..) => {
                return self.field_of(&self.pointer_type(base)?, |st| st.field_type(name));
            }
            _ => return None,
        };
        let st = self.structs.iter().find(|s| s.name == tag)?;
        st.field_type(name)
    }

    /// What `find` finds in the structure that a pointer of type `t` points to.
    pub(crate) fn field_of<T>(&self, t: &Ty, find: impl Fn(&Struct) -> Option<T>) -> Option<T> {
        let Ty::Other(t) = t else { return None };
        let tag = t.strip_prefix("struct ")?.strip_suffix('*')?.trim_end();
        find(self.structs.iter().find(|s| s.name == tag)?)
    }

    /// What the pointer that is read from a field or returned by a function points to.
    pub(crate) fn pointed_to(&self, p: &Expr) -> Option<Ty> {
        match p {
            Expr::Var(_) => None,
            p => points_to(&self.pointer_type(p)?),
        }
    }

    /// The type an expression has as a pointer, where a declaration says it.
    pub(crate) fn pointer_type(&self, p: &Expr) -> Option<Ty> {
        match p {
            Expr::Var(v) => self.vars.get(v).cloned(),
            // what the elements of an array of pointers point to
            Expr::Pointee(q) | Expr::Index(q, _) => points_to(&self.pointer_type(q)?),
            Expr::Deref { ptr, .. } => match &**ptr {
                Expr::Field(base, name) => self.field(base, name),
                Expr::AddrOf(x) => self.global_place(x),
                _ => None,
            },
            Expr::Call { callee, .. } => match &**callee {
                Expr::Global(name) => Some((self.env.signature)(name)?.ret),
                _ => None,
            },
            _ => None,
        }
    }

    /// The type of a global variable, or of a field or an element of one.
    pub(crate) fn global_place(&self, e: &Expr) -> Option<Ty> {
        match e {
            Expr::Name(n) => (self.env.global)(n),
            Expr::Var(v) => {
                let whole = |t: &&Ty| {
                    matches!(t, Ty::Other(t) if t.starts_with("struct ")
                        && !t.contains(['*', '[']))
                };
                self.vars.get(v).filter(whole).cloned()
            }
            // `p[i]`, of a pointer to structures
            Expr::Index(p, _) if let Expr::Var(v) = &**p => match self.vars.get(v)? {
                Ty::Other(t) if t.starts_with("struct ") => {
                    let to = t.strip_suffix('*')?.trim_end();
                    (!to.ends_with('*')).then(|| Ty::Other(to.into()))
                }
                _ => None,
            },
            Expr::Index(p, _) if let Expr::Field(base, name) = &**p => {
                self.field(base, name).filter(|_| name.ends_with(']'))
            }
            Expr::Index(p, _) => match self.global_place(p)? {
                Ty::Other(t) => {
                    let (element, _) = t.split_once(" [")?;
                    Some(Ty::Other(element.into()))
                }
                _ => None,
            },
            Expr::Member(_, name) if let Some(t) = varargs::field_type(name) => Some(t),
            Expr::Member(g, name) => {
                let Ty::Other(t) = self.global_place(g)? else {
                    return None;
                };
                let tag = t.strip_prefix("struct ")?;
                let st = self.structs.iter().find(|s| s.name == tag)?;
                st.field_type(name)
            }
            _ => None,
        }
    }

    /// Is `e + k` already counted in elements?
    fn counts_elements(&self, e: &Expr) -> bool {
        matches!(e, Expr::Var(v) if self
            .vars
            .get(v)
            .is_some_and(|t| proto::pointee_size(t, &self.env.model).is_some()))
    }

    /// [`Pass::expr`] where a value is needed: what a function without a result
    /// leaves behind is unknown.
    pub(crate) fn value(&self, e: &mut Expr) -> Kind {
        let k = self.expr(e);
        if k != Kind::Void {
            return k;
        }
        let call = std::mem::replace(e, Expr::Undef);
        self.hoisted.borrow_mut().push(Stmt::Expr(call));
        Kind::Int(32)
    }

    /// Fix `e` and what it is made of; what it is afterwards.
    fn expr(&self, e: &mut Expr) -> Kind {
        let model = self.env.model;
        let pointer = model.pointer;
        match e {
            Expr::Var(v) => self.vars.get(v).map_or(Kind::Unknown, |t| kind(t, &model)),
            Expr::Int(v) => Kind::Int(if i32::try_from(*v).is_ok() { 32 } else { 64 }),
            Expr::Bool(_) => Kind::Int(1),
            Expr::Str(_) => Kind::Ptr(BYTES.into()),
            Expr::Global(g) if (self.env.is_function)(g) => Kind::Ptr("function".into()),
            Expr::Global(g) => match (self.env.global)(g) {
                Some(t) => Kind::Ptr(pointee(&t.c(true), &model)),
                None => Kind::Ptr(BYTES.into()),
            },
            // only read or written through, as the type it has
            Expr::AddrOf(x) => {
                self.expr(x);
                let t = self.global_place(x);
                Kind::Ptr(t.map_or_else(|| BYTES.into(), |t| pointee(&t.c(true), &model)))
            }
            Expr::Undef | Expr::Raw(_) => Kind::Int(32),
            Expr::Un(op, a) => {
                let k = self.value(a);
                match op {
                    UnOp::LNot => Kind::Int(1),
                    _ => {
                        self.number(a, &k);
                        match k {
                            Kind::Ptr(_) => Kind::Int(pointer),
                            k => k,
                        }
                    }
                }
            }
            Expr::Bin(op, a, b) => {
                let op = *op;
                let (x, y) = (self.value(a), self.value(b));
                self.binary(op, a, b, x, y)
            }
            // the type of a function that is called through a pointer
            Expr::Cast {
                ty: Ty::Other(t),
                e: inner,
                ..
            } if t.contains("(*)(") => {
                self.value(inner);
                Kind::Unknown
            }
            Expr::Cast { ty, e: inner, .. } => {
                let k = self.value(inner);
                let to = kind(ty, &model);
                // an address converts to an integer as wide, and from there to the others
                if !matches!(&to, Kind::Ptr(_)) && to != Kind::Int(pointer) {
                    self.number(inner, &k);
                }
                to
            }
            Expr::Deref { ty, ptr, .. } => match &mut **ptr {
                Expr::Field(base, name) => {
                    let t = self.field(base, name);
                    self.expr(base);
                    kind(t.as_ref().unwrap_or(ty), &model)
                }
                Expr::AddrOf(x) => {
                    self.expr(x);
                    let t = self.global_place(x);
                    kind(t.as_ref().unwrap_or(ty), &model)
                }
                p => {
                    self.value(p);
                    kind(ty, &model)
                }
            },
            Expr::Field(base, name) => {
                let t = self.field(base, name);
                self.expr(base);
                // the address of the field
                t.map_or(Kind::Unknown, |t| Kind::Ptr(pointee(&t.c(true), &model)))
            }
            Expr::PtrAdd(p, o) => {
                self.expr(p);
                let k = self.expr(o);
                self.number(o, &k);
                Kind::Ptr(BYTES.into())
            }
            Expr::Index(p, i) => {
                let base = self.expr(p);
                let k = self.expr(i);
                self.number(i, &k);
                match base {
                    Kind::Ptr(to) => kind(
                        &Ty::Other(if to == BYTES { BYTES.into() } else { to }),
                        &model,
                    ),
                    _ => Kind::Unknown,
                }
            }
            Expr::Call { callee, args } => {
                let signature = match &mut **callee {
                    Expr::Global(g) => (self.env.signature)(g),
                    Expr::Name(_) | Expr::Member(..) => None,
                    other => {
                        self.expr(other);
                        None
                    }
                };
                let indirect = !matches!(**callee, Expr::Global(_));
                if let Some(s) = &signature {
                    // the declaration says how many there are
                    if args.len() < s.params.len() {
                        args.resize(s.params.len(), Expr::Undef);
                    }
                    if !s.variadic {
                        args.truncate(s.params.len());
                    }
                }
                // the compiler's own functions take numbers
                // and so do the operations of LLVM written as calls (`smin_i32`)
                let builtin = signature.is_none()
                    && matches!(&**callee, Expr::Global(g) if g.starts_with("__builtin_")
                        || g == "raw_syscall"
                        || g.rsplit_once("_i").is_some_and(|(_, n)| n.parse::<u32>().is_ok()));
                let mut kinds = vec![];
                for (i, a) in args.iter_mut().enumerate() {
                    let k = self.value(a);
                    kinds.push(matches!(k, Kind::Ptr(_)));
                    if builtin {
                        self.number(a, &k);
                    }
                    if let Some(t) = signature.as_ref().and_then(|s| s.params.get(i)) {
                        self.coerce(a, &k, &kind(t, &model), t);
                    }
                }
                // the list of a pointer to a function: an address is no `long`
                let mut result = None;
                if let Expr::Cast {
                    ty: Ty::Other(t), ..
                } = &mut **callee
                    && let Some((ret, list)) = t.split_once(" (*)(")
                {
                    let list: Vec<&str> = (list.trim_end_matches(')').split(", ").enumerate())
                        .map(|(k, t)| match kinds.get(k) {
                            Some(true) if t == "i64" => "void *",
                            _ => t,
                        })
                        .collect();
                    if ret != "i64" {
                        result = Some(Kind::Unknown);
                    }
                    *t = format!("{ret} (*)({})", list.join(", "));
                }
                match signature {
                    _ if result.is_some() => Kind::Unknown,
                    Some(s) => kind(&s.ret, &model),
                    None if indirect => Kind::Int(64),
                    None => Kind::Int(64),
                }
            }
            Expr::ObjcMessage { receiver, args, .. } => {
                self.expr(receiver);
                for arg in args {
                    self.value(arg);
                }
                Kind::Int(pointer)
            }
            Expr::Cond(c, a, b) => {
                self.expr(c);
                let (x, y) = (self.expr(a), self.expr(b));
                match (&x, &y) {
                    (Kind::Ptr(p), Kind::Ptr(q)) if p == q => x,
                    (Kind::Ptr(_), _) if zero(b) => x,
                    (_, Kind::Ptr(_)) if zero(a) => y,
                    (Kind::Ptr(_), _) | (_, Kind::Ptr(_)) => {
                        self.number(a, &x);
                        self.number(b, &y);
                        Kind::Int(pointer)
                    }
                    _ => x,
                }
            }
            // `&stat_buf`, of a variable that is a structure
            Expr::Name(n) => match n.strip_prefix('&').and_then(|v| self.vars.get(v)) {
                Some(Ty::Other(t)) if t.starts_with("struct ") => Kind::Ptr(pointee(t, &model)),
                _ => Kind::Unknown,
            },
            // made only when printing, after this
            Expr::Assign(v, a) => {
                self.value(a);
                self.vars.get(v).map_or(Kind::Unknown, |t| kind(t, &model))
            }
            Expr::Pointee(p) => match self.value(p) {
                Kind::Ptr(to) => kind(&Ty::Other(to), &model),
                _ => Kind::Unknown,
            },
            Expr::Member(base, _) | Expr::InstanceOf(base, _) => {
                self.expr(base);
                // of a variable that is a structure
                match self.global_place(e) {
                    Some(t) if matches!(e, Expr::Member(of, _) if matches!(**of, Expr::Var(_))) => {
                        kind(&t, &model)
                    }
                    _ => Kind::Unknown,
                }
            }
        }
    }

    /// Is an operand of this type unsigned after C's promotions, and how wide is it?
    fn promoted(&self, t: &Ty) -> (bool, u32) {
        let int = self.env.model.int;
        let Kind::Int(bits) = kind(t, &self.env.model) else {
            return (false, int);
        };
        let unsigned = match t {
            Ty::UInt(_) => true,
            Ty::Other(s) => {
                s.contains("unsigned")
                    || s.starts_with("uint")
                    || matches!(s.as_str(), "size_t" | "DWORD" | "UINT" | "WPARAM")
            }
            _ => false,
        };
        (unsigned && bits >= int, bits.max(int))
    }

    /// [`Pass::promoted`] for the type C gives an integer expression.
    fn sign(&self, e: &Expr) -> (bool, u32) {
        use BinOp::*;
        let int = self.env.model.int;
        let with = |t: &Ty, signed: bool| match t {
            Ty::Int(b) if !signed => self.promoted(&Ty::UInt(*b)),
            t => self.promoted(t),
        };
        match e {
            Expr::Var(v) => self.vars.get(v).map_or((false, int), |t| self.promoted(t)),
            Expr::Cast { ty, signed, .. } | Expr::Deref { ty, signed, .. } => with(ty, *signed),
            Expr::Int(v) => (false, if i32::try_from(*v).is_ok() { int } else { 64 }),
            Expr::Index(p, _) | Expr::Pointee(p) => match &**p {
                Expr::Var(v) => match self.vars.get(v) {
                    Some(Ty::Other(t)) if t.ends_with('*') => {
                        self.promoted(&Ty::Other(t[..t.len() - 1].trim_end().into()))
                    }
                    _ => (false, int),
                },
                p => match self.pointed_to(p) {
                    Some(t) => self.promoted(&t),
                    None => (false, int),
                },
            },
            Expr::Un(UnOp::Neg | UnOp::Not, a) => self.sign(a),
            Expr::Bin(Shl | LShr | AShr, a, _) => self.sign(a),
            Expr::Bin(Add | Sub | Mul | SDiv | UDiv | SRem | URem | And | Or | Xor, a, b) => {
                common(self.sign(a), self.sign(b))
            }
            _ => (false, int),
        }
    }

    /// A signed operation on operands that C would take for unsigned: cast those that are.
    fn make_signed(&self, op: BinOp, a: &mut Expr, b: &mut Expr) {
        use BinOp::*;
        let (x, y) = (self.sign(a), self.sign(b));
        let whole = match op {
            AShr => x,
            SDiv | SRem | SLt | SLe | SGt | SGe => common(x, y),
            _ => return,
        };
        if !whole.0 {
            return;
        }
        if x == whole {
            cast(a, Ty::Int(whole.1));
        }
        if op != AShr && y == whole {
            cast(b, Ty::Int(whole.1));
        }
    }

    fn binary(&self, op: BinOp, a: &mut Expr, b: &mut Expr, x: Kind, y: Kind) -> Kind {
        use BinOp::*;
        if let (Kind::Int(_), Kind::Int(_)) = (&x, &y) {
            self.make_signed(op, a, b);
        }
        let pointer = self.env.model.pointer;
        let wide = |k: &Kind| match k {
            Kind::Int(n) => *n,
            _ => pointer,
        };
        if x == Kind::Int(64) {
            long_minimum(b);
        }
        if y == Kind::Int(64) {
            long_minimum(a);
        }
        match op {
            LAnd | LOr => Kind::Int(1),
            // addresses compare without a sign
            SLt | SLe | SGt | SGe if matches!((&x, &y), (Kind::Ptr(_), _) | (_, Kind::Ptr(_))) => {
                self.number(a, &x);
                self.number(b, &y);
                Kind::Int(1)
            }
            Eq | Ne | SLt | SLe | SGt | SGe | ULt | ULe | UGt | UGe | FLt | FLe | FGt | FGe => {
                match (&x, &y) {
                    (Kind::Ptr(_), Kind::Int(_)) if !zero(b) => self.number(a, &x),
                    (Kind::Int(_), Kind::Ptr(_)) if !zero(a) => self.number(b, &y),
                    (Kind::Ptr(p), Kind::Ptr(q)) if p != q && p != "void" && q != "void" => {
                        self.bytes(a);
                        self.bytes(b);
                    }
                    _ => {}
                }
                Kind::Int(1)
            }
            Add | Sub => match (&x, &y) {
                (Kind::Ptr(p), Kind::Ptr(q)) => {
                    // a difference in elements was made so by `retype`
                    let elements =
                        op == Sub && p == q && self.counts_elements(a) && self.counts_elements(b);
                    if op == Sub && (!elements || p == BYTES) {
                        // `char *` and `unsigned char *` have no difference in C
                        let (s, t) = (self.byte_type(a), self.byte_type(b));
                        let same = p == BYTES && q == BYTES && s == t;
                        let plain = |t: &Option<String>| t.as_deref() == Some("char *");
                        if p != BYTES || !(same || plain(&s)) {
                            self.bytes(a);
                        }
                        if q != BYTES || !(same || plain(&t)) {
                            self.bytes(b);
                        }
                    }
                    if op == Add {
                        self.number(b, &y);
                        return self.offset(a, p);
                    }
                    Kind::Int(pointer)
                }
                (Kind::Ptr(p), _) => self.offset(a, p),
                (_, Kind::Ptr(q)) if op == Add => self.offset(b, q),
                (_, Kind::Ptr(_)) => {
                    self.number(b, &y);
                    Kind::Int(pointer)
                }
                _ => Kind::Int(wide(&x).max(wide(&y))),
            },
            _ => {
                self.number(a, &x);
                self.number(b, &y);
                Kind::Int(wide(&x).max(wide(&y)))
            }
        }
    }

    /// How the type of a pointer to bytes is spelled, if that is known.
    fn byte_type(&self, e: &Expr) -> Option<String> {
        match e {
            Expr::Var(v) => match self.vars.get(v)? {
                Ty::Other(t) => Some(t.replace("const ", "")),
                _ => None,
            },
            Expr::Bin(BinOp::Add | BinOp::Sub, p, _) => self.byte_type(p),
            Expr::PtrAdd(..) | Expr::Str(_) => Some("char *".into()),
            Expr::Cast { ty, .. } => Some(ty.c(true)),
            Expr::Global(g) => (self.env.global)(g).is_none().then(|| "char *".into()),
            _ => None,
        }
    }

    /// The pointer `p` (to `to`) that a number is added to.
    fn offset(&self, p: &mut Expr, to: &str) -> Kind {
        if to == BYTES || to == "void" || self.counts_elements(p) {
            return Kind::Ptr(to.to_string());
        }
        self.bytes(p);
        Kind::Ptr(BYTES.into())
    }

    pub(crate) fn stmts(&self, body: &mut Vec<Stmt>, ret: &Ty) {
        let model = self.env.model;
        let result = kind(ret, &model);
        let mut i = 0;
        while i < body.len() {
            match &mut body[i] {
                Stmt::Assign(v, e) => {
                    let k = self.value(e);
                    if let Some(t) = self.vars.get(v) {
                        self.coerce(e, &k, &kind(t, &model), t);
                    }
                }
                Stmt::Store { ty, ptr, val } => {
                    let field = match ptr {
                        Expr::Field(base, name) => self.field(base, name),
                        Expr::AddrOf(x) => self.global_place(x),
                        _ => None,
                    };
                    self.expr(ptr);
                    let k = self.value(val);
                    let t = field.unwrap_or_else(|| ty.clone());
                    self.coerce(val, &k, &kind(&t, &model), &t);
                }
                Stmt::Results(_, e) | Stmt::Expr(e) | Stmt::Defer(e) | Stmt::Throw(e) => {
                    self.expr(e);
                }
                Stmt::Return(value) => match value {
                    Some(e) => {
                        let k = self.value(e);
                        self.coerce(e, &k, &result, ret);
                    }
                    None if result != Kind::Void => *value = Some(Expr::Undef),
                    None => {}
                },
                Stmt::Switch { value, .. } => {
                    let k = self.value(value);
                    self.number(value, &k);
                }
                Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::DoWhile { cond, .. } => {
                    self.value(cond);
                }
                _ => {}
            }
            let hoisted = self.hoisted.take();
            for b in body[i].blocks_mut() {
                self.stmts(b, ret);
            }
            let n = hoisted.len();
            body.splice(i..i, hoisted);
            i += n + 1;
        }
    }
}

/// Add the casts C needs to `f`.
pub fn legalize(f: &mut Function, env: &Env) {
    let mut body = std::mem::take(&mut f.body);
    Pass::new(f, env).stmts(&mut body, &f.ret);
    f.body = body;
}
