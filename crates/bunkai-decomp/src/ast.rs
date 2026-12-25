//! The AST of the decompiled code and its printer (pseudo-C).

use std::fmt::Write;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ty {
    Void,
    Bool,
    Int(u32),
    /// an integer the code only ever treats as unsigned (see `signedness`)
    UInt(u32),
    Ptr,
    Other(String),
}

/// The type of what is read or written at an address. The machine code moves 16 bytes to and from
/// any address, but compilers take a pointer to `__int128` for one to a multiple of 16.
fn unaligned(ty: &Ty, signed: bool) -> String {
    match ty {
        Ty::Int(128) if signed => "int128_u".into(),
        Ty::Int(128) | Ty::UInt(128) => "uint128_u".into(),
        t => t.c(signed),
    }
}

impl Ty {
    pub fn parse(s: &str) -> Ty {
        match s.trim() {
            "void" => Ty::Void,
            "i1" => Ty::Bool,
            "ptr" => Ty::Ptr,
            t if t.len() > 1
                && t.starts_with('i')
                && t[1..].bytes().all(|c| c.is_ascii_digit()) =>
            {
                Ty::Int(t[1..].parse().unwrap_or(64))
            }
            t => Ty::Other(t.to_string()),
        }
    }
    pub fn bits(&self) -> u32 {
        match self {
            Ty::Bool => 1,
            Ty::Int(b) | Ty::UInt(b) => *b,
            Ty::Other(s) => match s.as_str() {
                "half" | "bfloat" => 16,
                "float" => 32,
                "double" => 64,
                // C keeps the ten bytes of a `long double` of the x87 in sixteen
                "fp128" | "x86_fp80" => 128,
                _ => 64,
            },
            _ => 64,
        }
    }
    /// C spelling.
    pub fn c(&self, signed: bool) -> String {
        match self {
            Ty::Void => "void".into(),
            Ty::Bool => "bool".into(),
            Ty::Ptr => "void *".into(),
            // the x87 80-bit float, as C compilers for x86 name it
            Ty::Other(s) if s == "x86_fp80" => "long double".into(),
            Ty::Other(s) => crate::datamodel::current().respell(s),
            Ty::Int(128) => {
                if signed {
                    "__int128".into()
                } else {
                    "unsigned __int128".into()
                }
            }
            Ty::Int(b) => crate::datamodel::current().int_name(*b, signed),
            Ty::UInt(b) => crate::datamodel::current().int_name(*b, false),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    SDiv,
    UDiv,
    SRem,
    URem,
    And,
    Or,
    Xor,
    Shl,
    LShr,
    AShr,
    Eq,
    Ne,
    SLt,
    SLe,
    SGt,
    SGe,
    ULt,
    ULe,
    UGt,
    UGe,
    /// floating point `<`, `<=`, `>`, `>=`: no opposite, because of NaN
    FLt,
    FLe,
    FGt,
    FGe,
    LAnd,
    LOr,
}

impl BinOp {
    pub fn sym(self) -> &'static str {
        use BinOp::*;
        match self {
            Add => "+",
            Sub => "-",
            Mul => "*",
            SDiv | UDiv => "/",
            SRem | URem => "%",
            And => "&",
            Or => "|",
            Xor => "^",
            Shl => "<<",
            LShr | AShr => ">>",
            Eq => "==",
            Ne => "!=",
            SLt | ULt | FLt => "<",
            SLe | ULe | FLe => "<=",
            SGt | UGt | FGt => ">",
            SGe | UGe | FGe => ">=",
            LAnd => "&&",
            LOr => "||",
        }
    }
    pub fn prec(self) -> u8 {
        use BinOp::*;
        match self {
            Mul | SDiv | UDiv | SRem | URem => 13,
            Add | Sub => 12,
            Shl | LShr | AShr => 11,
            SLt | SLe | SGt | SGe | ULt | ULe | UGt | UGe | FLt | FLe | FGt | FGe => 10,
            Eq | Ne => 9,
            And => 8,
            Xor => 7,
            Or => 6,
            LAnd => 5,
            LOr => 4,
        }
    }
    /// The comparison with the opposite result.
    pub fn negated(self) -> Option<BinOp> {
        use BinOp::*;
        Some(match self {
            Eq => Ne,
            Ne => Eq,
            SLt => SGe,
            SGe => SLt,
            SLe => SGt,
            SGt => SLe,
            ULt => UGe,
            UGe => ULt,
            ULe => UGt,
            UGt => ULe,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
    LNot,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Var(String),
    Int(i128),
    Bool(bool),
    Global(String),
    Str(String),
    Undef,
    Raw(String),
    Un(UnOp, Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Cast {
        ty: Ty,
        signed: bool,
        e: Box<Expr>,
    },
    Deref {
        ty: Ty,
        /// how the value read is extended (`movsx` / `movzx`, signed or unsigned compares)
        signed: bool,
        ptr: Box<Expr>,
    },
    /// the address of a named field of the structure a pointer points to
    /// (read or written, it prints as `p->name`)
    Field(Box<Expr>, String),
    /// pointer plus a byte offset
    PtrAdd(Box<Expr>, Box<Expr>),
    /// `base[index]` (the base is a typed pointer, the index counts elements)
    Index(Box<Expr>, Box<Expr>),
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
    },
    /// A message with a statically known Objective-C selector.
    ObjcMessage {
        receiver: Box<Expr>,
        selector: String,
        args: Vec<Expr>,
    },
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    /// a name printed as it is: a class, a static member, `this`
    Name(String),
    /// `object.field`; as the callee of a call, `object.method(..)`
    Member(Box<Expr>, String),
    /// `value instanceof Type`
    InstanceOf(Box<Expr>, String),
    /// `&x`: read or written through as the type `x` has, it prints as `x` (a global variable of
    /// known width, `&g` for `*(int *)&g`)
    AddrOf(Box<Expr>),
    /// `(v = e)`: an assignment whose value is used. Only the printer makes it (see
    /// `shortcircuit::merge_assigned`), so the analyses never meet one.
    Assign(String, Box<Expr>),
    /// `*p`: what a variable declared as a pointer to the type read points to. Only the last
    /// passes make it (see `pointers` and `pointee`), so the analyses never meet one.
    Pointee(Box<Expr>),
}

impl Expr {
    pub fn bin(op: BinOp, a: Expr, b: Expr) -> Expr {
        Expr::Bin(op, Box::new(a), Box::new(b))
    }
    /// Visit this expression and every sub-expression.
    pub fn walk(&self, f: &mut dyn FnMut(&Expr)) {
        f(self);
        match self {
            Expr::Un(_, a)
            | Expr::Cast { e: a, .. }
            | Expr::Deref { ptr: a, .. }
            | Expr::Member(a, _)
            | Expr::InstanceOf(a, _)
            | Expr::AddrOf(a)
            | Expr::Assign(_, a)
            | Expr::Pointee(a)
            | Expr::Field(a, _) => a.walk(f),
            Expr::Bin(_, a, b) | Expr::PtrAdd(a, b) | Expr::Index(a, b) => {
                a.walk(f);
                b.walk(f);
            }
            Expr::Call { callee, args } => {
                callee.walk(f);
                args.iter().for_each(|a| a.walk(f));
            }
            Expr::ObjcMessage { receiver, args, .. } => {
                receiver.walk(f);
                args.iter().for_each(|a| a.walk(f));
            }
            Expr::Cond(a, b, c) => {
                a.walk(f);
                b.walk(f);
                c.walk(f);
            }
            _ => {}
        }
    }
    pub fn walk_mut(&mut self, f: &mut dyn FnMut(&mut Expr)) {
        f(self);
        self.children_mut(&mut |e| e.walk_mut(f));
    }
    /// Visit the expressions this one is directly made of.
    pub fn children_mut(&mut self, f: &mut dyn FnMut(&mut Expr)) {
        match self {
            Expr::Un(_, a)
            | Expr::Cast { e: a, .. }
            | Expr::Deref { ptr: a, .. }
            | Expr::Member(a, _)
            | Expr::InstanceOf(a, _)
            | Expr::AddrOf(a)
            | Expr::Assign(_, a)
            | Expr::Pointee(a)
            | Expr::Field(a, _) => f(a),
            Expr::Bin(_, a, b) | Expr::PtrAdd(a, b) | Expr::Index(a, b) => {
                f(a);
                f(b);
            }
            Expr::Call { callee, args } => {
                f(callee);
                args.iter_mut().for_each(f);
            }
            Expr::ObjcMessage { receiver, args, .. } => {
                f(receiver);
                args.iter_mut().for_each(f);
            }
            Expr::Cond(a, b, c) => {
                f(a);
                f(b);
                f(c);
            }
            _ => {}
        }
    }
    pub fn reads(&self, var: &str) -> bool {
        let mut r = false;
        self.walk(&mut |e| r |= matches!(e, Expr::Var(v) if v == var));
        r
    }
    /// Reads memory or calls something: its value depends on when it is evaluated.
    pub fn has_effect(&self) -> bool {
        let mut r = false;
        self.walk(&mut |e| {
            r |= matches!(
                e,
                Expr::Deref { .. } | Expr::Index(..) | Expr::Pointee(_) | Expr::ObjcMessage { .. }
            ) || (matches!(e, Expr::Call { .. }) && !e.is_result_of() && !e.is_pure_call());
        });
        r
    }
    /// `f64_to_bits_i64(x)` and the like: the same bits read as another type (no effect).
    pub fn is_reinterpret(&self) -> bool {
        matches!(self, Expr::Call { callee, .. } if matches!(&**callee, Expr::Global(g) if matches!(
            g.as_str(),
            "f64_to_bits_i64" | "bits_to_f64_i64" | "f32_to_bits_i32" | "bits_to_f32_i32"
        )))
    }
    /// An operation written as a call (`f64_to_bits_i64(x)`, `_mm_add_epi8(a, b)`): its value
    /// depends on the arguments alone.
    pub fn is_pure_call(&self) -> bool {
        self.is_reinterpret()
            || matches!(self, Expr::Call { callee, .. } if matches!(&**callee, Expr::Global(g) if crate::vector::is_pure(g)))
    }
    pub fn has_call(&self) -> bool {
        let mut r = false;
        self.walk(&mut |e| {
            r |= matches!(e, Expr::ObjcMessage { .. })
                || matches!(e, Expr::Call { .. }) && !e.is_result_of() && !e.is_pure_call();
        });
        r
    }
    /// `__retN(v)`: a further return register of the call that made `v` (no effect of its own).
    pub fn is_result_of(&self) -> bool {
        matches!(self, Expr::Call { callee, .. } if matches!(&**callee, Expr::Global(g) if g.starts_with("__ret")))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Case {
    pub values: Vec<i128>,
    /// the values are characters (see `chars`)
    pub chars: bool,
    pub default: bool,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Assign(String, Expr),
    /// `a, b := f()`: the result registers of one call, in order; `_` for those nobody reads
    Results(Vec<String>, Expr),
    Store {
        ty: Ty,
        ptr: Expr,
        val: Expr,
    },
    Expr(Expr),
    /// `defer f(a, b);` (Go deferred call, emitted by `bunkai-lang`)
    Defer(Expr),
    If {
        cond: Expr,
        then: Vec<Stmt>,
        els: Vec<Stmt>,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
    DoWhile {
        body: Vec<Stmt>,
        cond: Expr,
    },
    /// `while (1)`
    Loop(Vec<Stmt>),
    Switch {
        value: Expr,
        cases: Vec<Case>,
    },
    /// exception handling (managed languages only)
    Try {
        body: Vec<Stmt>,
        catches: Vec<Catch>,
        finally: Vec<Stmt>,
    },
    Synchronized {
        lock: Expr,
        body: Vec<Stmt>,
    },
    Break,
    Continue,
    Return(Option<Expr>),
    Throw(Expr),
    Goto(String),
    Label(String),
    Unreachable,
    Comment(String),
    /// the statements that follow come from this source location (a marker; prints nothing)
    Loc(u32),
}

/// A `catch` clause: the exception types it takes and the name it gives them.
#[derive(Debug, Clone, PartialEq)]
pub struct Catch {
    pub types: Vec<String>,
    pub var: String,
    pub body: Vec<Stmt>,
}

impl Stmt {
    /// The variables this statement itself assigns.
    pub fn defines(&self) -> impl Iterator<Item = &String> {
        match self {
            Stmt::Assign(v, _) => std::slice::from_ref(v),
            Stmt::Results(v, _) => v.as_slice(),
            _ => &[],
        }
        .iter()
        .filter(|v| *v != "_")
    }
    /// Control never continues past this statement.
    pub fn is_terminator(&self) -> bool {
        matches!(
            self,
            Stmt::Return(_)
                | Stmt::Throw(_)
                | Stmt::Break
                | Stmt::Continue
                | Stmt::Goto(_)
                | Stmt::Unreachable
        )
    }
    /// The expressions of this statement itself (not of nested statements).
    pub fn each_expr_shallow(&self, f: &mut dyn FnMut(&Expr)) {
        match self {
            Stmt::Assign(_, e) | Stmt::Results(_, e) | Stmt::Expr(e) | Stmt::Defer(e) => f(e),
            Stmt::Store { ptr, val, .. } => {
                f(ptr);
                f(val);
            }
            Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::DoWhile { cond, .. } => {
                f(cond);
            }
            Stmt::Switch { value, .. } => f(value),
            Stmt::Synchronized { lock, .. } => f(lock),
            Stmt::Return(Some(e)) | Stmt::Throw(e) => f(e),
            _ => {}
        }
    }
    /// Visit every expression directly contained in this statement and its children.
    pub fn each_expr(&self, f: &mut dyn FnMut(&Expr)) {
        match self {
            Stmt::Assign(_, e) | Stmt::Results(_, e) | Stmt::Expr(e) | Stmt::Defer(e) => f(e),
            Stmt::Store { ptr, val, .. } => {
                f(ptr);
                f(val);
            }
            Stmt::If { cond, then, els } => {
                f(cond);
                then.iter().chain(els).for_each(|s| s.each_expr(f));
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                f(cond);
                body.iter().for_each(|s| s.each_expr(f));
            }
            Stmt::Loop(b) => b.iter().for_each(|s| s.each_expr(f)),
            Stmt::Switch { value, cases } => {
                f(value);
                cases
                    .iter()
                    .flat_map(|c| &c.body)
                    .for_each(|s| s.each_expr(f));
            }
            Stmt::Try {
                body,
                catches,
                finally,
            } => {
                let arms = catches.iter().flat_map(|c| &c.body);
                body.iter()
                    .chain(arms)
                    .chain(finally)
                    .for_each(|s| s.each_expr(f));
            }
            Stmt::Synchronized { lock, body } => {
                f(lock);
                body.iter().for_each(|s| s.each_expr(f));
            }
            Stmt::Return(Some(e)) | Stmt::Throw(e) => f(e),
            _ => {}
        }
    }
    /// Visit every expression (mutably) of this statement, but not those of the nested ones.
    pub fn each_expr_shallow_mut(&mut self, f: &mut dyn FnMut(&mut Expr)) {
        match self {
            Stmt::Assign(_, e)
            | Stmt::Results(_, e)
            | Stmt::Expr(e)
            | Stmt::Defer(e)
            | Stmt::Return(Some(e))
            | Stmt::Throw(e)
            | Stmt::If { cond: e, .. }
            | Stmt::While { cond: e, .. }
            | Stmt::DoWhile { cond: e, .. }
            | Stmt::Switch { value: e, .. }
            | Stmt::Synchronized { lock: e, .. } => f(e),
            Stmt::Store { ptr, val, .. } => {
                f(ptr);
                f(val);
            }
            _ => {}
        }
    }
    /// The statement lists nested directly in this one.
    pub fn blocks(&self) -> Vec<&Vec<Stmt>> {
        match self {
            Stmt::If { then, els, .. } => vec![then, els],
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } | Stmt::Loop(body) => vec![body],
            Stmt::Switch { cases, .. } => cases.iter().map(|c| &c.body).collect(),
            Stmt::Try {
                body,
                catches,
                finally,
            } => std::iter::once(body)
                .chain(catches.iter().map(|c| &c.body))
                .chain([finally])
                .collect(),
            Stmt::Synchronized { body, .. } => vec![body],
            _ => vec![],
        }
    }
    pub fn blocks_mut(&mut self) -> Vec<&mut Vec<Stmt>> {
        match self {
            Stmt::If { then, els, .. } => vec![then, els],
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } | Stmt::Loop(body) => vec![body],
            Stmt::Switch { cases, .. } => cases.iter_mut().map(|c| &mut c.body).collect(),
            Stmt::Try {
                body,
                catches,
                finally,
            } => std::iter::once(body)
                .chain(catches.iter_mut().map(|c| &mut c.body))
                .chain([finally])
                .collect(),
            Stmt::Synchronized { body, .. } => vec![body],
            _ => vec![],
        }
    }
    /// Visit every expression (mutably) of this statement and the nested ones.
    pub fn each_expr_mut(&mut self, f: &mut dyn FnMut(&mut Expr)) {
        match self {
            Stmt::Assign(_, e) | Stmt::Results(_, e) | Stmt::Expr(e) | Stmt::Defer(e) => f(e),
            Stmt::Store { ptr, val, .. } => {
                f(ptr);
                f(val);
            }
            Stmt::If { cond, then, els } => {
                f(cond);
                then.iter_mut().chain(els).for_each(|s| s.each_expr_mut(f));
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                f(cond);
                body.iter_mut().for_each(|s| s.each_expr_mut(f));
            }
            Stmt::Loop(b) => b.iter_mut().for_each(|s| s.each_expr_mut(f)),
            Stmt::Switch { value, cases } => {
                f(value);
                cases
                    .iter_mut()
                    .flat_map(|c| &mut c.body)
                    .for_each(|s| s.each_expr_mut(f));
            }
            Stmt::Try {
                body,
                catches,
                finally,
            } => {
                let arms = catches.iter_mut().flat_map(|c| &mut c.body);
                body.iter_mut()
                    .chain(arms)
                    .chain(finally)
                    .for_each(|s| s.each_expr_mut(f));
            }
            Stmt::Synchronized { lock, body } => {
                f(lock);
                body.iter_mut().for_each(|s| s.each_expr_mut(f));
            }
            Stmt::Return(Some(e)) | Stmt::Throw(e) => f(e),
            _ => {}
        }
    }
    /// Visit this statement and all nested ones.
    pub fn walk(&self, f: &mut dyn FnMut(&Stmt)) {
        f(self);
        match self {
            Stmt::If { then, els, .. } => then.iter().chain(els).for_each(|s| s.walk(f)),
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } | Stmt::Loop(body) => {
                body.iter().for_each(|s| s.walk(f));
            }
            Stmt::Switch { cases, .. } => {
                cases.iter().flat_map(|c| &c.body).for_each(|s| s.walk(f));
            }
            Stmt::Try {
                body,
                catches,
                finally,
            } => {
                let arms = catches.iter().flat_map(|c| &c.body);
                body.iter()
                    .chain(arms)
                    .chain(finally)
                    .for_each(|s| s.walk(f));
            }
            Stmt::Synchronized { body, .. } => body.iter().for_each(|s| s.walk(f)),
            _ => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Function {
    pub name: String,
    pub ret: Ty,
    pub params: Vec<(String, Ty)>,
    /// takes more arguments than `params` (`...`)
    pub variadic: bool,
    pub locals: Vec<(String, Ty)>,
    /// variables (parameters included) that the binary kept in a stack slot: C name -> slot (`rbp-0x14`)
    pub slots: Vec<(String, String)>,
    pub body: Vec<Stmt>,
    /// the structures recovered for its pointers (see `structs`)
    pub structs: Vec<Struct>,
    /// how far the functions it calls reach from what they are given (see `extent`)
    pub reaches: crate::extent::Reaches,
}

/// A structure as far as the code shows it: what is accessed, at which offsets.
#[derive(Debug, Clone, PartialEq)]
pub struct Struct {
    /// which structure of the [`crate::structs::Table`] it is
    pub id: usize,
    pub name: String,
    /// Byte offsets require packed layout when an added field is unaligned.
    pub packed: bool,
    /// How far the next one is in an array, in bytes, where the code says so.
    pub size: Option<u64>,
    pub fields: Vec<Field>,
}

impl Struct {
    /// The `id` of a structure that is not one of the table: the debug information says
    /// what it is, so it cannot be edited.
    pub const FIXED: usize = usize::MAX;

    /// The type of a field, or of an element of one that is an array (`c_cc[6]`).
    pub fn field_type(&self, name: &str) -> Option<Ty> {
        let of = |name: &str| self.fields.iter().find(|f| f.name == name);
        if let Some(f) = of(name) {
            return Some(f.ty.clone());
        }
        let (array, _) = name.strip_suffix(']')?.rsplit_once('[')?;
        let Ty::Other(t) = &of(array)?.ty else {
            return None;
        };
        let (element, _) = t.split_once(" [")?;
        Some(match element {
            "char" => Ty::Int(8),
            "uint8_t" => Ty::UInt(8),
            "int16_t" => Ty::Int(16),
            "uint16_t" => Ty::UInt(16),
            "int32_t" => Ty::Int(32),
            "uint32_t" => Ty::UInt(32),
            "int64_t" => Ty::Int(64),
            "uint64_t" => Ty::UInt(64),
            t => Ty::Other(t.into()),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub offset: u64,
    /// width of the accesses
    pub bits: u32,
    pub name: String,
    pub ty: Ty,
}

// ---------------------------------------------------------------- printing

fn prec(e: &Expr) -> u8 {
    match e {
        Expr::Var(_)
        | Expr::Bool(_)
        | Expr::Str(_)
        | Expr::Undef
        | Expr::Raw(_)
        | Expr::Name(_) => 20,
        Expr::Int(v) => {
            if *v < 0 {
                14
            } else {
                20
            }
        }
        Expr::Call { .. } | Expr::ObjcMessage { .. } | Expr::Index(..) | Expr::Member(..) => 16,
        // an array: `p->list`
        Expr::Field(_, name) if name.ends_with("[0]") => 16,
        Expr::AddrOf(x) if matches!(&**x, Expr::Member(_, name) if name.ends_with("[0]")) => 16,
        Expr::InstanceOf(..) => 10,
        Expr::AddrOf(x) if later(x).is_some() => 12,
        Expr::Global(_)
        | Expr::Un(..)
        | Expr::Cast { .. }
        | Expr::Deref { .. }
        | Expr::AddrOf(_)
        | Expr::Pointee(_)
        | Expr::Field(..) => 14,
        Expr::Bin(op, ..) => op.prec(),
        Expr::PtrAdd(..) => 12,
        Expr::Cond(..) => 3,
        Expr::Assign(..) => 2,
    }
}

/// `p[1]` of a pointer, whose address is `p + 1`.
fn later(e: &Expr) -> Option<(&String, i128)> {
    match e {
        Expr::Index(p, i) => match (&**p, &**i) {
            (Expr::Var(v), Expr::Int(k)) if *k > 0 => Some((v, *k)),
            _ => None,
        },
        _ => None,
    }
}

/// The suffix of a constant of 64 bits.
pub(crate) fn long_suffix() -> &'static str {
    if crate::datamodel::current().int_name(64, true) == "long" {
        "L"
    } else {
        "LL"
    }
}

fn int(v: i128) -> String {
    // C has no constants of more than 64 bits
    if v != i128::from(v as i64) && v != i128::from(v as u64) {
        let (hi, lo) = ((v >> 64) as i64, v as u64);
        let hi = int(i128::from(hi));
        return format!("((__int128){hi} << 64 | {lo:#x})");
    }
    // `-0xffff0001` negates an `unsigned int`: the constant has to be a wider one
    if (-0xffff_ffff..-0x8000_0000).contains(&v) {
        return format!("{}{}", format_args!("-{:#x}", -v), long_suffix());
    }
    let pos = |v: i128| {
        if v < 10 {
            v.to_string()
        } else {
            format!("{v:#x}")
        }
    };
    if v < 0 {
        format!("-{}", pos(-v))
    } else {
        pos(v)
    }
}

fn escape(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            '\r' => o.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                // `\x1b` would take in the hexadecimal digits that follow it
                let _ = write!(o, "\\{:03o}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// C name of a block label (`bb_11da` is shown as `loc_11da`, like the listing).
pub fn label_name(l: &str) -> String {
    // LLVM names the blocks it adds like `bb_11da.bb_11f0_crit_edge`
    let name = global_name(l);
    match name.strip_prefix("bb_") {
        Some(r) => format!("loc_{r}"),
        None => name,
    }
}

/// A symbol as an identifier: `completed.0` is `completed_0`, `go:itab` is
/// `go_itab`. The `::` of the qualified names some languages show stays.
pub fn global_name(g: &str) -> String {
    g.split("::")
        .map(|part| {
            part.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("::")
}

/// `struct s1 { ... };`, with the gaps between the known fields filled.
pub fn struct_declaration(s: &Struct) -> String {
    let mut o = String::new();
    if s.packed {
        o.push_str("#pragma pack(push, 1)\n");
    }
    let _ = writeln!(o, "struct {} {{", s.name);
    let mut end = 0;
    // the structure inside this one whose fields come (`st_atim` of `st_atim.tv_sec`)
    let mut inside: Option<&str> = None;
    for Field {
        offset,
        bits,
        name,
        ty,
    } in &s.fields
    {
        let (within, name) = match name.rsplit_once('.') {
            Some((within, name)) => (Some(within), name),
            None => (None, name.as_str()),
        };
        if within != inside
            && let Some(done) = inside.take()
        {
            let _ = writeln!(o, "    }} {};", done.replace('.', "_"));
        }
        if *offset > end {
            let gap = Ty::Int(8).c(true);
            let _ = writeln!(o, "    {gap} gap_{end:x}[{:#x}];", offset - end);
        }
        if within != inside {
            o.push_str("    struct {\n");
            inside = within;
        }
        let t = ty.c(true);
        let indent = if inside.is_some() { "        " } else { "    " };
        match t.split_once(" [") {
            // bytes of a member that is no scalar (`uint8_t st_atim[16]`)
            Some((base, dim)) => {
                let _ = writeln!(o, "{indent}{base} {name}[{dim};");
            }
            None => {
                let space = if t.ends_with('*') { "" } else { " " };
                let _ = writeln!(o, "{indent}{t}{space}{name};");
            }
        }
        end = offset + u64::from(bits / 8);
    }
    if let Some(done) = inside {
        let _ = writeln!(o, "    }} {};", done.replace('.', "_"));
    }
    if let Some(rest) = s.size.and_then(|n| n.checked_sub(end)).filter(|r| *r > 0) {
        let gap = Ty::Int(8).c(true);
        let _ = writeln!(o, "    {gap} gap_{end:x}[{rest:#x}];");
    }
    o.push_str("};\n");
    if s.packed {
        o.push_str("#pragma pack(pop)\n");
    }
    o
}

pub fn expr(e: &Expr, min: u8) -> String {
    let s = match e {
        Expr::Var(v) => v.clone(),
        Expr::Int(v) => int(*v),
        Expr::Bool(b) => b.to_string(),
        Expr::Global(g) => format!("&{}", global_name(g)),
        Expr::Str(s) => escape(s),
        Expr::Undef => "/*undef*/0".into(),
        Expr::Raw(r) => format!("/*{r}*/0"),
        Expr::Un(op, a) => {
            let o = match op {
                UnOp::Neg => "-",
                UnOp::Not => "~",
                UnOp::LNot => "!",
            };
            let a = expr(a, 14);
            // `--x` would be a decrement
            if o == "-" && a.starts_with('-') {
                format!("-({a})")
            } else {
                format!("{o}{a}")
            }
        }
        Expr::Bin(op, a, b) => {
            let p = op.prec();
            format!("{} {} {}", expr(a, p), op.sym(), expr(b, p + 1))
        }
        Expr::Cast { ty, signed, e } => match &**e {
            // a constant of a wider type says so with its suffix: `1L << n`, `0x4aUL >> n`
            Expr::Int(v)
                if *v >= 0
                    && let Some(suffix) = literal_suffix(ty, *signed) =>
            {
                format!("{}{suffix}", expr(e, 14))
            }
            // converting what is read to the same width: read it as that type
            Expr::Deref { ty: read, ptr, .. }
                if matches!((ty, read), (Ty::Int(a), Ty::Int(b)) if a == b)
                    && !matches!(**ptr, Expr::Field(..) | Expr::AddrOf(_)) =>
            {
                format!("*({} *){}", unaligned(ty, *signed), expr(ptr, 14))
            }
            Expr::Cast { ty: inner, .. }
                if inner == ty && matches!(ty, Ty::Other(t) if t.ends_with('*')) =>
            {
                expr(e, 14)
            }
            _ => format!("({}){}", ty.c(*signed), expr(e, 14)),
        },
        Expr::Deref { ty, signed, ptr } => match &**ptr {
            Expr::Field(base, name) => format!("{}->{name}", expr(base, 16)),
            Expr::AddrOf(x) => expr(x, 14),
            // a field read as another type: `*(int *)&p->field_8`
            Expr::Cast { e, .. } if matches!(**e, Expr::Field(..) | Expr::AddrOf(_)) => {
                format!("*({} *){}", unaligned(ty, *signed), expr(e, 14))
            }
            _ => format!("*({} *){}", unaligned(ty, *signed), expr(ptr, 14)),
        },
        // an array is its first element
        Expr::Field(base, name) if let Some(array) = name.strip_suffix("[0]") => {
            format!("{}->{array}", expr(base, 16))
        }
        Expr::Field(base, name) => format!("&{}->{name}", expr(base, 16)),
        Expr::AddrOf(x)
            if let Expr::Member(base, name) = &**x
                && let Some(array) = name.strip_suffix("[0]") =>
        {
            format!("{}.{array}", expr(base, 16))
        }
        Expr::PtrAdd(p, o) => format!("(char *){} + {}", expr(p, 14), expr(o, 13)),
        Expr::Index(p, i) => format!("{}[{}]", expr(p, 16), expr(i, 0)),
        Expr::Call { callee, args } => {
            let a: Vec<String> = args.iter().map(|a| expr(a, 4)).collect();
            let c = match &**callee {
                Expr::Global(g) => g.clone(),
                // `object.method(..)`; what a field of the frame holds is called through a cast
                Expr::Name(_) => expr(callee, 16),
                Expr::Member(_, m) if !m.starts_with("field_") => expr(callee, 16),
                Expr::Cast {
                    ty: Ty::Other(t),
                    e,
                    ..
                } if t.contains("(*)(") => {
                    let t = t.replace("i64", &Ty::Int(64).c(true));
                    format!("(({t}){})", expr(e, 14))
                }
                other => format!("(({} (*)()){})", Ty::Int(64).c(true), expr(other, 14)),
            };
            format!("{c}({})", a.join(", "))
        }
        Expr::Cond(c, a, b) => format!("{} ? {} : {}", expr(c, 4), expr(a, 4), expr(b, 3)),
        Expr::Name(n) => n.clone(),
        Expr::ObjcMessage {
            receiver,
            selector,
            args,
        } => {
            let mut message = format!("[{}", expr(receiver, 16));
            if args.is_empty() {
                message.push(' ');
                message.push_str(selector);
            } else {
                for (part, arg) in selector.split_terminator(':').zip(args) {
                    let _ = write!(message, " {part}:{}", expr(arg, 16));
                }
            }
            message.push(']');
            message
        }
        Expr::Member(base, name) => format!("{}.{name}", expr(base, 16)),
        Expr::InstanceOf(e, ty) => format!("{} instanceof {ty}", expr(e, 11)),
        Expr::AddrOf(x) if let Some((v, k)) = later(x) => format!("{v} + {}", int(k)),
        // an array stands for its address
        Expr::AddrOf(x) if matches!(&**x, Expr::Index(_, i) if **i == Expr::Int(0)) => {
            let Expr::Index(p, _) = &**x else {
                unreachable!()
            };
            expr(p, 14)
        }
        Expr::AddrOf(x) => format!("&{}", expr(x, 14)),
        Expr::Assign(v, e) => format!("{v} = {}", expr(e, 2)),
        Expr::Pointee(p) => format!("*{}", expr(p, 14)),
    };
    if prec(e) < min { format!("({s})") } else { s }
}

fn pad(out: &mut String, ind: usize) {
    for _ in 0..ind {
        out.push_str("    ");
    }
}

fn block(out: &mut String, mut body: &[Stmt], ind: usize) {
    while let Some((first, rest)) = body.split_first() {
        if let Some((index, start)) = crate::loops::counted(body)
            && let Stmt::Assign(v, init) = first
            && let Stmt::While { cond, body: inner } = &body[index]
            && let Some((Stmt::Assign(_, step), prefix)) = inner.split_last()
        {
            // A mapped header needs one line per instruction location.
            pad(out, ind);
            let _ = write!(out, "for ({v} = {};", expr(init, 0));
            let separator = |out: &mut String, markers: &[Stmt]| {
                if index > 1 || start < prefix.len() {
                    out.push('\n');
                    block(out, markers, ind + 1);
                    pad(out, ind + 1);
                } else {
                    out.push(' ');
                }
            };
            separator(out, &body[1..index]);
            let _ = write!(out, "{};", expr(cond, 0));
            separator(out, &prefix[start..]);
            let _ = writeln!(out, "{}) {{", assignment(v, step));
            block(out, &prefix[..start], ind + 1);
            pad(out, ind);
            out.push_str("}\n");
            body = &body[index + 1..];
        } else {
            stmt(out, first, ind, rest.is_empty());
            body = rest;
        }
    }
}

/// `place = value`, or `place += k` where the value is computed from the place first.
fn assignment(place: &str, value: &Expr) -> String {
    use BinOp::*;
    if let Expr::Bin(op, a, b) = value
        && matches!(
            op,
            Add | Sub | Mul | SDiv | UDiv | SRem | URem | And | Or | Xor | Shl | LShr | AShr
        )
        // which would be called once and not twice
        && !a.has_call()
        // printed the same, both have the same type; a cast on the way changes the text
        && expr(value, 0).strip_prefix(place).is_some_and(|rest| {
            rest.strip_prefix(' ')
                .and_then(|rest| rest.strip_prefix(op.sym()))
                .is_some_and(|rest| rest.starts_with(' '))
        })
        && expr(a, 0) == place
    {
        return format!("{place} {}= {}", op.sym(), expr(b, 0));
    }
    format!("{place} = {}", expr(value, 0))
}

fn stmt(out: &mut String, s: &Stmt, ind: usize, last: bool) {
    let line = |out: &mut String, t: String| {
        pad(out, ind);
        out.push_str(&t);
        out.push('\n');
    };
    match s {
        Stmt::Assign(v, e) => line(out, assignment(v, e) + ";"),
        Stmt::Results(v, e) => line(out, format!("{} := {};", v.join(", "), expr(e, 0))),
        Stmt::Store { ty, ptr, val } => line(
            out,
            assignment(
                &expr(
                    &Expr::Deref {
                        ty: ty.clone(),
                        signed: ty.bits() > 8,
                        ptr: Box::new(ptr.clone()),
                    },
                    0,
                ),
                val,
            ) + ";",
        ),
        Stmt::Expr(e) => line(out, format!("{};", expr(e, 0))),
        Stmt::Defer(e) => line(out, format!("defer {};", expr(e, 0))),
        Stmt::Break => line(out, "break;".into()),
        Stmt::Continue => line(out, "continue;".into()),
        Stmt::Return(None) => line(out, "return;".into()),
        Stmt::Return(Some(Expr::Call { callee, args })) if matches!(&**callee, Expr::Global(name) if name.starts_with("__bunkai_go_return_") || name == "__bunkai_swift_return") =>
        {
            let values = args.iter().map(|value| expr(value, 0)).collect::<Vec<_>>();
            line(out, format!("return {};", values.join(", ")));
        }
        Stmt::Return(Some(e)) => line(out, format!("return {};", expr(e, 0))),
        Stmt::Throw(e) => line(out, format!("throw {};", expr(e, 0))),
        Stmt::Try {
            body,
            catches,
            finally,
        } => {
            line(out, "try {".into());
            block(out, body, ind + 1);
            for c in catches {
                line(
                    out,
                    format!(
                        "}} catch ({}) {{",
                        format!("{} {}", c.types.join(" | "), c.var).trim_end()
                    ),
                );
                block(out, &c.body, ind + 1);
            }
            if !finally.is_empty() {
                line(out, "} finally {".into());
                block(out, finally, ind + 1);
            }
            line(out, "}".into());
        }
        Stmt::Synchronized { lock, body } => {
            line(out, format!("synchronized ({}) {{", expr(lock, 0)));
            block(out, body, ind + 1);
            line(out, "}".into());
        }
        Stmt::Goto(l) => line(out, format!("goto {};", label_name(l))),
        Stmt::Label(l) => {
            pad(out, ind.saturating_sub(1));
            let _ = writeln!(out, "{}:{}", label_name(l), if last { ";" } else { "" });
        }
        Stmt::Unreachable => line(out, "__builtin_unreachable();".into()),
        Stmt::Comment(c) => line(out, format!("/* {c} */")),
        Stmt::Loc(l) => {
            let _ = writeln!(out, "{MARK}{l}");
        }
        Stmt::If { cond, then, els } => {
            pad(out, ind);
            print_if(out, cond, then, els, ind);
        }
        Stmt::While { cond, body } => {
            line(out, format!("while ({}) {{", expr(cond, 0)));
            block(out, body, ind + 1);
            line(out, "}".into());
        }
        Stmt::Loop(body) => {
            line(out, "while (1) {".into());
            block(out, body, ind + 1);
            line(out, "}".into());
        }
        Stmt::DoWhile { body, cond } => {
            line(out, "do {".into());
            block(out, body, ind + 1);
            line(out, format!("}} while ({});", expr(cond, 0)));
        }
        Stmt::Switch { value, cases } => {
            line(out, format!("switch ({}) {{", expr(value, 0)));
            for c in cases {
                for v in &c.values {
                    pad(out, ind);
                    let text = c.chars.then(|| crate::chars::literal(*v)).flatten();
                    let _ = writeln!(out, "case {}:", text.unwrap_or_else(|| int(*v)));
                }
                if c.default {
                    pad(out, ind);
                    out.push_str("default:\n");
                }
                block(out, &c.body, ind + 1);
                if !c.body.last().is_some_and(Stmt::is_terminator) {
                    pad(out, ind + 1);
                    out.push_str("break;\n");
                }
            }
            line(out, "}".into());
        }
    }
}

/// The suffix that gives a constant the type `ty` (`L` for `long`), if C has one.
fn literal_suffix(ty: &Ty, signed: bool) -> Option<&'static str> {
    Some(match ty.c(signed).as_str() {
        "long" => "L",
        "unsigned long" => "UL",
        "long long" => "LL",
        "unsigned long long" => "ULL",
        _ => return None,
    })
}

fn print_if(out: &mut String, cond: &Expr, then: &[Stmt], els: &[Stmt], ind: usize) {
    let _ = writeln!(out, "if ({}) {{", expr(cond, 0));
    block(out, then, ind + 1);
    pad(out, ind);
    match els {
        [] => out.push_str("}\n"),
        [Stmt::If { cond, then, els }] => {
            out.push_str("} else ");
            print_if(out, cond, then, els, ind);
        }
        _ => {
            out.push_str("} else {\n");
            block(out, els, ind + 1);
            pad(out, ind);
            out.push_str("}\n");
        }
    }
}

/// Starts the marker lines `Stmt::Loc` leaves in the text before they are resolved.
const MARK: char = '\u{1}';

/// The lines without the marks, and the source location of each.
fn apart_from_marks(raw: &str) -> (String, Vec<Option<u32>>) {
    let (mut text, mut map) = (String::new(), vec![]);
    let mut pending = None;
    for l in raw.lines() {
        if let Some(n) = l.strip_prefix(MARK) {
            pending = n.parse().ok();
        } else {
            text.push_str(l);
            text.push('\n');
            // closing braces and declarations belong to no statement
            map.push(if l.trim() == "}" {
                None
            } else {
                pending.take()
            });
        }
    }
    (text, map)
}

impl Function {
    /// Pseudo-C of the whole function (exact-width integer names).
    pub fn to_c(&self) -> String {
        self.to_c_mapped().0
    }

    /// Pseudo-C with integer types spelled in `style`.
    pub fn to_c_styled(&self, style: crate::TypeStyle) -> String {
        crate::datamodel::with_style(style, || self.to_c())
    }

    /// Pseudo-C and, for each line, the source location (`Stmt::Loc`) it came from.
    pub fn to_c_mapped(&self) -> (String, Vec<Option<u32>>) {
        let mut raw = String::new();
        for s in &self.structs {
            let _ = writeln!(raw, "{}", struct_declaration(s));
        }
        raw += &self.print();
        apart_from_marks(&raw)
    }

    /// The definition alone, without the structures it uses.
    pub(crate) fn definition(&self) -> String {
        apart_from_marks(&self.print()).0
    }

    fn print(&self) -> String {
        // the pieces of the stack frame are given variables only here, so that the
        // analyses keep reading the frame
        let mut f = self.clone();
        crate::stack::split(&mut f);
        crate::frame::fields(&mut f);
        crate::tidy::drop_undefined(&mut f.body);
        crate::held::declare(&mut f);
        crate::pointee::declare(&mut f);
        crate::chars::name(&mut f);
        f.print_as_is()
    }

    fn print_as_is(&self) -> String {
        let mut o = String::new();
        let mut params: Vec<String> = self
            .params
            .iter()
            .map(|(n, t)| {
                let t = t.c(true);
                if t.ends_with('*') {
                    format!("{t}{n}")
                } else {
                    format!("{t} {n}")
                }
            })
            .collect();
        if self.variadic {
            params.push("...".into());
        }
        let ret = self.ret.c(true);
        let space = if ret.ends_with('*') { "" } else { " " };
        let _ = writeln!(
            o,
            "{ret}{space}{}({}) {{",
            self.name,
            if params.is_empty() {
                "void".to_string()
            } else {
                params.join(", ")
            }
        );
        // tests that an assignment comes between are joined only here, so that no
        // analysis meets an assignment inside an expression
        let mut body = self.body.clone();
        crate::shortcircuit::merge_assigned(&mut body);
        crate::loops::top_tests(&mut body);
        let mut unused = crate::tidy::variables(&body);
        crate::early::leave(&mut body, &|v| {
            let mut all = self.locals.iter().chain(&self.params);
            all.any(|(n, t)| n == v && *t == self.ret)
        });
        // a value that is returned where it was set needs no variable
        for v in crate::tidy::variables(&body) {
            unused.remove(&v);
        }
        let locals = || self.locals.iter().filter(|(n, _)| !unused.contains(n));
        // declarations, grouped by type
        let mut groups: Vec<(String, Vec<&str>)> = vec![];
        for (n, t) in locals() {
            let ty = t.c(true);
            match groups.iter_mut().find(|g| g.0 == ty) {
                Some(g) => g.1.push(n),
                None => groups.push((ty, vec![n])),
            }
        }
        // see `frame`
        for (ty, names) in groups.iter().filter(|g| g.0.contains('{')) {
            let _ = writeln!(o, "    {ty} {};", names.join(", "));
        }
        groups.retain(|g| !g.0.contains('{'));
        for (ty, names) in groups.iter().filter(|g| g.0.contains(" [")) {
            for n in names {
                let (base, dim) = ty.split_once(" [").unwrap();
                let _ = writeln!(o, "    {base} {n}[{dim};");
            }
        }
        groups.retain(|g| !g.0.contains(" ["));
        for (ty, names) in &groups {
            if ty.ends_with('*') {
                let base = ty.trim_end_matches('*').trim_end();
                let stars = &ty[base.len()..].trim_start();
                let list: Vec<String> = names.iter().map(|n| format!("{stars}{n}")).collect();
                let _ = writeln!(o, "    {base} {};", list.join(", "));
            } else {
                let _ = writeln!(o, "    {ty} {};", names.join(", "));
            }
        }
        if locals().next().is_some() {
            o.push('\n');
        }
        block(&mut o, &body, 1);
        o.push_str("}\n");
        o
    }
}
