//! Dalvik instructions to the statements and exits of the blocks that the shared
//! structuring works on.

use super::decode::{self, Op, decode};
use super::infer::{self, Sig, arithmetic, literal_op};
use super::inline;
use super::lambda;
use super::types::T;
use super::webs::{self, Webs};
use crate::exceptions::{Kind, Plan};
use crate::simulate::{Block, Simulated, Try, TryKind, character};
use crate::types::{self, OBJECT, STRING};
use bunkai_core::arch::dalvik::DexMethod;
use bunkai_core::dex::{self, Dex};
use bunkai_core::{Function, Program};
use bunkai_decomp::ast::{BinOp, Expr, Stmt, Ty, UnOp};
use bunkai_decomp::structure::negate;
use bunkai_decomp::structurize::Exit;
use std::collections::{HashMap, HashSet};

const ACC_STATIC: u32 = 0x8;

fn bad(what: &str) -> String {
    format!("invalid bytecode: {what}")
}

fn modifiers(flags: u32) -> String {
    [
        (0x1, "public"),
        (0x2, "private"),
        (0x4, "protected"),
        (0x8, "static"),
        (0x10, "final"),
        (0x20, "synchronized"),
    ]
    .iter()
    .filter(|(bit, _)| flags & bit != 0)
    .map(|(_, word)| *word)
    .collect::<Vec<_>>()
    .join(" ")
}

const KEYWORDS: &[&str] = &[
    "abstract",
    "boolean",
    "break",
    "byte",
    "case",
    "catch",
    "char",
    "class",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extends",
    "final",
    "finally",
    "float",
    "for",
    "goto",
    "if",
    "implements",
    "import",
    "instanceof",
    "int",
    "interface",
    "long",
    "native",
    "new",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "short",
    "static",
    "strictfp",
    "super",
    "switch",
    "synchronized",
    "this",
    "throw",
    "throws",
    "transient",
    "try",
    "void",
    "volatile",
    "while",
    "null",
    "true",
    "false",
];

/// Debug names may hold what no identifier can.
fn identifier(name: &str) -> String {
    if name == "_" {
        return "ignored".into();
    }
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' || c == '$' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if KEYWORDS.contains(&s.as_str()) {
        s.push('_');
    }
    s
}

/// A name for a variable of a type that has no better one.
fn base_name(t: &T) -> String {
    match t {
        T::Bool => "z".into(),
        T::Byte => "b".into(),
        T::Char => "c".into(),
        T::Short => "s".into(),
        T::Int => "i".into(),
        T::Long => "l".into(),
        T::Float => "f".into(),
        T::Double => "d".into(),
        T::Ref(d) if d.starts_with('[') => "arr".into(),
        T::Ref(d) if d == STRING => "str".into(),
        T::Ref(d) => {
            let simple = java_name(d.trim_start_matches('L').trim_end_matches(';'));
            let last = simple.rsplit('.').next().unwrap_or(&simple);
            let mut name: String = last
                .chars()
                .enumerate()
                .map(|(k, c)| if k == 0 { c.to_ascii_lowercase() } else { c })
                .filter(|c| c.is_alphanumeric())
                .collect();
            if name.is_empty() || name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                name = "obj".into();
            }
            if KEYWORDS.contains(&name.as_str()) {
                name.push('_');
            }
            name
        }
        _ => "v".into(),
    }
}

/// The value of `lit` for a variable of type `t`.
fn constant(lit: i64, t: &T) -> Expr {
    match t {
        T::Bool => Expr::Bool(lit != 0),
        T::Char if (0..=0xffff).contains(&lit) => character(i128::from(lit)),
        T::Float => float_literal(f64::from(f32::from_bits(lit as u32)), true),
        T::Double => float_literal(f64::from_bits(lit as u64), false),
        T::Long => Expr::Name(format!("{lit}L")),
        T::Ref(_) if lit == 0 => Expr::Name("null".into()),
        _ => Expr::Int(i128::from(lit)),
    }
}

fn float_literal(v: f64, single: bool) -> Expr {
    let boxed = if single { "Float" } else { "Double" };
    Expr::Name(if v.is_nan() {
        format!("{boxed}.NaN")
    } else if v.is_infinite() {
        let sign = if v > 0.0 { "POSITIVE" } else { "NEGATIVE" };
        format!("{boxed}.{sign}_INFINITY")
    } else if single {
        format!("{:?}f", v as f32)
    } else {
        format!("{v:?}")
    })
}

/// The value as a `want` (a descriptor): `boolean` and `int` are not told apart in registers.
fn coerce(e: Expr, have: &T, want: &str) -> Expr {
    match (want, &e) {
        ("Z", Expr::Int(v)) => Expr::Bool(*v != 0),
        ("C", Expr::Int(v @ 0..=0xffff)) => character(*v),
        ("Z", _) if *have != T::Bool && !matches!(have, T::Ref(_)) => {
            Expr::bin(BinOp::Ne, e, Expr::Int(0))
        }
        ("B" | "S" | "C" | "I" | "J", _) if *have == T::Bool => {
            Expr::Cond(Box::new(e), Box::new(Expr::Int(1)), Box::new(Expr::Int(0)))
        }
        _ => e,
    }
}

struct Lift<'a> {
    lambdas: lambda::Env<'a>,
    dex: &'a Dex,
    method: &'a DexMethod,
    ops: Vec<Op>,
    webs: Webs,
    tys: Vec<T>,
    names: Vec<String>,
    this_web: Option<usize>,
    /// the code units of the method, for the payloads of switches and array fills
    units: Vec<u16>,
    sigs: Vec<Option<Sig>>,
    /// block index by address
    index: HashMap<u64, usize>,
    fn_addr: u64,
    // the block being lifted
    stmts: Vec<Stmt>,
    /// a call whose result the next `move-result` takes
    pending: Option<(Expr, String)>,
    /// constructor call -> the `new-instance` that it finishes
    inits: HashMap<usize, usize>,
    /// `monitor-enter` of a `synchronized` block -> what it locks, once run
    locks: HashMap<u64, Option<Expr>>,
    pc: u64,
}

impl Lift<'_> {
    fn var(&self, web: usize) -> Expr {
        if Some(web) == self.this_web {
            Expr::Name("this".into())
        } else {
            Expr::Var(self.names[web].clone())
        }
    }

    fn read_web(&self, i: usize, reg: u16) -> Result<usize, String> {
        self.webs
            .read
            .get(&(i, reg))
            .copied()
            .ok_or_else(|| bad("register"))
    }

    /// The register as an expression and its type.
    fn rd(&self, i: usize, reg: u16) -> Result<(Expr, T), String> {
        let w = self.read_web(i, reg)?;
        Ok((self.var(w), self.tys[w].clone()))
    }

    fn arg(&self, i: usize, reg: u16, want: &str) -> Result<Expr, String> {
        let (e, t) = self.rd(i, reg)?;
        Ok(coerce(e, &t, want))
    }

    fn def_web(&self, i: usize) -> Result<usize, String> {
        self.webs.def[i].ok_or_else(|| bad("definition"))
    }

    fn emit(&mut self, s: Stmt) {
        self.stmts.push(Stmt::Loc(self.pc as u32 + 1));
        self.stmts.push(s);
    }

    /// `name = value` for what instruction `i` defines.
    fn assign(&mut self, i: usize, value: Expr) -> Result<(), String> {
        let w = self.def_web(i)?;
        match self.var(w) {
            Expr::Var(name) => self.emit(Stmt::Assign(name, value)),
            _ => return Err(bad("`this` is assigned")),
        }
        Ok(())
    }

    fn class_expr(&self, class: &str) -> Expr {
        Expr::Name(java_name(class))
    }

    fn qualified(&self, class: &str, name: &str) -> Expr {
        if class == self.method.class {
            Expr::Name(name.into())
        } else {
            Expr::Member(Box::new(self.class_expr(class)), name.into())
        }
    }

    /// Write out the call whose result nobody takes.
    fn flush(&mut self) {
        if let Some((call, _)) = self.pending.take() {
            self.emit(Stmt::Expr(call));
        }
    }

    fn call(&self, callee: Expr, args: Vec<Expr>) -> Expr {
        Expr::Call {
            callee: Box::new(callee),
            args,
        }
    }

    /// The element descriptor of the array that the variable `web` holds.
    fn element_of(&self, web: usize) -> String {
        match &self.tys[web] {
            T::Ref(a) => a.strip_prefix('[').unwrap_or(OBJECT).to_string(),
            _ => OBJECT.to_string(),
        }
    }

    fn invoke(&mut self, i: usize) -> Result<(), String> {
        let o = self.ops[i].clone();
        let sig = self.sigs[i].clone().ok_or_else(|| bad("call"))?;
        let mut args = vec![];
        for (reg, d) in &sig.args {
            args.push(self.arg(i, *reg, d)?);
        }
        let done = |me: &mut Lift, call: Expr| {
            if sig.ret == "V" {
                me.emit(Stmt::Expr(call));
            } else {
                me.pending = Some((call, sig.ret.clone()));
            }
        };
        if matches!(o.op, 0xfc | 0xfd) {
            let c = self.dex.call_site(o.idx).ok_or_else(|| bad("call site"))?;
            let call = self.call_site(&c, args);
            done(self, call);
            return Ok(());
        }
        let (class, name, _) = self.dex.method_parts(o.idx).ok_or_else(|| bad("method"))?;
        // 0x71 and 0x77 are `invoke-static`
        if matches!(o.op, 0x71 | 0x77) {
            let callee = self.qualified(&class, &name);
            let call = self.call(callee, args);
            done(self, call);
            return Ok(());
        }
        let mut args = args.into_iter();
        let object = args.next().ok_or_else(|| bad("receiver"))?;
        let args: Vec<Expr> = args.collect();
        if name == "<init>" {
            let w = self.read_web(i, o.regs[0])?;
            if let Some(&new) = self.inits.get(&i) {
                let ty = self
                    .dex
                    .type_name(self.ops[new].idx)
                    .ok_or_else(|| bad("type"))?;
                let made = match self.lambdas.class(&ty, &args) {
                    Some(lambda) => lambda,
                    None => self.call(Expr::Name(format!("new {}", java_name(&ty))), args),
                };
                let dw = self.def_web(new)?;
                let Expr::Var(name) = self.var(dw) else {
                    return Err(bad("constructor"));
                };
                self.pc = self.ops[new].addr - self.fn_addr;
                self.emit(Stmt::Assign(name, made));
            } else if Some(w) == self.this_web {
                // the constructor chain; the implicit `super()` is not written
                let own = class == self.method.class;
                if own || class != "Ljava/lang/Object;" || !args.is_empty() {
                    let chain = if own { "this" } else { "super" };
                    let call = self.call(Expr::Name(chain.into()), args);
                    self.emit(Stmt::Expr(call));
                }
            } else {
                let callee = Expr::Member(Box::new(object), "<init>".into());
                let call = self.call(callee, args);
                self.emit(Stmt::Expr(call));
            }
            return Ok(());
        }
        let object =
            if o.op == 0x6f && class != self.method.class && object == Expr::Name("this".into()) {
                Expr::Name("super".into())
            } else {
                object
            };
        let callee = Expr::Member(Box::new(object), name);
        let call = self.call(callee, args);
        done(self, call);
        Ok(())
    }

    fn call_site(&self, c: &dex::CallSite, mut args: Vec<Expr>) -> Expr {
        let linker = c.bootstrap.target.split("->").next().unwrap_or("");
        if linker == "Ljava/lang/invoke/LambdaMetafactory;"
            && let Some(h) = c.implementation()
        {
            let (class, name) = h
                .target
                .split_once("->")
                .map(|(cl, rest)| (cl, rest.split('(').next().unwrap_or(rest)))
                .unwrap_or(("", ""));
            let proto = h
                .target
                .split_once("->")
                .and_then(|(_, rest)| rest.find('(').map(|k| &rest[k..]))
                .unwrap_or("");
            if let Some(lambda) = self.lambdas.call_site(class, name, proto, args.clone()) {
                return lambda;
            }
            let reference = Expr::Name(format!("{}::{name}", java_name(class)));
            if args.is_empty() {
                return reference;
            }
            args.insert(0, reference);
            return self.call(Expr::Name("bind".into()), args);
        }
        self.call(Expr::Name(format!("dynamic.{}", c.name)), args)
    }

    /// The condition under which the branch at `i` is taken.
    fn condition(&self, i: usize) -> Result<Expr, String> {
        let o = &self.ops[i];
        const COMPARE: [BinOp; 6] = [
            BinOp::Eq,
            BinOp::Ne,
            BinOp::SLt,
            BinOp::SGe,
            BinOp::SGt,
            BinOp::SLe,
        ];
        if (0x32..=0x37).contains(&o.op) {
            let cmp = COMPARE[usize::from(o.op - 0x32)];
            let ((a, ta), (b, tb)) = (self.rd(i, o.a)?, self.rd(i, o.b)?);
            let (a, b) = match (&ta, &tb) {
                (T::Bool, t) if *t != T::Bool => (coerce(a, &ta, "I"), b),
                (t, T::Bool) if *t != T::Bool => (a, coerce(b, &tb, "I")),
                _ => (a, b),
            };
            return Ok(Expr::bin(cmp, a, b));
        }
        let cmp = COMPARE[usize::from(o.op - 0x38)];
        let (a, t) = self.rd(i, o.a)?;
        Ok(match (&t, cmp) {
            (T::Bool, BinOp::Eq) => Expr::Un(UnOp::LNot, Box::new(a)),
            (T::Bool, BinOp::Ne) => a,
            (T::Ref(_), _) => Expr::bin(cmp, a, Expr::Name("null".into())),
            _ => Expr::bin(cmp, a, Expr::Int(0)),
        })
    }

    /// One instruction that is not a branch.
    fn step(&mut self, i: usize) -> Result<(), String> {
        let o = self.ops[i].clone();
        self.pc = o.addr - self.fn_addr;
        let op = o.op;
        if !(0x0a..=0x0c).contains(&op) && self.pending.is_some() {
            self.flush();
        }
        match op {
            0x00 => {}
            0x01..=0x09 => {
                let (e, _) = self.rd(i, o.b)?;
                let d = self.def_web(i)?;
                if self.var(d) != e {
                    self.assign(i, e)?;
                }
            }
            0x0a..=0x0c => {
                let (call, ret) = self.pending.take().ok_or_else(|| bad("move-result"))?;
                let d = self.def_web(i)?;
                let t = self.tys[d].clone();
                let value = match (ret.as_str(), &t) {
                    ("Z", t) if *t != T::Bool => Expr::Cond(
                        Box::new(call),
                        Box::new(Expr::Int(1)),
                        Box::new(Expr::Int(0)),
                    ),
                    (r, T::Bool) if r != "Z" => Expr::bin(BinOp::Ne, call, Expr::Int(0)),
                    _ => call,
                };
                self.assign(i, value)?;
            }
            0x0d => self.assign(i, Expr::Name("exception".into()))?,
            0x12..=0x19 => {
                let d = self.def_web(i)?;
                let t = self.tys[d].clone();
                self.assign(i, constant(o.lit, &t))?;
            }
            0x1a | 0x1b => {
                let s = self.dex.string(o.idx).ok_or_else(|| bad("string"))?;
                self.assign(i, Expr::Str(s))?;
            }
            0x1c => {
                let t = self.dex.type_name(o.idx).ok_or_else(|| bad("type"))?;
                self.assign(i, Expr::Name(format!("{}.class", types::name(&t))))?;
            }
            0x1d if self.locks.contains_key(&o.addr) => {
                let (e, _) = self.rd(i, o.a)?;
                self.locks.insert(o.addr, Some(e));
            }
            0x1d | 0x1e => {
                let (e, _) = self.rd(i, o.a)?;
                let what = if op == 0x1d { "enter" } else { "exit" };
                let text = bunkai_decomp::ast::expr(&e, 0);
                self.emit(Stmt::Comment(format!("monitor-{what} {text}")));
            }
            0x1f => {
                let t = self.dex.type_name(o.idx).ok_or_else(|| bad("type"))?;
                let (e, _) = self.rd(i, o.a)?;
                let cast = Expr::Cast {
                    ty: Ty::Other(types::name(&t)),
                    signed: true,
                    e: Box::new(e),
                };
                self.assign(i, cast)?;
            }
            0x20 => {
                let t = self.dex.type_name(o.idx).ok_or_else(|| bad("type"))?;
                let (e, _) = self.rd(i, o.b)?;
                self.assign(i, Expr::InstanceOf(Box::new(e), types::name(&t)))?;
            }
            0x21 => {
                let (e, _) = self.rd(i, o.b)?;
                self.assign(i, Expr::Member(Box::new(e), "length".into()))?;
            }
            0x22 => {
                // written where the constructor is called, when that is in this block
                if !self.inits.values().any(|&n| n == i) {
                    let t = self.dex.type_name(o.idx).ok_or_else(|| bad("type"))?;
                    let made = self.call(Expr::Name(format!("new {}", java_name(&t))), vec![]);
                    self.assign(i, made)?;
                }
            }
            0x23 => {
                let t = self.dex.type_name(o.idx).ok_or_else(|| bad("type"))?;
                let (size, _) = self.rd(i, o.b)?;
                let element = t.strip_prefix('[').ok_or_else(|| bad("array type"))?;
                let dims = element.chars().take_while(|&c| c == '[').count();
                let mut e = Expr::Index(
                    Box::new(Expr::Name(format!("new {}", types::name(&element[dims..])))),
                    Box::new(size),
                );
                for _ in 0..dims {
                    e = Expr::Index(Box::new(e), Box::new(Expr::Name(String::new())));
                }
                self.assign(i, e)?;
            }
            0x24 | 0x25 => {
                let sig = self.sigs[i].clone().ok_or_else(|| bad("array"))?;
                let t = self.dex.type_name(o.idx).ok_or_else(|| bad("type"))?;
                let mut items = vec![];
                for (reg, d) in &sig.args {
                    items.push(self.arg(i, *reg, d)?);
                }
                let array = self.call(Expr::Name(format!("new {}", types::name(&t))), items);
                self.pending = Some((array, t));
            }
            0x26 => self.fill_array(i)?,
            0x2d..=0x31 => {
                let ((a, _), (b, _)) = (self.rd(i, o.b)?, self.rd(i, o.c)?);
                let name = match op {
                    0x2d | 0x2f => "cmpl",
                    0x2e | 0x30 => "cmpg",
                    _ => "lcmp",
                };
                let e = self.call(Expr::Name(name.into()), vec![a, b]);
                self.assign(i, e)?;
            }
            0x44..=0x4a => {
                let ((a, _), (idx, _)) = (self.rd(i, o.b)?, self.rd(i, o.c)?);
                self.assign(i, Expr::Index(Box::new(a), Box::new(idx)))?;
            }
            0x4b..=0x51 => {
                let ((arr, _), (idx, _)) = (self.rd(i, o.b)?, self.rd(i, o.c)?);
                let aw = self.read_web(i, o.b)?;
                let want = self.element_of(aw);
                let value = self.arg(i, o.a, &want)?;
                self.emit(Stmt::Store {
                    ty: Ty::Void,
                    ptr: Expr::Index(Box::new(arr), Box::new(idx)),
                    val: value,
                });
            }
            0x52..=0x58 => {
                let (_, name, _) = self.dex.field_parts(o.idx).ok_or_else(|| bad("field"))?;
                let (obj, _) = self.rd(i, o.b)?;
                self.assign(i, Expr::Member(Box::new(obj), name))?;
            }
            0x59..=0x5f => {
                let (_, name, ty) = self.dex.field_parts(o.idx).ok_or_else(|| bad("field"))?;
                let (obj, _) = self.rd(i, o.b)?;
                let val = self.arg(i, o.a, &ty)?;
                self.emit(Stmt::Store {
                    ty: Ty::Void,
                    ptr: Expr::Member(Box::new(obj), name),
                    val,
                });
            }
            0x60..=0x66 => {
                let (class, name, _) = self.dex.field_parts(o.idx).ok_or_else(|| bad("field"))?;
                let e = self.qualified(&class, &name);
                self.assign(i, e)?;
            }
            0x67..=0x6d => {
                let (class, name, ty) = self.dex.field_parts(o.idx).ok_or_else(|| bad("field"))?;
                let val = self.arg(i, o.a, &ty)?;
                let ptr = self.qualified(&class, &name);
                self.emit(Stmt::Store {
                    ty: Ty::Void,
                    ptr,
                    val,
                });
            }
            0x6e..=0x72 | 0x74..=0x78 | 0xfc | 0xfd => self.invoke(i)?,
            0x7b..=0x8f => self.unary(i)?,
            0x90..=0xe2 => self.binary(i)?,
            _ => return Err(format!("opcode 0x{op:02x} is not supported")),
        }
        Ok(())
    }

    fn unary(&mut self, i: usize) -> Result<(), String> {
        let o = self.ops[i].clone();
        let (e, _) = self.rd(i, o.b)?;
        let cast = |name: &str, e: Expr| Expr::Cast {
            ty: Ty::Other(name.into()),
            signed: true,
            e: Box::new(e),
        };
        let v = match o.op {
            0x7b | 0x7d | 0x7f | 0x80 => Expr::Un(UnOp::Neg, Box::new(e)),
            0x7c | 0x7e => Expr::Un(UnOp::Not, Box::new(e)),
            0x81 | 0x88 | 0x8b => cast("long", e),
            0x82 | 0x85 | 0x8c => cast("float", e),
            0x83 | 0x86 | 0x89 => cast("double", e),
            0x84 | 0x87 | 0x8a => cast("int", e),
            0x8d => cast("byte", e),
            0x8e => cast("char", e),
            _ => cast("short", e),
        };
        self.assign(i, v)
    }

    fn binary(&mut self, i: usize) -> Result<(), String> {
        const OPS: [BinOp; 11] = [
            BinOp::Add,
            BinOp::Sub,
            BinOp::Mul,
            BinOp::SDiv,
            BinOp::SRem,
            BinOp::And,
            BinOp::Or,
            BinOp::Xor,
            BinOp::Shl,
            BinOp::AShr,
            BinOp::LShr,
        ];
        let o = self.ops[i].clone();
        let d = self.def_web(i)?;
        let result = self.tys[d].clone();
        if let Some((_, k, two)) = arithmetic(o.op) {
            let (x, y) = if two { (o.a, o.b) } else { (o.b, o.c) };
            let ((a, ta), (b, tb)) = (self.rd(i, x)?, self.rd(i, y)?);
            let (a, b) = if result == T::Bool {
                (coerce(a, &ta, "Z"), coerce(b, &tb, "Z"))
            } else {
                (a, b)
            };
            return self.assign(i, Expr::bin(OPS[usize::from(k)], a, b));
        }
        let (k, reverse) = literal_op(o.op).ok_or_else(|| bad("opcode"))?;
        let (a, ta) = self.rd(i, o.b)?;
        let a = if result == T::Bool {
            coerce(a, &ta, "Z")
        } else {
            a
        };
        let (k, lit_value) = if k == 0 && !reverse && o.lit < 0 && result != T::Bool {
            (1, -o.lit)
        } else {
            (k, o.lit)
        };
        let lit = constant(lit_value, &if result == T::Bool { T::Bool } else { T::Int });
        let e = if reverse {
            Expr::bin(OPS[usize::from(k)], lit, a)
        } else {
            Expr::bin(OPS[usize::from(k)], a, lit)
        };
        self.assign(i, e)
    }

    /// `array = new T[]{1, 2, 3}` from the payload of `fill-array-data`.
    fn fill_array(&mut self, i: usize) -> Result<(), String> {
        let o = self.ops[i].clone();
        let at = o.target.ok_or_else(|| bad("payload"))?;
        let p = usize::try_from((at - self.method.start) / 2).map_err(|_| bad("payload"))?;
        let u = &self.units;
        let (width, size) = match (u.get(p), u.get(p + 1), u.get(p + 2), u.get(p + 3)) {
            (Some(0x0300), Some(&w), Some(&lo), Some(&hi)) => {
                (usize::from(w), usize::from(lo) | usize::from(hi) << 16)
            }
            _ => return Err(bad("array payload")),
        };
        if width == 0 || width > 8 {
            return Err(bad("array payload"));
        }
        let aw = self.read_web(i, o.a)?;
        let element = self.element_of(aw);
        let t = T::of(&element);
        let mut items = vec![];
        for k in 0..size.min(1 << 16) {
            let mut v: u64 = 0;
            for b in 0..width {
                let n = k * width + b;
                let unit = *u.get(p + 4 + n / 2).ok_or_else(|| bad("payload"))?;
                let byte = if n % 2 == 0 { unit & 0xff } else { unit >> 8 };
                v |= u64::from(byte) << (8 * b);
            }
            let bits = width * 8;
            let lit = if bits < 64 && (v >> (bits - 1)) & 1 == 1 && !matches!(t, T::Char | T::Float)
            {
                (v | (!0u64 << bits)) as i64
            } else {
                v as i64
            };
            items.push(constant(lit, &t));
        }
        let array = self.call(
            Expr::Name(format!("new {}[]", types::name(&element))),
            items,
        );
        let Expr::Var(name) = self.var(aw) else {
            return Err(bad("array"));
        };
        // it replaces the allocation that made the array
        let prior = self.stmts.iter().rposition(|s| !matches!(s, Stmt::Loc(_)));
        if let Some(k) = prior
            && matches!(&self.stmts[k], Stmt::Assign(n, Expr::Index(..)) if *n == name)
        {
            self.stmts.truncate(k);
        }
        self.emit(Stmt::Assign(name, array));
        Ok(())
    }

    /// How control leaves after the last instruction `i` of a block.
    fn exit(&mut self, i: usize, ret: &str) -> Result<Exit, String> {
        let o = self.ops[i].clone();
        self.pc = o.addr - self.fn_addr;
        let index = self.index.clone();
        let at = |a: u64| {
            index
                .get(&a)
                .copied()
                .ok_or_else(|| bad(&format!("branch target {a:#x}")))
        };
        let next = o.addr + o.units as u64 * 2;
        Ok(match o.op {
            0x28..=0x2a => {
                self.flush();
                Exit::Jump(at(o.target.ok_or_else(|| bad("branch"))?)?)
            }
            0x32..=0x3d => {
                self.flush();
                let cond = negate(self.condition(i)?);
                Exit::Branch {
                    cond,
                    then: at(next)?,
                    els: at(o.target.ok_or_else(|| bad("branch"))?)?,
                }
            }
            0x2b | 0x2c => {
                self.flush();
                let (value, _) = self.rd(i, o.a)?;
                let p = usize::try_from(
                    (o.target.ok_or_else(|| bad("payload"))? - self.method.start) / 2,
                )
                .map_err(|_| bad("payload"))?;
                let u = &self.units;
                let n = usize::from(*u.get(p + 1).ok_or_else(|| bad("payload"))?);
                let word = |k: usize| -> Result<i64, String> {
                    let lo = *u.get(p + k).ok_or_else(|| bad("payload"))?;
                    let hi = *u.get(p + k + 1).ok_or_else(|| bad("payload"))?;
                    Ok(i64::from((u32::from(lo) | u32::from(hi) << 16) as i32))
                };
                let mut cases = vec![];
                if o.op == 0x2b {
                    let first = word(2)?;
                    for k in 0..n {
                        cases.push((first + k as i64, word(4 + 2 * k)?));
                    }
                } else {
                    for k in 0..n {
                        cases.push((word(2 + 2 * k)?, word(2 + 2 * n + 2 * k)?));
                    }
                }
                let mut groups: Vec<(usize, Vec<i128>, bool)> = vec![];
                for (key, rel) in cases {
                    let t = at(o.addr.wrapping_add_signed(rel * 2))?;
                    match groups.iter_mut().find(|g| g.0 == t) {
                        Some(g) => g.1.push(i128::from(key)),
                        None => groups.push((t, vec![i128::from(key)], false)),
                    }
                }
                let d = at(next)?;
                match groups.iter_mut().find(|g| g.0 == d) {
                    Some(g) => {
                        g.2 = true;
                        g.1.clear();
                    }
                    None => groups.push((d, vec![], true)),
                }
                Exit::Switch { value, groups }
            }
            0x0e => Exit::End(Stmt::Return(None)),
            0x0f..=0x11 => {
                self.flush();
                let v = self.arg(i, o.a, ret)?;
                Exit::End(Stmt::Return(Some(v)))
            }
            0x27 => {
                self.flush();
                let (e, _) = self.rd(i, o.a)?;
                Exit::End(Stmt::Throw(e))
            }
            // the block ends because something jumps to what follows
            _ => {
                self.step(i)?;
                self.flush();
                Exit::Jump(at(next)?)
            }
        })
    }
}

/// The arguments and result of the calls (and array builders).
fn signature(dex: &Dex, o: &Op) -> Result<Option<Sig>, String> {
    let wide = |d: &str| d == "J" || d == "D";
    let list = |receiver: Option<&str>,
                params: &[String],
                regs: &[u16]|
     -> Result<Vec<(u16, String)>, String> {
        let mut out = vec![];
        let mut regs = regs.iter();
        if let Some(class) = receiver {
            out.push((
                *regs.next().ok_or_else(|| bad("registers"))?,
                class.to_string(),
            ));
        }
        for p in params {
            let reg = *regs.next().ok_or_else(|| bad("registers"))?;
            out.push((reg, p.clone()));
            if wide(p) {
                regs.next();
            }
        }
        Ok(out)
    };
    Ok(match o.op {
        0x6e..=0x72 | 0x74..=0x78 => {
            let (class, _, proto) = dex.method_parts(o.idx).ok_or_else(|| bad("method"))?;
            let (params, ret) = types::method(&proto).ok_or_else(|| bad("prototype"))?;
            let is_static = matches!(o.op, 0x71 | 0x77);
            Some(Sig {
                args: list((!is_static).then_some(class.as_str()), &params, &o.regs)?,
                ret,
            })
        }
        0xfc | 0xfd => {
            let c = dex.call_site(o.idx).ok_or_else(|| bad("call site"))?;
            let (params, ret) = types::method(&c.proto).ok_or_else(|| bad("prototype"))?;
            Some(Sig {
                args: list(None, &params, &o.regs)?,
                ret,
            })
        }
        0x24 | 0x25 => {
            let array = dex.type_name(o.idx).ok_or_else(|| bad("type"))?;
            let element = array
                .strip_prefix('[')
                .ok_or_else(|| bad("array type"))?
                .to_string();
            Some(Sig {
                args: o.regs.iter().map(|&r| (r, element.clone())).collect(),
                ret: array,
            })
        }
        _ => None,
    })
}

/// The registers an instruction reads; those of a call as its signature has them.
fn reads(o: &Op, sig: Option<&Sig>) -> Vec<u16> {
    match sig {
        Some(s) => s.args.iter().map(|a| a.0).collect(),
        None => decode::reads(o),
    }
}

pub(super) fn run(
    p: &Program,
    f: &Function,
    renamed: &dyn Fn(u64) -> Option<String>,
    plan: Option<&Plan>,
) -> Result<Simulated, String> {
    let image = p.bin.dex.as_ref().ok_or("not a DEX program")?;
    let method = image
        .method_at(f.addr)
        .filter(|m| m.start == f.addr)
        .ok_or("not the start of a method")?;
    if f.blocks
        .iter()
        .any(|b| b.start < method.start || b.end > method.end)
    {
        return Err(bad("a branch leaves the method"));
    }
    let dex = &image.files.get(method.file).ok_or("no DEX file")?.dex;
    let units = dex.code_units(method.code_off, ((method.end - method.start) / 2) as u32);
    let (param_types, ret) = types::method(&method.proto).ok_or_else(|| bad("prototype"))?;
    let is_static = method.flags & ACC_STATIC != 0;

    // the instructions, block by block
    let mut ops: Vec<Op> = vec![];
    let mut ranges = vec![];
    for b in &f.blocks {
        let start = ops.len();
        for i in &b.insns {
            let from = ((i.addr - method.start) / 2) as usize;
            let o = decode(units.get(from..).ok_or_else(|| bad("code"))?, i.addr)
                .ok_or_else(|| bad("instruction"))?;
            ops.push(o);
        }
        if ops.len() == start {
            return Err(bad("empty block"));
        }
        ranges.push(start..ops.len());
    }
    let sigs = ops
        .iter()
        .map(|o| signature(dex, o))
        .collect::<Result<Vec<_>, _>>()?;
    let no_plan = Plan::default();
    let pl = plan.unwrap_or(&no_plan);
    // instructions that are not written: copies of a `finally`, what ends it
    let skipped = |addr: u64| pl.skip.contains_key(&addr) || pl.leave.contains(&addr);
    let read_regs: Vec<Vec<u16>> = ops
        .iter()
        .zip(&sigs)
        .map(|(o, s)| {
            if skipped(o.addr) {
                vec![]
            } else {
                reads(o, s.as_ref())
            }
        })
        .collect();
    let write_regs: Vec<Option<(u16, bool)>> = ops
        .iter()
        .map(|o| {
            if skipped(o.addr) {
                None
            } else {
                decode::defines(o)
            }
        })
        .collect();
    let index: HashMap<u64, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();
    let graph: Vec<webs::Block> = f
        .blocks
        .iter()
        .zip(&ranges)
        .map(|(b, r)| webs::Block {
            ops: r.clone(),
            succs: b
                .succs
                .iter()
                .filter_map(|s| index.get(s).copied())
                .collect(),
            handlers: b
                .handlers
                .iter()
                .filter_map(|s| index.get(s).copied())
                .collect(),
        })
        .collect();
    let entry = *index.get(&f.addr).ok_or_else(|| bad("no entry block"))?;

    let registers = usize::from(method.registers);
    let first = method.registers.saturating_sub(method.ins);
    let incoming: Vec<u16> = (first..method.registers).collect();
    let webs = webs::build(&graph, entry, &read_regs, &write_regs, registers, &incoming);

    // what handlers catch
    let mut caught: HashMap<u64, String> = HashMap::new();
    let table: Vec<_> = p
        .bin
        .handlers
        .iter()
        .filter(|h| h.start >= method.start && h.start < method.end)
        .collect();
    for h in &table {
        let thrown = h.catch.as_deref().map_or_else(
            || "Ljava/lang/Throwable;".to_string(),
            |c| format!("L{};", c.replace('.', "/")),
        );
        caught.entry(h.target).or_insert(thrown);
    }

    // the incoming registers: `this`, then the parameters
    let mut declared: Vec<(usize, String)> = vec![];
    let mut this_web = None;
    let mut reg = 0usize;
    if !is_static {
        let w = *webs.incoming.first().ok_or_else(|| bad("registers"))?;
        this_web = Some(w);
        declared.push((w, method.class.clone()));
        reg = 1;
    }
    let mut param_webs = vec![];
    for t in &param_types {
        let w = *webs.incoming.get(reg).ok_or_else(|| bad("registers"))?;
        declared.push((w, t.clone()));
        param_webs.push((w, usize::from(first) + reg, t.clone()));
        reg += if t == "J" || t == "D" { 2 } else { 1 };
    }
    let params_decl: Vec<(usize, String)> = declared.clone();
    let tys = infer::run(dex, &ops, &sigs, &webs, &ret, &caught, &params_decl);

    // names
    let info = (method.code_off != 0)
        .then(|| {
            dex.debug_info(dex::MethodShape {
                class: &method.class,
                proto: &method.proto,
                is_static,
                code_off: method.code_off,
                registers: method.registers,
                ins: method.ins,
                size: ((method.end - method.start) / 2) as u32,
            })
        })
        .flatten();
    let mut taken: HashSet<String> = HashSet::new();
    let mut unique = |wanted: &str| {
        let mut name = wanted.to_string();
        let mut k = 1;
        while !taken.insert(name.clone()) {
            k += 1;
            name = format!("{wanted}{k}");
        }
        name
    };
    let mut names: Vec<String> = vec![String::new(); webs.count];
    let mut debug_named: HashSet<usize> = HashSet::new();
    if let Some(info) = &info {
        // a web takes the name of the local that covers most of its uses and definitions
        let mut hits: HashMap<(usize, usize), usize> = HashMap::new();
        let mut note = |w: usize, reg: u16, at: u32| {
            for (k, l) in info.locals.iter().enumerate() {
                if l.reg == reg && l.start <= at && at < l.end {
                    *hits.entry((w, k)).or_default() += 1;
                }
            }
        };
        let unit_of = |i: usize| ((ops[i].addr - method.start) / 2) as u32;
        for (&(i, reg), &w) in &webs.read {
            note(w, reg, unit_of(i));
        }
        for (i, d) in webs.def.iter().enumerate() {
            if let Some(w) = d {
                note(*w, webs.reg[*w], unit_of(i) + ops[i].units as u32);
            }
        }
        for &(w, r, _) in &param_webs {
            note(w, r as u16, 0);
        }
        let mut best: HashMap<usize, (usize, usize)> = HashMap::new();
        for (&(w, k), &n) in &hits {
            let e = best.entry(w).or_insert((k, n));
            if n > e.1 || (n == e.1 && k < e.0) {
                *e = (k, n);
            }
        }
        let mut order: Vec<_> = best.into_iter().collect();
        order.sort();
        for (w, (k, _)) in order {
            let l = &info.locals[k];
            if l.name == "this" || Some(w) == this_web {
                continue;
            }
            names[w] = unique(&identifier(&l.name));
            debug_named.insert(w);
        }
    }
    let mut params = vec![];
    for (k, (w, _, t)) in param_webs.iter().enumerate() {
        if names[*w].is_empty() {
            names[*w] = unique(&format!("arg{k}"));
        }
        params.push((names[*w].clone(), t.clone()));
    }
    for w in 0..webs.count {
        if names[w].is_empty() && Some(w) != this_web {
            names[w] = unique(&base_name(&tys[w]));
        }
    }

    let mut lift = Lift {
        lambdas: lambda::Env { p, renamed },
        dex,
        method,
        ops,
        webs,
        tys,
        names,
        this_web,
        units,
        sigs,
        index: index.clone(),
        fn_addr: f.addr,
        stmts: vec![],
        pending: None,
        inits: HashMap::new(),
        locks: pl
            .tries
            .iter()
            .filter_map(|t| match t.kind {
                Kind::Synchronized(at) => Some((at, None)),
                _ => None,
            })
            .collect(),
        pc: 0,
    };
    // which `new-instance` a constructor call finishes (both in one block)
    for r in &ranges {
        let mut open: HashMap<usize, usize> = HashMap::new();
        for i in r.clone() {
            let o = &lift.ops[i];
            if o.op == 0x22
                && let Some(w) = lift.webs.def[i]
            {
                open.insert(w, i);
            }
            if o.op == 0x70
                && lift
                    .dex
                    .method_parts(o.idx)
                    .is_some_and(|m| m.1 == "<init>")
                && let Some(&reg) = o.regs.first()
                && let Some(&w) = lift.webs.read.get(&(i, reg))
                && let Some(new) = open.remove(&w)
            {
                lift.inits.insert(i, new);
            }
        }
    }

    let structured = plan.is_some();
    let mut blocks: Vec<Block> = vec![];
    for (b, r) in ranges.iter().enumerate() {
        lift.stmts = vec![];
        lift.pending = None;
        let last = r.end - 1;
        let last_at = lift.ops[last].addr;
        let leave = pl.leave.contains(&last_at);
        let resume = pl.skip.get(&last_at).copied();
        let stop = if leave || resume.is_some() {
            r.end
        } else {
            last
        };
        for i in r.start..stop {
            if !skipped(lift.ops[i].addr) {
                lift.step(i)?;
            }
        }
        let exit = if leave {
            lift.flush();
            Exit::Leave
        } else if let Some(to) = resume {
            lift.flush();
            Exit::Jump(*index.get(&to).ok_or_else(|| bad("end of a copy"))?)
        } else {
            lift.exit(last, &ret)?
        };
        blocks.push(Block {
            addr: f.blocks[b].start,
            stmts: std::mem::take(&mut lift.stmts),
            exit,
            loc: Some(lift.pc as u32 + 1),
        });
    }
    let protected: HashSet<String> = {
        let mut s: HashSet<String> = debug_named.iter().map(|&w| lift.names[w].clone()).collect();
        s.extend(params.iter().map(|p| p.0.clone()));
        for e in lift.locks.values().flatten() {
            e.walk(&mut |x| {
                if let Expr::Var(n) = x {
                    s.insert(n.clone());
                }
            });
        }
        s
    };
    let gone = inline::run(&mut blocks, &protected);
    // names for what is left, now that the temporaries are gone
    let gone_webs: HashSet<usize> = (0..lift.webs.count)
        .filter(|&w| gone.contains(&lift.names[w]))
        .collect();
    let mut renames: HashMap<String, String> = HashMap::new();
    {
        let mut taken: HashSet<String> = protected.clone();
        for w in 0..lift.webs.count {
            let old = lift.names[w].clone();
            if Some(w) == lift.this_web || gone_webs.contains(&w) || protected.contains(&old) {
                continue;
            }
            let wanted = base_name(&lift.tys[w]);
            let mut name = wanted.clone();
            let mut k = 1;
            while !taken.insert(name.clone()) {
                k += 1;
                name = format!("{wanted}{k}");
            }
            renames.insert(old, name.clone());
            lift.names[w] = name;
        }
        inline::rename(&mut blocks, &renames);
    }

    // which blocks can raise an exception
    let throwing: Vec<bool> = f
        .blocks
        .iter()
        .map(|b| {
            b.insns
                .iter()
                .any(|i| !skipped(i.addr) && super::tries::may_throw(i))
        })
        .collect();
    let at = |a: u64| index.get(&a).copied().ok_or_else(|| bad("handler"));
    let mut tries = vec![];
    if let Some(plan) = plan {
        for t in &plan.tries {
            let covered: Vec<bool> = f
                .blocks
                .iter()
                .map(|b| b.insns.iter().any(|i| t.covered.contains(&i.addr)))
                .collect();
            let Some(entry) = covered.iter().position(|&c| c) else {
                continue;
            };
            let kind = match &t.kind {
                Kind::Catch(clauses) => {
                    let mut list = vec![];
                    for (target, classes) in clauses {
                        let names = classes
                            .iter()
                            .map(|c| match c {
                                Some(c) => c.rsplit('.').next().unwrap_or(c).replace('$', "."),
                                None => "Throwable".into(),
                            })
                            .collect();
                        list.push((at(*target)?, names));
                    }
                    TryKind::Catch(list)
                }
                Kind::Finally(target) => TryKind::Finally(at(*target)?),
                Kind::Synchronized(enter) => match lift.locks.get(enter) {
                    Some(Some(lock)) => {
                        let mut lock = lock.clone();
                        lock.walk_mut(&mut |x| {
                            if let Expr::Var(n) = x
                                && let Some(new) = renames.get(n.as_str())
                            {
                                *n = new.clone();
                            }
                        });
                        TryKind::Synchronized(lock)
                    }
                    _ => return Err(bad("monitor")),
                },
            };
            tries.push(Try {
                kind,
                entry,
                covered,
            });
        }
    }

    // blocks that nothing leads to (the handler of a `synchronized`) are left empty
    {
        let mut roots = vec![entry];
        match plan {
            Some(plan) => {
                for t in &plan.tries {
                    match &t.kind {
                        Kind::Catch(clauses) => {
                            for (target, _) in clauses {
                                roots.push(at(*target)?);
                            }
                        }
                        Kind::Finally(target) => roots.push(at(*target)?),
                        Kind::Synchronized(_) => {}
                    }
                }
            }
            None => roots.extend(table.iter().filter_map(|h| index.get(&h.target).copied())),
        }
        let mut seen = vec![false; blocks.len()];
        while let Some(b) = roots.pop() {
            if !std::mem::replace(&mut seen[b], true) {
                roots.extend(blocks[b].succs());
            }
        }
        for (b, block) in blocks.iter_mut().enumerate() {
            if !seen[b] {
                *block = Block {
                    addr: block.addr,
                    stmts: vec![],
                    exit: Exit::End(Stmt::Unreachable),
                    loc: None,
                };
            }
        }
    }

    // handlers that are not written as `catch`
    let mut handlers: Vec<(usize, Vec<String>)> = vec![];
    for h in table.iter().filter(|_| !structured) {
        let Some(&b) = index.get(&h.target) else {
            continue;
        };
        let class = h
            .catch
            .as_deref()
            .map_or("any exception", |c| c.rsplit('.').next().unwrap_or(c));
        let text = format!("catch {class} from loc_{:x} to loc_{:x}", h.start, h.end);
        match handlers.iter_mut().find(|x| x.0 == b) {
            Some(x) => x.1.push(text),
            None => handlers.push((b, vec![text])),
        }
    }

    let simple = java_name(&method.class);
    let name = match method.name.as_str() {
        "<init>" => simple.rsplit('.').next().unwrap_or(&simple).to_string(),
        other => renamed(f.addr).unwrap_or_else(|| other.to_string()),
    };
    let ret = match method.name.as_str() {
        "<init>" | "<clinit>" => String::new(),
        _ => ret,
    };
    let param_names: HashSet<&str> = params.iter().map(|p| p.0.as_str()).collect();
    let mut locals: Vec<(String, String)> = vec![];
    let mut slots: HashMap<String, String> = HashMap::new();
    let mut stack_vars: HashSet<String> = HashSet::new();
    for w in 0..lift.webs.count {
        if Some(w) == lift.this_web {
            continue;
        }
        let n = &lift.names[w];
        if gone_webs.contains(&w) {
            continue;
        }
        slots.insert(n.clone(), format!("v{}", lift.webs.reg[w]));
        if !debug_named.contains(&w) {
            stack_vars.insert(n.clone());
        }
        if !param_names.contains(n.as_str()) {
            locals.push((n.clone(), lift.tys[w].desc()));
        }
    }
    Ok(Simulated {
        name,
        modifiers: modifiers(method.flags),
        exceptions: vec![],
        ret,
        params,
        locals,
        slots,
        stack_vars,
        blocks,
        entry,
        this_copy: None,
        handlers: handlers
            .into_iter()
            .map(|(b, text)| (b, text.join(", ")))
            .collect(),
        tries,
        shared: f
            .blocks
            .iter()
            .map(|b| {
                pl.tries.iter().any(|t| match t.kind {
                    Kind::Finally(at) => {
                        let end = pl.leave.iter().copied().filter(|&l| l >= at).min();
                        b.start >= at && end.is_some_and(|end| b.start <= end)
                    }
                    _ => false,
                })
            })
            .collect(),
        throwing,
    })
}

/// `com.example.Main` from `Lcom/example/Main;`.
fn java_name(desc: &str) -> String {
    let internal = desc
        .strip_prefix('L')
        .and_then(|d| d.strip_suffix(';'))
        .unwrap_or(desc);
    types::class_name(internal)
}
