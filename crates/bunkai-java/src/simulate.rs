//! Run the operand stack of each block symbolically.
//!
//! A value stays an expression until a statement has to be written; what is still
//! on the stack then, and could change or throw, is first saved to a temporary, so
//! the order of evaluation is that of the bytecode. Values that cross a block
//! boundary go to variables named after their stack depth (`s0`).

use crate::exceptions::{Kind, Plan, may_throw};
use crate::types::{self, NULL, OBJECT, STRING};
use bunkai_core::arch::jvm::{self, BootstrapArg, Constant, JvmImage, Member, Value};
use bunkai_core::{Function, Insn, Program};
use bunkai_decomp::ast::{BinOp, Expr, Stmt, Ty, UnOp};
use bunkai_decomp::structure::negate;
use bunkai_decomp::structurize::Exit;
use std::collections::{HashMap, HashSet};

const ACC_PUBLIC: u16 = 0x0001;
const ACC_PRIVATE: u16 = 0x0002;
const ACC_PROTECTED: u16 = 0x0004;
const ACC_STATIC: u16 = 0x0008;
const ACC_FINAL: u16 = 0x0010;
const ACC_SYNCHRONIZED: u16 = 0x0020;

#[derive(Clone)]
pub(crate) struct Block {
    pub addr: u64,
    pub stmts: Vec<Stmt>,
    pub exit: Exit,
    pub loc: Option<u32>,
}

impl Block {
    pub fn succs(&self) -> Vec<usize> {
        let mut out: Vec<usize> = match &self.exit {
            Exit::End(_) => vec![],
            Exit::Jump(t) => vec![*t],
            Exit::Branch { then, els, .. } => vec![*els, *then],
            Exit::Switch { groups, .. } => groups.iter().map(|g| g.0).collect(),
            Exit::Region { body, handlers } => {
                std::iter::once(*body).chain(handlers.clone()).collect()
            }
            Exit::Leave => vec![],
        };
        let mut seen = HashSet::new();
        out.retain(|x| seen.insert(*x));
        out
    }
}

#[derive(Clone)]
pub(crate) struct Simulated {
    pub name: String,
    pub modifiers: String,
    pub exceptions: Vec<String>,
    pub ret: String,
    /// name and descriptor
    pub params: Vec<(String, String)>,
    pub locals: Vec<(String, String)>,
    /// variable name -> `local3`, what a user rename is attached to
    pub slots: HashMap<String, String>,
    /// variables that hold stack values and temporaries
    pub stack_vars: HashSet<String>,
    pub blocks: Vec<Block>,
    pub entry: usize,
    /// the variable that stands for `this` in a method that overwrites it
    pub this_copy: Option<String>,
    /// handler block and what it catches, when no `try` statements are built
    pub handlers: Vec<(usize, String)>,
    /// `try` and `synchronized` statements, outermost first
    pub tries: Vec<Try>,
    /// whether each block can raise an exception
    pub throwing: Vec<bool>,
    /// blocks of a `finally`, which stand for all copies of its code
    pub shared: Vec<bool>,
}

#[derive(Clone)]
pub(crate) enum TryKind {
    /// handler block and caught types of each clause
    Catch(Vec<(usize, Vec<String>)>),
    Finally(usize),
    Synchronized(Expr),
}

#[derive(Clone)]
pub(crate) struct Try {
    pub kind: TryKind,
    /// the block it starts with
    pub entry: usize,
    /// whether each block is inside
    pub covered: Vec<bool>,
}

#[derive(Clone)]
struct Item {
    e: Expr,
    ty: String,
    /// the result of `lcmp` / `fcmpg`...: the operands, and the result for NaN
    cmp: Option<Box<(Expr, Expr, i32)>>,
    /// an object `new` made that no constructor has run on yet
    uninit: Option<(u64, String)>,
}

impl Item {
    fn new(e: Expr, ty: impl Into<String>) -> Item {
        Item {
            e,
            ty: ty.into(),
            cmp: None,
            uninit: None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    /// slot, kind, debug name
    Local(u16, char, Option<String>),
    /// depth, kind
    Stack(usize, char),
}

#[derive(Default)]
struct Vars {
    by_key: HashMap<Key, usize>,
    /// name and descriptor
    all: Vec<(String, String)>,
    taken: HashSet<String>,
    temps: usize,
}

impl Vars {
    fn unique(&mut self, wanted: &str) -> String {
        let mut name = wanted.to_string();
        let mut k = 1;
        while !self.taken.insert(name.clone()) {
            k += 1;
            name = format!("{wanted}_{k}");
        }
        name
    }

    /// The variable for `key`, widening its type to hold a `ty`.
    fn get(&mut self, key: Key, wanted: &str, ty: &str) -> String {
        if let Some(&i) = self.by_key.get(&key) {
            self.all[i].1 = types::join(&self.all[i].1, ty);
            return self.all[i].0.clone();
        }
        let name = self.unique(wanted);
        self.by_key.insert(key, self.all.len());
        self.all.push((name.clone(), ty.to_string()));
        name
    }

    fn type_of(&self, name: &str) -> Option<&str> {
        self.all.iter().find(|v| v.0 == name).map(|v| v.1.as_str())
    }

    fn temp(&mut self, ty: &str) -> String {
        let name = self.unique(&format!("t{}", self.temps));
        self.temps += 1;
        self.all.push((name.clone(), ty.to_string()));
        name
    }
}

struct Sim<'a> {
    image: &'a JvmImage,
    method: &'a jvm::Method,
    renamed: &'a dyn Fn(u64) -> Option<String>,
    vars: Vars,
    /// slot -> name and descriptor of a parameter
    params: HashMap<u16, (String, String)>,
    /// for each debug entry: where its variable gets its first value
    initialized: Vec<u16>,
    slots: HashMap<String, String>,
    stack_vars: HashSet<String>,
    /// `monitorenter` of a `synchronized` block -> what it locks, once run
    locks: HashMap<u64, Option<Expr>>,
    // the block being run
    stack: Vec<Item>,
    stmts: Vec<Stmt>,
    /// offset of the instruction being run
    pc: u16,
}

/// The local slot an instruction stores to, and the kind of what it stores.
pub(crate) fn stored(code: &[u8]) -> Option<(u16, char)> {
    const KINDS: [char; 5] = ['I', 'J', 'F', 'D', 'A'];
    match *code {
        [op @ 0x36..=0x3a, slot, ..] => Some((slot.into(), KINDS[usize::from(op - 0x36)])),
        [op @ 0x3b..=0x4e, ..] => {
            let k = op - 0x3b;
            Some((u16::from(k % 4), KINDS[usize::from(k / 4)]))
        }
        [0xc4, op @ 0x36..=0x3a, high, low, ..] => Some((
            u16::from_be_bytes([high, low]),
            KINDS[usize::from(op - 0x36)],
        )),
        _ => None,
    }
}

/// A debug entry starts only after the store that gives the variable its value, with
/// Kotlin's inlined functions even well after it. For each entry, the offset of the
/// last such store before it (or its start).
fn initializers(method: &jvm::Method, f: &Function) -> Vec<u16> {
    method
        .locals
        .iter()
        .map(|l| {
            f.insns()
                .filter(|i| {
                    stored(&i.bytes).is_some_and(|s| s == (l.slot, types::kind(&l.descriptor)))
                })
                .map(|i| (i.addr - f.addr) as u16)
                .filter(|&at| at < l.start)
                .max()
                .unwrap_or(l.start)
        })
        .collect()
}

/// Debug names may hold what no identifier can (Kotlin's `$i$a$-map-Foo`).
fn identifier(name: &str) -> String {
    // `_` is no name in Java (and marks an unused result in the shared tree)
    if name == "_" {
        return "ignored".into();
    }
    name.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' || c == '$' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// `Cannot happen` in verified bytecode.
fn bad(what: &str) -> String {
    format!("invalid bytecode: {what}")
}

/// Evaluating it later gives the same value and throws nothing.
fn stable(e: &Expr, assigned: Option<&str>) -> bool {
    let mut ok = true;
    e.walk(&mut |x| {
        ok &= match x {
            Expr::Call { .. }
            | Expr::Member(..)
            | Expr::Index(..)
            | Expr::Cast { .. }
            | Expr::Bin(BinOp::SDiv | BinOp::SRem, ..) => false,
            Expr::Var(v) => Some(v.as_str()) != assigned,
            _ => true,
        }
    });
    ok
}

pub(crate) fn character(v: i128) -> Expr {
    let c = u32::try_from(v).ok().and_then(char::from_u32);
    Expr::Name(match c {
        Some('\'') => "'\\''".into(),
        Some('\\') => "'\\\\'".into(),
        Some('\n') => "'\\n'".into(),
        Some('\t') => "'\\t'".into(),
        Some('\r') => "'\\r'".into(),
        Some(c) if !c.is_control() => format!("'{c}'"),
        _ => format!("'\\u{v:04x}'"),
    })
}

/// The value as a `want`: the verifier mixes `int` with the smaller types.
fn coerce(item: Item, want: &str) -> Expr {
    match (want, &item.e) {
        ("Z", Expr::Int(v)) => Expr::Bool(*v != 0),
        ("C", Expr::Int(v @ 0..=0xffff)) => character(*v),
        ("Z", _) if item.ty != "Z" => Expr::bin(BinOp::Ne, item.e, Expr::Int(0)),
        _ => item.e,
    }
}

pub(crate) fn floating(v: f64, suffix: &str, boxed: &str) -> Expr {
    Expr::Name(if v.is_nan() {
        format!("{boxed}.NaN")
    } else if v.is_infinite() {
        let sign = if v > 0.0 { "POSITIVE" } else { "NEGATIVE" };
        format!("{boxed}.{sign}_INFINITY")
    } else {
        format!("{v:?}{suffix}")
    })
}

impl Sim<'_> {
    fn constant(&self, index: u16) -> Option<&Constant> {
        self.image.pools.get(self.method.pool)?.get(&index)
    }

    /// The name of a member, or the one it was renamed to.
    fn member_name(&self, constant: &Constant, member: &Member) -> String {
        match constant.addr.and_then(|a| (self.renamed)(a)) {
            Some(n) => n.rsplit('.').next().unwrap_or(&n).to_string(),
            None => member.name.clone(),
        }
    }

    fn mark(&mut self) {
        let loc = Stmt::Loc(u32::from(self.pc) + 1);
        self.stmts.push(loc);
    }

    /// Save the stack values a coming statement could change (it assigns `assigned`).
    fn spill(&mut self, assigned: Option<&str>) {
        for k in 0..self.stack.len() {
            let item = &self.stack[k];
            if item.uninit.is_some() || (item.cmp.is_none() && stable(&item.e, assigned)) {
                continue;
            }
            self.save(k);
        }
    }

    /// Move the stack value at `k` to a temporary.
    fn save(&mut self, k: usize) {
        let item = self.stack[k].clone();
        let value = self.plain(item.clone());
        let t = self.vars.temp(&item.ty);
        self.stack_vars.insert(t.clone());
        self.mark();
        self.stmts.push(Stmt::Assign(t.clone(), value));
        self.stack[k] = Item::new(Expr::Var(t), item.ty);
    }

    /// An item as an ordinary expression.
    fn plain(&self, item: Item) -> Expr {
        match item.cmp {
            Some(c) => Expr::Call {
                callee: Box::new(Expr::Name("compare".into())),
                args: vec![c.0, c.1],
            },
            None => item.e,
        }
    }

    fn emit(&mut self, s: Stmt) {
        self.spill(match &s {
            Stmt::Assign(v, _) => Some(v),
            _ => None,
        });
        self.mark();
        self.stmts.push(s);
    }

    fn push(&mut self, e: Expr, ty: impl Into<String>) {
        self.stack.push(Item::new(e, ty));
    }

    fn pop(&mut self) -> Result<Item, String> {
        self.stack.pop().ok_or_else(|| bad("stack underflow"))
    }

    fn value(&mut self) -> Result<Expr, String> {
        let item = self.pop()?;
        Ok(self.plain(item))
    }

    fn binary(&mut self, op: BinOp, ty: &str) -> Result<(), String> {
        let (b, a) = (self.pop()?, self.pop()?);
        let boolean = matches!(op, BinOp::And | BinOp::Or | BinOp::Xor) && a.ty == "Z";
        let (ty, b) = if boolean {
            ("Z", coerce(b, "Z"))
        } else {
            (ty, self.plain(b))
        };
        let a = self.plain(a);
        self.push(Expr::bin(op, a, b), ty);
        Ok(())
    }

    fn convert(&mut self, ty: &str) -> Result<(), String> {
        let e = self.value()?;
        let cast = Expr::Cast {
            ty: Ty::Other(types::name(ty)),
            signed: true,
            e: Box::new(e),
        };
        self.push(cast, ty);
        Ok(())
    }

    // ------------------------------------------------------------ locals

    /// The debug entry of `slot` for the instruction being run.
    fn debug_local(&self, slot: u16, kind: char) -> Option<&jvm::Local> {
        let at = |from: &dyn Fn(usize) -> u16| {
            self.method.locals.iter().enumerate().find(|(k, l)| {
                l.slot == slot
                    && types::kind(&l.descriptor) == kind
                    && from(*k) <= self.pc
                    && u32::from(self.pc) < u32::from(l.start) + u32::from(l.length)
            })
        };
        at(&|k| self.method.locals[k].start)
            .or_else(|| at(&|k| self.initialized[k]))
            .map(|x| x.1)
    }

    fn local(&mut self, slot: u16, kind: char, ty: Option<&str>) -> (Expr, String) {
        let this_is_variable = self.params.contains_key(&0);
        if slot == 0 && kind == 'A' && self.method.flags & ACC_STATIC == 0 && !this_is_variable {
            let this = types::of_class(&self.method.class);
            return (Expr::Name("this".into()), this);
        }
        if let Some((name, t)) = self.params.get(&slot)
            && types::kind(t) == kind
        {
            return (Expr::Var(name.clone()), t.clone());
        }
        let default = match kind {
            'A' => OBJECT.to_string(),
            k => k.to_string(),
        };
        let debug = self
            .debug_local(slot, kind)
            .map(|l| (identifier(&l.name), l.descriptor.clone()));
        let (name, ty) = match debug {
            Some((n, d)) => {
                let key = Key::Local(slot, kind, Some(n.clone()));
                (self.vars.get(key, &n, &d), d)
            }
            None => {
                let key = Key::Local(slot, kind, None);
                let known = self
                    .vars
                    .by_key
                    .get(&key)
                    .map(|&i| self.vars.all[i].1.clone());
                let ty = match ty {
                    Some(t) => t.to_string(),
                    None => known.unwrap_or(default),
                };
                let name = self.vars.get(key.clone(), &format!("v{slot}"), &ty);
                let ty = self.vars.all[self.vars.by_key[&key]].1.clone();
                (name, ty)
            }
        };
        self.slots.insert(name.clone(), format!("local{slot}"));
        (Expr::Var(name), ty)
    }

    fn load(&mut self, slot: u16, kind: char) {
        let (e, ty) = self.local(slot, kind, None);
        self.push(e, ty);
    }

    fn store(&mut self, slot: u16, kind: char) -> Result<(), String> {
        let item = self.pop()?;
        let ty = match (kind, item.ty.as_str()) {
            ('A', NULL) => None,
            ('A', t) => Some(t.to_string()),
            ('I', "Z" | "C" | "B" | "S") => Some(item.ty.clone()),
            ('I', _) if matches!(item.e, Expr::Int(0 | 1)) => None,
            (k, _) => Some(k.to_string()),
        };
        let (target, declared) = self.local(slot, kind, ty.as_deref());
        let Expr::Var(name) = target else {
            return Err(bad("`this` is assigned"));
        };
        let value = coerce(item, &declared);
        let copied = match &value {
            Expr::Var(t) if self.stack_vars.contains(t) => Some(t.clone()),
            _ => None,
        };
        self.emit(Stmt::Assign(name.clone(), value));
        // after `dup; store` what stays on the stack is the variable
        if let Some(t) = copied {
            for item in &mut self.stack {
                if item.e == Expr::Var(t.clone()) {
                    item.e = Expr::Var(name.clone());
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ stack shuffling

    /// Copy the values worth `words` stack words from the top and put the copy
    /// below `under` further words (the `dup` family).
    fn dup(&mut self, words: usize, under: usize) -> Result<(), String> {
        let count = |stack: &[Item], words: usize| -> Result<usize, String> {
            let (mut n, mut left) = (0, words);
            while left > 0 {
                let item = stack
                    .len()
                    .checked_sub(n + 1)
                    .map(|i| &stack[i])
                    .ok_or_else(|| bad("stack underflow"))?;
                left = left
                    .checked_sub(types::width(&item.ty))
                    .ok_or_else(|| bad("split value"))?;
                n += 1;
            }
            Ok(n)
        };
        let top = count(&self.stack, words)?;
        let below = count(&self.stack[..self.stack.len() - top], under)?;
        // evaluate each value once
        for k in self.stack.len() - top - below..self.stack.len() {
            let item = &self.stack[k];
            let simple = matches!(
                item.e,
                Expr::Var(_) | Expr::Int(_) | Expr::Bool(_) | Expr::Str(_) | Expr::Name(_)
            );
            if item.uninit.is_none() && !simple {
                self.save(k);
            }
        }
        let copy = self.stack[self.stack.len() - top..].to_vec();
        let at = self.stack.len() - top - below;
        self.stack.splice(at..at, copy);
        Ok(())
    }

    // ------------------------------------------------------------ calls

    /// `Foo.`, or nothing for the method's own class.
    fn qualified(&self, class: &str, name: &str) -> Expr {
        if class == self.method.class {
            Expr::Name(name.into())
        } else {
            Expr::Member(Box::new(Expr::Name(types::class_name(class))), name.into())
        }
    }

    fn arguments(&mut self, params: &[String]) -> Result<Vec<Expr>, String> {
        let mut args = vec![];
        for p in params.iter().rev() {
            let item = self.pop()?;
            args.push(match item.cmp {
                Some(_) => self.plain(item),
                None => coerce(item, p),
            });
        }
        args.reverse();
        Ok(args)
    }

    fn result(&mut self, call: Expr, ret: &str) {
        if ret == "V" {
            self.emit(Stmt::Expr(call));
        } else {
            self.push(call, ret);
        }
    }

    fn invoke(&mut self, op: u8, index: u16) -> Result<(), String> {
        let constant = self.constant(index).ok_or_else(|| bad("constant"))?;
        let Value::Method(member) = &constant.value else {
            return Err(bad("not a method"));
        };
        let (member, name) = (member.clone(), self.member_name(constant, member));
        let (params, ret) = types::method(&member.descriptor).ok_or_else(|| bad("descriptor"))?;
        let args = self.arguments(&params)?;
        let call = |callee: Expr, args: Vec<Expr>| Expr::Call {
            callee: Box::new(callee),
            args,
        };
        if op == 0xb8 {
            let callee = self.qualified(&member.class, &name);
            self.result(call(callee, args), &ret);
            return Ok(());
        }
        let object = self.pop()?;
        if op == 0xb7 && member.name == "<init>" {
            if let Some((id, class)) = object.uninit {
                let made = call(
                    Expr::Name(format!("new {}", types::class_name(&class))),
                    args,
                );
                let ty = types::of_class(&class);
                let mut kept = false;
                for item in &mut self.stack {
                    if item.uninit.as_ref().is_some_and(|u| u.0 == id) {
                        *item = Item::new(made.clone(), ty.clone());
                        kept = true;
                    }
                }
                if !kept {
                    self.emit(Stmt::Expr(made));
                }
            } else {
                // the constructor chain; the implicit `super()` of `Object` is not written
                let own = member.class == self.method.class;
                if own || member.class != "java/lang/Object" || !args.is_empty() {
                    let chain = if own { "this" } else { "super" };
                    self.emit(Stmt::Expr(call(Expr::Name(chain.into()), args)));
                }
            }
            return Ok(());
        }
        let object = self.plain(object);
        let object = if op == 0xb7
            && member.class != self.method.class
            && object == Expr::Name("this".into())
        {
            Expr::Name("super".into())
        } else {
            object
        };
        let callee = Expr::Member(Box::new(object), name);
        self.result(call(callee, args), &ret);
        Ok(())
    }

    fn invoke_dynamic(&mut self, index: u16) -> Result<(), String> {
        let constant = self.constant(index).ok_or_else(|| bad("constant"))?;
        let Value::Dynamic {
            name,
            descriptor,
            bootstrap,
        } = constant.value.clone()
        else {
            return Err(bad("not a call site"));
        };
        let (params, ret) = types::method(&descriptor).ok_or_else(|| bad("descriptor"))?;
        let mut args = self.arguments(&params)?;
        let linker = bootstrap
            .as_ref()
            .map(|b| (&*b.method.class, &*b.method.name));
        match (linker, &bootstrap) {
            (Some(("java/lang/invoke/StringConcatFactory", _)), Some(b)) => {
                // `\u0001` stands for the next argument, `\u0002` for the next constant
                let recipe = match b.args.first() {
                    Some(BootstrapArg::String(r)) => r.clone(),
                    _ => "\u{1}".repeat(args.len()),
                };
                let mut constants = b.args.iter().skip(1);
                let mut values = args.into_iter().zip(params.iter());
                let mut parts: Vec<(Expr, bool)> = vec![];
                let mut text = String::new();
                for c in recipe.chars() {
                    match c {
                        '\u{1}' => {
                            if !text.is_empty() {
                                parts.push((Expr::Str(std::mem::take(&mut text)), true));
                            }
                            let (v, t) = values.next().ok_or_else(|| bad("recipe"))?;
                            parts.push((v, t == STRING));
                        }
                        '\u{2}' => {
                            if let Some(BootstrapArg::String(s)) = constants.next() {
                                text.push_str(s);
                            }
                        }
                        c => text.push(c),
                    }
                }
                if !text.is_empty() {
                    parts.push((Expr::Str(text), true));
                }
                // `+` concatenates only if one of the first two operands is a string
                if !parts.iter().take(2).any(|p| p.1) {
                    parts.insert(0, (Expr::Str(String::new()), true));
                }
                let mut parts = parts.into_iter().map(|p| p.0);
                let first = parts.next().ok_or_else(|| bad("recipe"))?;
                let joined = parts.fold(first, |a, b| Expr::bin(BinOp::Add, a, b));
                self.push(joined, STRING);
            }
            (Some(("java/lang/invoke/LambdaMetafactory", _)), Some(b))
                if matches!(b.args.get(1), Some(BootstrapArg::Handle(..))) =>
            {
                let Some(BootstrapArg::Handle(target, makes)) = b.args.get(1) else {
                    return Err(bad("lambda"));
                };
                let method = if *makes { "new" } else { &target.name };
                let class = types::class_name(&target.class);
                let reference = Expr::Name(format!("{class}::{method}"));
                let e = if args.is_empty() {
                    reference
                } else {
                    // captured values are the first arguments of the method
                    args.insert(0, reference);
                    Expr::Call {
                        callee: Box::new(Expr::Name("bind".into())),
                        args,
                    }
                };
                self.push(e, ret);
            }
            _ => {
                let call = Expr::Call {
                    callee: Box::new(Expr::Name(format!("dynamic.{name}"))),
                    args,
                };
                self.result(call, &ret);
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ branches

    /// The condition under which a conditional branch is taken.
    fn condition(&mut self, op: u8) -> Result<Expr, String> {
        const COMPARE: [BinOp; 6] = [
            BinOp::Eq,
            BinOp::Ne,
            BinOp::SLt,
            BinOp::SGe,
            BinOp::SGt,
            BinOp::SLe,
        ];
        Ok(match op {
            // against zero
            0x99..=0x9e => {
                let compare = COMPARE[usize::from(op - 0x99)];
                let item = self.pop()?;
                match item.cmp {
                    Some(c) => {
                        let (a, b, nan) = *c;
                        float_compare(compare, a, b, nan)
                    }
                    None if item.ty == "Z" && compare == BinOp::Ne => item.e,
                    None if item.ty == "Z" && compare == BinOp::Eq => negate(item.e),
                    None => Expr::bin(compare, item.e, Expr::Int(0)),
                }
            }
            0x9f..=0xa4 => {
                let (b, a) = (self.pop()?, self.pop()?);
                let char = a.ty == "C";
                let b = if char { coerce(b, "C") } else { b.e };
                Expr::bin(COMPARE[usize::from(op - 0x9f)], a.e, b)
            }
            0xa5 | 0xa6 => {
                let (b, a) = (self.value()?, self.value()?);
                Expr::bin(COMPARE[usize::from(op - 0xa5)], a, b)
            }
            0xc6 | 0xc7 => {
                let a = self.value()?;
                let compare = COMPARE[usize::from(op - 0xc6)];
                Expr::bin(compare, a, Expr::Name("null".into()))
            }
            _ => return Err(bad("branch")),
        })
    }

    fn compare(&mut self, nan: i32) -> Result<(), String> {
        let (b, a) = (self.value()?, self.value()?);
        self.stack.push(Item {
            e: Expr::Int(0),
            ty: "I".into(),
            cmp: Some(Box::new((a, b, nan))),
            uninit: None,
        });
        Ok(())
    }

    // ------------------------------------------------------------ instructions

    /// Run an instruction that does not transfer control.
    fn step(&mut self, i: &Insn) -> Result<(), String> {
        let code = &i.bytes;
        let byte = |k: usize| code.get(k).copied().ok_or_else(|| bad("length"));
        let short = |k: usize| Ok::<u16, String>(u16::from_be_bytes([byte(k)?, byte(k + 1)?]));
        let op = byte(0)?;
        match op {
            0x00 => {}
            0x01 => self.push(Expr::Name("null".into()), NULL),
            0x02..=0x08 => self.push(Expr::Int(i128::from(op) - 3), "I"),
            0x09 | 0x0a => self.push(Expr::Name(format!("{}L", op - 0x09)), "J"),
            0x0b..=0x0d => self.push(Expr::Name(format!("{}.0f", op - 0x0b)), "F"),
            0x0e | 0x0f => self.push(Expr::Name(format!("{}.0", op - 0x0e)), "D"),
            0x10 => self.push(Expr::Int(i128::from(byte(1)? as i8)), "I"),
            0x11 => self.push(Expr::Int(i128::from(short(1)? as i16)), "I"),
            0x12..=0x14 => {
                let index = if op == 0x12 {
                    u16::from(byte(1)?)
                } else {
                    short(1)?
                };
                let constant = self.constant(index).ok_or_else(|| bad("constant"))?;
                let (e, ty) = match &constant.value {
                    Value::Int(v) => (Expr::Int(i128::from(*v)), "I"),
                    Value::Long(v) => (Expr::Name(format!("{v}L")), "J"),
                    Value::Float(v) => (floating(f64::from(*v), "f", "Float"), "F"),
                    Value::Double(v) => (floating(*v, "", "Double"), "D"),
                    Value::String(s) => (Expr::Str(s.clone()), STRING),
                    Value::Class(c) => (
                        Expr::Name(format!("{}.class", types::class_name(c))),
                        "Ljava/lang/Class;",
                    ),
                    _ => (Expr::Name(format!("constant#{index}")), OBJECT),
                };
                self.push(e, ty);
            }
            0x15..=0x19 => self.load(
                u16::from(byte(1)?),
                ['I', 'J', 'F', 'D', 'A'][usize::from(op - 0x15)],
            ),
            0x1a..=0x2d => {
                let k = op - 0x1a;
                self.load(
                    u16::from(k % 4),
                    ['I', 'J', 'F', 'D', 'A'][usize::from(k / 4)],
                );
            }
            0x2e..=0x35 => {
                let (index, array) = (self.value()?, self.pop()?);
                let element = array.ty.strip_prefix('[').map(str::to_string);
                let ty = element.unwrap_or_else(|| {
                    ["I", "J", "F", "D", OBJECT, "B", "C", "S"][usize::from(op - 0x2e)].into()
                });
                let array = self.plain(array);
                self.push(Expr::Index(Box::new(array), Box::new(index)), ty);
            }
            0x36..=0x3a => self.store(
                u16::from(byte(1)?),
                ['I', 'J', 'F', 'D', 'A'][usize::from(op - 0x36)],
            )?,
            0x3b..=0x4e => {
                let k = op - 0x3b;
                self.store(
                    u16::from(k % 4),
                    ['I', 'J', 'F', 'D', 'A'][usize::from(k / 4)],
                )?;
            }
            0x4f..=0x56 => {
                let (value, index, array) = (self.pop()?, self.value()?, self.pop()?);
                let element = array.ty.strip_prefix('[').unwrap_or("").to_string();
                let value = coerce(value, &element);
                let array = self.plain(array);
                self.emit(Stmt::Store {
                    ty: Ty::Void,
                    ptr: Expr::Index(Box::new(array), Box::new(index)),
                    val: value,
                });
            }
            0x57 | 0x58 => {
                let mut words = usize::from(op - 0x56);
                while words > 0 {
                    let item = self.pop()?;
                    words = words.saturating_sub(types::width(&item.ty));
                    // what it does still happens
                    if item.uninit.is_none() && !stable(&item.e, None) {
                        let e = self.plain(item);
                        self.emit(Stmt::Expr(e));
                    }
                }
            }
            0x59 => self.dup(1, 0)?,
            0x5a => self.dup(1, 1)?,
            0x5b => self.dup(1, 2)?,
            0x5c => self.dup(2, 0)?,
            0x5d => self.dup(2, 1)?,
            0x5e => self.dup(2, 2)?,
            0x5f => {
                let (a, b) = (self.pop()?, self.pop()?);
                self.stack.push(a);
                self.stack.push(b);
            }
            // add, sub, mul, div, rem: int, long, float, double
            0x60..=0x73 => {
                let k = op - 0x60;
                let operator = [BinOp::Add, BinOp::Sub, BinOp::Mul, BinOp::SDiv, BinOp::SRem]
                    [usize::from(k / 4)];
                self.binary(operator, ["I", "J", "F", "D"][usize::from(k % 4)])?;
            }
            0x74..=0x77 => {
                let e = self.value()?;
                let ty = ["I", "J", "F", "D"][usize::from(op - 0x74)];
                self.push(Expr::Un(UnOp::Neg, Box::new(e)), ty);
            }
            0x78..=0x83 => {
                let k = op - 0x78;
                let operator = [
                    BinOp::Shl,
                    BinOp::AShr,
                    BinOp::LShr,
                    BinOp::And,
                    BinOp::Or,
                    BinOp::Xor,
                ][usize::from(k / 2)];
                self.binary(operator, if k % 2 == 0 { "I" } else { "J" })?;
            }
            0x84 | 0xc4 if op == 0x84 || byte(1)? == 0x84 => {
                let (slot, by) = if op == 0x84 {
                    (u16::from(byte(1)?), i128::from(byte(2)? as i8))
                } else {
                    (short(2)?, i128::from(short(4)? as i16))
                };
                self.increment(slot, by)?;
            }
            0xc4 => {
                let slot = short(2)?;
                match byte(1)? {
                    b @ 0x15..=0x19 => {
                        self.load(slot, ['I', 'J', 'F', 'D', 'A'][usize::from(b - 0x15)]);
                    }
                    b @ 0x36..=0x3a => {
                        self.store(slot, ['I', 'J', 'F', 'D', 'A'][usize::from(b - 0x36)])?;
                    }
                    _ => return Err(bad("wide")),
                }
            }
            0x85 | 0x8c | 0x8f => self.convert("J")?,
            0x86 | 0x89 | 0x90 => self.convert("F")?,
            0x87 | 0x8a | 0x8d => self.convert("D")?,
            0x88 | 0x8b | 0x8e => self.convert("I")?,
            0x91 => self.convert("B")?,
            0x92 => self.convert("C")?,
            0x93 => self.convert("S")?,
            0x94 => self.compare(0)?,
            0x95 | 0x97 => self.compare(-1)?,
            0x96 | 0x98 => self.compare(1)?,
            0xb2..=0xb5 => self.field(op, short(1)?)?,
            0xb6..=0xb9 => self.invoke(op, short(1)?)?,
            0xba => self.invoke_dynamic(short(1)?)?,
            0xbb => {
                let class = self.class(short(1)?)?;
                self.stack.push(Item {
                    e: Expr::Name(format!("new {}", types::class_name(&class))),
                    ty: types::of_class(&class),
                    cmp: None,
                    uninit: Some((i.addr, class)),
                });
            }
            0xbc => {
                let element = match byte(1)? {
                    4 => "Z",
                    5 => "C",
                    6 => "F",
                    7 => "D",
                    8 => "B",
                    9 => "S",
                    10 => "I",
                    11 => "J",
                    _ => return Err(bad("array type")),
                };
                self.new_array(element, vec![], 0)?;
            }
            0xbd => {
                let element = types::of_class(&self.class(short(1)?)?);
                self.new_array(&element, vec![], 0)?;
            }
            0xc5 => {
                let array = types::of_class(&self.class(short(1)?)?);
                let given = usize::from(byte(3)?);
                let dims = array.chars().take_while(|&c| c == '[').count();
                if given == 0 || given > dims {
                    return Err(bad("dimensions"));
                }
                let mut sizes = vec![];
                for _ in 1..given {
                    sizes.push(self.value()?);
                }
                sizes.reverse();
                self.new_array(&array[dims..], sizes, dims - given)?;
            }
            0xbe => {
                let array = self.value()?;
                self.push(Expr::Member(Box::new(array), "length".into()), "I");
            }
            0xc0 => {
                let class = self.class(short(1)?)?;
                self.convert(&types::of_class(&class))?;
            }
            0xc1 => {
                let class = self.class(short(1)?)?;
                let e = self.value()?;
                self.push(
                    Expr::InstanceOf(Box::new(e), types::class_name(&class)),
                    "Z",
                );
            }
            0xc2 if self.locks.contains_key(&i.addr) => {
                let object = self.value()?;
                // the copy the compiler keeps for `monitorexit`
                if let Some(Stmt::Assign(_, e)) = self.stmts.last()
                    && *e == object
                {
                    self.stmts.pop();
                }
                self.locks.insert(i.addr, Some(object));
            }
            0xc2 | 0xc3 => {
                let object = self.value()?;
                let what = if op == 0xc2 { "enter" } else { "exit" };
                let object = bunkai_decomp::ast::expr(&object, 0);
                self.emit(Stmt::Comment(format!("monitor{what} {object}")));
            }
            _ => return Err(format!("`{}` is not supported", i.mnemonic)),
        }
        Ok(())
    }

    fn increment(&mut self, slot: u16, by: i128) -> Result<(), String> {
        let (target, _) = self.local(slot, 'I', None);
        let Expr::Var(name) = target.clone() else {
            return Err(bad("`this` is incremented"));
        };
        let op = if by < 0 { BinOp::Sub } else { BinOp::Add };
        let value = Expr::bin(op, target, Expr::Int(by.abs()));
        self.emit(Stmt::Assign(name, value));
        Ok(())
    }

    fn class(&self, index: u16) -> Result<String, String> {
        match self.constant(index).map(|c| &c.value) {
            Some(Value::Class(c)) => Ok(c.clone()),
            _ => Err(bad("not a class")),
        }
    }

    /// `new element[size]..`; `sizes` are the dimensions after the one on the
    /// stack top, `unsized_dims` how many have no size.
    fn new_array(
        &mut self,
        element: &str,
        mut sizes: Vec<Expr>,
        unsized_dims: usize,
    ) -> Result<(), String> {
        sizes.insert(0, self.value()?);
        let dims = sizes.len() + unsized_dims;
        let mut e = Expr::Name(format!("new {}", types::name(element)));
        for size in sizes {
            e = Expr::Index(Box::new(e), Box::new(size));
        }
        for _ in 0..unsized_dims {
            e = Expr::Index(Box::new(e), Box::new(Expr::Name(String::new())));
        }
        self.push(e, "[".repeat(dims) + element);
        Ok(())
    }

    fn field(&mut self, op: u8, index: u16) -> Result<(), String> {
        let constant = self.constant(index).ok_or_else(|| bad("constant"))?;
        let Value::Field(member) = &constant.value else {
            return Err(bad("not a field"));
        };
        let (member, name) = (member.clone(), self.member_name(constant, member));
        let ty = member.descriptor.clone();
        let stored = match op {
            0xb3 | 0xb5 => Some(self.pop()?),
            _ => None,
        };
        let object = if matches!(op, 0xb4 | 0xb5) {
            self.value()?
        } else {
            Expr::Name(types::class_name(&member.class))
        };
        let place = Expr::Member(Box::new(object), name);
        match stored {
            Some(value) => {
                let val = coerce(value, &ty);
                self.emit(Stmt::Store {
                    ty: Ty::Void,
                    ptr: place,
                    val,
                });
            }
            None => self.push(place, ty),
        }
        Ok(())
    }

    /// Keep what is on the stack in variables the following blocks read, and return
    /// what the successors start with. `exit` may read those variables.
    fn leave(&mut self, exit: &mut Exit) -> Vec<Item> {
        let mut entry = vec![];
        let mut copies = vec![];
        for (depth, item) in std::mem::take(&mut self.stack).into_iter().enumerate() {
            if item.uninit.is_some() {
                entry.push(item);
                continue;
            }
            let kind = types::kind(&item.ty);
            let ty = item.ty.clone();
            let name = self
                .vars
                .get(Key::Stack(depth, kind), &format!("s{depth}"), &ty);
            self.stack_vars.insert(name.clone());
            let value = self.plain(item);
            if value != Expr::Var(name.clone()) {
                copies.push((name.clone(), value));
            }
            entry.push(Item::new(Expr::Var(name), ty));
        }
        // the assignments happen at once: save what an earlier one would overwrite
        let assigned: Vec<String> = copies.iter().map(|c| c.0.clone()).collect();
        let mut saved = vec![];
        let mut keep = |e: &mut Expr, vars: &mut Vars, stack: &mut HashSet<String>| {
            e.walk_mut(&mut |x| {
                if let Expr::Var(v) = x
                    && assigned.contains(v)
                {
                    let ty = vars.type_of(v).unwrap_or("I").to_string();
                    let t = vars.temp(&ty);
                    stack.insert(t.clone());
                    saved.push(Stmt::Assign(t.clone(), Expr::Var(v.clone())));
                    *v = t;
                }
            });
        };
        for (_, value) in &mut copies {
            keep(value, &mut self.vars, &mut self.stack_vars);
        }
        match exit {
            Exit::End(Stmt::Return(Some(e)) | Stmt::Throw(e)) => {
                keep(e, &mut self.vars, &mut self.stack_vars);
            }
            Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. } => {
                keep(e, &mut self.vars, &mut self.stack_vars);
            }
            _ => {}
        }
        self.stmts.extend(saved);
        for (name, value) in copies {
            self.mark();
            self.stmts.push(Stmt::Assign(name, value));
        }
        entry
    }

    /// The end of a block: how control leaves after its last instruction.
    fn finish(
        &mut self,
        f: &Function,
        index: &HashMap<u64, usize>,
        last: &Insn,
        ret: &str,
    ) -> Result<Exit, String> {
        let at = |a: u64| index.get(&a).copied().ok_or_else(|| bad("branch target"));
        let op = *last.bytes.first().ok_or_else(|| bad("length"))?;
        self.pc = (last.addr - f.addr) as u16;
        let target = || at(last.target.ok_or_else(|| bad("branch target"))?);
        Ok(match op {
            0xa7 | 0xc8 => Exit::Jump(target()?),
            0x99..=0xa6 | 0xc6 | 0xc7 => {
                // compilers jump over the `then` part, so that one is written first
                let cond = negate(self.condition(op)?);
                Exit::Branch {
                    cond,
                    then: at(last.end())?,
                    els: target()?,
                }
            }
            0xaa | 0xab => {
                let value = self.value()?;
                let table =
                    jvm::switch(&last.bytes, last.addr, f.addr).ok_or_else(|| bad("switch"))?;
                let mut groups: Vec<(usize, Vec<i128>, bool)> = vec![];
                for (key, to) in table.cases {
                    let t = at(to)?;
                    match groups.iter_mut().find(|g| g.0 == t) {
                        Some(g) => g.1.push(i128::from(key)),
                        None => groups.push((t, vec![i128::from(key)], false)),
                    }
                }
                let d = at(table.default)?;
                match groups.iter_mut().find(|g| g.0 == d) {
                    // the gaps of a table go to the default: listing them says nothing
                    Some(g) => {
                        g.2 = true;
                        g.1.clear();
                    }
                    None => groups.push((d, vec![], true)),
                }
                Exit::Switch { value, groups }
            }
            0xac..=0xb0 => {
                let item = self.pop()?;
                let value = match item.cmp {
                    Some(_) => self.plain(item),
                    None => coerce(item, ret),
                };
                Exit::End(Stmt::Return(Some(value)))
            }
            0xb1 => Exit::End(Stmt::Return(None)),
            0xbf => {
                let e = self.value()?;
                Exit::End(Stmt::Throw(e))
            }
            0xa8 | 0xa9 | 0xc9 => return Err("`jsr` / `ret` are not supported".into()),
            // the block ends because something jumps to what follows
            _ => {
                self.step(last)?;
                Exit::Jump(at(last.end())?)
            }
        })
    }
}

/// The condition for `compare(a, b) <op> 0`, where the comparison gives `nan`
/// when an operand is NaN.
pub(crate) fn float_compare(op: BinOp, a: Expr, b: Expr, nan: i32) -> Expr {
    let (float, opposite, when_nan) = match op {
        BinOp::SLt => (BinOp::FLt, BinOp::FGe, nan < 0),
        BinOp::SGe => (BinOp::FGe, BinOp::FLt, nan > 0),
        BinOp::SGt => (BinOp::FGt, BinOp::FLe, nan > 0),
        BinOp::SLe => (BinOp::FLe, BinOp::FGt, nan < 0),
        other => return Expr::bin(other, a, b),
    };
    // `lcmp` has no NaN, so it compares as integers
    if nan == 0 {
        Expr::bin(op, a, b)
    } else if when_nan {
        Expr::Un(UnOp::LNot, Box::new(Expr::bin(opposite, a, b)))
    } else {
        Expr::bin(float, a, b)
    }
}

fn modifiers(flags: u16) -> String {
    [
        (ACC_PUBLIC, "public"),
        (ACC_PRIVATE, "private"),
        (ACC_PROTECTED, "protected"),
        (ACC_STATIC, "static"),
        (ACC_FINAL, "final"),
        (ACC_SYNCHRONIZED, "synchronized"),
    ]
    .iter()
    .filter(|(bit, _)| flags & bit != 0)
    .map(|(_, word)| *word)
    .collect::<Vec<_>>()
    .join(" ")
}

/// How control leaves the code of a block.
#[derive(Clone, Copy)]
enum Tail<'a> {
    /// by its last instruction
    Insn(&'a Insn),
    /// past a copy of a `finally`, to this address
    Resume(u64),
    /// the end of a `finally`
    Leave,
}

struct Piece<'a> {
    /// instructions to run before the tail
    body: Vec<&'a Insn>,
    tail: Tail<'a>,
}

/// What is to be run for each block of `f` under `plan`.
fn pieces<'a>(f: &'a Function, plan: &Plan) -> Result<Vec<Piece<'a>>, String> {
    f.blocks
        .iter()
        .map(|b| {
            let last = b.insns.last().ok_or_else(|| bad("empty block"))?;
            let (body, tail) = if plan.leave.contains(&last.addr) {
                (&b.insns[..b.insns.len() - 1], Tail::Leave)
            } else if let Some(&to) = plan.skip.get(&last.addr) {
                (&b.insns[..], Tail::Resume(to))
            } else {
                (&b.insns[..b.insns.len() - 1], Tail::Insn(last))
            };
            let body = body
                .iter()
                .filter(|i| !plan.skip.contains_key(&i.addr))
                .collect();
            Ok(Piece { body, tail })
        })
        .collect()
}

/// The block that holds the instruction at `at`.
fn block_of(f: &Function, at: u64) -> Result<usize, String> {
    let i = f.blocks.partition_point(|b| b.start <= at);
    i.checked_sub(1)
        .filter(|&i| at < f.blocks[i].end)
        .ok_or_else(|| bad("branch target"))
}

/// Join a block that only returns a value to the one block that leads to it, so the
/// value is not kept in a variable only because a protected range ends there.
fn join_returns(f: &Function, pieces: &mut [Piece]) -> Result<(), String> {
    let mut preds: Vec<Vec<usize>> = vec![vec![]; pieces.len()];
    for (i, piece) in pieces.iter().enumerate() {
        match piece.tail {
            Tail::Resume(to) => preds[block_of(f, to)?].push(i),
            Tail::Insn(_) => {
                for &s in &f.blocks[i].succs {
                    preds[block_of(f, s)?].push(i);
                }
            }
            Tail::Leave => {}
        }
    }
    for b in 0..pieces.len() {
        let Tail::Insn(last) = pieces[b].tail else {
            continue;
        };
        let plain = |i: &&Insn| matches!(i.bytes.first(), Some(0x00..=0x11 | 0x15..=0x2d));
        let returns = matches!(last.bytes.first(), Some(0xac..=0xb1));
        let [from] = preds[b][..] else {
            continue;
        };
        if !returns || !pieces[b].body.iter().all(plain) || from == b {
            continue;
        }
        let straight = match pieces[from].tail {
            Tail::Resume(_) => true,
            // an instruction that goes nowhere else
            Tail::Insn(i) => {
                f.blocks[from].succs.len() == 1
                    && !matches!(
                        i.bytes.first(),
                        Some(0x99..=0xa6 | 0xaa | 0xab | 0xc6 | 0xc7)
                    )
            }
            Tail::Leave => false,
        };
        if !straight {
            continue;
        }
        let mut moved = std::mem::take(&mut pieces[b].body);
        if let Tail::Insn(i) = pieces[from].tail
            && !matches!(i.bytes.first(), Some(0xa7 | 0xc8))
        {
            pieces[from].body.push(i);
        }
        pieces[from].body.append(&mut moved);
        pieces[from].tail = Tail::Insn(last);
    }
    Ok(())
}

/// Run the method. With `plan`, `try` statements are described; without, the
/// handlers are left as they are, with what they cover.
pub(crate) fn run(
    p: &Program,
    f: &Function,
    renamed: &dyn Fn(u64) -> Option<String>,
    plan: Option<&Plan>,
) -> Result<Simulated, String> {
    let image = p.bin.jvm.as_deref().ok_or("not a Java program")?;
    let method = image
        .method_at(f.addr)
        .filter(|m| m.start == f.addr)
        .ok_or("not the start of a method")?;
    // offsets below are relative to the method
    if f.blocks
        .iter()
        .any(|b| b.start < method.start || b.end > method.end)
    {
        return Err(bad("a branch leaves the method"));
    }
    let (param_types, ret) = types::method(&method.descriptor).ok_or_else(|| bad("descriptor"))?;
    let mut sim = Sim {
        image,
        method,
        renamed,
        vars: Vars::default(),
        params: HashMap::new(),
        initialized: initializers(method, f),
        slots: HashMap::new(),
        stack_vars: HashSet::new(),
        locks: HashMap::new(),
        stack: vec![],
        stmts: vec![],
        pc: 0,
    };
    let mut params = vec![];
    let instance = method.flags & ACC_STATIC == 0;
    let overwritten = instance && f.insns().any(|i| stored(&i.bytes) == Some((0, 'A')));
    let this_copy = overwritten.then(|| {
        let name = sim.vars.unique("self");
        let ty = types::of_class(&method.class);
        sim.params.insert(0, (name.clone(), ty.clone()));
        sim.vars.all.push((name.clone(), ty));
        name
    });
    let mut slot = u16::from(instance);
    for (k, ty) in param_types.iter().enumerate() {
        let debug = method
            .locals
            .iter()
            .find(|l| l.slot == slot && l.start == 0)
            .map(|l| identifier(&l.name))
            // MethodParameters uses argument positions, not JVM slots.
            .or_else(|| {
                if method.parameter_names.len() != param_types.len() {
                    return None;
                }
                method.parameter_names[k].as_deref().map(identifier)
            });
        let name = sim.vars.unique(&debug.unwrap_or_else(|| format!("arg{k}")));
        sim.params.insert(slot, (name.clone(), ty.clone()));
        sim.slots.insert(name.clone(), format!("local{slot}"));
        params.push((name, ty.clone()));
        slot = slot.saturating_add(types::width(ty) as u16);
    }

    let index: HashMap<u64, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();
    let entry = *index.get(&f.addr).ok_or_else(|| bad("no entry block"))?;

    let empty = Plan::default();
    let structured = plan.is_some();
    let plan = plan.unwrap_or(&empty);
    sim.locks = plan
        .tries
        .iter()
        .filter_map(|t| match t.kind {
            Kind::Synchronized(at) => Some((at, None)),
            _ => None,
        })
        .collect();
    let mut pieces = pieces(f, plan)?;
    if !plan.tries.is_empty() {
        join_returns(f, &mut pieces)?;
    }

    // handler block -> what it catches, and the type of what arrives
    let mut handlers: Vec<(usize, Vec<String>)> = vec![];
    let mut caught_types: HashMap<usize, String> = HashMap::new();
    let first = p.bin.handlers.partition_point(|h| h.start < method.start);
    for h in p.bin.handlers[first..]
        .iter()
        .take_while(|h| h.start < method.end && !structured)
    {
        let Some(&b) = index.get(&h.target) else {
            continue;
        };
        let thrown = h.catch.as_deref().map_or_else(
            || "Ljava/lang/Throwable;".to_string(),
            |c| types::of_class(&c.replace('.', "/")),
        );
        let joined = caught_types.get(&b).map(|t| types::join(t, &thrown));
        caught_types.insert(b, joined.unwrap_or(thrown));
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

    // where the handlers start, and what is on the stack there
    let mut starts: Vec<(usize, Vec<Item>)> = handlers
        .iter()
        .map(|(b, _)| {
            let caught = Item::new(Expr::Name("exception".into()), caught_types[b].clone());
            (*b, vec![caught])
        })
        .collect();
    let at = |a: u64| index.get(&a).copied().ok_or_else(|| bad("handler"));
    for t in &plan.tries {
        match &t.kind {
            Kind::Catch(clauses) => {
                for (target, classes) in clauses {
                    let ty = classes
                        .iter()
                        .map(|c| match c {
                            Some(c) => types::of_class(&c.replace('.', "/")),
                            None => "Ljava/lang/Throwable;".to_string(),
                        })
                        .reduce(|a, b| types::join(&a, &b))
                        .ok_or_else(|| bad("handler"))?;
                    let caught = Item::new(Expr::Name("exception".into()), ty);
                    starts.push((at(*target)?, vec![caught]));
                }
            }
            // what it throws again is not written
            Kind::Finally(target) => starts.push((at(*target)?, vec![])),
            Kind::Synchronized(_) => {}
        }
    }

    // run the blocks so that each one follows one that leads to it
    let mut entries: Vec<Option<Vec<Item>>> = vec![None; f.blocks.len()];
    let mut done: Vec<Option<Block>> = f.blocks.iter().map(|_| None).collect();
    entries[entry] = Some(vec![]);
    let mut work = vec![entry];
    // the entry runs first, then the handlers in their order: what they read is set by then
    for (b, stack) in starts {
        if b != entry {
            entries[b] = Some(stack);
            work.insert(0, b);
        }
    }
    while let Some(b) = work.pop() {
        if done[b].is_some() {
            continue;
        }
        let block = &f.blocks[b];
        sim.stack = entries[b].clone().unwrap_or_default();
        sim.stmts = vec![];
        for i in &pieces[b].body {
            sim.pc = (i.addr - f.addr) as u16;
            sim.step(i)?;
        }
        let mut exit = match pieces[b].tail {
            Tail::Insn(last) => sim.finish(f, &index, last, &ret)?,
            Tail::Resume(to) => Exit::Jump(block_of(f, to)?),
            Tail::Leave => Exit::Leave,
        };
        let loc = Some(u32::from(sim.pc) + 1);
        let mut stmts_exit = Block {
            addr: block.start,
            stmts: vec![],
            exit: Exit::Jump(0),
            loc,
        };
        let leaving = if matches!(exit, Exit::End(_) | Exit::Leave) {
            vec![]
        } else {
            sim.leave(&mut exit)
        };
        stmts_exit.stmts = std::mem::take(&mut sim.stmts);
        stmts_exit.exit = exit;
        for s in stmts_exit.succs().into_iter().rev() {
            if entries[s].is_none() {
                entries[s] = Some(leaving.clone());
            }
            work.push(s);
        }
        done[b] = Some(stmts_exit);
    }
    // which blocks are inside which statement
    let ran: Vec<Vec<&Insn>> = pieces
        .iter()
        .map(|p| {
            let mut all = p.body.clone();
            if let Tail::Insn(i) = p.tail {
                all.push(i);
            }
            all
        })
        .collect();
    let throwing = ran.iter().map(|r| r.iter().any(|i| may_throw(i))).collect();
    let mut tries = vec![];
    for t in &plan.tries {
        let covered: Vec<bool> = ran
            .iter()
            .map(|r| r.iter().any(|i| t.covered.contains(&i.addr)))
            .collect();
        // entered where the first instruction inside is
        let first = t.covered.iter().min();
        let Some(entry) =
            first.and_then(|a| ran.iter().position(|r| r.iter().any(|i| i.addr == *a)))
        else {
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
            Kind::Synchronized(enter) => match sim.locks.get(enter) {
                Some(Some(lock)) => TryKind::Synchronized(lock.clone()),
                _ => return Err(bad("monitor")),
            },
        };
        tries.push(Try {
            kind,
            entry,
            covered,
        });
    }

    // blocks nothing leads to (dead code after `athrow`) are left empty
    let blocks = done
        .into_iter()
        .zip(&f.blocks)
        .map(|(d, b)| {
            d.unwrap_or_else(|| Block {
                addr: b.start,
                stmts: vec![],
                exit: Exit::End(Stmt::Unreachable),
                loc: None,
            })
        })
        .collect();

    let simple = types::class_name(&method.class);
    let name = match method.name.as_str() {
        // a nested class declares its constructor by its own name
        "<init>" => simple.rsplit('.').next().unwrap_or(&simple).to_string(),
        other => match renamed(f.addr) {
            Some(n) => n.rsplit('.').next().unwrap_or(&n).to_string(),
            None => other.to_string(),
        },
    };
    let ret = match method.name.as_str() {
        "<init>" | "<clinit>" => String::new(),
        _ => ret,
    };
    Ok(Simulated {
        name,
        modifiers: modifiers(method.flags),
        exceptions: method
            .exceptions
            .iter()
            .map(|s| types::class_name(s))
            .collect(),
        ret,
        locals: std::mem::take(&mut sim.vars.all),
        params,
        slots: sim.slots,
        stack_vars: sim.stack_vars,
        this_copy,
        blocks,
        entry,
        handlers: handlers
            .into_iter()
            .map(|(b, text)| (b, text.join(", ")))
            .collect(),
        tries,
        throwing,
        shared: f
            .blocks
            .iter()
            .map(|b| {
                plan.tries.iter().any(|t| match t.kind {
                    Kind::Finally(at) => {
                        let end = plan.leave.iter().copied().filter(|&l| l >= at).min();
                        b.start >= at && end.is_some_and(|end| b.start <= end)
                    }
                    _ => false,
                })
            })
            .collect(),
    })
}
