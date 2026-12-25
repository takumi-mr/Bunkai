//! Aggregate results that a function writes through a hidden first argument (`sret`).
//!
//! Which functions return one is what the types say (the caller of [`restore`] decides it);
//! this pass gives them back their result: the function returns a local variable, and a call
//! reads `v = f(..)`.

use crate::ast::{BinOp, Expr, Field, Function, Stmt, Struct, Ty};
use std::collections::{HashMap, HashSet};

/// The type of an aggregate result, as the debug information describes it.
#[derive(Debug, Clone, PartialEq)]
pub struct Aggregate {
    /// a C identifier
    pub name: String,
    /// bytes
    pub size: u64,
    /// the scalar members, by offset (empty: not known, as for an `enum`)
    pub fields: Vec<Field>,
}

impl Aggregate {
    fn ty(&self) -> Ty {
        Ty::Other(format!("struct {}", self.name))
    }
}

/// What an address is made of: the function's own result, or a stack frame local.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Base {
    Result,
    Frame(String),
}

type Address = (Base, i128);

#[derive(Default)]
struct Addresses {
    result_param: Option<String>,
    frames: HashSet<String>,
    /// variables assigned once, with an address
    aliases: HashMap<String, Address>,
}

impl Addresses {
    fn new(f: &Function, result_param: Option<String>) -> Addresses {
        let mut a = Addresses {
            result_param,
            frames: f
                .locals
                .iter()
                .filter(|(_, t)| matches!(t, Ty::Other(s) if s.starts_with("uint8_t [")))
                .map(|(n, _)| n.clone())
                .collect(),
            aliases: HashMap::new(),
        };
        let mut defined: HashMap<String, usize> = HashMap::new();
        let mut assigns = vec![];
        for s in &f.body {
            s.walk(&mut |x| {
                for v in x.defines() {
                    *defined.entry(v.clone()).or_default() += 1;
                }
                if let Stmt::Assign(v, e) = x {
                    assigns.push((v.clone(), e.clone()));
                }
            });
        }
        assigns.retain(|(v, _)| defined[v] == 1 && f.params.iter().all(|(p, _)| p != v));
        // an alias of an alias is found in a later round
        loop {
            let known = a.aliases.len();
            for (v, e) in &assigns {
                if !a.aliases.contains_key(v)
                    && let Some(address) = a.of(e)
                {
                    a.aliases.insert(v.clone(), address);
                }
            }
            if a.aliases.len() == known {
                return a;
            }
        }
    }

    fn of(&self, e: &Expr) -> Option<Address> {
        match e {
            Expr::Var(v) if Some(v) == self.result_param.as_ref() => Some((Base::Result, 0)),
            Expr::Var(v) if self.frames.contains(v) => Some((Base::Frame(v.clone()), 0)),
            Expr::Var(v) => self.aliases.get(v).cloned(),
            Expr::Cast {
                ty: Ty::Ptr | Ty::Int(64) | Ty::UInt(64),
                e,
                ..
            } => self.of(e),
            Expr::PtrAdd(a, b) | Expr::Bin(BinOp::Add, a, b) => {
                let Expr::Int(k) = **b else { return None };
                let (base, at) = self.of(a)?;
                Some((base, at.checked_add(k)?))
            }
            // LLVM writes an addition to an aligned address as `|`
            Expr::Bin(BinOp::Or, a, b) => {
                let Expr::Int(k @ 1..16) = **b else {
                    return None;
                };
                let (base, at) = self.of(a)?;
                // the stack is aligned to 16 bytes, a result at least to 8
                let fits = matches!(base, Base::Frame(_)) || k < 8;
                let aligned = at % i128::from((k as u32 + 1).next_power_of_two()) == 0;
                (fits && aligned).then_some((base, at + k))
            }
            Expr::Bin(BinOp::Sub, a, b) => {
                let Expr::Int(k) = **b else { return None };
                let (base, at) = self.of(a)?;
                Some((base, at.checked_sub(k)?))
            }
            _ => None,
        }
    }

    /// The frames that are also reached at offsets known only when the program runs.
    fn indexed_frames(&self, f: &Function) -> HashSet<String> {
        let mut out = HashSet::new();
        for s in &f.body {
            s.each_expr(&mut |root| {
                root.walk(&mut |e| {
                    if let Expr::PtrAdd(a, b) | Expr::Bin(BinOp::Add | BinOp::Sub, a, b) = e
                        && self.of(e).is_none()
                    {
                        for side in [a, b] {
                            if let Some((Base::Frame(frame), _)) = self.of(side) {
                                out.insert(frame);
                            }
                        }
                    }
                });
            });
        }
        out
    }
}

type Callee<'a> = &'a dyn Fn(&str) -> Option<Aggregate>;

/// The aggregate that `e` returns through its first argument, and that argument.
fn result_call<'e>(e: &'e Expr, callee: Callee) -> Option<(Aggregate, &'e Expr)> {
    let Expr::Call { callee: c, args } = e else {
        return None;
    };
    let Expr::Global(name) = &**c else {
        return None;
    };
    let first = args.first()?;
    Some((callee(name)?, first))
}

/// The call without the argument that said where its result goes.
fn without_destination(e: &Expr) -> Expr {
    let mut e = e.clone();
    if let Expr::Call { args, .. } = &mut e {
        args.remove(0);
    }
    e
}

/// Whether every `return` gives back the address of the result, as the calling convention
/// wants of a function that takes one; a function that never returns shows nothing.
fn returns_its_result(f: &Function, own: &Aggregate, a: &Addresses, callee: Callee) -> bool {
    let Some(param) = &a.result_param else {
        return false;
    };
    let mut returns = 0;
    let mut fits = true;
    for s in &f.body {
        s.walk(&mut |x| {
            fits &= !x.defines().any(|v| v == param);
            if let Stmt::Return(value) = x {
                returns += 1;
                let dest = value
                    .as_ref()
                    .map(|v| match result_call(v, callee) {
                        Some((agg, dest)) if agg.size == own.size => dest,
                        _ => v,
                    })
                    .and_then(|v| a.of(v));
                fits &= dest == Some((Base::Result, 0));
            }
            x.each_expr_shallow(&mut |root| {
                root.walk(&mut |e| {
                    if let Some((Base::Result, at)) = a.of(e) {
                        fits &= (0..=i128::from(own.size)).contains(&at);
                    }
                });
            });
        });
    }
    fits && returns > 0
}

struct Region {
    base: Base,
    start: i128,
    var: String,
    of: Aggregate,
}

impl Region {
    fn holds(&self, (base, at): &Address) -> bool {
        *base == self.base && (self.start..self.start + i128::from(self.of.size)).contains(at)
    }

    fn overlaps(&self, other: &Region) -> bool {
        self.base == other.base
            && self.start < other.start + i128::from(other.of.size)
            && other.start < self.start + i128::from(self.of.size)
    }
}

struct Pass<'a> {
    addresses: Addresses,
    regions: Vec<Region>,
    own: Option<Aggregate>,
    callee: Callee<'a>,
    /// the variables that are read anywhere
    read: HashSet<String>,
    /// the aggregates that the output speaks of
    used: Vec<Aggregate>,
}

impl Pass<'_> {
    fn region(&self, address: &Address) -> Option<&Region> {
        self.regions.iter().find(|r| r.holds(address))
    }

    /// The address of a byte of a region's variable.
    fn address(r: &Region, at: i128) -> Expr {
        let whole = Expr::Name(format!("&{}", r.var));
        match at - r.start {
            0 => whole,
            k => Expr::PtrAdd(Box::new(whole), Box::new(Expr::Int(k))),
        }
    }

    /// The member that an access of `bits` at `at` reads or writes.
    fn member(r: &Region, at: i128, bits: u32) -> Option<Expr> {
        let offset = u64::try_from(at - r.start).ok()?;
        let field =
            r.of.fields
                .iter()
                .find(|f| f.offset == offset && f.bits == bits)?;
        Some(Expr::Member(
            Box::new(Expr::Var(r.var.clone())),
            field.name.clone(),
        ))
    }

    fn expr(&self, e: &mut Expr) {
        if let Expr::Deref { ty, ptr, .. } = e
            && let Some(at) = self.addresses.of(ptr)
            && let Some(r) = self.region(&at)
        {
            match Self::member(r, at.1, ty.bits()) {
                Some(member) => *e = member,
                None => **ptr = Self::address(r, at.1),
            }
            return;
        }
        if let Some(at) = self.addresses.of(e)
            && let Some(r) = self.region(&at)
        {
            *e = Self::address(r, at.1);
            return;
        }
        match e {
            Expr::Un(_, a)
            | Expr::Cast { e: a, .. }
            | Expr::Deref { ptr: a, .. }
            | Expr::Member(a, _)
            | Expr::InstanceOf(a, _)
            | Expr::AddrOf(a)
            | Expr::Field(a, _) => self.expr(a),
            Expr::Bin(_, a, b) | Expr::PtrAdd(a, b) | Expr::Index(a, b) => {
                self.expr(a);
                self.expr(b);
            }
            Expr::Call { callee, args } => {
                self.expr(callee);
                args.iter_mut().for_each(|a| self.expr(a));
            }
            Expr::ObjcMessage { receiver, args, .. } => {
                self.expr(receiver);
                args.iter_mut().for_each(|a| self.expr(a));
            }
            Expr::Cond(a, b, c) => {
                for x in [a, b, c] {
                    self.expr(x);
                }
            }
            _ => {}
        }
    }

    /// Take the call of a function that returns an aggregate out of `s`, as the statement
    /// that stores its result where the first argument said.
    fn take_call(&mut self, s: &mut Stmt) -> Option<Stmt> {
        if !matches!(
            s,
            Stmt::Expr(_)
                | Stmt::Assign(..)
                | Stmt::Store { .. }
                | Stmt::If { .. }
                | Stmt::Switch { .. }
                | Stmt::Return(Some(_))
        ) {
            return None;
        }
        let mut calls = 0;
        let mut found = None;
        s.each_expr_shallow(&mut |root| {
            root.walk(&mut |e| {
                if matches!(e, Expr::Call { .. }) && !e.is_result_of() && !e.is_reinterpret() {
                    calls += 1;
                    if let Some((agg, dest)) = result_call(e, self.callee) {
                        found = Some((e.clone(), agg, dest.clone()));
                    }
                }
            });
        });
        // with another call in the statement, their order would not be kept
        let (call, agg, dest) = found.filter(|_| calls == 1)?;
        self.used.push(agg.clone());
        let store = Stmt::Store {
            ty: agg.ty(),
            ptr: dest.clone(),
            val: without_destination(&call),
        };
        let replace = |e: &mut Expr| {
            e.walk_mut(&mut |x| {
                if *x == call {
                    *x = dest.clone();
                }
            });
        };
        match s {
            Stmt::Expr(e) if *e == call => *s = store,
            Stmt::Expr(e) | Stmt::Assign(_, e) | Stmt::Return(Some(e)) => {
                replace(e);
                return Some(store);
            }
            Stmt::Store { ptr, val, .. } => {
                replace(ptr);
                replace(val);
                return Some(store);
            }
            Stmt::If { cond: e, .. } | Stmt::Switch { value: e, .. } => {
                replace(e);
                return Some(store);
            }
            _ => {}
        }
        None
    }

    fn statement(&mut self, s: &mut Stmt) {
        match s {
            Stmt::Store { ty, ptr, val } => {
                self.expr(val);
                let Some(at) = self.addresses.of(ptr) else {
                    return self.expr(ptr);
                };
                let Some(r) = self.region(&at) else {
                    return self.expr(ptr);
                };
                if at.1 == r.start && *ty == r.of.ty() {
                    *s = Stmt::Assign(r.var.clone(), std::mem::replace(val, Expr::Undef));
                } else {
                    *ptr = match Self::member(r, at.1, ty.bits()) {
                        Some(member) => Expr::AddrOf(Box::new(member)),
                        None => Self::address(r, at.1),
                    };
                }
            }
            // the result itself, not its address
            Stmt::Return(Some(v))
                if self.own.is_some() && self.addresses.of(v) == Some((Base::Result, 0)) =>
            {
                if let Some(r) = self.region(&(Base::Result, 0)) {
                    *v = Expr::Var(r.var.clone());
                }
            }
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
            | Stmt::Synchronized { lock: e, .. } => self.expr(e),
            _ => {}
        }
    }

    fn block(&mut self, body: &mut Vec<Stmt>) {
        let mut out = Vec::with_capacity(body.len());
        for mut s in std::mem::take(body) {
            for inner in s.blocks_mut() {
                self.block(inner);
            }
            // `return f(&result, ..)`: the result of the call is this function's
            if let Some(own) = &self.own
                && let Stmt::Return(Some(v)) = &mut s
                && let Some((agg, dest)) = result_call(v, self.callee)
                && agg == *own
                && self.addresses.of(dest) == Some((Base::Result, 0))
            {
                *v = without_destination(v);
                self.expr(v);
                out.push(s);
                continue;
            }
            if let Some(mut before) = self.take_call(&mut s) {
                self.statement(&mut before);
                out.push(before);
                // the address that the call returned is not looked at
                if matches!(&s, Stmt::Expr(_))
                    || matches!(&s, Stmt::Assign(v, _) if !self.read.contains(v))
                {
                    continue;
                }
            }
            self.statement(&mut s);
            out.push(s);
        }
        *body = out;
    }
}

fn read_variables(body: &[Stmt]) -> HashSet<String> {
    let mut read = HashSet::new();
    for s in body {
        s.each_expr(&mut |root| {
            root.walk(&mut |e| {
                if let Expr::Var(v) = e {
                    read.insert(v.clone());
                }
            });
        });
    }
    read
}

/// `wanted`, made different from the names of `f`, those of parameters that are removed
/// included: what is known of a variable goes by its name.
fn unused_name(f: &Function, taken: &[Region], wanted: &str) -> String {
    let mut name = wanted.to_string();
    while f.params.iter().chain(&f.locals).any(|(n, _)| *n == name)
        || taken.iter().any(|r| r.var == name)
    {
        name.push('_');
    }
    name
}

/// Give `f` and the functions it calls their aggregate results: `own` is what `f` returns
/// this way, `callee` what a function it calls by name does.
pub fn restore(f: &mut Function, own: Option<&Aggregate>, callee: Callee) {
    let mut calls = false;
    for s in &f.body {
        s.each_expr(&mut |root| root.walk(&mut |e| calls |= result_call(e, callee).is_some()));
    }
    if own.is_none() && !calls {
        return;
    }
    let mut addresses = Addresses::new(f, own.and(f.params.first().map(|(n, _)| n.clone())));
    let own = own.filter(|own| returns_its_result(f, own, &addresses, callee));
    if own.is_none() && addresses.result_param.is_some() {
        addresses = Addresses::new(f, None);
    }

    let mut regions = vec![];
    if let Some(own) = own {
        regions.push(Region {
            base: Base::Result,
            start: 0,
            var: unused_name(f, &regions, "result"),
            of: own.clone(),
        });
    }
    // where the calls write their results in the frame
    let indexed = addresses.indexed_frames(f);
    let mut found: Vec<Region> = vec![];
    for s in &f.body {
        s.each_expr(&mut |root| {
            root.walk(&mut |e| {
                if let Some((of, dest)) = result_call(e, callee)
                    && let Some((Base::Frame(frame), start)) = addresses.of(dest)
                    && !indexed.contains(&frame)
                {
                    let r = Region {
                        base: Base::Frame(frame),
                        start,
                        var: String::new(),
                        of,
                    };
                    if !found
                        .iter()
                        .any(|t| t.base == r.base && t.start == r.start && t.of == r.of)
                    {
                        found.push(r);
                    }
                }
            });
        });
    }
    // two aggregates in the same bytes: neither is a variable of its own
    let clash: Vec<bool> = found
        .iter()
        .enumerate()
        .map(|(i, a)| {
            found
                .iter()
                .enumerate()
                .any(|(j, b)| i != j && a.overlaps(b))
        })
        .collect();
    for (mut r, clash) in found.into_iter().zip(clash) {
        if !clash {
            // the name of a generic type is too long to repeat at every use
            let wanted = match r.of.name.len() {
                0..=24 => format!("{}_buf", r.of.name.to_lowercase()),
                _ => "ret_buf".into(),
            };
            r.var = unused_name(f, &regions, &wanted);
            regions.push(r);
        }
    }

    let mut pass = Pass {
        addresses,
        regions,
        own: own.cloned(),
        callee,
        read: read_variables(&f.body),
        used: own.into_iter().cloned().collect(),
    };
    let mut body = std::mem::take(&mut f.body);
    pass.block(&mut body);

    // the variables that only held addresses which now have names
    let read = read_variables(&body);
    let gone: HashSet<&String> = pass
        .addresses
        .aliases
        .iter()
        .filter(|(v, at)| !read.contains(*v) && pass.region(at).is_some())
        .map(|(v, _)| v)
        .collect();
    fn drop_assigns(body: &mut Vec<Stmt>, gone: &HashSet<&String>) {
        body.retain(|s| !matches!(s, Stmt::Assign(v, _) if gone.contains(v)));
        for s in body {
            for inner in s.blocks_mut() {
                drop_assigns(inner, gone);
            }
        }
    }
    drop_assigns(&mut body, &gone);
    let emptied: HashSet<&String> = pass
        .regions
        .iter()
        .filter_map(|r| match &r.base {
            Base::Frame(frame) if !read.contains(frame) => Some(frame),
            _ => None,
        })
        .collect();
    f.locals
        .retain(|(n, _)| !gone.contains(n) && !emptied.contains(n));
    f.body = body;

    if let Some(own) = &pass.own {
        f.params.remove(0);
        f.ret = own.ty();
    }
    let mut mentioned = HashSet::new();
    for s in &f.body {
        s.walk(&mut |x| mentioned.extend(x.defines().cloned()));
        s.each_expr(&mut |root| {
            root.walk(&mut |e| match e {
                Expr::Var(v) => {
                    mentioned.insert(v.clone());
                }
                Expr::Name(n) => {
                    mentioned.extend(n.strip_prefix('&').map(str::to_string));
                }
                _ => {}
            });
        });
    }
    for r in &pass.regions {
        if mentioned.contains(&r.var) {
            f.locals.push((r.var.clone(), r.of.ty()));
        }
    }
    for agg in pass.used {
        if !agg.fields.is_empty() && f.structs.iter().all(|s| s.name != agg.name) {
            f.structs.push(Struct {
                id: Struct::FIXED,
                packed: agg
                    .fields
                    .iter()
                    .any(|m| m.offset % u64::from(m.bits / 8).max(1) != 0),
                name: agg.name,
                size: None,
                fields: agg.fields,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn big() -> Aggregate {
        Aggregate {
            name: "Big".into(),
            size: 24,
            fields: ["a", "b", "c"]
                .iter()
                .enumerate()
                .map(|(i, n)| Field {
                    offset: 8 * i as u64,
                    bits: 64,
                    name: (*n).into(),
                    ty: Ty::Int(64),
                })
                .collect(),
        }
    }

    fn var(n: &str) -> Expr {
        Expr::Var(n.into())
    }

    fn call(name: &str, args: Vec<Expr>) -> Expr {
        Expr::Call {
            callee: Box::new(Expr::Global(name.into())),
            args,
        }
    }

    fn at(base: &str, k: i128) -> Expr {
        Expr::bin(BinOp::Add, var(base), Expr::Int(k))
    }

    fn load(ptr: Expr) -> Expr {
        Expr::Deref {
            ty: Ty::Int(64),
            signed: true,
            ptr: Box::new(ptr),
        }
    }

    fn store(ptr: Expr, val: Expr) -> Stmt {
        Stmt::Store {
            ty: Ty::Int(64),
            ptr,
            val,
        }
    }

    fn function(params: &[&str], locals: &[(&str, &str)], body: Vec<Stmt>) -> Function {
        Function {
            name: "f".into(),
            ret: Ty::Int(64),
            params: params
                .iter()
                .map(|n| (n.to_string(), Ty::Int(64)))
                .collect(),
            variadic: false,
            locals: locals
                .iter()
                .map(|(n, t)| (n.to_string(), Ty::Other(t.to_string())))
                .collect(),
            slots: vec![],
            body,
            structs: vec![],
            reaches: Default::default(),
        }
    }

    fn make(name: &str) -> Option<Aggregate> {
        (name == "make").then(big)
    }

    fn text(f: &Function) -> String {
        let printed = f.to_c();
        printed[printed
            .find(" f(")
            .map_or(0, |i| printed[..i].rfind('\n').map_or(0, |n| n + 1))..]
            .to_string()
    }

    #[test]
    fn a_function_returns_the_variable_it_fills() {
        let mut f = function(
            &["out", "x"],
            &[],
            vec![
                store(var("out"), var("x")),
                store(at("out", 16), load(var("out"))),
                Stmt::Return(Some(var("out"))),
            ],
        );
        restore(&mut f, Some(&big()), &make);
        let c = text(&f);
        assert!(c.starts_with("struct Big f("), "{c}");
        assert!(!c.contains("out"), "{c}");
        assert!(c.contains("struct Big result;"), "{c}");
        assert!(c.contains("result.a = x;"), "{c}");
        assert!(c.contains("result.c = result.a;"), "{c}");
        assert!(c.contains("return result;"), "{c}");
        assert!(crate::undefined_vars(&f).is_empty());
    }

    #[test]
    fn a_call_gives_its_result_to_the_variable_in_the_frame() {
        let mut f = function(
            &["x"],
            &[("frame", "uint8_t [64]"), ("v1", "long")],
            vec![
                Stmt::Assign("v1".into(), at("frame", 16)),
                Stmt::Expr(call("make", vec![var("v1"), var("x")])),
                Stmt::Return(Some(Expr::bin(
                    BinOp::Add,
                    load(var("v1")),
                    Expr::Deref {
                        ty: Ty::Int(64),
                        signed: true,
                        ptr: Box::new(Expr::bin(BinOp::Or, at("frame", 16), Expr::Int(8))),
                    },
                ))),
            ],
        );
        restore(&mut f, None, &make);
        let c = text(&f);
        assert!(c.contains("struct Big big_buf;"), "{c}");
        assert!(c.contains("big_buf = make(x);"), "{c}");
        assert!(c.contains("return big_buf.a + big_buf.b;"), "{c}");
        assert!(!c.contains("frame") && !c.contains("v1"), "{c}");
        assert!(crate::undefined_vars(&f).is_empty());
    }

    #[test]
    fn a_result_is_passed_on_or_stored_where_it_goes() {
        let mut f = function(
            &["out", "x"],
            &[],
            vec![Stmt::Return(Some(call("make", vec![var("out"), var("x")])))],
        );
        restore(&mut f, Some(&big()), &make);
        let c = text(&f);
        assert!(c.contains("return make(x);"), "{c}");
        assert!(!c.contains("result"), "{c}");

        let mut f = function(
            &["p"],
            &[],
            vec![
                Stmt::Expr(call("make", vec![at("p", 8)])),
                Stmt::Return(None),
            ],
        );
        restore(&mut f, None, &make);
        let c = text(&f);
        assert!(c.contains("*(struct Big *)(p + 8) = make();"), "{c}");
    }

    #[test]
    fn a_pointer_that_is_not_returned_stays_a_parameter() {
        let mut f = function(
            &["out"],
            &[],
            vec![
                store(var("out"), Expr::Int(1)),
                Stmt::Return(Some(Expr::Int(0))),
            ],
        );
        let before = f.clone();
        restore(&mut f, Some(&big()), &make);
        assert_eq!(f, before);
    }

    #[test]
    fn a_frame_that_is_indexed_is_not_split() {
        let mut f = function(
            &["i"],
            &[("frame", "uint8_t [64]")],
            vec![
                Stmt::Expr(call("make", vec![at("frame", 8)])),
                Stmt::Return(Some(load(Expr::bin(BinOp::Add, var("frame"), var("i"))))),
            ],
        );
        restore(&mut f, None, &make);
        let c = text(&f);
        assert!(!c.contains("big_buf"), "{c}");
        assert!(
            c.contains("*(struct Big *)((char *)frame + 8) = make();"),
            "{c}"
        );
    }
}
