//! Lambdas. The body of a lambda is a method of its own (`lambda$main$0`); the call site
//! makes the object from it. `invoke-custom` names that method and the values it captures.
//! Compilers that desugar the lambda instead make a class (`Main$$ExternalSyntheticLambda0`)
//! that keeps the captured values in fields and calls the method from its one interface
//! method. Both are written as `(x) -> body`, with the body decompiled from the method.

use super::decompile;
use crate::Method;
use bunkai_core::arch::dalvik::{DexImage, DexMethod};
use bunkai_core::{Function, Program};
use bunkai_decomp::ast::{Expr, Stmt};
use std::cell::Cell;
use std::collections::HashMap;

const ACC_STATIC: u32 = 0x8;

thread_local! {
    /// How many lambdas deep the body being decompiled is.
    static DEPTH: Cell<usize> = const { Cell::new(0) };
}

pub(super) struct Env<'a> {
    pub p: &'a Program,
    pub renamed: &'a dyn Fn(u64) -> Option<String>,
}

fn find<'a>(image: &'a DexImage, class: &str, name: &str, proto: &str) -> Option<&'a DexMethod> {
    image
        .methods
        .iter()
        .find(|m| m.class == class && m.name == name && m.proto == proto)
}

impl Env<'_> {
    fn image(&self) -> Option<&DexImage> {
        self.p.bin.dex.as_deref()
    }

    /// The method decompiled, if it has code in this program.
    fn body(&self, m: &DexMethod) -> Option<Method> {
        let f: &Function = self.p.functions.get(&m.start)?;
        if DEPTH.get() >= 4 {
            return None;
        }
        DEPTH.set(DEPTH.get() + 1);
        let r = decompile(self.p, f, self.renamed);
        DEPTH.set(DEPTH.get() - 1);
        r.ok()
    }

    /// The lambda that runs `target` (a `lambda$` method) with `args`: the receiver first
    /// for an instance method, then one for each parameter. `own` are the variables that the
    /// lambda itself takes, in order.
    fn build(&self, target: &DexMethod, args: Vec<Expr>, own: &[String]) -> Option<Expr> {
        if !target.name.starts_with("lambda$") {
            return None;
        }
        let instance = target.flags & ACC_STATIC == 0;
        let m = self.body(target)?;
        let params: Vec<&str> = m.function.params.iter().map(|p| p.0.as_str()).collect();
        if args.len() != params.len() + usize::from(instance) {
            return None;
        }
        // all at once: a value may hold the name of another parameter
        let mut by_name: HashMap<String, Expr> = HashMap::new();
        for (k, name) in params.iter().enumerate() {
            by_name.insert((*name).to_string(), args[k + usize::from(instance)].clone());
        }
        let receiver = instance.then(|| args[0].clone());
        let mut body = m.function.body.clone();
        for pass in 0..2 {
            for s in &mut body {
                s.each_expr_mut(&mut |e| {
                    e.walk_mut(&mut |x| match (x.clone(), pass) {
                        (Expr::Var(n), 0) if by_name.contains_key(&n) => {
                            *x = Expr::Var(format!("\u{0}{n}"));
                        }
                        (Expr::Var(n), 1) if n.starts_with('\u{0}') && n != "\u{0}this" => {
                            *x = by_name[&n[1..]].clone();
                        }
                        (Expr::Name(n), 0) if n == "this" && receiver.is_some() => {
                            *x = Expr::Var("\u{0}this".into());
                        }
                        (Expr::Var(n), 1) if n == "\u{0}this" => {
                            if let Some(r) = &receiver {
                                *x = r.clone();
                            }
                        }
                        _ => {}
                    });
                });
            }
        }
        crate::print::lambda(own, &m.function.locals, &body).map(Expr::Name)
    }

    /// A lambda made by `invoke-custom`: it runs `class->name proto` with what it captured.
    pub(super) fn call_site(
        &self,
        class: &str,
        name: &str,
        proto: &str,
        captured: Vec<Expr>,
    ) -> Option<Expr> {
        let target = find(self.image()?, class, name, proto)?;
        let instance = target.flags & ACC_STATIC == 0;
        let (params, _) = crate::types::method(proto)?;
        let given = captured.len() - usize::from(instance && !captured.is_empty());
        if params.len() < given {
            return None;
        }
        let m = self.body(target)?;
        // the parameters of the lambda are the last ones of the method
        let own: Vec<String> = m.function.params[given..]
            .iter()
            .map(|p| p.0.clone())
            .collect();
        let mut args = captured;
        args.extend(own.iter().map(|n| Expr::Var(n.clone())));
        self.build(target, args, &own)
    }

    /// A lambda made as `new Class(captured...)` of a class that only calls a `lambda$` method.
    pub(super) fn class(&self, class: &str, captured: &[Expr]) -> Option<Expr> {
        if !class.contains("$$ExternalSyntheticLambda") && !class.contains("$$Lambda$") {
            return None;
        }
        let image = self.image()?;
        let mut of_class = image.methods.iter().filter(|m| m.class == class);
        let ctor = of_class.clone().find(|m| m.name == "<init>")?;
        let run = of_class.find(|m| m.name != "<init>" && m.name != "<clinit>")?;
        let (ctor, run) = (self.body(ctor)?, self.body(run)?);
        // field -> the value the constructor stores in it
        let mut fields: HashMap<String, Expr> = HashMap::new();
        for s in &ctor.function.body {
            if let Stmt::Store {
                ptr: Expr::Member(obj, field),
                val: Expr::Var(v),
                ..
            } = s
                && matches!(&**obj, Expr::Name(n) if n == "this")
                && let Some(k) = ctor.function.params.iter().position(|p| p.0 == *v)
            {
                fields.insert(field.clone(), captured.get(k)?.clone());
            }
        }
        // locals that the method sets once from a field
        let mut locals: HashMap<String, Expr> = HashMap::new();
        for s in &run.function.body {
            if let Stmt::Assign(v, e) = s {
                if locals.contains_key(v) {
                    locals.remove(v);
                } else {
                    locals.insert(v.clone(), e.clone());
                }
            }
        }
        // the one call that the interface method makes
        let call = run.function.body.iter().find_map(|s| match s {
            Stmt::Return(Some(e)) | Stmt::Expr(e) => Some(e),
            _ => None,
        })?;
        let Expr::Call { callee, args } = call else {
            return None;
        };
        let (receiver, name) = match &**callee {
            Expr::Member(obj, name) => (Some((**obj).clone()), name.clone()),
            Expr::Name(name) => (None, name.clone()),
            _ => return None,
        };
        let name = name.rsplit('.').next()?.to_string();
        let target = image
            .methods
            .iter()
            .filter(|m| m.name == name && m.name.starts_with("lambda$"))
            .find(|m| {
                let n = crate::types::method(&m.proto).map_or(0, |p| p.0.len());
                n + usize::from(m.flags & ACC_STATIC == 0 && receiver.is_some())
                    == args.len() + usize::from(receiver.is_some() && m.flags & ACC_STATIC == 0)
                    && n == args.len()
            })?;
        // what the call passes: a captured field, or a parameter of the interface method
        let own: Vec<String> = run.function.params.iter().map(|p| p.0.clone()).collect();
        let value = |e: &Expr| -> Expr {
            let e = &match e {
                Expr::Var(v) if locals.contains_key(v) => locals[v].clone(),
                _ => e.clone(),
            };
            match e {
                Expr::Member(obj, f) if matches!(&**obj, Expr::Name(n) if n == "this") => {
                    fields.get(f).cloned().unwrap_or_else(|| e.clone())
                }
                _ => e.clone(),
            }
        };
        let mut all = vec![];
        if target.flags & ACC_STATIC == 0 {
            all.push(value(receiver.as_ref()?));
        }
        all.extend(args.iter().map(value));
        // name the parameters as the method does
        let impl_params = self.body(target)?.function.params;
        let mut own = own;
        let mut renames: HashMap<String, String> = HashMap::new();
        let shift = usize::from(target.flags & ACC_STATIC == 0);
        for (k, a) in all.iter().enumerate().skip(shift) {
            if let Expr::Var(v) = a
                && let Some(slot) = own.iter().position(|o| o == v)
                && let Some(p) = impl_params.get(k - shift)
            {
                renames.insert(v.clone(), p.0.clone());
                own[slot] = p.0.clone();
            }
        }
        for a in &mut all {
            a.walk_mut(&mut |x| {
                if let Expr::Var(v) = x
                    && let Some(n) = renames.get(v)
                {
                    *v = n.clone();
                }
            });
        }
        self.build(target, all, &own)
    }
}
