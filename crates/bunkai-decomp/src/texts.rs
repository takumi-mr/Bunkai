//! Short strings, written as such where a `char *` is wanted.
//!
//! A string of two or three bytes could be any data, so the list of strings of a program leaves
//! it out. What it is used as tells what it is, once the parameters of the functions of the
//! program and its variables have their types:
//!
//! ```text
//! add_text(&g_120c66);     add_text("]");
//! ```
//!
//! A parameter that a function only passes on or keeps says nothing about itself, but the
//! strings its callers pass do: [`solve`] makes such a parameter a `char *`.

use crate::ast::{Expr, Function, Stmt, Ty};
use crate::legalize::Env;
use crate::structure::{conversions, format_of};
use std::collections::{HashMap, HashSet};

fn is_text(t: &Ty) -> bool {
    matches!(t, Ty::Other(s) if s == "char *" || s == "const char *")
}

/// What a call passes as an argument.
pub enum Given {
    Text,
    /// a parameter of the caller, by its position
    Param(usize),
    /// a number that is no null pointer
    Number,
}

/// What a function passes to those it calls: the callee, which argument, and what it is.
pub type Facts = Vec<(String, usize, Given)>;

/// What `f` passes on.
pub fn facts(f: &Function) -> Facts {
    let mut out = vec![];
    for s in &f.body {
        s.each_expr(&mut |e| {
            e.walk(&mut |x| {
                let Expr::Call { callee, args } = x else {
                    return;
                };
                let Expr::Global(name) = &**callee else {
                    return;
                };
                for (k, a) in args.iter().enumerate() {
                    let given = match a {
                        Expr::Str(_) => Given::Text,
                        Expr::Int(n) if *n != 0 => Given::Number,
                        Expr::Var(v) => match f.params.iter().position(|p| p.0 == *v) {
                            Some(i) => Given::Param(i),
                            None => continue,
                        },
                        _ => continue,
                    };
                    out.push((name.clone(), k, given));
                }
            });
        });
    }
    out
}

/// The parameters that get strings and no numbers, by the address of the function and the
/// position: from the `facts` of each function and the address `target` of the one a name is.
pub fn solve(
    facts: &HashMap<u64, Facts>,
    target: &dyn Fn(&str) -> Option<u64>,
) -> HashSet<(u64, usize)> {
    let mut found: HashSet<(u64, usize)> = HashSet::new();
    let mut numbers: HashSet<(u64, usize)> = HashSet::new();
    let mut on: HashMap<(u64, usize), Vec<(u64, usize)>> = HashMap::new();
    for (f, all) in facts {
        for (callee, k, given) in all {
            let Some(to) = target(callee) else { continue };
            match given {
                Given::Text => {
                    found.insert((to, *k));
                }
                Given::Number => {
                    numbers.insert((to, *k));
                }
                Given::Param(i) => on.entry((*f, *i)).or_default().push((to, *k)),
            }
        }
    }
    let mut todo: Vec<(u64, usize)> = found.drain().collect();
    while let Some(p) = todo.pop() {
        if !numbers.contains(&p) && found.insert(p) {
            todo.extend(on.get(&p).into_iter().flatten().copied());
        }
    }
    found
}

/// The format that `e` is: a literal, or its translation.
fn format(e: &Expr) -> Option<&str> {
    match e {
        Expr::Str(s) => Some(s),
        Expr::Call { callee, args } => match (&**callee, &args[..]) {
            (Expr::Global(g), [_, Expr::Str(s), _]) if g == "dcgettext" => Some(s),
            (Expr::Global(g), [_, Expr::Str(s)]) if g == "dgettext" => Some(s),
            (Expr::Global(g), [Expr::Str(s)]) if g == "gettext" => Some(s),
            _ => None,
        },
        _ => None,
    }
}

/// The arguments of `name` that are strings.
fn wanted(name: &str, args: &[Expr], env: &Env) -> Vec<usize> {
    let Some(p) = (env.signature)(name) else {
        return vec![];
    };
    let mut out: Vec<usize> = (0..args.len().min(p.params.len()))
        .filter(|&k| is_text(&p.params[k]))
        .collect();
    // the format is the last argument that has a name
    let at = format_of(name).or_else(|| p.params.len().checked_sub(1).filter(|_| p.variadic));
    if let Some(at) = at
        && let Some(f) = args.get(at).and_then(format)
    {
        let from = p.params.len().max(at + 1);
        let all = conversions(f).into_iter().enumerate();
        out.extend(all.filter(|(_, c)| c.text).map(|(i, _)| from + i));
    }
    out
}

/// Write what `e` gives as a string.
fn put(e: &mut Expr, text: &dyn Fn(&str) -> Option<String>) {
    match e {
        Expr::Cond(_, a, b) => {
            put(a, text);
            put(b, text);
        }
        Expr::Cast { e: inner, .. } if matches!(**inner, Expr::Global(_)) => {
            put(inner, text);
            if matches!(**inner, Expr::Str(_)) {
                *e = std::mem::replace(inner, Expr::Undef);
            }
        }
        Expr::Global(g) => {
            if let Some(s) = text(g) {
                *e = Expr::Str(s);
            }
        }
        _ => {}
    }
}

/// Write the constants of `f` that are used as strings so; `text` is the string that a global
/// variable is.
pub fn write(f: &mut Function, env: &Env, text: &dyn Fn(&str) -> Option<String>) {
    let types: HashMap<String, Ty> = f.params.iter().chain(&f.locals).cloned().collect();
    let gives_text = is_text(&f.ret);
    for s in &mut f.body {
        write_in(s, &types, gives_text, env, text);
    }
}

fn write_in(
    s: &mut Stmt,
    types: &HashMap<String, Ty>,
    gives_text: bool,
    env: &Env,
    text: &dyn Fn(&str) -> Option<String>,
) {
    for b in s.blocks_mut() {
        for s in b {
            write_in(s, types, gives_text, env, text);
        }
    }
    s.each_expr_shallow_mut(&mut |e| {
        e.walk_mut(&mut |x| {
            if let Expr::Call { callee, args } = x
                && let Expr::Global(name) = &**callee
                && args
                    .iter()
                    .any(|a| !matches!(a, Expr::Int(_) | Expr::Var(_)))
            {
                let whole = |s: &str| match (args.get(1), args.get(2)) {
                    (Some(Expr::Int(a)), Some(Expr::Int(b))) => s.len() as i128 == a * b,
                    _ => false,
                };
                // `fwrite("]", 1, 1, f)`: up to its end
                let written = matches!(&**name, "fwrite" | "fwrite_unlocked");
                let written = args.first().filter(|_| written).cloned();
                if let Some(mut e) = written {
                    put(&mut e, text);
                    if matches!(&e, Expr::Str(s) if whole(s)) {
                        args[0] = e;
                    }
                    return;
                }
                for k in wanted(name, args, env) {
                    if let Some(a) = args.get_mut(k) {
                        put(a, text);
                    }
                }
            }
        });
    });
    match s {
        Stmt::Assign(v, e) if types.get(v).is_some_and(is_text) => put(e, text),
        Stmt::Return(Some(e)) if gives_text => put(e, text),
        _ => {}
    }
}
