//! Statements that say nothing, and variables that only hold the address of a field.

use crate::ast::{BinOp, Expr, Function, Stmt, Ty};
use std::collections::{HashMap, HashSet};

/// A variable and the bytes added to it, for an address that is made of that.
fn field<'a>(e: &'a Expr, in_bytes: &HashSet<String>) -> Option<(&'a str, i128)> {
    fn var(e: &Expr) -> Option<&str> {
        match e {
            Expr::Var(v) => Some(v),
            Expr::Cast { e, ty, .. } if ty.bits() == 64 || *ty == Ty::Ptr => var(e),
            _ => None,
        }
    }
    match e {
        Expr::Cast { e, ty, .. }
            if *ty == Ty::Ptr || matches!(ty, Ty::Other(t) if t.ends_with('*')) =>
        {
            field(e, in_bytes)
        }
        Expr::PtrAdd(p, k) => match &**k {
            Expr::Int(k) => Some((var(p)?, *k)),
            _ => None,
        },
        // a pointer to a type of known size counts elements
        Expr::Bin(BinOp::Add, p, k) => match (&**p, &**k) {
            (Expr::Var(p), Expr::Int(k)) if in_bytes.contains(p) => Some((p, *k)),
            _ => None,
        },
        _ => None,
    }
}

/// The variables among `address` that are read only after they are set, in the same list of
/// statements, before what they are computed from is set again and where no jump leads into.
fn lasting(body: &[Stmt], address: &HashMap<String, (String, i128)>) -> HashSet<String> {
    fn reads(s: &Stmt, f: &mut dyn FnMut(&String)) {
        s.each_expr(&mut |e| {
            e.walk(&mut |x| {
                if let Expr::Var(v) = x {
                    f(v);
                }
            });
        });
    }
    fn block(
        body: &[Stmt],
        address: &HashMap<String, (String, i128)>,
        total: &HashMap<String, usize>,
        found: &mut HashSet<String>,
    ) {
        for (i, s) in body.iter().enumerate() {
            if let Stmt::Assign(v, _) = s
                && let Some((p, _)) = address.get(v)
            {
                let mut left = total.get(v).copied().unwrap_or(0);
                for s in &body[i + 1..] {
                    if left == 0 {
                        break;
                    }
                    let (mut entered, mut set) = (false, false);
                    s.walk(&mut |x| {
                        entered |= matches!(x, Stmt::Label(_));
                        set |= x.defines().any(|d| d == p);
                    });
                    // `p = *v` reads before it sets
                    if entered || set && !matches!(s, Stmt::Assign(..)) {
                        break;
                    }
                    reads(s, &mut |x| left -= usize::from(x == v));
                    if set {
                        break;
                    }
                }
                if left == 0 {
                    found.insert(v.clone());
                }
            }
            for b in s.blocks() {
                block(b, address, total, found);
            }
        }
    }
    let mut total: HashMap<String, usize> = HashMap::new();
    for s in body {
        reads(s, &mut |v| {
            if address.contains_key(v) {
                *total.entry(v.clone()).or_default() += 1;
            }
        });
    }
    let mut found = HashSet::new();
    block(body, address, &total, &mut found);
    found
}

/// `v = p + 8; *(int *)v = 1; x = *(int *)v` as `*(int *)(p + 8) = 1; x = *(int *)(p + 8)`: LLVM
/// computes an address that is used twice only once, which hides that it is a field of what `p`
/// points to. Both variables must have one definition; each has one value then wherever `v` is
/// read. Where `p` has more (the pointer of a loop over a list), it must keep its value up to the
/// last use of `v` (see [`lasting`]). `v` stays where something else reads it.
pub fn inline_addresses(f: &mut Function) {
    // what is added to a number or to a `void *` is counted in bytes
    let in_bytes: HashSet<String> = f
        .params
        .iter()
        .chain(&f.locals)
        .filter(|(_, t)| matches!(t, Ty::Int(_) | Ty::UInt(_) | Ty::Ptr))
        .map(|(n, _)| n.clone())
        .collect();
    // variable -> how often it is defined, and where first (in the order of the text)
    let mut defined: HashMap<String, (u32, usize)> =
        f.params.iter().map(|(p, _)| (p.clone(), (1, 0))).collect();
    let mut place = 0;
    let mut address: HashMap<String, (String, i128)> = HashMap::new();
    for s in &f.body {
        s.walk(&mut |x| {
            place += 1;
            for v in x.defines() {
                defined.entry(v.clone()).or_insert((0, place)).0 += 1;
            }
            if let Stmt::Assign(v, e) = x
                && let Some((p, k)) = field(e, &in_bytes)
            {
                address.insert(v.clone(), (p.to_string(), k));
            }
        });
    }
    let once = |v: &String| defined.get(v).filter(|d| d.0 == 1).map(|d| d.1);
    let arrays: HashSet<&String> = f
        .locals
        .iter()
        .filter(|(_, t)| matches!(t, Ty::Other(t) if t.ends_with(']')))
        .map(|(n, _)| n)
        .collect();
    address.retain(|v, (p, k)| *k > 0 && !arrays.contains(p) && once(v).is_some());
    // a variable that a loop sets for its next round comes after what is computed from it
    let fixed = |v: &String, p: &String| matches!((once(p), once(v)), (Some(p), Some(v)) if p < v);
    let mut open = address.clone();
    open.retain(|v, (p, _)| !fixed(v, p));
    let last = lasting(&f.body, &open);
    // what is computed from one that lasts for some statements may be read after them
    let whole = |p: &String| {
        let mut p = p.as_str();
        while let Some((q, _)) = address.get(p) {
            if open.contains_key(p) {
                return false;
            }
            p = q;
        }
        true
    };
    let kept: HashSet<String> = (address.iter())
        .filter(|(v, (p, _))| (last.contains(*v) || !open.contains_key(*v)) && whole(p))
        .map(|(v, _)| v.clone())
        .collect();
    address.retain(|v, _| kept.contains(v));
    if address.is_empty() {
        return;
    }
    let inline = |ptr: &mut Expr| {
        let mut at = match &*ptr {
            Expr::Var(v) => (v.as_str(), 0),
            e => match field(e, &in_bytes) {
                Some(at) => at,
                None => return,
            },
        };
        let mut moved = false;
        while let Some((p, k)) = address.get(at.0) {
            at = (p, at.1 + k);
            moved = true;
        }
        if moved {
            let (p, k) = (Expr::Var(at.0.to_string()), Expr::Int(at.1));
            *ptr = if in_bytes.contains(at.0) {
                Expr::bin(BinOp::Add, p, k)
            } else {
                Expr::PtrAdd(Box::new(p), Box::new(k))
            };
        }
    };
    fn stores(body: &mut [Stmt], inline: &dyn Fn(&mut Expr)) {
        for s in body {
            if let Stmt::Store { ptr, .. } = s {
                inline(ptr);
            }
            for b in s.blocks_mut() {
                stores(b, inline);
            }
        }
    }
    stores(&mut f.body, &inline);
    let mut read: HashSet<String> = HashSet::new();
    for s in &mut f.body {
        s.each_expr_mut(&mut |e| {
            e.walk_mut(&mut |x| {
                if let Expr::Deref { ptr, .. } = x {
                    inline(ptr);
                }
            });
            e.walk(&mut |x| {
                if let Expr::Var(v) = x {
                    read.insert(v.clone());
                }
            });
        });
    }
    // an address of an address may have been the last reader of another one: they stay
    let gone = |v: &String| address.contains_key(v) && !read.contains(v);
    drop_assignments(&mut f.body, &gone);
    f.locals.retain(|(v, _)| !gone(v));
}

/// The variables that are read or set in `body`.
pub(crate) fn variables(body: &[Stmt]) -> HashSet<String> {
    let mut found: HashSet<String> = HashSet::new();
    for s in body {
        s.walk(&mut |x| {
            found.extend(x.defines().cloned());
            x.each_expr_shallow(&mut |e| {
                e.walk(&mut |y| {
                    if let Expr::Var(v) = y {
                        found.insert(v.clone());
                    }
                });
            });
        });
    }
    found
}

pub(crate) fn drop_assignments(body: &mut Vec<Stmt>, gone: &dyn Fn(&String) -> bool) {
    body.retain(|s| !matches!(s, Stmt::Assign(v, _) if gone(v)));
    for b in body.iter_mut().flat_map(Stmt::blocks_mut) {
        drop_assignments(b, gone);
    }
}

/// `v = /*undef*/0`, where nothing says what `v` is: it may as well keep what it has.
pub fn drop_undefined(body: &mut Vec<Stmt>) {
    for b in body.iter_mut().flat_map(Stmt::blocks_mut) {
        drop_undefined(b);
    }
    body.retain_mut(|s| match s {
        Stmt::Assign(_, Expr::Undef) => false,
        Stmt::If { cond, then, els } if then.is_empty() => {
            if els.is_empty() {
                return cond.has_effect();
            }
            std::mem::swap(then, els);
            *cond = crate::structure::negate(std::mem::replace(cond, Expr::Undef));
            true
        }
        _ => true,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var(v: &str) -> Expr {
        Expr::Var(v.into())
    }

    fn load(ptr: Expr) -> Expr {
        Expr::Deref {
            ty: Ty::Int(32),
            signed: true,
            ptr: Box::new(ptr),
        }
    }

    fn function(body: Vec<Stmt>) -> Function {
        Function {
            name: "f".into(),
            ret: Ty::Int(32),
            params: vec![("p".into(), Ty::Int(64))],
            variadic: false,
            locals: vec![("v".into(), Ty::Ptr), ("x".into(), Ty::Int(32))],
            slots: vec![],
            body,
            structs: vec![],
            reaches: Default::default(),
        }
    }

    #[test]
    fn an_address_that_is_only_accessed_goes_into_the_accesses() {
        let at = |k| Expr::bin(BinOp::Add, var("p"), Expr::Int(k));
        let mut f = function(vec![
            Stmt::Assign("v".into(), at(8)),
            Stmt::Assign("x".into(), load(var("v"))),
            Stmt::Store {
                ty: Ty::Int(32),
                ptr: var("v"),
                val: var("x"),
            },
        ]);
        inline_addresses(&mut f);
        assert_eq!(
            f.body,
            [
                Stmt::Assign("x".into(), load(at(8))),
                Stmt::Store {
                    ty: Ty::Int(32),
                    ptr: at(8),
                    val: var("x"),
                },
            ]
        );
        assert!(f.locals.iter().all(|(n, _)| n != "v"));
    }

    #[test]
    fn an_address_of_something_that_moves_stays() {
        let at = Expr::bin(BinOp::Add, var("p"), Expr::Int(8));
        let before = vec![
            Stmt::Assign("v".into(), at),
            Stmt::Assign("p".into(), load(var("p"))),
            Stmt::Assign("x".into(), load(var("v"))),
        ];
        let mut f = function(before.clone());
        inline_addresses(&mut f);
        assert_eq!(f.body, before);
    }

    #[test]
    fn an_unknown_value_is_not_assigned() {
        let mut body = vec![Stmt::If {
            cond: var("x"),
            then: vec![Stmt::Assign("v".into(), Expr::Undef)],
            els: vec![Stmt::Return(None)],
        }];
        drop_undefined(&mut body);
        assert_eq!(
            body,
            [Stmt::If {
                cond: crate::structure::negate(var("x")),
                then: vec![Stmt::Return(None)],
                els: vec![],
            }]
        );
    }

    fn read(ptr: Expr) -> Expr {
        Expr::Deref {
            ty: Ty::Int(64),
            signed: true,
            ptr: Box::new(ptr),
        }
    }

    fn set(v: &str, e: Expr) -> Stmt {
        Stmt::Assign(v.into(), e)
    }

    /// `v = p + 8`, then `rest`, in a loop that goes on to another `p`.
    fn looped(rest: Vec<Stmt>) -> String {
        let mut body = vec![set("v", Expr::bin(BinOp::Add, var("p"), Expr::Int(8)))];
        body.extend(rest);
        let mut f = Function {
            name: "f".into(),
            ret: Ty::Void,
            params: vec![("a".into(), Ty::Int(64))],
            variadic: false,
            locals: (["p", "v", "x"].map(|v| (v.to_string(), Ty::Int(64)))).to_vec(),
            slots: vec![],
            structs: vec![],
            reaches: Default::default(),
            body: vec![set("p", var("a")), Stmt::Loop(body)],
        };
        inline_addresses(&mut f);
        f.to_c()
    }

    #[test]
    fn an_address_from_the_pointer_of_a_loop_is_computed_where_it_is_used() {
        let next = || set("p", read(var("p")));
        let out = looped(vec![set("x", read(var("v"))), next()]);
        assert!(!out.contains("v = "), "{out}");
        // read by the statement that goes on
        let out = looped(vec![set("p", read(var("v")))]);
        assert!(!out.contains("v = "), "{out}");
    }

    #[test]
    fn it_is_kept_where_the_pointer_has_gone_on() {
        let next = || set("p", read(var("p")));
        let late = looped(vec![next(), set("x", read(var("v")))]);
        assert!(late.contains("v = "), "{late}");
        // a jump may come from where `p` was another one
        let label = looped(vec![
            Stmt::Label("l".into()),
            set("x", read(var("v"))),
            next(),
        ]);
        assert!(label.contains("v = "), "{label}");
        // the pointer goes on in one branch, before the use after it
        let branch = Stmt::If {
            cond: var("x"),
            then: vec![next()],
            els: vec![],
        };
        let some = looped(vec![branch, set("x", read(var("v")))]);
        assert!(some.contains("v = "), "{some}");
    }
}
