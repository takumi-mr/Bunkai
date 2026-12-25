//! Recover the stack frame that a compiler keeps in the memory of a Wasm module.
//!
//! What needs an address (arrays, structures, variables passed by reference) cannot live in a
//! Wasm local. Compilers for C, C++ and Rust put it on a stack in the linear memory, and keep the
//! top of that stack in a global variable:
//!
//! ```text
//! local_5 = global_0 - 0x10;
//! global_0 = local_5;
//! init(local_5 + 0xc);                      init(&frame.field_c);
//! use(__wasm_i32_load(local_5, 0xc));       use(frame.field_c);
//! global_0 = local_5 + 0x10;
//! ```
//!
//! This follows which variables hold an address in the frame, over the control flow graph. The
//! frame becomes a byte array, like the one the native decompiler has: the printer names its
//! parts (see `bunkai_decomp::frame` and `bunkai_decomp::stack`). It stays one object in memory,
//! so the order of its reads and writes is the one of the code.
//!
//! A function is left as it is when anything about the stack pointer is not understood.

use crate::wasm_flow::Graph;
use crate::wasm_simplify;
use bunkai_decomp::ast::{BinOp, Expr, Stmt, Ty};
use bunkai_decomp::structurize::Exit;
use std::collections::{BTreeSet, HashMap, HashSet};

/// The name of the byte array.
pub(crate) const FRAME: &str = "frame";

/// What a variable is known to hold.
#[derive(Clone, Copy, PartialEq)]
enum Value {
    /// an address: this much above the stack pointer that the function starts with
    Stack(i128),
    Number(i128),
}

/// The variables with a known value (the stack pointer is one of them).
type Known = HashMap<String, Value>;

/// An access to memory: `__wasm_i64_load8_s(address, offset)`.
struct Access {
    /// the type in memory
    ty: Ty,
    signed: bool,
    /// the width of the value on the operand stack, if the access changes it
    extends: Option<u32>,
}

/// The type of an access from the rest of its name, after `load` or `store`.
fn access(value: &str, rest: &str) -> Option<Access> {
    let float = |name: &str| Access {
        ty: Ty::Other(name.into()),
        signed: true,
        extends: None,
    };
    let width = match value {
        "i32" => 32,
        "i64" => 64,
        "f32" if rest.is_empty() => return Some(float("float")),
        "f64" if rest.is_empty() => return Some(float("double")),
        _ => return None,
    };
    if rest.is_empty() {
        return Some(Access {
            ty: Ty::Int(width),
            signed: false,
            extends: None,
        });
    }
    let (bits, sign) = rest.split_once('_').unwrap_or((rest, "u"));
    let bits = bits.parse().ok().filter(|b| matches!(b, 8 | 16 | 32))?;
    Some(Access {
        ty: Ty::Int(bits),
        signed: sign == "s",
        extends: Some(width),
    })
}

/// The access that a call stands for, its address and its constant offset.
fn split_access<'e>(e: &'e Expr, kind: &str) -> Option<(Access, &'e Expr, i128)> {
    let Expr::Call { callee, args } = e else {
        return None;
    };
    let Expr::Global(name) = &**callee else {
        return None;
    };
    let (value, op) = name.strip_prefix("__wasm_")?.split_once('_')?;
    let access = access(value, op.strip_prefix(kind)?)?;
    let at = if kind == "load" { 1 } else { 2 };
    let Some(Expr::Int(offset)) = args.get(at) else {
        return None;
    };
    Some((access, args.first()?, *offset))
}

fn size(ty: &Ty) -> i128 {
    match ty {
        Ty::Other(name) if name == "float" => 4,
        Ty::Other(_) => 8,
        ty => i128::from(ty.bits() / 8),
    }
}

/// A 32-bit constant as a signed number: what is added to an address can be negative.
fn signed(k: i128) -> i128 {
    i128::from(k as i32)
}

struct Frame<'a> {
    /// the global variable
    pointer: &'a str,
    /// the bytes that the function takes
    size: i128,
}

impl Frame<'_> {
    fn value(&self, e: &Expr, known: &Known) -> Option<Value> {
        value(e, known)
    }

    /// The address `k` bytes above the stack pointer at the start.
    fn address(&self, k: i128) -> Expr {
        let whole = Expr::Var(FRAME.into());
        match k + self.size {
            0 => whole,
            k => Expr::PtrAdd(Box::new(whole), Box::new(Expr::Int(k))),
        }
    }

    /// Writes the addresses in the frame as such. `whole`: the expression is an argument, which
    /// can be a pointer; anywhere else an address is a number.
    fn rewrite(&self, e: &mut Expr, known: &Known, whole: bool) {
        if let Some(Value::Stack(k)) = self.value(e, known) {
            let address = self.address(k);
            *e = if whole {
                pointer(address)
            } else {
                number(address)
            };
            return;
        }
        if let Some((access, at, offset)) = split_access(e, "load") {
            match self.value(at, known) {
                Some(Value::Stack(k)) => {
                    let read = Expr::Deref {
                        ty: access.ty,
                        signed: access.signed,
                        ptr: Box::new(self.address(k + offset)),
                    };
                    let cast = |signed, bits, e| Expr::Cast {
                        ty: if signed {
                            Ty::Int(bits)
                        } else {
                            Ty::UInt(bits)
                        },
                        signed,
                        e: Box::new(e),
                    };
                    *e = match access.extends {
                        Some(bits) if access.signed => cast(false, bits, cast(true, bits, read)),
                        Some(bits) => cast(false, bits, read),
                        None => read,
                    };
                    return;
                }
                _ => self.move_offset(e, 1, known),
            }
        }
        if split_access(e, "store").is_some() {
            self.move_offset(e, 2, known);
        }
        let arguments = matches!(e, Expr::Call { .. });
        e.children_mut(&mut |x| {
            self.rewrite(x, known, arguments);
            if arguments {
                widen_by_itself(x);
            }
        });
    }

    /// `load(frame + i, 8)` reads what starts at `frame + 8`: says so.
    fn move_offset(&self, e: &mut Expr, at: usize, known: &Known) {
        let Expr::Call { args, .. } = e else { return };
        let Expr::Int(offset) = args[at] else { return };
        let Expr::Bin(BinOp::Add, a, b) = &args[0] else {
            return;
        };
        let (k, index) = match (self.value(a, known), self.value(b, known)) {
            (Some(Value::Stack(k)), None) => (k, b),
            (None, Some(Value::Stack(k))) => (k, a),
            _ => return,
        };
        // (the end of the frame is not the start of anything in it)
        if offset == 0 || k + offset >= 0 {
            return;
        }
        let base = number(self.address(k + offset));
        args[0] = Expr::bin(BinOp::Add, base, (**index).clone());
        args[at] = Expr::Int(0);
    }

    fn rewrite_stmt(&self, s: &mut Stmt, known: &Known) {
        if let Stmt::Expr(e) = s
            && let Some((access, at, offset)) = split_access(e, "store")
            && let Some(Value::Stack(k)) = self.value(at, known)
        {
            let ptr = self.address(k + offset);
            let Expr::Call { args, .. } = e else { return };
            let mut val = args.swap_remove(1);
            self.rewrite(&mut val, known, false);
            let ty = access.ty;
            *s = Stmt::Store { ty, ptr, val };
            return;
        }
        s.each_expr_mut(&mut |e| self.rewrite(e, known, false));
        if let Stmt::Assign(_, e) = s {
            widen_by_itself(e);
        }
    }
}

/// A smaller unsigned number widens without a cast where a variable or an argument takes it.
fn widen_by_itself(e: &mut Expr) {
    if let Expr::Cast {
        ty: Ty::UInt(_),
        e: read,
        ..
    } = e
        && matches!(**read, Expr::Deref { signed: false, .. })
    {
        *e = std::mem::replace(read, Expr::Undef);
    }
}

/// An address as the 32-bit number it is in Wasm.
fn number(address: Expr) -> Expr {
    Expr::Cast {
        ty: Ty::UInt(32),
        signed: false,
        e: Box::new(address),
    }
}

/// An address as a pointer to whatever is there.
fn pointer(address: Expr) -> Expr {
    Expr::Cast {
        ty: Ty::Ptr,
        signed: true,
        e: Box::new(address),
    }
}

fn value(e: &Expr, known: &Known) -> Option<Value> {
    match e {
        Expr::Var(v) | Expr::Name(v) => known.get(v).copied(),
        Expr::Int(k) => Some(Value::Number(*k)),
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b) => {
            match (op, value(a, known)?, value(b, known)?) {
                (BinOp::Add, Value::Stack(k), Value::Number(n))
                | (BinOp::Add, Value::Number(n), Value::Stack(k)) => {
                    Some(Value::Stack(k + signed(n)))
                }
                (BinOp::Sub, Value::Stack(k), Value::Number(n)) => {
                    Some(Value::Stack(k - signed(n)))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The value that a statement gives the stack pointer.
fn sets_pointer<'s>(s: &'s Stmt, pointer: &str) -> Option<&'s Expr> {
    match s {
        Stmt::Store {
            ptr: Expr::AddrOf(global),
            val,
            ..
        } if matches!(&**global, Expr::Name(name) if name == pointer) => Some(val),
        _ => None,
    }
}

fn step(s: &Stmt, known: &mut Known, pointer: &str) {
    let mut set = |name: &str, value: Option<Value>| match value {
        Some(value) => {
            known.insert(name.into(), value);
        }
        None => {
            known.remove(name);
        }
    };
    if let Some(e) = sets_pointer(s, pointer) {
        let value = value(e, known);
        match value {
            Some(value) => known.insert(pointer.into(), value),
            None => known.remove(pointer),
        };
    } else if let Stmt::Assign(v, e) = s {
        let value = value(e, known);
        match value {
            Some(value) => known.insert(v.clone(), value),
            None => known.remove(v),
        };
    } else {
        s.defines().for_each(|v| set(v, None));
    }
}

/// What the code does with the stack.
#[derive(Default)]
struct Seen {
    /// the values that the stack pointer gets
    pointers: BTreeSet<i128>,
    /// the lowest and the highest address that is used, or the end of what is read or written
    lowest: i128,
    highest: i128,
    /// memory is read or written at such an address
    accessed: bool,
    /// something that this does not understand
    unknown: bool,
}

impl Seen {
    fn expr(&mut self, e: &Expr, known: &Known, pointer: &str) {
        // (the parts of an expression can only be visited one level at a time to change them)
        self.parts(&mut e.clone(), known, pointer);
    }

    fn parts(&mut self, e: &mut Expr, known: &Known, pointer: &str) {
        if let Some(Value::Stack(k)) = value(e, known) {
            self.lowest = self.lowest.min(k);
            self.highest = self.highest.max(k);
            return;
        }
        for kind in ["load", "store"] {
            if let Some((access, at, offset)) = split_access(e, kind)
                && let Some(Value::Stack(k)) = value(at, known)
            {
                self.highest = self.highest.max(k + offset + size(&access.ty));
                self.accessed = true;
            }
        }
        // The vector accesses are not places of the frame: one that reaches it could change
        // what the other accesses are written as.
        if let Expr::Call { callee, args } = e
            && let Expr::Global(name) = &**callee
            && name.starts_with("__wasm_v128_")
            && (name.contains("load") || name.contains("store"))
        {
            for arg in args.iter() {
                arg.walk(&mut |x| {
                    self.unknown |= matches!(value(x, known), Some(Value::Stack(_)));
                });
            }
        }
        match e {
            Expr::Name(name) if name == pointer => self.unknown = true,
            // the caller's stack pointer is what a callee works with
            Expr::Call { callee, .. }
                if !matches!(&**callee, Expr::Global(name)
                    if name.starts_with("__wasm_") && !name.contains("call"))
                    && !known.contains_key(pointer) =>
            {
                self.unknown = true;
            }
            _ => {}
        }
        e.children_mut(&mut |x| self.parts(x, known, pointer));
    }

    fn stmt(&mut self, s: &Stmt, known: &Known, pointer: &str) {
        if let Some(e) = sets_pointer(s, pointer) {
            match value(e, known) {
                Some(Value::Stack(k)) => {
                    self.pointers.insert(k);
                }
                _ => self.unknown = true,
            }
            return;
        }
        // the function gives back what it took
        if matches!(s, Stmt::Return(_)) && known.get(pointer) != Some(&Value::Stack(0)) {
            self.unknown = true;
        }
        s.each_expr_shallow(&mut |e| self.expr(e, known, pointer));
    }
}

/// Writes the frame of the function as a byte array. Returns its size.
pub(crate) fn recover(graph: &mut Graph<'_>, pointer: &str) -> Option<i128> {
    let sets = |s: &Stmt| sets_pointer(s, pointer).is_some();
    let mut mentioned = false;
    for s in graph.body.iter().flatten() {
        s.each_expr_shallow(&mut |e| {
            e.walk(&mut |x| mentioned |= matches!(x, Expr::Name(name) if name == pointer));
        });
    }
    if !mentioned {
        return None;
    }
    let before = follow(graph, pointer);
    let mut seen = Seen::default();
    for (b, known) in before.iter().enumerate() {
        let Some(mut known) = known.clone() else {
            continue;
        };
        for s in &graph.body[b] {
            seen.stmt(s, &known, pointer);
            step(s, &mut known, pointer);
        }
        match &graph.exits[b].1 {
            Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. } => {
                seen.expr(e, &known, pointer);
            }
            Exit::End(s) => seen.stmt(s, &known, pointer),
            _ => {}
        }
        for to in &graph.edges[b] {
            let mut known = known.clone();
            for s in graph.transfers.get(&(b, *to)).into_iter().flatten() {
                seen.stmt(s, &known, pointer);
                step(s, &mut known, pointer);
            }
        }
    }
    // a function that calls nothing can leave the stack pointer where it is
    seen.pointers.insert(0);
    let size = match seen.pointers.len() {
        1 if seen.accessed => -seen.lowest,
        2 => -seen.pointers.first()?,
        _ => return None,
    };
    if seen.unknown || size <= 0 || size % 16 != 0 || -seen.lowest > size || seen.highest > 0 {
        return None;
    }

    let frame = Frame { pointer, size };
    // the variables that held an address
    let mut bases = HashSet::new();
    for (b, known) in before.into_iter().enumerate() {
        let Some(mut known) = known else { continue };
        let mut change = |stmts: &mut Vec<Stmt>, known: &mut Known| {
            for s in stmts.iter_mut() {
                let old = s.clone();
                if let Stmt::Assign(v, e) = &old
                    && let Some(Value::Stack(_)) = value(e, known)
                {
                    bases.insert(v.clone());
                }
                if !sets(s) {
                    frame.rewrite_stmt(s, known);
                }
                step(&old, known, frame.pointer);
            }
            stmts.retain(|s| !sets(s));
        };
        change(&mut graph.body[b], &mut known);
        for to in &graph.edges[b] {
            if let Some(copies) = graph.transfers.get_mut(&(b, *to)) {
                change(copies, &mut known.clone());
            }
        }
        match &mut graph.exits[b].1 {
            Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. } => {
                frame.rewrite(e, &known, false);
            }
            Exit::End(s) => frame.rewrite_stmt(s, &known),
            _ => {}
        }
    }
    graph.drop_addresses(&bases);
    Some(size)
}

/// What is known at the start of each block that can be reached.
fn follow(graph: &Graph<'_>, pointer: &str) -> Vec<Option<Known>> {
    // the body of a `try` can stop at any call: what it sets is unknown in the clauses, and the
    // functions that were left have not given back their part of the stack
    let mut changing: HashMap<(usize, usize), HashSet<String>> = HashMap::new();
    for t in &graph.protected {
        let mut set = HashSet::from([pointer.to_string()]);
        for &b in &t.covered {
            set.extend(graph.body[b].iter().flat_map(|s| s.defines().cloned()));
            for to in &graph.edges[b] {
                let copies = graph.transfers.get(&(b, *to)).into_iter().flatten();
                set.extend(copies.flat_map(|s| s.defines().cloned()));
            }
        }
        for &entry in &t.entries {
            changing.insert((t.node, entry), set.clone());
        }
    }
    let mut before: Vec<Option<Known>> = vec![None; graph.body.len()];
    before[0] = Some(HashMap::from([(pointer.to_string(), Value::Stack(0))]));
    let mut work = BTreeSet::from([0]);
    while let Some(b) = work.pop_first() {
        let mut known = before[b].clone().unwrap_or_default();
        for s in &graph.body[b] {
            step(s, &mut known, pointer);
        }
        for &to in &graph.edges[b] {
            let mut along = known.clone();
            for s in graph.transfers.get(&(b, to)).into_iter().flatten() {
                step(s, &mut along, pointer);
            }
            if let Some(set) = changing.get(&(b, to)) {
                along.retain(|name, _| !set.contains(name));
            }
            match &mut before[to] {
                Some(known) => {
                    let size = known.len();
                    known.retain(|name, value| along.get(name) == Some(value));
                    if known.len() != size {
                        work.insert(to);
                    }
                }
                None => {
                    before[to] = Some(along);
                    work.insert(to);
                }
            }
        }
    }
    before
}

/// Whether a statement only gives a variable an address in the frame.
pub(crate) fn sets_address(s: &Stmt) -> bool {
    let Stmt::Assign(_, Expr::Cast { e, .. }) = s else {
        return false;
    };
    let base = match &**e {
        Expr::PtrAdd(base, _) => base,
        e => e,
    };
    matches!(base, Expr::Var(v) if v == FRAME)
        && wasm_simplify::expr_eff(e) == wasm_simplify::Eff::Pure
}
