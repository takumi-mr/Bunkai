//! Variables of the stack frame, written as variables of their own.
//!
//! What the lifter could not turn into SSA values stays in a byte array (`frame`), read
//! and written at fixed offsets through casts:
//!
//! ```text
//! v151 = (char *)frame + 0x28;            frame_28 = v150;
//! *(long *)v151 = v150;                   v152 = (char *)frame_28;
//! v152 = (char *)*(long *)v151;
//! ```
//!
//! A piece of the array becomes a variable when it is only ever read and written whole,
//! at its offset, as one type, directly or through a variable that only holds its
//! address. A callee that is given an address of the array may write anything after
//! it, so only the pieces below every address that leaves this way are taken. Where it
//! is known how far the callee goes ([`crate::extent`]), the pieces after that are free too,
//! and the one it is given can be a variable: `number(text, &frame_30)`.
//!
//! The analyses keep reading the array: this is done on a copy when the C text is printed.

use crate::ast::{BinOp, Expr, Function, Stmt, Ty, UnOp};
use crate::extent::Reaches;
use std::collections::{HashMap, HashSet};

/// Give the pieces of each byte array of `f` that are read and written as one type a
/// variable of their own.
pub fn split(f: &mut Function) {
    let on_frame = addresses(f);
    let bytes: HashMap<String, bool> = f
        .params
        .iter()
        .chain(&f.locals)
        .filter(|(v, _)| on_frame.contains_key(v))
        .filter_map(|(v, t)| match t {
            Ty::Other(t) if t == "uint8_t *" => Some((v.clone(), false)),
            Ty::Other(t) if t == "char *" || t == "int8_t *" => Some((v.clone(), true)),
            _ => None,
        })
        .collect();
    if !bytes.is_empty() {
        f.body.iter_mut().for_each(|s| through_bytes(s, &bytes));
    }
    let arrays: Vec<(String, u64)> = f
        .locals
        .iter()
        .filter_map(|(n, t)| Some((n.clone(), byte_array(t)?)))
        .collect();
    for (array, size) in arrays {
        split_one(f, &array, size);
    }
}

/// The variables that may hold an address in an array of the function; `true`: always the same.
pub(crate) fn addresses(f: &Function) -> HashMap<String, bool> {
    let mut sets: Vec<(String, Expr)> = vec![];
    for s in &f.body {
        s.walk(&mut |x| {
            if let Stmt::Assign(v, e) = x {
                sets.push((v.clone(), e.clone()));
            }
        });
    }
    let mut found: HashMap<String, bool> = f
        .locals
        .iter()
        .filter(|(_, t)| byte_array(t).is_some())
        .map(|(v, _)| (v.clone(), true))
        .collect();
    if found.is_empty() {
        return found;
    }
    /// The variable `e` is an address from, and whether what is added to it is constant.
    fn from(e: &Expr, found: &HashMap<String, bool>) -> Option<bool> {
        match e {
            Expr::Var(v) => found.get(v).copied(),
            Expr::Cast { e, .. } => from(e, found),
            Expr::Bin(BinOp::Add | BinOp::Sub, a, b) | Expr::PtrAdd(a, b) => {
                match (from(a, found), from(b, found)) {
                    (Some(one), None) => Some(one && matches!(**b, Expr::Int(_))),
                    (None, None) => None,
                    _ => Some(false),
                }
            }
            Expr::Bin(_, a, b) | Expr::Cond(_, a, b) => {
                from(a, found).or(from(b, found)).map(|_| false)
            }
            _ => None,
        }
    }
    let arrays = found.clone();
    loop {
        let before = found.len();
        for (v, e) in &sets {
            if !found.contains_key(v) && from(e, &found).is_some() {
                found.insert(v.clone(), true);
            }
        }
        if found.len() == before {
            break;
        }
    }
    // those that are set once, to a place that does not depend on anything
    let mut count: HashMap<&String, usize> = HashMap::new();
    sets.iter()
        .for_each(|(v, _)| *count.entry(v).or_default() += 1);
    loop {
        let moving: Vec<String> = sets
            .iter()
            .filter(|(v, e)| {
                found.get(v) == Some(&true)
                    && !arrays.contains_key(v)
                    && (from(e, &found) != Some(true) || count[v] > 1)
            })
            .map(|(v, _)| v.clone())
            .collect();
        if moving.is_empty() {
            break;
        }
        for v in moving {
            found.insert(v, false);
        }
    }
    for (v, _) in &f.params {
        found.entry(v.clone()).and_modify(|one| *one = false);
    }
    found.retain(|v, _| !arrays.contains_key(v));
    found
}

/// Write `v[i]` and `*v` as the reads and writes at an address they are, for the variables of
/// `bytes` (`true`: read as signed).
fn through_bytes(s: &mut Stmt, bytes: &HashMap<String, bool>) {
    let place = |x: &Expr| -> Option<(Expr, bool)> {
        let (p, i) = match x {
            Expr::Pointee(p) => (p, None),
            Expr::Index(p, i) => (p, Some(i)),
            _ => return None,
        };
        let Expr::Var(v) = &**p else { return None };
        let signed = *bytes.get(v)?;
        Some(match i {
            Some(i) => (Expr::PtrAdd(p.clone(), i.clone()), signed),
            None => ((**p).clone(), signed),
        })
    };
    if let Stmt::Store { ty, ptr, .. } = s
        && let Expr::AddrOf(x) = ptr
        && let Some((address, _)) = place(x)
    {
        *ptr = address;
        *ty = Ty::Int(8);
    }
    let read = |e: &mut Expr| {
        e.walk_mut(&mut |x| {
            if let Some((address, signed)) = place(x) {
                *x = Expr::Deref {
                    ty: Ty::Int(8),
                    signed,
                    ptr: Box::new(address),
                };
            }
        });
    };
    match s {
        Stmt::Store { ptr, val, .. } => {
            read(ptr);
            read(val);
        }
        Stmt::Assign(_, e)
        | Stmt::Results(_, e)
        | Stmt::Expr(e)
        | Stmt::If { cond: e, .. }
        | Stmt::While { cond: e, .. }
        | Stmt::DoWhile { cond: e, .. }
        | Stmt::Switch { value: e, .. }
        | Stmt::Return(Some(e)) => read(e),
        _ => {}
    }
    for b in s.blocks_mut() {
        b.iter_mut().for_each(|s| through_bytes(s, bytes));
    }
}

/// The variables that always hold one address in `array`, with its offset.
pub(crate) fn fixed_addresses(f: &Function, array: &str) -> HashMap<String, i128> {
    let mut uses = Uses::default();
    uses.find_bases(f, array);
    uses.bases
}

/// The length of `uint8_t [n]`.
pub(crate) fn byte_array(t: &Ty) -> Option<u64> {
    let Ty::Other(s) = t else { return None };
    s.strip_prefix("uint8_t [")?.strip_suffix(']')?.parse().ok()
}

/// How a piece is read or written: the type, and whether it is a read.
#[derive(Clone, PartialEq)]
struct Access {
    ty: Ty,
    read: bool,
}

/// What a function does with the bytes of one of its arrays.
#[derive(Default)]
pub(crate) struct Uses {
    /// offset -> the accesses there
    at: HashMap<i128, Vec<Access>>,
    /// offsets whose address goes somewhere else
    escapes: Vec<i128>,
    /// (offset, bytes, type) of an address that a callee is given, and how far it goes
    given: Vec<(i128, i128, Option<Ty>)>,
    /// (callee, argument, offset) of every address that a callee is given
    pub(crate) args: Vec<(String, usize, i128)>,
    reaches: Reaches,
    /// variable -> the offsets it is set to (`v = frame + k`)
    set_to: HashMap<String, Vec<i128>>,
    /// variable -> the accesses through it (`*(long *)v`)
    through: HashMap<String, Vec<Access>>,
    /// variables read otherwise, or set to something else
    other: HashSet<String>,
    /// variables that always hold one address: the array's end on AArch64 and RISC-V, from
    /// which the code counts down (`v1 = frame + 0x330; *(int *)(v1 - 0x20)`)
    bases: HashMap<String, i128>,
    /// the lowest offset that a variable holding an address may start from (`v = frame + i`)
    starts: HashMap<String, i128>,
    /// variable -> the lowest of the negative numbers it is set to
    least: HashMap<String, i128>,
}

/// The type a read gives: `*(unsigned char *)p` reads a `uint8_t`.
pub(crate) fn read_ty(ty: &Ty, signed: bool) -> Ty {
    match ty {
        Ty::Int(n) if !signed => Ty::UInt(*n),
        t => t.clone(),
    }
}

impl Uses {
    pub(crate) fn of(f: &Function, array: &str) -> Uses {
        let mut uses = Uses {
            reaches: f.reaches.clone(),
            ..Uses::default()
        };
        uses.find_bases(f, array);
        uses.stmts(&f.body, array);
        // variables that only hold the address of one piece
        for (v, ks) in std::mem::take(&mut uses.set_to) {
            let one = ks.iter().all(|k| *k == ks[0]);
            if one && !uses.other.contains(&v) && f.params.iter().all(|(n, _)| *n != v) {
                let through = uses.through.get(&v).cloned().unwrap_or_default();
                uses.at.entry(ks[0]).or_default().extend(through);
            } else {
                uses.escapes.extend(ks);
            }
        }
        uses
    }

    /// The offset and the type of each read and write.
    pub(crate) fn accesses(&self) -> impl Iterator<Item = (i128, &Ty)> {
        let all = self.at.iter();
        all.flat_map(|(k, a)| a.iter().map(|a| (*k, &a.ty)))
    }

    /// Do the bytes `start..end` hold a thing of their own: nobody reads, writes or goes over
    /// some of them and others beside them?
    pub(crate) fn apart(&self, start: i128, end: i128) -> bool {
        let fine = |a: i128, b: i128| b <= start || end <= a || (start <= a && b <= end);
        self.escapes.iter().all(|k| end <= *k)
            && self
                .accesses()
                .all(|(k, ty)| fine(k, k + i128::from(ty.bits() / 8)))
            && self.given.iter().all(|&(k, n, _)| fine(k, k + n))
    }

    /// Does `v` always hold one address in the array?
    pub(crate) fn holds_address(&self, v: &str) -> bool {
        self.bases.contains_key(v)
    }

    /// The offset into `array` that `e` is the address of.
    pub(crate) fn offset(&self, e: &Expr, array: &str) -> Option<i128> {
        match e {
            Expr::Var(v) if v == array => Some(0),
            Expr::Var(v) => self.bases.get(v).copied(),
            Expr::PtrAdd(p, k) | Expr::Bin(BinOp::Add, p, k) => match &**k {
                Expr::Int(k) => Some(self.offset(p, array)? + k),
                _ => None,
            },
            Expr::Bin(BinOp::Sub, p, k) => match &**k {
                Expr::Int(k) => Some(self.offset(p, array)? - k),
                _ => None,
            },
            Expr::Cast {
                e,
                ty: Ty::Ptr | Ty::Other(_) | Ty::Int(64),
                ..
            } => self.offset(e, array),
            _ => None,
        }
    }

    /// The lowest offset that `frame + 8 * i - 16` may reach: `i` is not negative, but what is
    /// taken from it may be taken before it is scaled. One of two numbers that a condition chooses
    /// (`frame + 0x80 + (c ? -0x60 : -0x80)`) may be the lower one.
    fn indexed(&self, e: &Expr, array: &str) -> Option<i128> {
        /// Below any array.
        const FAR: i128 = -(1 << 40);
        fn taken(e: &Expr, least: &HashMap<String, i128>) -> i128 {
            let of = |e: &Expr| taken(e, least);
            let k = match e {
                Expr::Int(k) => (*k).min(0),
                Expr::Var(v) => least.get(v).copied().unwrap_or(0),
                Expr::Bin(BinOp::Add, a, b) | Expr::PtrAdd(a, b) => of(a) + of(b),
                Expr::Bin(BinOp::Sub, a, b) => match &**b {
                    Expr::Int(k) => of(a) - k,
                    _ => of(a),
                },
                Expr::Bin(BinOp::Shl, a, b) => match &**b {
                    Expr::Int(k) if (0..32).contains(k) => of(a) << k,
                    _ => 0,
                },
                Expr::Bin(BinOp::Mul, a, b) => match &**b {
                    Expr::Int(k) if (0..1 << 32).contains(k) => of(a) * k,
                    Expr::Int(_) => FAR,
                    _ => 0,
                },
                Expr::Bin(BinOp::Or, a, b) => of(a).min(of(b)),
                Expr::Cond(_, a, b) => of(a).min(of(b)),
                Expr::Un(UnOp::Neg, _) => FAR,
                Expr::Cast { e, .. } => of(e),
                _ => 0,
            };
            k.max(FAR)
        }
        let taken = |e: &Expr| taken(e, &self.least);
        if let Some(k) = self.offset(e, array) {
            return Some(k);
        }
        match e {
            Expr::Var(v) => self.starts.get(v).copied(),
            Expr::Cast { e, .. } => self.indexed(e, array),
            Expr::Cond(_, a, b) => {
                let (a, b) = (self.indexed(a, array), self.indexed(b, array));
                a.into_iter().chain(b).min()
            }
            Expr::Bin(BinOp::Add, a, b) | Expr::PtrAdd(a, b) => {
                match (self.indexed(a, array), self.indexed(b, array)) {
                    (Some(k), None) => Some(k + taken(b)),
                    (None, Some(k)) => Some(k + taken(a)),
                    _ => None,
                }
            }
            Expr::Bin(BinOp::Sub, a, b) => match &**b {
                Expr::Int(k) => Some(self.indexed(a, array)? - k),
                _ => self.indexed(a, array).map(|_| 0),
            },
            _ => None,
        }
    }

    /// Learn which variables hold one address, following those set from another.
    fn find_bases(&mut self, f: &Function, array: &str) {
        let mut set: HashMap<String, Vec<Option<Expr>>> = HashMap::new();
        for s in &f.body {
            s.walk(&mut |x| match x {
                Stmt::Assign(v, e) => set.entry(v.clone()).or_default().push(Some(e.clone())),
                x => {
                    for v in x.defines() {
                        set.entry(v.clone()).or_default().push(None);
                    }
                }
            });
        }
        for (v, _) in &f.params {
            set.remove(v);
        }
        // a callee that has its address may set it too
        for s in &f.body {
            s.walk(&mut |x| {
                x.each_expr_shallow(&mut |e| {
                    e.walk(&mut |y| {
                        if let Expr::AddrOf(v) = y
                            && let Expr::Var(v) = &**v
                        {
                            set.remove(v);
                        }
                    });
                });
            });
        }
        loop {
            let found: Vec<(String, i128)> = set
                .iter()
                .filter(|(v, _)| !self.bases.contains_key(*v))
                .filter_map(|(v, es)| {
                    let k = self.offset(es[0].as_ref()?, array)?;
                    es.iter()
                        .all(|e| e.as_ref().and_then(|e| self.offset(e, array)) == Some(k))
                        .then(|| (v.clone(), k))
                })
                .collect();
            if found.is_empty() {
                break;
            }
            self.bases.extend(found);
        }
        for (v, es) in &set {
            let numbers = es.iter().flatten().filter_map(lowest_number);
            if let Some(k) = numbers.min().filter(|k| *k < 0) {
                self.least.insert(v.clone(), k);
            }
        }
        // a variable that keeps counting down reaches the start of the array
        for round in 0.. {
            let mut lower: Vec<(String, i128)> = vec![];
            for (v, es) in &set {
                let k = es
                    .iter()
                    .filter_map(|e| self.indexed(e.as_ref()?, array))
                    .min();
                let old = self.starts.get(v).copied();
                if let Some(k) = k.map(|k| k.max(0))
                    && old.is_none_or(|o| k < o)
                {
                    lower.push((v.clone(), if round < 8 { k } else { 0 }));
                }
            }
            if lower.is_empty() {
                return;
            }
            self.starts.extend(lower);
        }
    }

    fn expr(&mut self, e: &Expr, array: &str) {
        match e {
            Expr::Deref { ty, signed, ptr } => {
                let access = Access {
                    ty: read_ty(ty, *signed),
                    read: true,
                };
                if let Some(k) = self.offset(ptr, array) {
                    self.at.entry(k).or_default().push(access);
                    return;
                }
                if let Expr::Var(v) = &**ptr {
                    self.through.entry(v.clone()).or_default().push(access);
                    return;
                }
                self.expr(ptr, array);
            }
            // computed when the program runs
            e if self.offset(e, array).is_none() && self.indexed(e, array).is_some() => {
                self.escapes.push(self.indexed(e, array).unwrap_or(0));
                self.indices(e, array);
            }
            Expr::Index(p, i) if matches!(&**p, Expr::Var(v) if v == array) => match &**i {
                Expr::Int(k) => self.at.entry(*k).or_default().push(Access {
                    ty: Ty::UInt(8),
                    read: true,
                }),
                i => {
                    self.escapes.push(0);
                    self.expr(i, array);
                }
            },
            e if self.offset(e, array).is_some() => {
                self.escapes.push(self.offset(e, array).unwrap_or(0));
            }
            Expr::Call { callee, args } if let Expr::Global(name) = &**callee => {
                let known = self.reaches.get(name).cloned().unwrap_or_default();
                for (i, a) in args.iter().enumerate() {
                    if let Some(k) = self.offset(a, array) {
                        self.args.push((name.clone(), i, k));
                    }
                    match (self.offset(a, array), known.get(i).copied().flatten()) {
                        (Some(k), Some(n)) => {
                            self.given.push((k, i128::from(n), pointed(a)));
                        }
                        _ => self.expr(a, array),
                    }
                }
            }
            Expr::Var(v) => {
                if v == array {
                    self.escapes.push(0);
                }
                self.other.insert(v.clone());
            }
            e => each_child(e, &mut |x| self.expr(x, array)),
        }
    }

    /// What an address found by `indexed` reads besides the array's own address.
    fn indices(&mut self, e: &Expr, array: &str) {
        each_child(e, &mut |x| {
            if self.offset(x, array).is_some() {
            } else if self.indexed(x, array).is_some() {
                self.indices(x, array);
            } else {
                self.expr(x, array);
            }
        });
    }

    fn stmts(&mut self, body: &[Stmt], array: &str) {
        for s in body {
            match s {
                Stmt::Store { ty, ptr, val } => {
                    let access = Access {
                        ty: ty.clone(),
                        read: false,
                    };
                    if let Some(k) = self.offset(ptr, array) {
                        self.at.entry(k).or_default().push(access);
                    } else if let Expr::Var(v) = ptr {
                        self.through.entry(v.clone()).or_default().push(access);
                    } else {
                        self.expr(ptr, array);
                    }
                    self.expr(val, array);
                }
                Stmt::Assign(v, e) => match self.offset(e, array) {
                    Some(k) => self.set_to.entry(v.clone()).or_default().push(k),
                    None => {
                        self.other.insert(v.clone());
                        self.expr(e, array);
                    }
                },
                s => {
                    if let Stmt::Results(vs, _) = s {
                        self.other.extend(vs.iter().cloned());
                    }
                    s.each_expr_shallow(&mut |e| self.expr(e, array));
                    let mut nested = s.clone();
                    for b in nested.blocks_mut() {
                        self.stmts(b, array);
                    }
                }
            }
        }
    }
}

/// The lowest number that `e` may be, if it is one of a few.
fn lowest_number(e: &Expr) -> Option<i128> {
    match e {
        Expr::Int(k) => Some(*k),
        Expr::Cast { e, .. } => lowest_number(e),
        Expr::Cond(_, a, b) => Some(lowest_number(a)?.min(lowest_number(b)?)),
        _ => None,
    }
}

/// Call `f` on each expression `e` is made of.
pub(crate) fn each_child(e: &Expr, f: &mut dyn FnMut(&Expr)) {
    match e {
        Expr::Un(_, a)
        | Expr::Cast { e: a, .. }
        | Expr::Deref { ptr: a, .. }
        | Expr::Member(a, _)
        | Expr::InstanceOf(a, _)
        | Expr::AddrOf(a)
        | Expr::Assign(_, a)
        | Expr::Field(a, _) => f(a),
        Expr::Bin(_, a, b) | Expr::PtrAdd(a, b) | Expr::Index(a, b) => {
            f(a);
            f(b);
        }
        Expr::Call { callee, args } => {
            f(callee);
            args.iter().for_each(f);
        }
        Expr::ObjcMessage { receiver, args, .. } => {
            f(receiver);
            args.iter().for_each(f);
        }
        Expr::Cond(a, b, c) => {
            f(a);
            f(b);
            f(c);
        }
        _ => {}
    }
}

fn split_one(f: &mut Function, array: &str, size: u64) {
    let uses = Uses::of(f, array);
    let mut at = uses.at.clone();
    // what only the callee writes or reads
    for (k, n, ty) in &uses.given {
        if let Some(ty) = ty
            && *n == i128::from(ty.bits() / 8)
            && !at.contains_key(k)
        {
            at.entry(*k).or_default().push(Access {
                ty: ty.clone(),
                read: false,
            });
        }
    }
    let lowest = uses.escapes.iter().copied().min().unwrap_or(i128::MAX);
    let width = |acc: &[Access]| {
        acc.iter()
            .map(|a| i128::from(a.ty.bits() / 8))
            .max()
            .unwrap_or(0)
    };
    let mut pieces: HashMap<i128, Ty> = HashMap::new();
    for (&k, acc) in &at {
        let Some(first) = acc.iter().find(|a| a.read).or(acc.first()) else {
            continue;
        };
        let w = i128::from(first.ty.bits() / 8);
        // whole, inside the array, and below every address that leaves
        let fits = k >= 0 && w > 0 && k + w <= i128::from(size) && k + w <= lowest;
        // one type: reads as that type, writes of its width (a `double` does not go into a `long`
        // as its bits)
        let float = crate::structure::is_float;
        let one = acc.iter().all(|a| {
            a.ty.bits() == first.ty.bits()
                && (!a.read || a.ty == first.ty)
                && float(&a.ty) == float(&first.ty)
        });
        // nothing else touches its bytes
        let alone = at
            .iter()
            .all(|(&o, other)| o == k || o + width(other) <= k || o >= k + w);
        // no callee goes over it or a part of it only
        let kept = uses
            .given
            .iter()
            .all(|&(a, n, _)| a + n <= k || k + w <= a || (a == k && n <= w));
        if fits && one && alone && kept {
            pieces.insert(k, first.ty.clone());
        }
    }
    let taken: HashSet<String> = f
        .params
        .iter()
        .chain(&f.locals)
        .map(|(n, _)| n.clone())
        .collect();
    let mut names: HashMap<i128, String> = HashMap::new();
    let mut keys: Vec<i128> = pieces.keys().copied().collect();
    keys.sort();
    for k in &keys {
        let mut n = format!("{array}_{k:x}");
        while taken.contains(&n) {
            n.push('_');
        }
        names.insert(*k, n);
    }
    // where `e` points into the array: the variable there, or a plain `frame + k`
    let place_at = |e: &Expr| -> Option<Place> {
        let k = uses.offset(e, array)?;
        if let Some(n) = names.get(&k) {
            return Some(Place::Variable(n.clone()));
        }
        let whole = Expr::Var(array.to_string());
        match e {
            Expr::Var(_) => None,
            _ if k < 0 => None,
            _ if k == 0 => Some(Place::Address(whole)),
            _ => Some(Place::Address(Expr::PtrAdd(
                Box::new(whole),
                Box::new(Expr::Int(k)),
            ))),
        }
    };
    let vars: HashMap<String, Ty> = f.params.iter().chain(&f.locals).cloned().collect();
    rewrite(&mut f.body, &place_at, &vars);
    // the new variables, and none for an address that no longer is read
    loop {
        let mut read: HashSet<String> = HashSet::new();
        for s in &f.body {
            s.walk(&mut |x| {
                x.each_expr_shallow(&mut |e| {
                    e.walk(&mut |y| {
                        if let Expr::Var(v) = y {
                            read.insert(v.clone());
                        }
                    });
                });
            });
        }
        let before = f.locals.len();
        let gone = |n: &String| (n == array || uses.bases.contains_key(n)) && !read.contains(n);
        f.locals.retain(|(n, _)| !gone(n));
        if f.locals.len() == before {
            break;
        }
        crate::tidy::drop_assignments(&mut f.body, &gone);
    }
    // what is only written says nothing
    crate::structure::remove_dead(&mut f.body);
    let left = crate::tidy::variables(&f.body);
    for k in keys {
        if left.contains(&names[&k]) {
            f.locals.push((names[&k].clone(), pieces[&k].clone()));
        }
    }
}

/// The type of what the argument `e` points to.
fn pointed(e: &Expr) -> Option<Ty> {
    match e {
        Expr::Cast { ty, .. } => crate::frame::target(ty).filter(|t| t.bits() > 8),
        _ => None,
    }
}

enum Place {
    Variable(String),
    Address(Expr),
}

fn rewrite(
    body: &mut Vec<Stmt>,
    place_at: &dyn Fn(&Expr) -> Option<Place>,
    vars: &HashMap<String, Ty>,
) {
    let mut out = Vec::with_capacity(body.len());
    for mut s in body.drain(..) {
        for b in s.blocks_mut() {
            rewrite(b, place_at, vars);
        }
        match s {
            Stmt::Store { ptr, mut val, ty } => {
                fix(&mut val, place_at, vars);
                match place_at(&ptr) {
                    Some(Place::Variable(n)) => out.push(Stmt::Assign(n, val)),
                    Some(Place::Address(ptr)) => out.push(Stmt::Store { ty, ptr, val }),
                    None => {
                        let mut ptr = ptr;
                        fix(&mut ptr, place_at, vars);
                        out.push(Stmt::Store { ty, ptr, val });
                    }
                }
            }
            mut s => {
                s.each_expr_mut(&mut |e| fix(e, place_at, vars));
                out.push(s);
            }
        }
    }
    *body = out;
}

/// Reads of the pieces in `e`, as their variables.
fn fix(e: &mut Expr, place_at: &dyn Fn(&Expr) -> Option<Place>, vars: &HashMap<String, Ty>) {
    /// The type of an address, where it is not that of the array itself.
    fn of_address(e: &Expr, vars: &HashMap<String, Ty>) -> Option<Ty> {
        match e {
            Expr::Cast { ty, .. } => Some(ty.clone()),
            Expr::Var(v) => vars.get(v).filter(|t| byte_array(t).is_none()).cloned(),
            Expr::Bin(_, p, _) | Expr::PtrAdd(p, _) => of_address(p, vars),
            _ => None,
        }
    }
    e.walk_mut(&mut |x| match x {
        // the address of a piece only goes to a callee
        Expr::Call { args, .. } => {
            for a in args {
                if let Some(Place::Variable(n)) = place_at(a) {
                    let of = Expr::AddrOf(Box::new(Expr::Var(n)));
                    *a = Expr::Cast {
                        ty: of_address(a, vars).unwrap_or(Ty::Ptr),
                        signed: true,
                        e: Box::new(of),
                    };
                }
            }
        }
        Expr::Deref { ptr, .. } => match place_at(ptr) {
            Some(Place::Variable(n)) => *x = Expr::Var(n),
            Some(Place::Address(a)) => **ptr = a,
            None => {}
        },
        Expr::Index(p, i) if matches!(**i, Expr::Int(_)) => {
            if let Some(Place::Variable(n)) = place_at(&Expr::PtrAdd(p.clone(), i.clone())) {
                *x = Expr::Var(n);
            }
        }
        // `frame + 0x440 - 0x38`
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), p, k) => {
            if let (Expr::PtrAdd(base, a), Expr::Int(b)) = (&**p, &**k)
                && let Expr::Int(a) = **a
                && let sum = if *op == BinOp::Add { a + b } else { a - b }
                && sum >= 0
            {
                *x = match sum {
                    0 => (**base).clone(),
                    _ => Expr::PtrAdd(base.clone(), Box::new(Expr::Int(sum))),
                };
            }
        }
        _ => {}
    });
}
