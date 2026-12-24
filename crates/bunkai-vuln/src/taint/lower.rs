//! Lowering of one function of LLVM IR to the analysis IR of `bunkai-flow` (ADR-0069).
//!
//! The registers of the IR become variables that hold a value. Memory becomes variables too, one
//! for each thing an address can be made from ([`Root`]): the frame, the global data, what a
//! parameter points at. It holds what is in the memory, by offset. A load reads a range of it, and
//! a call names the ranges its arguments point at ([`MemRef`]), so that the engine sees
//! `read(fd, buf, n)` write `buf`.

use crate::IrContext;
use crate::detectors::{FORMATTERS, WRITES, base, write_len};
use bunkai_decomp::ast::Ty;
use bunkai_decomp::ir::{Inst, Op, Term, Value};
use bunkai_flow::{
    Block, BlockId, CallSite, Callee, Catalog, Const, END, Function, MemRef, Operand, Rvalue,
    START, ScopeId, Stmt, StmtKind, Terminator, VarId,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// How far back an address is followed.
const DEPTH: usize = 24;

/// The origin of a value that nothing is known about.
pub(super) const UNKNOWN: &str = "<unknown>";

/// Where a call goes, before the functions have numbers.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Goes {
    /// a function of the program, by address
    To(u64),
    /// a function that the catalog knows, or [`UNKNOWN`]
    Outside(String),
}

pub(super) struct Lowered {
    pub(super) function: Function,
    /// the calls, with the address of each
    pub(super) calls: Vec<(CallSite, Goes, u64)>,
    /// how many variables the function has: they are numbered from 0 in each function
    pub(super) vars: u32,
    /// the global variables that the function uses, by where they begin
    pub(super) globals: BTreeSet<i64>,
    /// the copies whose source the function measures (`strlen`) as well
    pub(super) measured: HashSet<u64>,
}

/// The functions of the program by the name the IR gives them.
pub(super) struct Names {
    by_name: HashMap<String, Option<u64>>,
    thunks: HashMap<String, String>,
    /// addresses of the data that the code uses: a global begins there
    globals: BTreeSet<i64>,
}

impl Names {
    pub(super) fn new(prog: &bunkai_core::Program) -> Self {
        let mut by_name: HashMap<String, Option<u64>> = HashMap::new();
        let mut thunks = HashMap::new();
        for f in prog.functions.values() {
            let n = bunkai_llvm::ident(&f.name);
            if let Some(t) = &f.thunk_of {
                thunks.insert(n, t.clone());
                continue;
            }
            // the lifter adds the address where a name is not enough
            by_name.insert(format!("{n}_{:x}", f.addr), Some(f.addr));
            by_name
                .entry(n)
                .and_modify(|a| *a = None)
                .or_insert(Some(f.addr));
        }
        let is_data = |a: &u64| prog.bin.section_at(*a).is_some_and(|s| !s.exec);
        let globals = prog
            .xrefs_to
            .keys()
            .filter(|a| is_data(a))
            .map(|a| a.cast_signed())
            .collect();
        Names {
            by_name,
            thunks,
            globals,
        }
    }
}

/// The name of a library function as the catalog spells it.
fn norm(name: &str) -> &str {
    let n = name.split('@').next().unwrap_or(name);
    // a copy that `opt` made: `llvm.memcpy.p0.p0.i64`
    if let Some(n) = n.strip_prefix("llvm.") {
        return n.split('.').next().unwrap_or(n);
    }
    let n = n.trim_start_matches('_');
    ["isoc99_", "isoc23_", "imp_"]
        .iter()
        .find_map(|p| n.strip_prefix(p))
        .unwrap_or(n)
}

/// What an address is made from. Each but [`Root::Fixed`] is a memory of its own.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Root {
    Frame,
    /// data that the program cannot write
    Fixed,
    /// the global data; the offset is the address
    Global,
    Param(u32),
    /// an address that nothing else is known of: the register that holds it
    Value(String),
}

#[derive(Debug, Clone, PartialEq)]
struct Place {
    root: Root,
    offset: i64,
    /// the offset is all there is: no index was added
    exact: bool,
}

impl Place {
    fn at(root: Root) -> Place {
        Place::with(root, 0)
    }

    fn with(root: Root, offset: i64) -> Place {
        Place {
            root,
            offset,
            exact: true,
        }
    }
}

struct Lower<'a, 'c> {
    ctx: &'c IrContext<'a>,
    names: &'c Names,
    catalog: &'c Catalog,
    /// where an object begins, in each memory: an address that leaves the instructions that use
    /// it, or a slot that is written directly
    starts: HashMap<Root, BTreeSet<i64>>,
    /// the addresses that were stored at a place that the function names directly
    stored: HashMap<(Root, i64), Vec<Place>>,
    vars: HashMap<String, VarId>,
    mems: BTreeMap<Root, VarId>,
    next: u32,
    stmts: Vec<Stmt>,
    calls: Vec<(CallSite, Goes, u64)>,
    /// addresses given to `strlen`, and the copies with the address they read
    lengths: Vec<Value>,
    copies: Vec<(u64, Value)>,
}

fn small(k: i128) -> i64 {
    i64::try_from(k).unwrap_or(0)
}

/// Which arguments after the format (`at`) hold a string.
fn strings_of(format: &str, at: usize) -> HashSet<usize> {
    let mut out = HashSet::new();
    let mut arg = at + 1;
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            continue;
        }
        let mut skipped = false;
        while let Some(&n) = chars.peek() {
            if n == '*' {
                // printf: a width taken from an argument; scanf: a value that is not stored
                skipped = true;
            } else if !(n.is_ascii_digit() || "-+ #.hlLqjztm".contains(n)) {
                break;
            }
            chars.next();
        }
        match chars.next() {
            None | Some('%') => {}
            Some(conversion) => {
                if skipped {
                    // either reading is possible: keep both positions
                    out.insert(arg + 1);
                }
                if matches!(conversion, 's' | 'S' | '[' | 'c' | 'C') {
                    out.insert(arg);
                }
                arg += 1 + usize::from(skipped);
            }
        }
    }
    out
}

const SCANNERS: &[(&str, usize)] = &[("scanf", 0), ("fscanf", 1), ("sscanf", 1)];

/// The argument that holds the format of a known function.
fn format_at(name: &str) -> Option<usize> {
    let known = |list: &[(&str, usize)]| {
        let n = base(name, |n| list.iter().any(|c| c.0 == n))?;
        list.iter().find(|c| c.0 == n).map(|c| c.1)
    };
    known(SCANNERS).or_else(|| known(FORMATTERS))
}

impl Lower<'_, '_> {
    /// Where the global variable that holds `at` begins.
    fn global(&self, at: i64) -> i64 {
        let known = self.names.globals.range(..=at).next_back();
        known.copied().unwrap_or(at)
    }

    fn is_address(&self, ty: &Ty) -> bool {
        match ty {
            Ty::Ptr => true,
            Ty::Int(n) | Ty::UInt(n) => *n == self.ctx.prog.bin.info.bits,
            _ => false,
        }
    }

    fn param(&self, name: &str) -> Option<u32> {
        let i = self.ctx.ir.params.iter().position(|(p, _)| p == name)?;
        u32::try_from(i).ok()
    }

    /// What the address `v` is made from. Empty when it is no address.
    fn places(&self, v: &Value) -> Vec<Place> {
        let mut out: Vec<Place> = Vec::new();
        for p in self.follow(v, &mut HashSet::new(), DEPTH) {
            match out.iter_mut().find(|o| o.root == p.root) {
                // the same object at two offsets: an index
                Some(o) if o.offset != p.offset || !p.exact => {
                    o.offset = o.offset.min(p.offset);
                    o.exact = false;
                }
                Some(_) => {}
                None => out.push(p),
            }
        }
        out
    }

    fn follow(&self, v: &Value, seen: &mut HashSet<String>, depth: usize) -> Vec<Place> {
        let n = match v {
            Value::Global(_) | Value::GlobalOff(..) => {
                let base = match v {
                    Value::GlobalOff(g, _) => Value::Global(g.clone()),
                    _ => v.clone(),
                };
                let Some(a) = self.ctx.global_addr(&base) else {
                    return vec![];
                };
                let fixed = self.ctx.prog.bin.section_at(a).is_some_and(|s| !s.write);
                return vec![if fixed {
                    Place::at(Root::Fixed)
                } else {
                    let off = match v {
                        Value::GlobalOff(_, o) => *o,
                        _ => 0,
                    };
                    Place::with(Root::Global, a.cast_signed().saturating_add(off))
                }];
            }
            Value::Local(n) => n,
            _ => return vec![],
        };
        if n == "frame" {
            return vec![Place::at(Root::Frame)];
        }
        if let Some(i) = self.param(n) {
            return vec![Place::at(Root::Param(i))];
        }
        if depth == 0 || !seen.insert(n.clone()) {
            return vec![];
        }
        let Some(def) = self.ctx.def(n) else {
            return vec![];
        };
        let moved = |mut places: Vec<Place>, k: Option<i64>| {
            for p in &mut places {
                match k {
                    Some(k) => p.offset = p.offset.saturating_add(k),
                    None => p.exact = false,
                }
            }
            places
        };
        match &def.op {
            Op::Copy(x) => self.follow(x, seen, depth - 1),
            Op::Cast { op, v: x } if matches!(op.as_str(), "ptrtoint" | "inttoptr" | "bitcast") => {
                self.follow(x, seen, depth - 1)
            }
            Op::Gep { ptr, idx } => {
                let k = match (idx.as_slice(), &def.opty) {
                    ([Value::Int(k)], Ty::Int(8) | Ty::UInt(8)) => Some(small(*k)),
                    _ => None,
                };
                moved(self.follow(ptr, seen, depth - 1), k)
            }
            Op::Bin { op, a, b } if op == "add" || op == "sub" && matches!(b, Value::Int(_)) => {
                match (a, b) {
                    (x, Value::Int(k)) | (Value::Int(k), x) => {
                        let k = if op == "sub" { -small(*k) } else { small(*k) };
                        moved(self.follow(x, seen, depth - 1), Some(k))
                    }
                    _ => {
                        let pa = self.follow(a, seen, depth - 1);
                        let pb = self.follow(b, seen, depth - 1);
                        // one side is the address and the other the index: a known object is
                        // the address
                        let known = |p: &[Place]| {
                            p.iter()
                                .any(|p| matches!(p.root, Root::Frame | Root::Fixed | Root::Global))
                        };
                        let pick = if pa.is_empty() || known(&pb) && !known(&pa) {
                            pb
                        } else {
                            pa
                        };
                        moved(pick, None)
                    }
                }
            }
            Op::Bin { op, a, b } if op == "sub" && !matches!(b, Value::Int(_)) => {
                moved(self.follow(a, seen, depth - 1), None)
            }
            // rounded down to an alignment
            Op::Bin {
                op,
                a,
                b: Value::Int(k),
            } if op == "and" && *k < 0 => moved(self.follow(a, seen, depth - 1), None),
            Op::Phi { incoming } => {
                let mut out = Vec::new();
                for (x, _) in incoming {
                    out.extend(self.follow(x, seen, depth - 1));
                }
                if out.is_empty() && self.is_address(&def.ty) {
                    out.push(Place::at(Root::Value(n.clone())));
                }
                out
            }
            Op::Select { a, b, .. } => {
                let mut out = self.follow(a, seen, depth - 1);
                out.extend(self.follow(b, seen, depth - 1));
                out
            }
            Op::Call { .. } if self.is_address(&def.ty) => {
                vec![Place::at(Root::Value(n.clone()))]
            }
            Op::Load { ptr } if self.is_address(&def.ty) => {
                // an address that the function put there itself, unless another one replaced it
                let mut out = vec![Place::at(Root::Value(n.clone()))];
                if !self.stored.is_empty() {
                    for at in self.follow(ptr, seen, depth - 1) {
                        if at.exact
                            && let Some(places) = self.stored.get(&(at.root, at.offset))
                        {
                            out.extend(places.iter().cloned());
                        }
                    }
                }
                out
            }
            _ => vec![],
        }
    }

    /// Where the object at `p` ends: where the next one begins.
    fn end(&self, p: &Place) -> i64 {
        let after = |set: &BTreeSet<i64>| {
            let next = p.offset.checked_add(1)?;
            set.range(next..).next().copied()
        };
        let own = self.starts.get(&p.root).and_then(after);
        let known = match p.root {
            Root::Global => after(&self.names.globals),
            _ => None,
        };
        own.into_iter().chain(known).min().unwrap_or(END)
    }

    /// Finds where the objects of each memory begin, and the addresses that are stored.
    fn find_objects(&mut self) {
        let mut starts: HashMap<Root, BTreeSet<i64>> = HashMap::new();
        let mut stored: HashMap<(Root, i64), Vec<Place>> = HashMap::new();
        for inst in self.ctx.ir.blocks.iter().flat_map(|b| &b.insts) {
            let given: Vec<&Value> = match &inst.op {
                Op::Call { args, .. } => args.iter().collect(),
                Op::Store { val, .. } => vec![val],
                Op::Phi { incoming } => incoming.iter().map(|(v, _)| v).collect(),
                Op::Select { a, b, .. } => vec![a, b],
                _ => vec![],
            };
            for v in given {
                for p in self.places(v) {
                    starts.entry(p.root).or_default().insert(p.offset);
                }
            }
            let (Op::Load { ptr } | Op::Store { ptr, .. }) = &inst.op else {
                continue;
            };
            for p in self.places(ptr) {
                if !p.exact || matches!(inst.op, Op::Store { .. }) {
                    starts.entry(p.root.clone()).or_default().insert(p.offset);
                }
                if let Op::Store { val, .. } = &inst.op
                    && p.exact
                {
                    let places = self.places(val);
                    let known = stored.entry((p.root, p.offset)).or_default();
                    for q in places {
                        if q.root != Root::Fixed && !known.contains(&q) {
                            known.push(q);
                        }
                    }
                }
            }
        }
        // a pointer to an odd place just after another points into the same string
        // (`strcpy(buf + 3, ..)`): an object of its own would be aligned
        for set in starts.values_mut() {
            let mut last: Option<i64> = None;
            set.retain(|&at| {
                let inside = last.is_some_and(|l| {
                    let gap = at.saturating_sub(l);
                    gap < 8 && gap % 4 != 0
                });
                if !inside {
                    last = Some(at);
                }
                !inside
            });
        }
        self.starts = starts;
        self.stored = stored;
    }

    fn fresh(&mut self) -> VarId {
        self.next += 1;
        VarId(self.next - 1)
    }

    fn var(&mut self, name: &str) -> VarId {
        if let Some(v) = self.vars.get(name) {
            return *v;
        }
        let v = self.fresh();
        self.vars.insert(name.to_string(), v);
        v
    }

    /// The memory of an address; `None` for data that cannot change.
    fn mem(&mut self, root: &Root) -> Option<VarId> {
        if *root == Root::Fixed {
            return None;
        }
        if let Some(v) = self.mems.get(root) {
            return Some(*v);
        }
        let v = self.fresh();
        self.mems.insert(root.clone(), v);
        Some(v)
    }

    /// The value of `v`. An address of the program's own is a constant.
    fn operand(&mut self, v: &Value) -> Operand {
        match v {
            Value::Local(n) if n != "frame" => Operand::Var(self.var(n)),
            _ => Operand::Const(Const::None),
        }
    }

    fn assign(&mut self, dst: VarId, value: Rvalue) {
        self.stmts.push(Stmt::new(StmtKind::Assign { dst, value }));
    }

    /// `dst` may hold any of these.
    fn union(&mut self, dst: VarId, parts: Vec<Operand>) {
        let mut parts = parts
            .into_iter()
            .filter(|o| matches!(o, Operand::Var(_)))
            .collect::<Vec<_>>();
        let mut acc = parts.pop().unwrap_or(Operand::Const(Const::None));
        while let Some(a) = parts.pop() {
            let t = self.fresh();
            self.assign(
                t,
                Rvalue::Binary {
                    op: "|".into(),
                    a,
                    b: acc,
                },
            );
            acc = Operand::Var(t);
        }
        self.assign(dst, Rvalue::Use(acc));
    }

    /// The register `name` holds any of these. A register that only passes one value on is another
    /// name for it, and one that holds a constant is never set.
    fn define(&mut self, name: &str, parts: Vec<Operand>) {
        let mut parts: Vec<VarId> = parts
            .into_iter()
            .filter_map(|o| match o {
                Operand::Var(v) => Some(v),
                Operand::Const(_) => None,
            })
            .collect();
        parts.dedup();
        match (parts.as_slice(), self.vars.get(name)) {
            ([], _) => {}
            ([one], None) => {
                self.vars.insert(name.to_string(), *one);
            }
            _ => {
                let d = self.var(name);
                self.union(d, parts.into_iter().map(Operand::Var).collect());
            }
        }
    }

    fn load(&mut self, mem: VarId, p: &Place, to: i64) -> Operand {
        let t = self.fresh();
        self.assign(
            t,
            Rvalue::Load {
                mem,
                from: p.offset,
                to,
                exact: p.exact,
            },
        );
        Operand::Var(t)
    }

    /// The value of `v` as it is put into memory: an address stands for what it points at too,
    /// because the memory does not say where it points.
    fn deep(&mut self, v: &Value) -> Operand {
        let mut parts = vec![self.operand(v)];
        for p in self.places(v) {
            let Some(mem) = self.mem(&p.root) else {
                continue;
            };
            let end = self.end(&p);
            parts.push(self.load(mem, &p, end));
            // what is written there later does not get here
            if matches!(p.root, Root::Frame | Root::Global) {
                let t = self.fresh();
                self.assign(t, Rvalue::Global(UNKNOWN.into()));
                parts.push(Operand::Var(t));
            }
        }
        if let [one] = parts.as_slice() {
            return one.clone();
        }
        let t = self.fresh();
        self.union(t, parts);
        Operand::Var(t)
    }

    /// The address of a global is kept somewhere: any code may write there from now on.
    fn leak(&mut self, v: &Value) {
        for p in self.places(v) {
            if p.root != Root::Global {
                continue;
            }
            let to = self.end(&p);
            let t = self.fresh();
            self.assign(t, Rvalue::Global(UNKNOWN.into()));
            self.write(&p, to, Operand::Var(t), false);
        }
    }

    fn write(&mut self, p: &Place, to: i64, value: Operand, replace: bool) {
        let Some(mem) = self.mem(&p.root) else {
            return;
        };
        self.stmts.push(Stmt::new(StmtKind::Store {
            place: bunkai_flow::Place::Memory {
                mem,
                from: p.offset,
                to,
                replace,
            },
            value,
        }));
    }

    /// The bytes that a value of this type takes.
    fn size(&self, ty: &Ty) -> i64 {
        match ty {
            Ty::Int(n) | Ty::UInt(n) => i64::from(n.div_ceil(8)).max(1),
            Ty::Bool => 1,
            Ty::Ptr => i64::from(self.ctx.prog.bin.info.bits / 8),
            _ => 8,
        }
    }

    /// The result of `inst` is an address that nothing else is known of: its memory begins with
    /// what the address says about itself.
    fn begin_memory(&mut self, inst: &Inst, fresh: bool) {
        let Some(d) = &inst.dest else { return };
        if !self.is_address(&inst.ty) {
            return;
        }
        let value = if fresh {
            let t = self.fresh();
            self.assign(t, Rvalue::Global(UNKNOWN.into()));
            Operand::Var(t)
        } else {
            Operand::Var(self.var(d))
        };
        let whole = Place::with(Root::Value(d.clone()), START);
        self.write(&whole, END, value, true);
    }

    fn call(&mut self, block: BlockId, inst: &Inst, callee: &Value, args: &[Value]) {
        let addr = self.ctx.insn_addr(inst.loc).unwrap_or(0);
        let raw = match callee {
            Value::Global(g) => Some(self.names.thunks.get(g).unwrap_or(g).clone()),
            _ => self.ctx.callee_name(callee),
        };
        let known = raw
            .as_deref()
            .map(norm)
            .filter(|n| self.catalog.knows(n))
            .map(str::to_string);
        let internal = match callee {
            Value::Global(g) => self.names.by_name.get(g).copied().flatten(),
            Value::Int(a) => u64::try_from(*a)
                .ok()
                .filter(|a| self.ctx.prog.functions.contains_key(a)),
            _ => None,
        };
        // the results of the functions that `opt` knows depend on their arguments only
        let computes = raw.as_deref().is_some_and(|n| n.starts_with("llvm."));
        if computes && known.is_none() {
            if let Some(d) = &inst.dest {
                let parts = args.iter().map(|a| self.operand(a)).collect();
                self.define(d, parts);
            }
            return;
        }

        // the values of a constant format that are not strings do no harm
        let mut strings = None;
        if let Some(name) = &known
            && let Some(at) = format_at(name)
            && let Some(format) = args.get(at).and_then(|f| self.ctx.c_string(f))
        {
            strings = Some((at, strings_of(&format, at)));
        }
        let used = |i: usize, a: &Value| match &strings {
            Some((at, s)) if i > *at => s.contains(&i),
            // the lifter passes every argument register: one that this function was given at the
            // same place, and does not touch, is only passing by
            _ if known.is_none() && internal.is_none() && i > 0 => {
                !matches!(a, Value::Local(n) if self.param(n) == u32::try_from(i).ok())
            }
            _ => true,
        };
        let used: Vec<bool> = args.iter().enumerate().map(|(i, a)| used(i, a)).collect();

        match known.as_deref() {
            Some("strlen" | "strnlen") => self.lengths.extend(args.first().cloned()),
            Some("strcpy" | "stpcpy" | "strcat") => {
                self.copies
                    .extend(args.get(1).cloned().map(|source| (addr, source)));
            }
            _ => {}
        }

        let mut operands = Vec::new();
        let mut refs: Vec<MemRef> = Vec::new();
        for (i, a) in args.iter().enumerate() {
            if !used[i] {
                operands.push(Operand::Const(Const::None));
                continue;
            }
            operands.push(self.operand(a));
            let places = self.places(a);
            let only = places.len() == 1;
            // how much is written there, when the call says
            let written = known.as_deref().and_then(|n| {
                let n = base(n, |n| WRITES.iter().any(|w| w.0 == n && w.1 == i))?;
                let &(_, _, len) = WRITES.iter().find(|w| w.0 == n)?;
                i64::try_from(write_len(self.ctx, len, args)?).ok()
            });
            for p in places {
                let Some(var) = self.mem(&p.root) else {
                    continue;
                };
                let end = p.offset.saturating_add(written.unwrap_or(0));
                refs.push(MemRef {
                    arg: i as u32,
                    var,
                    from: p.offset,
                    to: self.end(&p).max(end),
                    exact: p.exact,
                    only: only && p.exact,
                });
            }
        }
        let dst = inst.dest.as_deref().map(|d| self.var(d));
        let goes = match (&known, internal) {
            (Some(n), _) => Goes::Outside(format!("{n}[@{addr:x}]")),
            (None, Some(a)) => Goes::To(a),
            (None, None) => Goes::Outside(UNKNOWN.into()),
        };
        self.calls.push((
            CallSite {
                block,
                stmt: self.stmts.len(),
            },
            goes,
            addr,
        ));
        self.stmts.push(Stmt::new(StmtKind::Call {
            dst,
            callee: Callee::Named(UNKNOWN.into()),
            args: operands,
            kwargs: vec![],
            refs,
        }));
        self.begin_memory(inst, matches!(known.as_deref(), Some("malloc" | "calloc")));
    }

    fn inst(&mut self, block: BlockId, inst: &Inst) {
        if let Op::Call { callee, args } = &inst.op {
            return self.call(block, inst, callee, args);
        }
        if let Op::Store { val, ptr } = &inst.op {
            let value = self.deep(val);
            self.leak(val);
            let places = self.places(ptr);
            let only = places.len() == 1;
            let size = self.size(&inst.opty);
            for p in places {
                let to = if p.exact {
                    p.offset.saturating_add(size)
                } else {
                    self.end(&p)
                };
                self.write(&p, to, value.clone(), only && p.exact);
            }
            return;
        }
        let Some(d) = &inst.dest else { return };
        match &inst.op {
            Op::Load { ptr } => {
                let places = self.places(ptr);
                if places.is_empty() {
                    let dst = self.var(d);
                    self.assign(dst, Rvalue::Global(UNKNOWN.into()));
                } else {
                    let size = self.size(&inst.ty);
                    let mut parts = Vec::new();
                    for p in places {
                        let Some(mem) = self.mem(&p.root) else {
                            continue;
                        };
                        let to = if p.exact {
                            p.offset.saturating_add(size)
                        } else {
                            self.end(&p)
                        };
                        parts.push(self.load(mem, &p, to));
                    }
                    self.define(d, parts);
                }
                self.begin_memory(inst, false);
            }
            Op::Copy(v) | Op::Cast { v, .. } => {
                let v = self.operand(v);
                self.define(d, vec![v]);
            }
            Op::Gep { ptr, .. } => {
                let v = self.operand(ptr);
                self.define(d, vec![v]);
            }
            Op::Bin { op, a, b } => {
                // an index says nothing about what is found there
                let (mut parts, address) = match op.as_str() {
                    "add" | "sub" => (vec![a, b], true),
                    _ => (vec![a, b], false),
                };
                if address {
                    let pa = !self.places(a).is_empty();
                    let pb = !self.places(b).is_empty();
                    if pa && !pb {
                        parts = vec![a];
                    } else if pb && !pa {
                        parts = vec![b];
                    }
                }
                let parts = parts.into_iter().map(|v| self.operand(v)).collect();
                self.define(d, parts);
            }
            Op::Select { a, b, .. } => {
                let parts = vec![self.operand(a), self.operand(b)];
                self.define(d, parts);
            }
            // a register of the IR never changes, so the value of every way in is still there
            Op::Phi { incoming } => {
                let parts = incoming.iter().map(|(v, _)| self.operand(v)).collect();
                self.define(d, parts);
                self.begin_memory(inst, false);
            }
            Op::Icmp { .. } | Op::Fcmp { .. } => {}
            _ => {
                let dst = self.var(d);
                self.assign(dst, Rvalue::Global(UNKNOWN.into()));
            }
        }
    }

    /// Two addresses are made from the same thing.
    fn same_memory(&self, a: &Value, b: &Value) -> bool {
        let objects = |v| {
            self.places(v)
                .into_iter()
                .map(|p| (p.root, p.offset))
                .filter(|(root, _)| *root != Root::Fixed)
                .collect::<Vec<_>>()
        };
        let of_b = objects(b);
        objects(a).iter().any(|m| of_b.contains(m))
    }
}

pub(super) fn lower(ctx: &IrContext<'_>, names: &Names, catalog: &Catalog) -> Lowered {
    let mut l = Lower {
        ctx,
        names,
        catalog,
        starts: HashMap::new(),
        stored: HashMap::new(),
        vars: HashMap::new(),
        mems: BTreeMap::new(),
        next: 0,
        stmts: vec![],
        calls: vec![],
        lengths: vec![],
        copies: vec![],
    };
    let mut f = Function::new(ctx.func.name.clone(), ScopeId(0));
    f.params = ctx.ir.params.iter().map(|(p, _)| l.var(p)).collect();
    if ctx.func.name.trim_start_matches('_') == "main"
        && let Some(argv) = f.params.get(1)
    {
        f.inputs.push((*argv, "argv".into()));
    }
    l.find_objects();

    // block 0 says what the memory holds at first; the block `i` of the IR is `i + 1`
    let index: HashMap<&str, BlockId> = ctx
        .ir
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.as_str(), BlockId(i as u32 + 1)))
        .collect();
    let target = |label: &str| index.get(label).copied();
    let mut blocks = Vec::with_capacity(ctx.ir.blocks.len());
    for (i, b) in ctx.ir.blocks.iter().enumerate() {
        for inst in &b.insts {
            l.inst(BlockId(i as u32 + 1), inst);
        }
        let jump = |labels: Vec<&str>| Terminator::Switch {
            value: None,
            targets: labels.into_iter().filter_map(target).collect(),
        };
        let term = match &b.term {
            Term::Br(t) => jump(vec![t]),
            Term::CondBr(_, t, e) => jump(vec![t, e]),
            Term::Switch { default, cases, .. } => {
                let mut labels = vec![default.as_str()];
                labels.extend(cases.iter().map(|(_, t)| t.as_str()));
                labels.dedup();
                jump(labels)
            }
            Term::Ret(v) => Terminator::Return(v.as_ref().map(|v| {
                l.leak(v);
                l.deep(v)
            })),
            Term::Unreachable => Terminator::Unreachable,
        };
        blocks.push(Block {
            stmts: std::mem::take(&mut l.stmts),
            term,
            handler: None,
        });
    }

    for (root, v) in l.mems.clone() {
        match root {
            Root::Param(i) => f.pointees.push((v, i)),
            Root::Global => f.shared = Some(v),
            Root::Frame => {
                let t = l.fresh();
                l.assign(t, Rvalue::Global(UNKNOWN.into()));
                l.write(&Place::with(Root::Frame, START), END, Operand::Var(t), true);
            }
            Root::Fixed | Root::Value(_) => {}
        }
    }
    let prologue = Block {
        stmts: std::mem::take(&mut l.stmts),
        term: Terminator::Goto(BlockId(1)),
        handler: None,
    };
    f.blocks = std::iter::once(prologue).chain(blocks).collect();
    // all functions of the program are kept until the scan is done
    for b in &mut f.blocks {
        b.stmts.shrink_to_fit();
    }

    let measured = l
        .copies
        .iter()
        .filter(|(_, source)| l.lengths.iter().any(|m| l.same_memory(m, source)))
        .map(|(addr, _)| *addr)
        .collect();
    let used = ctx.ir.blocks.iter().flat_map(|b| &b.insts);
    let globals = used
        .flat_map(|i| match &i.op {
            Op::Load { ptr } => vec![ptr],
            Op::Store { ptr, val } => vec![ptr, val],
            Op::Call { args, .. } => args.iter().collect(),
            _ => vec![],
        })
        .flat_map(|v| l.places(v))
        .filter(|p| p.root == Root::Global)
        .map(|p| l.global(p.offset))
        .collect();
    Lowered {
        globals,
        function: f,
        vars: l.next,
        measured,
        calls: l.calls,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_names_lose_their_decoration() {
        assert_eq!(norm("__isoc99_sscanf@GLIBC_2.7"), "sscanf");
        assert_eq!(norm("__snprintf_chk"), "snprintf_chk");
        assert_eq!(norm("llvm.memcpy.p0.p0.i64"), "memcpy");
        assert_eq!(norm("system"), "system");
    }

    #[test]
    fn a_format_says_which_arguments_are_strings() {
        assert_eq!(strings_of("kill %d", 2), HashSet::new());
        assert_eq!(strings_of("%d %s %5.2f%% %-8s", 1), HashSet::from([3, 5]));
        assert_eq!(strings_of("%99s", 1), HashSet::from([2]));
        // `%*s` takes a width and a string (printf), or stores nothing (scanf)
        assert!(strings_of("%*s", 0).contains(&2));
        assert_eq!(strings_of("100%", 0), HashSet::new());
    }

    /// The detectors and the catalog name the same calls: one that is only in the detectors
    /// would never be looked at again.
    #[test]
    fn the_catalog_has_the_calls_of_the_detectors() {
        use crate::detectors::{COMMANDS, COPIES};
        use bunkai_flow::ArgPos;
        let c = super::super::catalog();
        let sink = |rule, name, at| c.is_sink(rule, name, &ArgPos::Pos(at as u32));
        for (n, at) in FORMATTERS.iter().filter(|(n, _)| !n.contains("wprintf")) {
            assert!(sink("format-string", n, *at), "{n}");
        }
        for (n, at) in COMMANDS {
            assert!(sink("command-injection", n, *at), "{n}");
        }
        for (n, at, _) in COPIES {
            assert!(sink("unbounded-copy", n, *at), "{n}");
        }
    }

    #[test]
    fn the_catalog_is_read() {
        let c = super::super::catalog();
        assert!(c.knows("read") && c.knows("strlen") && c.knows("system"));
        assert!(!c.knows("main") && c.is_source("read[@401000]") && !c.is_source(UNKNOWN));
    }
}
