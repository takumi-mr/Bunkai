//! Lowering of one function of LLVM IR to the analysis IR of `bunkai-flow` (ADR-0069).
//!
//! The registers of the IR become variables that hold a value. Memory becomes variables too, one
//! for each object the function can tell apart ([`Mem`]): it holds what is in the memory. A load
//! reads the variable of the object, and a call names the objects its arguments point at
//! ([`MemRef`]), so that the engine sees `read(fd, buf, n)` write `buf`.

use crate::IrContext;
use crate::detectors::{FORMATTERS, base};
use bunkai_decomp::ast::Ty;
use bunkai_decomp::ir::{Inst, Op, Term, Value};
use bunkai_flow::{
    Block, BlockId, CallSite, Callee, Catalog, Const, Function, MemRef, Operand, Rvalue, ScopeId,
    Stmt, StmtKind, Terminator, VarId,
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
    /// the copies whose source the function measures (`strlen`) as well
    pub(super) measured: HashSet<u64>,
}

/// The functions of the program by the name the IR gives them.
pub(super) struct Names {
    by_name: HashMap<String, Option<u64>>,
    thunks: HashMap<String, String>,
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
        Names { by_name, thunks }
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

/// An object in memory, as one function sees it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Mem {
    /// a part of the stack frame, by the offset where it begins
    Frame(i64),
    Global(u64),
    /// what a parameter points at
    Param(u32),
    /// what an address that the function was given points at: the register that holds it
    At(String),
}

/// What an address is made from.
#[derive(Debug, Clone, PartialEq)]
enum Root {
    Frame,
    /// data that the program cannot write
    Fixed,
    Global(u64),
    Param(u32),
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
        Place {
            root,
            offset: 0,
            exact: true,
        }
    }
}

struct Lower<'a, 'c> {
    ctx: &'c IrContext<'a>,
    names: &'c Names,
    catalog: &'c Catalog,
    /// the offsets of the frame whose address leaves the instructions that use it: they begin an
    /// object that a callee or an index can reach
    escaped: BTreeSet<i64>,
    /// the offsets of the frame that are written directly
    stored: HashSet<i64>,
    vars: HashMap<String, VarId>,
    mems: BTreeMap<Mem, VarId>,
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
                return vec![Place::at(if fixed { Root::Fixed } else { Root::Global(a) })];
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
                    Some(k) => p.offset += k,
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
                            p.iter().any(|p| {
                                matches!(p.root, Root::Frame | Root::Fixed | Root::Global(_))
                            })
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
            Op::Load { .. } | Op::Call { .. } if self.is_address(&def.ty) => {
                vec![Place::at(Root::Value(n.clone()))]
            }
            _ => vec![],
        }
    }

    /// The object a place is in; `None` for data that cannot change.
    fn object(&self, p: &Place) -> Option<Mem> {
        Some(match &p.root {
            Root::Fixed => return None,
            Root::Global(a) => Mem::Global(*a),
            Root::Param(i) => Mem::Param(*i),
            Root::Value(n) => Mem::At(n.clone()),
            Root::Frame => {
                let own = p.exact && self.stored.contains(&p.offset);
                let start = self.escaped.range(..=p.offset).next_back();
                Mem::Frame(match start {
                    Some(s) if *s == p.offset || !own => *s,
                    _ => p.offset,
                })
            }
        })
    }

    /// The variable holds nothing else, and a write to `p` replaces all of it.
    fn is_whole(&self, p: &Place, m: &Mem) -> bool {
        p.exact
            && match m {
                Mem::Frame(start) => *start == p.offset,
                _ => p.offset == 0,
            }
    }

    /// Which addresses of the frame leave the instructions that use them, and which slots are
    /// written directly.
    fn find_objects(&mut self) {
        let mut escaped = BTreeSet::new();
        let mut stored = HashSet::new();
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
                    if p.root == Root::Frame {
                        escaped.insert(p.offset);
                    }
                }
            }
            if let Op::Load { ptr } | Op::Store { ptr, .. } = &inst.op {
                for p in self.places(ptr) {
                    if p.root != Root::Frame {
                        continue;
                    }
                    if !p.exact {
                        escaped.insert(p.offset);
                    } else if matches!(inst.op, Op::Store { .. }) {
                        stored.insert(p.offset);
                    }
                }
            }
        }
        // a pointer to an odd place just after another points into the same string
        // (`strcpy(buf + 3, ..)`): an object of its own would be aligned
        let mut last = None;
        escaped.retain(|&at| {
            let inside = last.is_some_and(|l| at - l < 8 && (at - l) % 4 != 0);
            if !inside {
                last = Some(at);
            }
            !inside
        });
        self.escaped = escaped;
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

    fn mem(&mut self, m: Mem) -> VarId {
        if let Some(v) = self.mems.get(&m) {
            return *v;
        }
        let v = self.fresh();
        self.mems.insert(m, v);
        v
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
            // a register whose own place in memory changes needs a variable of its own
            ([one], None) if !self.mems.values().any(|m| m == one) => {
                self.vars.insert(name.to_string(), *one);
            }
            _ => {
                let d = self.var(name);
                self.union(d, parts.into_iter().map(Operand::Var).collect());
            }
        }
    }

    /// The variables of what `v` points at.
    fn memory(&mut self, v: &Value) -> Vec<Operand> {
        let places = self.places(v);
        let objects: Vec<Mem> = places.iter().filter_map(|p| self.object(p)).collect();
        objects
            .into_iter()
            .map(|m| Operand::Var(self.mem(m)))
            .collect()
    }

    /// `v` and what it points at, for a place that keeps no track of memory.
    fn deep(&mut self, v: &Value) -> Operand {
        let mut parts = self.memory(v);
        if parts.is_empty() {
            return self.operand(v);
        }
        parts.push(self.operand(v));
        let t = self.fresh();
        self.union(t, parts);
        Operand::Var(t)
    }

    /// The result of `inst` is an address that nothing else is known of: its memory begins with
    /// what the address says about itself.
    fn begin_memory(&mut self, inst: &Inst, fresh: bool) {
        let Some(d) = &inst.dest else { return };
        if !self.is_address(&inst.ty) {
            return;
        }
        let mem = self.mem(Mem::At(d.clone()));
        let value = if fresh {
            Rvalue::Global(UNKNOWN.into())
        } else {
            Rvalue::Use(Operand::Var(self.var(d)))
        };
        self.assign(mem, value);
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
            let single = places.len() == 1;
            for p in places {
                let Some(m) = self.object(&p) else { continue };
                let whole = single && self.is_whole(&p, &m);
                refs.push(MemRef {
                    arg: i as u32,
                    var: self.mem(m),
                    whole,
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
            let places = self.places(ptr);
            let single = places.len() == 1;
            for p in places {
                let Some(m) = self.object(&p) else { continue };
                // a slot that only this function reaches holds what was last written
                let replaced = single
                    && matches!(&m, Mem::Frame(at) if p.exact && *at == p.offset && !self.escaped.contains(at));
                let mem = self.mem(m);
                if replaced {
                    self.assign(mem, Rvalue::Use(value.clone()));
                } else {
                    self.stmts.push(Stmt::new(StmtKind::Store {
                        place: bunkai_flow::Place::Field {
                            base: Operand::Var(mem),
                            name: String::new(),
                        },
                        value: value.clone(),
                    }));
                }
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
                    let parts = self.memory(ptr);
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
                .iter()
                .filter_map(|p| self.object(p))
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
        escaped: BTreeSet::new(),
        stored: HashSet::new(),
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
            Term::Ret(v) => Terminator::Return(v.as_ref().map(|v| l.deep(v))),
            Term::Unreachable => Terminator::Unreachable,
        };
        blocks.push(Block {
            stmts: std::mem::take(&mut l.stmts),
            term,
            handler: None,
        });
    }

    let mems: Vec<(Mem, VarId)> = l.mems.iter().map(|(m, v)| (m.clone(), *v)).collect();
    for (m, v) in mems {
        match m {
            Mem::Param(i) => f.pointees.push((v, i)),
            Mem::Frame(_) | Mem::Global(_) => l.assign(v, Rvalue::Global(UNKNOWN.into())),
            Mem::At(_) => {}
        }
    }
    let prologue = Block {
        stmts: std::mem::take(&mut l.stmts),
        term: Terminator::Goto(BlockId(1)),
        handler: None,
    };
    f.blocks = std::iter::once(prologue).chain(blocks).collect();

    let measured = l
        .copies
        .iter()
        .filter(|(_, source)| l.lengths.iter().any(|m| l.same_memory(m, source)))
        .map(|(addr, _)| *addr)
        .collect();
    Lowered {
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
