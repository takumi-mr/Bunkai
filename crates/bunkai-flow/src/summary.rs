//! Data flow between functions: what a function does with its arguments,
//! computed bottom-up over the call graph, and the flows into every call.
//!
//! The analysis does not know which functions are sources or sinks. It
//! tracks *labels*: `Param(i)` is the value of the i-th parameter and
//! `Origin(name)` is a value that came from an outside function or name
//! (`input`, `os.environ`). A later check matches the names of origins and
//! callees against a catalog of sources and sinks.
//!
//! Memory, in a language with pointers, is kept by byte offset ([`Contents`]):
//! `Field(i, k)` is what the memory behind a parameter holds at `k`, and
//! `Shared(a)` what a global variable at the address `a` holds. What a
//! function writes there is only recorded; the later check puts the two
//! together.
//!
//! Approximations: the analysis is flow-sensitive inside a function but does
//! not follow values stored in module-level variables, and a container
//! absorbs everything stored into it (it is never cleaned again).

use crate::callgraph::{CallGraph, CallSite, Edge, Target};
use crate::cfg::Cfg;
use crate::contents::{Contents, END, START};
use crate::dataflow::{Analysis, Direction, LivenessExcept, Solution, solve, solve_from};
use crate::ir::{
    BlockId, Callee, Const, FuncId, Function, MemRef, Operand, Place, Rvalue, Stmt, StmtKind,
    Terminator, Unit, VarId,
};
use crate::sparse::{Mask, Sparse};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Label {
    /// The parameter with this index: its value and, in a language with
    /// pointers, anything in the memory it points at.
    Param(u32),
    /// The value of a parameter alone, when the function follows the memory it
    /// points at ([`Function::pointees`]).
    Value(u32),
    /// What the memory that a parameter points at holds at this offset.
    Field(u32, i64),
    /// What the shared memory holds at this address, whoever wrote it.
    Shared(i64),
    /// Inside [`Contents`] only: as it was when the function was called. A
    /// read makes a [`Label::Field`] of it.
    Held(u32),
    /// Inside [`Contents`] only: a read makes a [`Label::Shared`] of it.
    HeldShared,
    /// A value produced by an outside function or name. The name is shared,
    /// because labels are copied constantly.
    Origin(Arc<str>),
}

pub type Labels = BTreeSet<Label>;

/// What the shared memory holds, at a place that is not known.
pub const ANYWHERE: Label = Label::Shared(START);

/// The most places of one memory that a value is said to come from. One that may come from more
/// says little about any of them, and in a large program such sets would grow without end.
const PLACES: usize = 8;

/// `have` says all that `more` says.
pub(crate) fn covers(have: &Labels, more: &Labels) -> bool {
    more.is_subset(have)
        || more.iter().all(|l| {
            have.contains(l)
                || match l {
                    Label::Shared(_) => have.contains(&ANYWHERE),
                    Label::Field(p, _) => have.contains(&Label::Param(*p)),
                    _ => false,
                }
        })
}

/// Adds `more` to `have`, and gives up on telling places apart when there are too many.
pub(crate) fn unite(have: &mut Labels, more: &Labels) {
    if covers(have, more) {
        return;
    }
    have.extend(more.iter().cloned());
    narrow(have);
}

fn narrow(labels: &mut Labels) {
    let places = |of: &dyn Fn(&Label) -> bool| labels.iter().filter(|l| of(l)).count();
    let shared = places(&|l| matches!(l, Label::Shared(_)));
    let fields: BTreeSet<u32> = labels
        .iter()
        .filter_map(|l| match l {
            Label::Field(p, _) => Some(*p),
            _ => None,
        })
        .filter(|p| {
            labels.contains(&Label::Param(*p))
                || places(&|l| matches!(l, Label::Field(q, _) if q == p)) > PLACES
        })
        .collect();
    if shared > PLACES || (shared > 1 && labels.contains(&ANYWHERE)) {
        labels.retain(|l| !matches!(l, Label::Shared(_)));
        labels.insert(ANYWHERE);
    }
    if !fields.is_empty() {
        labels.retain(|l| !matches!(l, Label::Field(p, _) if fields.contains(p)));
        labels.extend(fields.into_iter().map(Label::Param));
    }
}

/// Where an argument stands in a call.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArgPos {
    /// The receiver of a method call.
    Recv,
    Pos(u32),
    /// An argument passed by name (`**` for a mapping).
    Kw(String),
}

/// What a function does with its arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    /// What may reach the return value.
    pub returns: Labels,
    /// A parameter, or a field behind it, may reach this argument of a
    /// function outside the unit, directly or through the functions it calls:
    /// (the label, the qualified name of that function, its argument).
    pub param_sinks: BTreeSet<(Label, String, ArgPos)>,
    /// What the memory that a parameter points at holds afterwards.
    /// [`Label::Held`] of the parameter stands for what it held before.
    pub param_outs: BTreeMap<u32, Contents>,
    /// A parameter, or a field behind it, may be written to this range of the
    /// shared memory.
    pub param_shared: BTreeSet<(Label, i64, i64)>,
}

impl Summary {
    /// Adds what was found before. Functions that call each other in a circle
    /// are looked at again until nothing is new, which only ends when nothing
    /// that was found is dropped again: a write that replaces what a memory
    /// held could go back and forth.
    fn include(&mut self, before: &Summary) {
        unite(&mut self.returns, &before.returns);
        self.param_sinks.extend(before.param_sinks.iter().cloned());
        self.param_shared
            .extend(before.param_shared.iter().cloned());
        for (i, contents) in &before.param_outs {
            match self.param_outs.get_mut(i) {
                Some(now) => now.join(contents),
                None => {
                    self.param_outs.insert(*i, contents.clone());
                }
            }
        }
    }
}

/// The labels that reach the arguments of one call.
#[derive(Debug, Clone, PartialEq)]
pub struct CallFlow {
    pub site: CallSite,
    /// The qualified name of the function outside the unit that the values
    /// finally reach.
    pub callee: String,
    /// When the values pass through a function of the unit, the first one.
    pub via: Option<FuncId>,
    pub args: Vec<(ArgPos, Labels)>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FunctionFlows {
    pub calls: Vec<CallFlow>,
    pub returns: Labels,
    /// Per parameter, what is in the memory it points at when the function
    /// returns.
    pub outs: BTreeMap<u32, Contents>,
    /// What the function writes to the shared memory, itself or by handing
    /// it to another function: `(from, to, labels)`.
    pub shared: BTreeSet<(i64, i64, Labels)>,
}

#[derive(Debug, Clone)]
pub struct ProgramFlows {
    /// Indexed like `Unit::functions`.
    pub summaries: Vec<Summary>,
    pub flows: Vec<FunctionFlows>,
}

/// The arguments of a call, for a [`Policy`] to look at.
pub struct CallShape<'a> {
    pub args: &'a [Operand],
    pub kwargs: &'a [(String, Operand)],
    /// The statements of the block before the call: what the arguments were set to.
    pub before: &'a [Stmt],
}

/// What an argument is known to hold, from the code of the block that calls.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Known<'a> {
    Const(&'a Const),
    /// An outside name (`yaml.SafeLoader`).
    Name(&'a str),
    /// A dictionary that is written out: its entries with constant keys.
    Dict(&'a [(String, Operand)]),
}

impl<'a> CallShape<'a> {
    /// What `o` holds at the call, if the block says so.
    pub fn known(&self, o: &'a Operand) -> Option<Known<'a>> {
        let mut o = o;
        let mut before = self.before;
        loop {
            let v = match o {
                Operand::Const(c) => return Some(Known::Const(c)),
                Operand::Var(v) => *v,
            };
            let i = before.iter().rposition(|s| match &s.kind {
                StmtKind::Assign { dst, .. } => *dst == v,
                StmtKind::Call { dst, .. } => *dst == Some(v),
                // it was changed after it was made: what it holds is not known
                StmtKind::Store {
                    place: Place::Field { base, .. } | Place::Index { base, .. },
                    ..
                } => *base == Operand::Var(v),
                StmtKind::Store { .. } => false,
                StmtKind::Nop => false,
            })?;
            match &before[i].kind {
                StmtKind::Assign {
                    value: Rvalue::Use(a),
                    ..
                } => {
                    o = a;
                    before = &before[..i];
                }
                StmtKind::Assign {
                    value: Rvalue::Global(name),
                    ..
                } => return Some(Known::Name(name)),
                StmtKind::Call {
                    callee: Callee::Named(name),
                    kwargs,
                    ..
                } if name == "<dict>" => return Some(Known::Dict(kwargs)),
                _ => return None,
            }
        }
    }
}

/// Where what an outside function writes comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectFrom {
    /// From outside the program: the function is the origin.
    Input,
    Arg(u32),
    /// This argument and all after it.
    Rest(u32),
}

/// One thing an outside function does with values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effect {
    /// The argument whose memory is written; the result when `None`.
    pub to: Option<u32>,
    pub from: EffectFrom,
    /// What the memory held stays (`strcat`).
    pub append: bool,
}

/// What the analysis cannot know by itself: facts about outside functions.
pub trait Policy {
    /// A call to this function returns a value that is safe whatever went
    /// into it (`int`, `shlex.quote`): its result carries no labels.
    fn is_sanitizer(&self, _callee: &str) -> bool {
        false
    }

    /// Tags the name of a call with what the arguments say (`shell=True`).
    /// The tagged name is what the labels and the flows carry from then on.
    fn refine(&self, _callee: &str, _call: &CallShape) -> Option<String> {
        None
    }

    /// A parameter of this name holds a value from outside, with this origin
    /// (the `request` of a view function).
    fn param_origin(&self, _param: &str) -> Option<String> {
        None
    }

    /// A field of this name holds a value from outside, whatever object it is
    /// read from, with this origin (the `rfile` of a request handler).
    fn field_origin(&self, _field: &str) -> Option<String> {
        None
    }

    /// The first argument of this function only selects what it returns, as an
    /// index does (`table.get(key)`): it does not flow into the result.
    fn is_lookup(&self, _callee: &str) -> bool {
        false
    }

    /// All that the function does with values, when that is known. By default
    /// every argument flows into the result, and the memory that the arguments
    /// point at may hold anything afterwards.
    fn effects(&self, _callee: &str) -> Option<&[Effect]> {
        None
    }

    /// The name that a value from this function carries. Functions that nobody
    /// needs to tell apart can share one, which keeps the label sets small.
    fn origin<'a>(&self, callee: &'a str) -> &'a str {
        callee
    }

    /// Whether anything will look at the flows into this function. The others
    /// are not kept.
    fn is_watched(&self, _callee: &str) -> bool {
        true
    }
}

/// The policy that knows nothing.
pub struct NoPolicy;

impl Policy for NoPolicy {}

/// What the variables hold at one place. The sets are shared: most of them
/// pass through a block unchanged. What is not here holds nothing: a large
/// function has a thousand places in its frame, and few of them matter.
#[derive(Debug, Clone, Default, PartialEq)]
struct Env {
    vars: Sparse<Labels>,
    mems: Sparse<Contents>,
}

impl Env {
    fn add(&mut self, v: VarId, labels: impl IntoIterator<Item = Label>) {
        Rc::make_mut(self.vars.entry(v, Rc::default)).extend(labels);
    }

    fn read(&self, mem: VarId, from: i64, to: i64, exact: bool) -> Labels {
        self.mems
            .get(mem)
            .map(|m| m.read(from, to, exact))
            .unwrap_or_default()
    }

    /// What an argument points at.
    fn behind(&self, r: &MemRef) -> Labels {
        self.read(r.var, r.from, r.to, r.exact)
    }
}

/// A string or a number that begins at an offset is looked for in this many
/// bytes: it may have been put together from pieces, but the next field of a
/// struct is another matter.
const FIELD: i64 = 4;

struct Deps<'a> {
    unit: &'a Unit,
    fid: FuncId,
    graph: &'a CallGraph,
    sums: &'a [Summary],
    /// Per block: the variables that may still be read after it. Others are
    /// dropped at the end of the block, so that the facts stay small in a
    /// large function.
    keep: &'a [Mask],
    policy: &'a dyn Policy,
    settled: RefCell<Settled>,
    /// the functions that call each other in a circle with this one
    group: &'a HashSet<FuncId>,
    /// the writes to the shared memory, when they are recorded
    shared: RefCell<Option<BTreeSet<(i64, i64, Labels)>>>,
}

/// The variables that one statement of the function sets, and nothing else changes. What they
/// hold does not depend on the place, so it is kept once instead of at every block: most
/// variables of a function are temporaries like this.
#[derive(Default)]
struct Settled {
    vars: HashMap<VarId, Slot>,
    /// a variable was read before its last label arrived
    stale: bool,
}

#[derive(Default)]
struct Slot {
    labels: Rc<Labels>,
    read: bool,
}

/// The variables of [`Settled`].
fn set_once(f: &Function) -> HashSet<VarId> {
    let mut once: HashSet<VarId> = HashSet::new();
    let mut other: HashSet<VarId> = f.params.iter().copied().collect();
    other.extend(f.pointees.iter().map(|(v, _)| *v));
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if let Some(d) = s.def()
            && !once.insert(d)
        {
            other.insert(d);
        }
        // a container and the memory behind a pointer change after they are made
        match &s.kind {
            StmtKind::Store {
                place: Place::Field { base, .. } | Place::Index { base, .. },
                ..
            } => other.extend(var_of(base)),
            StmtKind::Store { .. } => {}
            StmtKind::Call { callee, .. } => {
                if let Callee::Method { recv, .. } = callee {
                    other.extend(var_of(recv));
                }
            }
            StmtKind::Assign { .. } | StmtKind::Nop => {}
        }
    }
    once.retain(|v| !other.contains(v));
    once
}

fn var_of(o: &Operand) -> Option<VarId> {
    match o {
        Operand::Var(v) => Some(*v),
        Operand::Const(_) => None,
    }
}

fn absorb(env: &mut Env, base: &Operand, labels: &Labels) {
    if let Operand::Var(v) = base
        && !labels.is_empty()
    {
        env.add(*v, labels.iter().cloned());
    }
}

impl Deps<'_> {
    fn function(&self) -> &Function {
        &self.unit.functions[self.fid.index()]
    }

    fn labels_of(&self, env: &Env, o: &Operand) -> Rc<Labels> {
        let Operand::Var(v) = o else {
            return Rc::default();
        };
        if let Some(s) = self.settled.borrow_mut().vars.get_mut(v) {
            s.read = true;
            return Rc::clone(&s.labels);
        }
        env.vars.get(*v).cloned().unwrap_or_default()
    }

    fn set(&self, env: &mut Env, v: VarId, labels: Rc<Labels>) {
        let mut settled = self.settled.borrow_mut();
        let Some(s) = settled.vars.get_mut(&v) else {
            if labels.is_empty() {
                env.vars.remove(v);
            } else {
                env.vars.insert(v, labels);
            }
            return;
        };
        if Rc::ptr_eq(&s.labels, &labels) || covers(&s.labels, &labels) {
            return;
        }
        if s.labels.is_empty() {
            s.labels = labels;
        } else {
            unite(Rc::make_mut(&mut s.labels), &labels);
        }
        if s.read {
            settled.stale = true;
        }
    }

    /// Writes `from..to` of a memory.
    fn write(
        &self,
        env: &mut Env,
        mem: VarId,
        (from, to): (i64, i64),
        labels: &Labels,
        replace: bool,
    ) {
        if labels.is_empty() && (!replace || !env.mems.get(mem).is_some()) {
            return;
        }
        let contents = Rc::make_mut(env.mems.entry(mem, Rc::default));
        if replace {
            contents.replace(from, to, labels);
        } else {
            contents.add(from, to, labels);
        }
        if contents.is_empty() {
            env.mems.remove(mem);
        }
        if self.function().shared == Some(mem) {
            self.log(from, to, labels);
        }
    }

    fn log(&self, from: i64, to: i64, labels: &Labels) {
        if let Some(log) = &mut *self.shared.borrow_mut() {
            log.insert((from, to, labels.clone()));
        }
    }

    /// The effect of statement `i` of block `b`. When `rec` is given, the
    /// flows into calls are recorded.
    fn step(&self, env: &mut Env, b: BlockId, i: usize, rec: Option<&mut Vec<CallFlow>>) {
        let stmt = &self.function().block(b).stmts[i];
        match &stmt.kind {
            StmtKind::Assign { dst, value } => {
                let l = match value {
                    Rvalue::Use(a) | Rvalue::Unary { a, .. } => self.labels_of(env, a),
                    Rvalue::Binary { a, b, .. } => {
                        let (l, more) = (self.labels_of(env, a), self.labels_of(env, b));
                        if covers(&l, &more) {
                            l
                        } else if covers(&more, &l) {
                            more
                        } else {
                            let mut l = (*l).clone();
                            unite(&mut l, &more);
                            Rc::new(l)
                        }
                    }
                    Rvalue::Field { base, name } => {
                        let mut l = self.labels_of(env, base);
                        if let Some(o) = self.policy.field_origin(name) {
                            Rc::make_mut(&mut l).insert(Label::Origin(o.as_str().into()));
                        }
                        l
                    }
                    Rvalue::Index { base, .. } => self.labels_of(env, base),
                    Rvalue::Load {
                        mem,
                        from,
                        to,
                        exact,
                    } => Rc::new(env.read(*mem, *from, *to, *exact)),
                    Rvalue::Global(name) => {
                        Rc::new(Labels::from([Label::Origin(name.as_str().into())]))
                    }
                };
                self.set(env, *dst, l);
            }
            StmtKind::Store { place, value } => {
                let l = self.labels_of(env, value);
                match place {
                    Place::Field { base, .. } | Place::Index { base, .. } => absorb(env, base, &l),
                    Place::Memory {
                        mem,
                        from,
                        to,
                        replace,
                    } => self.write(env, *mem, (*from, *to), &l, *replace),
                }
            }
            StmtKind::Call {
                dst,
                callee,
                args,
                kwargs,
                refs,
            } => {
                let site = CallSite { block: b, stmt: i };
                let mut arg_labels: Vec<(ArgPos, Labels)> = Vec::new();
                if let Callee::Method { recv, .. } = callee {
                    arg_labels.push((ArgPos::Recv, (*self.labels_of(env, recv)).clone()));
                }
                for (j, a) in args.iter().enumerate() {
                    let mut l = (*self.labels_of(env, a)).clone();
                    for r in refs.iter().filter(|r| r.arg == j as u32) {
                        unite(&mut l, &env.behind(r));
                    }
                    arg_labels.push((ArgPos::Pos(j as u32), l));
                }
                for (name, a) in kwargs {
                    arg_labels.push((ArgPos::Kw(name.clone()), (*self.labels_of(env, a)).clone()));
                }
                let shape = CallShape {
                    args,
                    kwargs,
                    before: &self.function().block(b).stmts[..i],
                };
                let mut result = Labels::new();
                let mut flows: Vec<CallFlow> = Vec::new();
                let edges = self.graph.edges_at(self.fid, site);
                if edges.is_empty() {
                    let name = match callee {
                        Callee::Named(q) => q.clone(),
                        Callee::Method { name, .. } => format!(".{name}"),
                        Callee::Value(_) => "<value>".to_string(),
                    };
                    self.external(
                        &name,
                        callee,
                        &shape,
                        refs,
                        &arg_labels,
                        site,
                        &mut result,
                        &mut flows,
                        env,
                    );
                }
                for e in edges {
                    match &e.target {
                        Target::Func(g) => {
                            self.internal(
                                e,
                                *g,
                                args,
                                refs,
                                &arg_labels,
                                site,
                                &mut result,
                                &mut flows,
                                env,
                            );
                        }
                        Target::External(name) => self.external(
                            name,
                            callee,
                            &shape,
                            refs,
                            &arg_labels,
                            site,
                            &mut result,
                            &mut flows,
                            env,
                        ),
                        Target::Unknown => self.external(
                            "<unknown>",
                            callee,
                            &shape,
                            refs,
                            &arg_labels,
                            site,
                            &mut result,
                            &mut flows,
                            env,
                        ),
                    }
                }
                if let Some(rec) = rec {
                    rec.extend(flows);
                }
                if let Some(d) = dst {
                    self.set(env, *d, Rc::new(result));
                }
            }
            StmtKind::Nop => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn external(
        &self,
        name: &str,
        callee: &Callee,
        shape: &CallShape,
        refs: &[MemRef],
        arg_labels: &[(ArgPos, Labels)],
        site: CallSite,
        result: &mut Labels,
        flows: &mut Vec<CallFlow>,
        env: &mut Env,
    ) {
        // a sanitizer hands back a clean value; the call is still recorded
        let clean = self.policy.is_sanitizer(name);
        let lookup = self.policy.is_lookup(name);
        let selects = |pos: &ArgPos| lookup && *pos == ArgPos::Pos(0);
        let name = self
            .policy
            .refine(name, shape)
            .unwrap_or_else(|| name.to_string());
        let name = name.as_str();
        if let Some(effects) = self.policy.effects(name) {
            for e in effects {
                let mut from: Labels = match e.from {
                    EffectFrom::Input => Labels::from([Label::Origin(name.into())]),
                    EffectFrom::Arg(_) | EffectFrom::Rest(_) => arg_labels
                        .iter()
                        .filter(|(pos, _)| match (pos, e.from) {
                            (ArgPos::Pos(p), EffectFrom::Arg(i)) => *p == i,
                            (ArgPos::Pos(p), EffectFrom::Rest(i)) => *p >= i,
                            _ => false,
                        })
                        .flat_map(|(_, l)| l.iter().cloned())
                        .collect(),
                };
                narrow(&mut from);
                let Some(to) = e.to else {
                    unite(result, &from);
                    continue;
                };
                for r in refs.iter().filter(|r| r.arg == to) {
                    self.write(env, r.var, (r.from, r.to), &from, r.only && !e.append);
                }
            }
        } else if !clean {
            let origin: Arc<str> = self.policy.origin(name).into();
            for r in refs {
                let any = Labels::from([Label::Origin(Arc::clone(&origin))]);
                self.write(env, r.var, (r.from, r.to), &any, false);
            }
            for (_, l) in arg_labels.iter().filter(|(pos, _)| !selects(pos)) {
                unite(result, l);
            }
            result.insert(Label::Origin(origin));
        }
        if self.policy.is_watched(name) {
            flows.push(CallFlow {
                site,
                callee: name.to_string(),
                via: None,
                args: arg_labels.to_vec(),
            });
        }
        // a method may store its arguments in the receiver (`xs.append(v)`)
        if let Callee::Method { recv, .. } = callee {
            let mut stored = Labels::new();
            for (pos, l) in arg_labels {
                if *pos != ArgPos::Recv && !selects(pos) {
                    stored.extend(l.iter().cloned());
                }
            }
            absorb(env, recv, &stored);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn internal(
        &self,
        e: &Edge,
        g: FuncId,
        args: &[Operand],
        refs: &[MemRef],
        arg_labels: &[(ArgPos, Labels)],
        site: CallSite,
        result: &mut Labels,
        flows: &mut Vec<CallFlow>,
        env: &mut Env,
    ) {
        let callee_fn = &self.unit.functions[g.index()];
        let shift = u32::from(e.bound);
        // which parameter each argument binds to
        let mut by_param: BTreeMap<u32, Labels> = BTreeMap::new();
        for (pos, l) in arg_labels {
            let p = match pos {
                ArgPos::Recv => e.bound.then_some(0),
                ArgPos::Pos(j) => Some(*j + shift),
                ArgPos::Kw(n) => callee_fn
                    .params
                    .iter()
                    .position(|p| self.unit.symbol(*p).name == *n)
                    .map(|i| i as u32),
            };
            if let Some(p) = p {
                unite(by_param.entry(p).or_default(), l);
            }
        }
        let s = &self.sums[g.index()];
        let refs_of = |p: u32| refs.iter().filter(move |r| r.arg + shift == p);
        // the labels of the callee, as the caller sees them
        let look_up = |env: &Env, l: &Label| -> Option<Rc<Labels>> {
            let passed = |p: &u32| by_param.get(p).map(|l| Rc::new(l.clone()));
            match l {
                Label::Param(p) => passed(p),
                Label::Value(p) => {
                    let a = args.get(p.checked_sub(shift)? as usize)?;
                    Some(self.labels_of(env, a))
                }
                Label::Field(p, k) => {
                    if refs_of(*p).next().is_none() {
                        return passed(p);
                    }
                    let mut out = Labels::new();
                    for r in refs_of(*p) {
                        if !r.exact {
                            unite(&mut out, &env.behind(r));
                            continue;
                        }
                        let at = r.from.saturating_add(*k);
                        let found = env.read(r.var, at, at.saturating_add(FIELD), true);
                        // a function that calls itself with `p + 8` would find one more field in
                        // every round
                        let moves = r.from != 0 && self.group.contains(&g);
                        let found = found.into_iter().map(|l| match l {
                            Label::Field(i, _) if moves => Label::Param(i),
                            l => l,
                        });
                        unite(&mut out, &found.collect());
                    }
                    Some(Rc::new(out))
                }
                Label::Origin(_) | Label::Shared(_) => Some(Rc::new(Labels::from([l.clone()]))),
                Label::Held(_) | Label::HeldShared => None,
            }
        };
        // the same few labels stand in many places of a summary, and nothing is written before
        // all are looked up
        let known: RefCell<HashMap<Label, Option<Rc<Labels>>>> = RefCell::default();
        let resolve = |env: &Env, l: &Label| -> Option<Rc<Labels>> {
            if let Some(found) = known.borrow().get(l) {
                return found.clone();
            }
            let found = look_up(env, l);
            known.borrow_mut().insert(l.clone(), found.clone());
            found
        };
        let seen_here = |env: &Env, labels: &Labels| -> Labels {
            let mut out = Labels::new();
            for l in labels {
                if let Some(found) = resolve(env, l) {
                    unite(&mut out, &found);
                }
            }
            out
        };
        unite(result, &seen_here(env, &s.returns));
        if self.shared.borrow().is_some() {
            // the last round, which records what happens
            for (label, callee, pos) in &s.param_sinks {
                if let Some(ls) = resolve(env, label) {
                    flows.push(CallFlow {
                        site,
                        callee: callee.clone(),
                        via: Some(g),
                        args: vec![(pos.clone(), (*ls).clone())],
                    });
                }
            }
            for (label, from, to) in &s.param_shared {
                if let Some(ls) = resolve(env, label) {
                    self.log(*from, *to, &ls);
                }
            }
        }
        let behind = |v: VarId| self.function().pointees.iter().any(|(p, _)| *p == v);
        // all that is written was read before
        let mut writes = Vec::new();
        type Range = (i64, i64, bool, Rc<Labels>);
        let mut after: HashMap<u32, Vec<Range>> = HashMap::new();
        for r in refs {
            let p = r.arg + shift;
            let Some(contents) = s.param_outs.get(&p) else {
                continue;
            };
            let after = after.entry(p).or_insert_with(|| {
                contents
                    .ranges()
                    .map(|(from, to, labels)| {
                        let kept = labels.contains(&Label::Held(p));
                        (from, to, kept, Rc::new(seen_here(env, labels)))
                    })
                    .filter(|(_, _, kept, new)| !kept || !new.is_empty())
                    .collect()
            });
            for (from, to, kept, new) in &*after {
                let (from, to, kept) = (*from, *to, *kept);
                let range = if r.exact {
                    // without an end, it is the object that the argument points at
                    (
                        if from == START {
                            r.from
                        } else {
                            r.from.saturating_add(from)
                        },
                        if to == END {
                            r.to
                        } else {
                            r.from.saturating_add(to)
                        },
                    )
                } else {
                    (r.from, r.to)
                };
                // like above: what is written by a function that calls itself with `p + 8` goes
                // on to the end
                let moves = r.exact && r.from != 0 && self.group.contains(&g) && behind(r.var);
                let range = match r.from {
                    0 => range,
                    _ if !moves => range,
                    1.. => (range.0, END),
                    _ => (START, range.1),
                };
                let replace = r.only && !kept && !moves;
                writes.push((r.var, range, Rc::clone(new), replace));
            }
        }
        if let Some(mem) = self.function().shared {
            // the callee may have written it
            let contents = Rc::make_mut(env.mems.entry(mem, Rc::default));
            contents.add(START, END, &Labels::from([Label::HeldShared]));
        }
        for (var, range, labels, replace) in writes {
            self.write(env, var, range, &labels, replace);
        }
        if e.constructor {
            // the new object holds what the initializer was given
            for (_, l) in arg_labels {
                result.extend(l.iter().cloned());
            }
        }
    }
}

impl Analysis for Deps<'_> {
    type Fact = Env;
    const DIRECTION: Direction = Direction::Forward;

    fn bottom(&self) -> Env {
        Env::default()
    }

    fn boundary(&self) -> Env {
        let f = self.function();
        let mut env = Env::default();
        let inputs = |p: Option<&VarId>| -> Vec<Label> {
            f.inputs
                .iter()
                .filter(|(v, _)| Some(v) == p)
                .map(|(_, o)| Label::Origin(o.as_str().into()))
                .collect()
        };
        for (i, p) in f.params.iter().enumerate() {
            let i = i as u32;
            let mut l = Labels::from([if f.pointees.iter().any(|(_, of)| *of == i) {
                Label::Value(i)
            } else {
                Label::Param(i)
            }]);
            if let Some(o) = self.policy.param_origin(&self.unit.symbol(*p).name) {
                l.insert(Label::Origin(o.as_str().into()));
            }
            l.extend(inputs(Some(p)));
            env.vars.insert(*p, Rc::new(l));
        }
        for (v, i) in &f.pointees {
            let mut l = Labels::from([Label::Held(*i)]);
            l.extend(inputs(f.params.get(*i as usize)));
            env.mems.insert(*v, Rc::new(Contents::holding(l)));
        }
        if let Some(v) = f.shared {
            let l = Labels::from([Label::HeldShared]);
            env.mems.insert(v, Rc::new(Contents::holding(l)));
        }
        env
    }

    fn join(&self, into: &mut Env, other: &Env) {
        into.vars.join(&other.vars, |a, b| {
            if covers(a, b) {
                Rc::clone(a)
            } else if covers(b, a) {
                Rc::clone(b)
            } else {
                let mut both = (**a).clone();
                unite(&mut both, b);
                Rc::new(both)
            }
        });
        into.mems.join(&other.mems, |a, b| {
            if a.covers(b) {
                Rc::clone(a)
            } else if b.covers(a) {
                Rc::clone(b)
            } else {
                let mut both = (**a).clone();
                both.join(b);
                Rc::new(both)
            }
        });
    }

    fn transfer(&self, _f: &Function, block: BlockId, input: &Env) -> Env {
        let mut env = input.clone();
        for i in 0..self.function().block(block).stmts.len() {
            self.step(&mut env, block, i, None);
        }
        let keep = &self.keep[block.index()];
        env.vars.retain(keep);
        env.mems.retain(keep);
        env
    }
}

/// What the analysis of a function needs that does not depend on other functions.
struct Prepared {
    /// What was found when the function was last looked at.
    found: Option<(Settled, Solution<Env>)>,
    cfg: Cfg,
    once: HashSet<VarId>,
    keep: Vec<Mask>,
}

fn prepare(f: &Function) -> Prepared {
    let cfg = Cfg::new(f);
    // what a handler reads counts as read after every block it guards
    let once = set_once(f);
    let live = solve(&LivenessExcept(&once), f, &cfg);
    let keep: Vec<Mask> = (0..cfg.len())
        .map(|b| {
            let mut k = live.after[b].clone();
            // the caller reads this memory after the return
            k.extend(f.pointees.iter().map(|(v, _)| *v));
            if let Some(h) = cfg.handler(BlockId(b as u32)) {
                k.extend(live.before[h.index()].iter().copied());
            }
            k.into_iter().collect()
        })
        .collect();
    Prepared {
        found: None,
        cfg,
        once,
        keep,
    }
}

/// What is special about a function that calls itself.
struct Again<'a> {
    /// The functions that call each other in a circle, this one included.
    group: &'a HashSet<FuncId>,
    /// Those whose summary is another one than when this function was last looked at.
    changed: &'a HashSet<FuncId>,
}

fn analyze_function(
    unit: &Unit,
    fid: FuncId,
    graph: &CallGraph,
    sums: &[Summary],
    policy: &dyn Policy,
    prepared: &mut Prepared,
    Again { group, changed }: Again,
) -> FunctionFlows {
    let f = &unit.functions[fid.index()];
    let Prepared {
        found,
        cfg,
        once,
        keep,
    } = prepared;
    let (settled, mut sol) = match found.take() {
        Some((settled, sol)) => (settled, Some(sol)),
        None => {
            let vars = once.iter().map(|v| (*v, Slot::default())).collect();
            (Settled { vars, stale: false }, None)
        }
    };
    let deps = Deps {
        unit,
        fid,
        graph,
        sums,
        keep,
        policy,
        settled: RefCell::new(settled),
        group,
        shared: RefCell::new(None),
    };
    // the blocks are visited in the order of the program, so only a loop makes a second round
    // necessary
    let mut all = false;
    let sol = loop {
        deps.settled.borrow_mut().stale = false;
        let calls_changed = |b: BlockId| {
            (0..f.block(b).stmts.len()).any(|stmt| {
                let edges = graph.edges_at(fid, CallSite { block: b, stmt });
                edges
                    .iter()
                    .any(|e| matches!(&e.target, Target::Func(g) if changed.contains(g)))
            })
        };
        let now = match sol.take() {
            Some(before) => solve_from(&deps, f, cfg, before, |b| all || calls_changed(b)),
            None => solve(&deps, f, cfg),
        };
        // a variable that is kept outside the blocks may be read in any of them
        all = true;
        if !deps.settled.borrow().stale {
            break now;
        }
        sol = Some(now);
    };
    let mut out = FunctionFlows::default();
    *deps.shared.borrow_mut() = Some(BTreeSet::new());
    for &b in cfg.rpo() {
        let mut env = sol.before[b.index()].clone();
        for i in 0..f.block(b).stmts.len() {
            deps.step(&mut env, b, i, Some(&mut out.calls));
        }
        if let Terminator::Return(o) = &f.block(b).term {
            if let Some(o) = o {
                unite(&mut out.returns, &deps.labels_of(&env, o));
            }
            for (v, i) in &f.pointees {
                let m = env.mems.get(*v).map(|m| (**m).clone()).unwrap_or_default();
                match out.outs.get_mut(i) {
                    Some(o) => o.join(&m),
                    None => {
                        out.outs.insert(*i, m);
                    }
                }
            }
        }
    }
    out.shared = deps.shared.take().unwrap_or_default();
    // only a function that calls itself is looked at again
    if group.len() > 1 || graph.callees(fid).contains(&fid) {
        *found = Some((deps.settled.into_inner(), sol));
    }
    out
}

/// The label says something about the caller.
fn of_param(l: &Label) -> bool {
    matches!(l, Label::Param(_) | Label::Value(_) | Label::Field(..))
}

fn summary_of(flows: &FunctionFlows) -> Summary {
    let mut s = Summary {
        returns: flows.returns.clone(),
        ..Summary::default()
    };
    for (i, after) in &flows.outs {
        // what the memory held before the call is no news to the caller
        let news = |l: &Labels| l.iter().any(|l| *l != Label::Held(*i)) || l.is_empty();
        if after.ranges().any(|(_, _, l)| news(l)) {
            s.param_outs.insert(*i, after.clone());
        }
    }
    for (from, to, labels) in &flows.shared {
        let of_params = labels.iter().filter(|l| of_param(l));
        s.param_shared
            .extend(of_params.map(|l| (l.clone(), *from, *to)));
    }
    for c in &flows.calls {
        for (pos, labels) in &c.args {
            for l in labels {
                if of_param(l) {
                    s.param_sinks
                        .insert((l.clone(), c.callee.clone(), pos.clone()));
                }
            }
        }
    }
    s
}

/// The most rounds a recursive group of functions is solved for. Summaries
/// only grow, so a group normally settles in a few rounds.
const MAX_ROUNDS: usize = 32;

/// Summarizes every function, callees before callers, and returns the
/// summaries with the flows into every call.
pub fn analyze(unit: &Unit, graph: &CallGraph) -> ProgramFlows {
    analyze_with_policy(unit, graph, &NoPolicy)
}

/// Like [`analyze`], with what the caller knows about outside functions.
pub fn analyze_with_policy(unit: &Unit, graph: &CallGraph, policy: &dyn Policy) -> ProgramFlows {
    let n = unit.functions.len();
    let mut sums = vec![Summary::default(); n];
    let mut flows = vec![FunctionFlows::default(); n];
    for scc in graph.sccs() {
        // a function that does not call itself, even indirectly, needs one
        // round; a recursive group is repeated until it settles
        let recursive = scc.len() > 1 || graph.callees(scc[0]).contains(&scc[0]);
        let rounds = if recursive { MAX_ROUNDS } else { 1 };
        // the functions that call one whose summary changed since they were looked at, with those
        let mut due: HashMap<FuncId, HashSet<FuncId>> =
            scc.iter().map(|f| (*f, HashSet::new())).collect();
        let mut callers: HashMap<FuncId, Vec<FuncId>> = HashMap::new();
        if recursive {
            for &f in &scc {
                for g in graph.callees(f) {
                    callers.entry(g).or_default().push(f);
                }
            }
        }
        let group: HashSet<FuncId> = scc.iter().copied().collect();
        let mut prepared: HashMap<FuncId, Prepared> = HashMap::new();
        for _ in 0..rounds {
            for &f in &scc {
                let Some(changed) = due.remove(&f) else {
                    continue;
                };
                let again = Again {
                    group: &group,
                    changed: &changed,
                };
                let fl = {
                    let prepared = prepared
                        .entry(f)
                        .or_insert_with(|| prepare(&unit.functions[f.index()]));
                    analyze_function(unit, f, graph, &sums, policy, prepared, again)
                };
                let mut s = summary_of(&fl);
                if recursive {
                    s.include(&sums[f.index()]);
                }
                if s != sums[f.index()] {
                    sums[f.index()] = s;
                    for c in callers.get(&f).into_iter().flatten() {
                        due.entry(*c).or_default().insert(f);
                    }
                }
                flows[f.index()] = fl;
            }
            if due.is_empty() {
                break;
            }
        }
    }
    ProgramFlows {
        summaries: sums,
        flows,
    }
}
