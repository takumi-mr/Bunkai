//! Data flow between functions: what a function does with its arguments,
//! computed bottom-up over the call graph, and the flows into every call.
//!
//! The analysis does not know which functions are sources or sinks. It
//! tracks *labels*: `Param(i)` is the value of the i-th parameter and
//! `Origin(name)` is a value that came from an outside function or name
//! (`input`, `os.environ`). A later check matches the names of origins and
//! callees against a catalog of sources and sinks.
//!
//! Approximations: the analysis is flow-sensitive inside a function but does
//! not follow values stored in module-level variables, and a container
//! absorbs everything stored into it (it is never cleaned again).

use crate::callgraph::{CallGraph, CallSite, Edge, Target};
use crate::cfg::Cfg;
use crate::dataflow::{Analysis, Direction, LivenessExcept, solve};
use crate::ir::{
    BlockId, Callee, Const, FuncId, Function, MemRef, Operand, Place, Rvalue, Stmt, StmtKind,
    Terminator, Unit, VarId,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Label {
    /// The value of the parameter with this index.
    Param(u32),
    /// A value produced by an outside function or name. The name is shared,
    /// because labels are copied constantly.
    Origin(Arc<str>),
}

pub type Labels = BTreeSet<Label>;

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
    /// A parameter may reach this argument of a function outside the unit,
    /// directly or through the functions it calls: (parameter index, the
    /// qualified name of that function, its argument).
    pub param_sinks: BTreeSet<(u32, String, ArgPos)>,
    /// What the function may write into the memory that a parameter points at.
    pub param_outs: BTreeMap<u32, Labels>,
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
    pub outs: BTreeMap<u32, Labels>,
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

    /// Whether anything will look at the flows into this function. The others
    /// are not kept.
    fn is_watched(&self, _callee: &str) -> bool {
        true
    }
}

/// The policy that knows nothing.
pub struct NoPolicy;

impl Policy for NoPolicy {}

/// The labels are shared: most of them pass through a block unchanged.
type Env = BTreeMap<VarId, Rc<Labels>>;

fn add(env: &mut Env, v: VarId, labels: impl IntoIterator<Item = Label>) {
    Rc::make_mut(env.entry(v).or_default()).extend(labels);
}

struct Deps<'a> {
    unit: &'a Unit,
    fid: FuncId,
    graph: &'a CallGraph,
    sums: &'a [Summary],
    /// Per block: the variables that may still be read after it. Others are
    /// dropped at the end of the block, so that the facts stay small in a
    /// large function.
    keep: &'a [BTreeSet<VarId>],
    policy: &'a dyn Policy,
    settled: RefCell<Settled>,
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
    labels: Labels,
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
            StmtKind::Call { callee, refs, .. } => {
                if let Callee::Method { recv, .. } = callee {
                    other.extend(var_of(recv));
                }
                other.extend(refs.iter().map(|r| r.var));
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

fn absorb(env: &mut Env, base: &Operand, labels: Labels) {
    if let Operand::Var(v) = base
        && !labels.is_empty()
    {
        add(env, *v, labels);
    }
}

impl Deps<'_> {
    fn function(&self) -> &Function {
        &self.unit.functions[self.fid.index()]
    }

    fn labels_of(&self, env: &Env, o: &Operand) -> Labels {
        let Operand::Var(v) = o else {
            return Labels::new();
        };
        if let Some(s) = self.settled.borrow_mut().vars.get_mut(v) {
            s.read = true;
            return s.labels.clone();
        }
        env.get(v).map(|l| (**l).clone()).unwrap_or_default()
    }

    fn set(&self, env: &mut Env, v: VarId, labels: Labels) {
        let mut settled = self.settled.borrow_mut();
        let Some(s) = settled.vars.get_mut(&v) else {
            env.insert(v, Rc::new(labels));
            return;
        };
        let before = s.labels.len();
        s.labels.extend(labels);
        if s.read && s.labels.len() > before {
            settled.stale = true;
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
                        let mut l = self.labels_of(env, a);
                        l.extend(self.labels_of(env, b));
                        l
                    }
                    Rvalue::Field { base, name } => {
                        let mut l = self.labels_of(env, base);
                        if let Some(o) = self.policy.field_origin(name) {
                            l.insert(Label::Origin(o.as_str().into()));
                        }
                        l
                    }
                    Rvalue::Index { base, .. } => self.labels_of(env, base),
                    Rvalue::Global(name) => Labels::from([Label::Origin(name.as_str().into())]),
                };
                self.set(env, *dst, l);
            }
            StmtKind::Store { place, value } => {
                let l = self.labels_of(env, value);
                match place {
                    Place::Field { base, .. } | Place::Index { base, .. } => absorb(env, base, l),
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
                    arg_labels.push((ArgPos::Recv, self.labels_of(env, recv)));
                }
                for (j, a) in args.iter().enumerate() {
                    let mut l = self.labels_of(env, a);
                    for r in refs.iter().filter(|r| r.arg == j as u32) {
                        l.extend(env.get(&r.var).iter().flat_map(|l| l.iter().cloned()));
                    }
                    arg_labels.push((ArgPos::Pos(j as u32), l));
                }
                for (name, a) in kwargs {
                    arg_labels.push((ArgPos::Kw(name.clone()), self.labels_of(env, a)));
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
                    self.set(env, *d, result);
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
                let from: Labels = match e.from {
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
                let Some(to) = e.to else {
                    result.extend(from);
                    continue;
                };
                for r in refs.iter().filter(|r| r.arg == to) {
                    if r.whole && !e.append {
                        env.insert(r.var, Rc::new(from.clone()));
                    } else {
                        add(env, r.var, from.iter().cloned());
                    }
                }
            }
        } else if !clean {
            for r in refs {
                add(env, r.var, [Label::Origin(name.into())]);
            }
            for (_, l) in arg_labels.iter().filter(|(pos, _)| !selects(pos)) {
                result.extend(l.iter().cloned());
            }
            result.insert(Label::Origin(name.into()));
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
            absorb(env, recv, stored);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn internal(
        &self,
        e: &Edge,
        g: FuncId,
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
                by_param.entry(p).or_default().extend(l.iter().cloned());
            }
        }
        let s = &self.sums[g.index()];
        // the labels of the callee, as the caller sees them
        let seen_here = |labels: &Labels, out: &mut Labels| {
            for l in labels {
                match l {
                    Label::Param(p) => {
                        out.extend(by_param.get(p).into_iter().flatten().cloned());
                    }
                    Label::Origin(_) => {
                        out.insert(l.clone());
                    }
                }
            }
        };
        seen_here(&s.returns, result);
        for r in refs {
            if let Some(written) = s.param_outs.get(&(r.arg + shift)) {
                seen_here(written, Rc::make_mut(env.entry(r.var).or_default()));
            }
        }
        if e.constructor {
            // the new object holds what the initializer was given
            for (_, l) in arg_labels {
                result.extend(l.iter().cloned());
            }
        }
        for (p, callee, pos) in &s.param_sinks {
            if let Some(ls) = by_param.get(p) {
                flows.push(CallFlow {
                    site,
                    callee: callee.clone(),
                    via: Some(g),
                    args: vec![(pos.clone(), ls.clone())],
                });
            }
        }
    }
}

impl Analysis for Deps<'_> {
    type Fact = Env;
    const DIRECTION: Direction = Direction::Forward;

    fn bottom(&self) -> Env {
        Env::new()
    }

    fn boundary(&self) -> Env {
        self.function()
            .params
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let mut l = Labels::from([Label::Param(i as u32)]);
                if let Some(o) = self.policy.param_origin(&self.unit.symbol(*p).name) {
                    l.insert(Label::Origin(o.as_str().into()));
                }
                for (_, o) in self.function().inputs.iter().filter(|(v, _)| v == p) {
                    l.insert(Label::Origin(o.as_str().into()));
                }
                (*p, Rc::new(l))
            })
            .chain(self.function().pointees.iter().map(|(v, i)| {
                let mut l = Labels::from([Label::Param(*i)]);
                let param = self.function().params.get(*i as usize);
                for (_, o) in self
                    .function()
                    .inputs
                    .iter()
                    .filter(|(v, _)| Some(v) == param)
                {
                    l.insert(Label::Origin(o.as_str().into()));
                }
                (*v, Rc::new(l))
            }))
            .collect()
    }

    fn join(&self, into: &mut Env, other: &Env) {
        for (v, l) in other {
            match into.get_mut(v) {
                None => {
                    into.insert(*v, Rc::clone(l));
                }
                Some(have) if Rc::ptr_eq(have, l) || l.is_subset(have) => {}
                Some(have) => Rc::make_mut(have).extend(l.iter().cloned()),
            }
        }
    }

    fn transfer(&self, _f: &Function, block: BlockId, input: &Env) -> Env {
        let mut env = input.clone();
        for i in 0..self.function().block(block).stmts.len() {
            self.step(&mut env, block, i, None);
        }
        env.retain(|v, _| self.keep[block.index()].contains(v));
        env
    }
}

/// What the analysis of a function needs that does not depend on other functions.
struct Prepared {
    cfg: Cfg,
    once: HashSet<VarId>,
    keep: Vec<BTreeSet<VarId>>,
}

fn prepare(f: &Function) -> Prepared {
    let cfg = Cfg::new(f);
    // what a handler reads counts as read after every block it guards
    let once = set_once(f);
    let live = solve(&LivenessExcept(&once), f, &cfg);
    let keep: Vec<BTreeSet<VarId>> = (0..cfg.len())
        .map(|b| {
            let mut k = live.after[b].clone();
            // the caller reads this memory after the return
            k.extend(f.pointees.iter().map(|(v, _)| *v));
            if let Some(h) = cfg.handler(BlockId(b as u32)) {
                k.extend(live.before[h.index()].iter().copied());
            }
            k
        })
        .collect();
    Prepared { cfg, once, keep }
}

fn analyze_function(
    unit: &Unit,
    fid: FuncId,
    graph: &CallGraph,
    sums: &[Summary],
    policy: &dyn Policy,
    prepared: &Prepared,
) -> FunctionFlows {
    let f = &unit.functions[fid.index()];
    let Prepared { cfg, once, keep } = prepared;
    let deps = Deps {
        unit,
        fid,
        graph,
        sums,
        keep,
        policy,
        settled: RefCell::new(Settled {
            vars: once.iter().map(|v| (*v, Slot::default())).collect(),
            stale: false,
        }),
    };
    // the blocks are visited in the order of the program, so only a loop makes a second round
    // necessary
    let sol = loop {
        deps.settled.borrow_mut().stale = false;
        let sol = solve(&deps, f, cfg);
        if !deps.settled.borrow().stale {
            break sol;
        }
    };
    let mut out = FunctionFlows::default();
    for &b in cfg.rpo() {
        let mut env = sol.before[b.index()].clone();
        for i in 0..f.block(b).stmts.len() {
            deps.step(&mut env, b, i, Some(&mut out.calls));
        }
        if let Terminator::Return(o) = &f.block(b).term {
            if let Some(o) = o {
                out.returns.extend(deps.labels_of(&env, o));
            }
            for (v, i) in &f.pointees {
                out.outs
                    .entry(*i)
                    .or_default()
                    .extend(env.get(v).iter().flat_map(|l| l.iter().cloned()));
            }
        }
    }
    out
}

fn summary_of(flows: &FunctionFlows) -> Summary {
    let mut s = Summary {
        returns: flows.returns.clone(),
        ..Summary::default()
    };
    for (i, labels) in &flows.outs {
        // what the memory held before the call is no news to the caller
        let written: Labels = labels
            .iter()
            .filter(|l| **l != Label::Param(*i))
            .cloned()
            .collect();
        if !written.is_empty() {
            s.param_outs.insert(*i, written);
        }
    }
    for c in &flows.calls {
        for (pos, labels) in &c.args {
            for l in labels {
                if let Label::Param(p) = l {
                    s.param_sinks.insert((*p, c.callee.clone(), pos.clone()));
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
        // the functions that call one whose summary changed since they were looked at
        let mut due: HashSet<FuncId> = scc.iter().copied().collect();
        let mut callers: HashMap<FuncId, Vec<FuncId>> = HashMap::new();
        if recursive {
            for &f in &scc {
                for g in graph.callees(f) {
                    callers.entry(g).or_default().push(f);
                }
            }
        }
        let mut prepared: HashMap<FuncId, Prepared> = HashMap::new();
        for _ in 0..rounds {
            for &f in &scc {
                if !due.remove(&f) {
                    continue;
                }
                let fl = {
                    let prepared = prepared
                        .entry(f)
                        .or_insert_with(|| prepare(&unit.functions[f.index()]));
                    analyze_function(unit, f, graph, &sums, policy, prepared)
                };
                let s = summary_of(&fl);
                if s != sums[f.index()] {
                    sums[f.index()] = s;
                    due.extend(callers.get(&f).into_iter().flatten());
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
