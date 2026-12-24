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
use crate::dataflow::{Analysis, Direction, Liveness, solve};
use crate::ir::{
    BlockId, Callee, Const, FuncId, Function, Operand, Place, Rvalue, Stmt, StmtKind, Terminator,
    Unit, VarId,
};
use std::collections::{BTreeMap, BTreeSet};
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
}

/// The policy that knows nothing.
pub struct NoPolicy;

impl Policy for NoPolicy {}

type Env = BTreeMap<VarId, Labels>;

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
}

fn labels_of(env: &Env, o: &Operand) -> Labels {
    match o {
        Operand::Var(v) => env.get(v).cloned().unwrap_or_default(),
        Operand::Const(_) => Labels::new(),
    }
}

fn absorb(env: &mut Env, base: &Operand, labels: Labels) {
    if let Operand::Var(v) = base
        && !labels.is_empty()
    {
        env.entry(*v).or_default().extend(labels);
    }
}

impl Deps<'_> {
    fn function(&self) -> &Function {
        &self.unit.functions[self.fid.index()]
    }

    /// The effect of statement `i` of block `b`. When `rec` is given, the
    /// flows into calls are recorded.
    fn step(&self, env: &mut Env, b: BlockId, i: usize, rec: Option<&mut Vec<CallFlow>>) {
        let stmt = &self.function().block(b).stmts[i];
        match &stmt.kind {
            StmtKind::Assign { dst, value } => {
                let l = match value {
                    Rvalue::Use(a) | Rvalue::Unary { a, .. } => labels_of(env, a),
                    Rvalue::Binary { a, b, .. } => {
                        let mut l = labels_of(env, a);
                        l.extend(labels_of(env, b));
                        l
                    }
                    Rvalue::Field { base, name } => {
                        let mut l = labels_of(env, base);
                        if let Some(o) = self.policy.field_origin(name) {
                            l.insert(Label::Origin(o.as_str().into()));
                        }
                        l
                    }
                    Rvalue::Index { base, .. } => labels_of(env, base),
                    Rvalue::Global(name) => Labels::from([Label::Origin(name.as_str().into())]),
                };
                env.insert(*dst, l);
            }
            StmtKind::Store { place, value } => {
                let l = labels_of(env, value);
                match place {
                    Place::Field { base, .. } | Place::Index { base, .. } => absorb(env, base, l),
                }
            }
            StmtKind::Call {
                dst,
                callee,
                args,
                kwargs,
            } => {
                let site = CallSite { block: b, stmt: i };
                let mut arg_labels: Vec<(ArgPos, Labels)> = Vec::new();
                if let Callee::Method { recv, .. } = callee {
                    arg_labels.push((ArgPos::Recv, labels_of(env, recv)));
                }
                for (j, a) in args.iter().enumerate() {
                    arg_labels.push((ArgPos::Pos(j as u32), labels_of(env, a)));
                }
                for (name, a) in kwargs {
                    arg_labels.push((ArgPos::Kw(name.clone()), labels_of(env, a)));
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
                            self.internal(e, *g, &arg_labels, site, &mut result, &mut flows);
                        }
                        Target::External(name) => self.external(
                            name,
                            callee,
                            &shape,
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
                    env.insert(*d, result);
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
        if !clean {
            for (_, l) in arg_labels.iter().filter(|(pos, _)| !selects(pos)) {
                result.extend(l.iter().cloned());
            }
            result.insert(Label::Origin(name.into()));
        }
        flows.push(CallFlow {
            site,
            callee: name.to_string(),
            via: None,
            args: arg_labels.to_vec(),
        });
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

    fn internal(
        &self,
        e: &Edge,
        g: FuncId,
        arg_labels: &[(ArgPos, Labels)],
        site: CallSite,
        result: &mut Labels,
        flows: &mut Vec<CallFlow>,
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
        for l in &s.returns {
            match l {
                Label::Param(p) => {
                    if let Some(ls) = by_param.get(p) {
                        result.extend(ls.iter().cloned());
                    }
                }
                Label::Origin(_) => {
                    result.insert(l.clone());
                }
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
                (*p, l)
            })
            .collect()
    }

    fn join(&self, into: &mut Env, other: &Env) {
        for (v, l) in other {
            into.entry(*v).or_default().extend(l.iter().cloned());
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

fn analyze_function(
    unit: &Unit,
    fid: FuncId,
    graph: &CallGraph,
    sums: &[Summary],
    policy: &dyn Policy,
) -> FunctionFlows {
    let f = &unit.functions[fid.index()];
    let cfg = Cfg::new(f);
    // what a handler reads counts as read after every block it guards
    let live = solve(&Liveness, f, &cfg);
    let keep: Vec<BTreeSet<VarId>> = (0..cfg.len())
        .map(|b| {
            let mut k = live.after[b].clone();
            if let Some(h) = cfg.handler(BlockId(b as u32)) {
                k.extend(live.before[h.index()].iter().copied());
            }
            k
        })
        .collect();
    let deps = Deps {
        unit,
        fid,
        graph,
        sums,
        keep: &keep,
        policy,
    };
    let sol = solve(&deps, f, &cfg);
    let mut out = FunctionFlows::default();
    for &b in cfg.rpo() {
        let mut env = sol.before[b.index()].clone();
        for i in 0..f.block(b).stmts.len() {
            deps.step(&mut env, b, i, Some(&mut out.calls));
        }
        if let Terminator::Return(Some(o)) = &f.block(b).term {
            out.returns.extend(labels_of(&env, o));
        }
    }
    out
}

fn summary_of(flows: &FunctionFlows) -> Summary {
    let mut s = Summary {
        returns: flows.returns.clone(),
        ..Summary::default()
    };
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
        for _ in 0..rounds {
            let mut changed = false;
            for &f in &scc {
                let fl = analyze_function(unit, f, graph, &sums, policy);
                let s = summary_of(&fl);
                if s != sums[f.index()] {
                    sums[f.index()] = s;
                    changed = true;
                }
                flows[f.index()] = fl;
            }
            if !changed {
                break;
            }
        }
    }
    ProgramFlows {
        summaries: sums,
        flows,
    }
}
