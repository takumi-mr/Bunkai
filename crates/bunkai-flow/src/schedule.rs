//! Which function is summarized when, on several threads.
//!
//! The result is the one of a single thread that goes through the functions in the order of
//! [`CallGraph::sccs`]: callees first, and a group of functions that call each other in rounds,
//! until no summary changes. It does not depend on the number of threads or on how long a
//! function takes. In a group, a function gets the summaries that it would find on one thread:
//! those of this round for the callees that come before it, for which it waits, and those of the
//! round before for itself and the callees after it.

use crate::callgraph::CallGraph;
use crate::ir::{FuncId, Unit};
use crate::summary::{
    Again, FunctionFlows, Policy, Prepared, ProgramFlows, Summary, analyze_function, summary_of,
};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::ops::Range;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

/// The most rounds a recursive group of functions is solved for. Summaries
/// only grow, so a group normally settles in a few rounds.
const MAX_ROUNDS: usize = 32;

/// More threads find little to do, because the large groups have long chains of calls, and every
/// function that is being solved needs memory.
const MAX_THREADS: usize = 8;

/// A thread is not worth it for fewer functions than this.
const FUNCTIONS_PER_THREAD: usize = 32;

/// How many threads to use for a unit with this many functions.
pub(crate) fn threads(functions: usize) -> usize {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    functions
        .div_ceil(FUNCTIONS_PER_THREAD)
        .clamp(1, cores.min(MAX_THREADS))
}

/// Functions that call each other in a circle, or a single one. Functions are named by their
/// place in the order of a single thread here.
struct Group {
    places: Range<usize>,
    members: Arc<HashSet<FuncId>>,
    recursive: bool,
    /// The groups that call this one.
    callers: Vec<usize>,
}

/// What does not change while the functions are solved.
struct Plan {
    order: Vec<FuncId>,
    place: Vec<usize>,
    groups: Vec<Group>,
    group_of: Vec<usize>,
    /// Per function: those of its group that call it.
    callers: Vec<Vec<usize>>,
    /// Per function: how many callees of its group come before it.
    before: Vec<usize>,
    /// Per function: the size of the longest chain of callers that waits for it.
    rank: Vec<usize>,
}

impl Plan {
    /// The plan, and per group the number of groups that it calls.
    fn new(unit: &Unit, graph: &CallGraph) -> (Plan, Vec<usize>) {
        let n = unit.functions.len();
        let mut plan = Plan {
            order: Vec::with_capacity(n),
            place: vec![0; n],
            groups: Vec::new(),
            group_of: Vec::with_capacity(n),
            callers: vec![Vec::new(); n],
            before: vec![0; n],
            rank: vec![0; n],
        };
        for scc in graph.sccs() {
            let start = plan.order.len();
            for &f in &scc {
                plan.place[f.index()] = plan.order.len();
                plan.group_of.push(plan.groups.len());
                plan.order.push(f);
            }
            plan.groups.push(Group {
                places: start..plan.order.len(),
                recursive: scc.len() > 1 || graph.callees(scc[0]).contains(&scc[0]),
                members: Arc::new(scc.into_iter().collect()),
                callers: Vec::new(),
            });
        }
        let mut calls: Vec<HashSet<usize>> = vec![HashSet::new(); plan.groups.len()];
        // callers come later, so their rank is known
        for p in (0..n).rev() {
            let f = plan.order[p];
            let blocks = &unit.functions[f.index()].blocks;
            plan.rank[p] += 1 + blocks.iter().map(|b| b.stmts.len()).sum::<usize>();
            for g in graph.callees(f) {
                let q = plan.place[g.index()];
                let (of, to) = (plan.group_of[p], plan.group_of[q]);
                if of != to {
                    if calls[of].insert(to) {
                        plan.groups[to].callers.push(of);
                    }
                } else {
                    plan.callers[q].push(p);
                    plan.before[p] += usize::from(q < p);
                }
                if q < p {
                    plan.rank[q] = plan.rank[q].max(plan.rank[p]);
                }
            }
        }
        (plan, calls.iter().map(HashSet::len).collect())
    }
}

/// One function to solve, with all that it needs to know about others.
struct Job {
    place: usize,
    /// The callees whose summary changed since the function was last looked at.
    changed: HashSet<FuncId>,
    prepared: Option<Prepared>,
    /// The summaries of the callees.
    sums: HashMap<FuncId, Arc<Summary>>,
    before: Arc<Summary>,
}

/// What came out of a [`Job`].
struct Done {
    place: usize,
    flows: FunctionFlows,
    /// The new summary, if it is another one than before.
    summary: Option<Summary>,
    prepared: Prepared,
}

struct State<'a> {
    plan: &'a Plan,
    graph: &'a CallGraph,
    /// The functions that can be solved now, the one with the longest chain of callers last.
    ready: BinaryHeap<(usize, usize)>,
    /// Per function: its summary after the last round, and that of this round if it changed.
    sums: Vec<Arc<Summary>>,
    new: Vec<Option<Arc<Summary>>>,
    flows: Vec<FunctionFlows>,
    prepared: Vec<Option<Prepared>>,
    /// Per function that has to be solved in this round and in the next: the callees that changed.
    due: Vec<Option<HashSet<FuncId>>>,
    next: Vec<Option<HashSet<FuncId>>>,
    /// Per function: the callees that come before it and are not through this round.
    waits: Vec<usize>,
    /// Per group: the groups it calls that are not finished, the functions that are not through
    /// this round, and the rounds so far.
    group_waits: Vec<usize>,
    left: Vec<usize>,
    rounds: Vec<usize>,
    groups_left: usize,
    /// A thread panicked: the others must not wait for its result.
    failed: bool,
}

impl<'a> State<'a> {
    fn new(plan: &'a Plan, graph: &'a CallGraph, group_waits: Vec<usize>) -> Self {
        let n = plan.order.len();
        let groups = plan.groups.len();
        let nothing = Arc::new(Summary::default());
        let mut state = State {
            plan,
            graph,
            ready: BinaryHeap::new(),
            sums: vec![nothing; n],
            new: vec![None; n],
            flows: vec![FunctionFlows::default(); n],
            prepared: (0..n).map(|_| None).collect(),
            due: vec![Some(HashSet::new()); n],
            next: vec![None; n],
            waits: vec![0; n],
            group_waits,
            left: vec![0; groups],
            rounds: vec![0; groups],
            groups_left: groups,
            failed: false,
        };
        for g in 0..groups {
            if state.group_waits[g] == 0 {
                state.start_round(g);
            }
        }
        state
    }

    fn start_round(&mut self, g: usize) {
        let places = self.plan.groups[g].places.clone();
        self.rounds[g] += 1;
        self.left[g] = places.len();
        self.waits[places.clone()].copy_from_slice(&self.plan.before[places.clone()]);
        let first: Vec<usize> = places.filter(|p| self.waits[*p] == 0).collect();
        self.go_on(first);
    }

    /// These functions wait for nothing any more. Those with nothing to do are through at once.
    fn go_on(&mut self, mut free: Vec<usize>) {
        while let Some(p) = free.pop() {
            if self.due[p].is_some() {
                self.ready.push((self.plan.rank[p], p));
            } else {
                self.pass(p, &mut free);
            }
        }
    }

    /// The function is through this round.
    fn pass(&mut self, p: usize, free: &mut Vec<usize>) {
        self.left[self.plan.group_of[p]] -= 1;
        for &c in self.plan.callers[p].iter().filter(|c| **c > p) {
            self.waits[c] -= 1;
            if self.waits[c] == 0 {
                free.push(c);
            }
        }
    }

    fn take(&mut self) -> Option<Job> {
        let (_, p) = self.ready.pop()?;
        let f = self.plan.order[p];
        let sums = self.graph.callees(f).into_iter().map(|g| {
            let q = self.plan.place[g.index()];
            let new = self.new[q].as_ref().filter(|_| q < p);
            (g, Arc::clone(new.unwrap_or(&self.sums[q])))
        });
        Some(Job {
            place: p,
            sums: sums.collect(),
            changed: self.due[p].take().unwrap_or_default(),
            prepared: self.prepared[p].take(),
            before: Arc::clone(&self.sums[p]),
        })
    }

    /// Takes in a result. What is not needed any more is handed back, to be dropped while no
    /// other thread waits.
    fn finish(&mut self, done: Done) -> (FunctionFlows, Vec<Prepared>) {
        let p = done.place;
        let g = self.plan.group_of[p];
        let old = std::mem::replace(&mut self.flows[p], done.flows);
        self.prepared[p] = Some(done.prepared);
        if let Some(s) = done.summary {
            self.new[p] = Some(Arc::new(s));
            for &c in &self.plan.callers[p] {
                // a function that had its turn sees the change in the next round
                let due = if c > p { &mut self.due } else { &mut self.next };
                due[c].get_or_insert_default().insert(self.plan.order[p]);
            }
        }
        let mut free = Vec::new();
        self.pass(p, &mut free);
        self.go_on(free);
        let unused = if self.left[g] == 0 {
            self.end_round(g)
        } else {
            Vec::new()
        };
        (old, unused)
    }

    fn end_round(&mut self, g: usize) -> Vec<Prepared> {
        let group = &self.plan.groups[g];
        let mut again = false;
        for p in group.places.clone() {
            if let Some(s) = self.new[p].take() {
                self.sums[p] = s;
            }
            self.due[p] = self.next[p].take();
            again |= self.due[p].is_some();
        }
        if again && self.rounds[g] < MAX_ROUNDS {
            self.start_round(g);
            return Vec::new();
        }
        self.groups_left -= 1;
        for &c in &group.callers {
            self.group_waits[c] -= 1;
            if self.group_waits[c] == 0 {
                self.start_round(c);
            }
        }
        let places = group.places.clone();
        places.filter_map(|p| self.prepared[p].take()).collect()
    }
}

/// The state, and a signal that there may be something to do.
struct Shared<'a> {
    state: Mutex<State<'a>>,
    signal: Condvar,
}

impl<'a> Shared<'a> {
    fn lock(&self) -> MutexGuard<'_, State<'a>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for a function to solve. `None` when all are finished.
    fn next(&self) -> Option<Job> {
        let mut state = self.lock();
        loop {
            if state.failed || state.groups_left == 0 {
                return None;
            }
            if let Some(job) = state.take() {
                return Some(job);
            }
            state = self
                .signal
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Wakes the other threads when this one panics. The scope then passes the panic on.
struct Alarm<'s, 'a>(&'s Shared<'a>);

impl Drop for Alarm<'_, '_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.lock().failed = true;
            self.0.signal.notify_all();
        }
    }
}

fn work(unit: &Unit, graph: &CallGraph, policy: &dyn Policy, shared: &Shared, plan: &Plan) {
    let _alarm = Alarm(shared);
    while let Some(job) = shared.next() {
        let f = plan.order[job.place];
        let group = &plan.groups[plan.group_of[job.place]];
        let mut prepared = job
            .prepared
            .unwrap_or_else(|| Prepared::new(&unit.functions[f.index()]));
        let again = Again {
            group: &group.members,
            changed: &job.changed,
        };
        let flows = analyze_function(unit, f, graph, &job.sums, policy, &mut prepared, again);
        let mut summary = summary_of(&flows);
        if group.recursive {
            summary.include(&job.before);
        }
        let done = Done {
            place: job.place,
            flows,
            summary: (summary != *job.before).then_some(summary),
            prepared,
        };
        let unused = shared.lock().finish(done);
        shared.signal.notify_all();
        drop(unused);
    }
}

/// Summarizes every function on this many threads.
pub(crate) fn run(
    unit: &Unit,
    graph: &CallGraph,
    policy: &dyn Policy,
    threads: usize,
) -> ProgramFlows {
    let (plan, group_waits) = Plan::new(unit, graph);
    let shared = Shared {
        state: Mutex::new(State::new(&plan, graph, group_waits)),
        signal: Condvar::new(),
    };
    std::thread::scope(|s| {
        let work = || work(unit, graph, policy, &shared, &plan);
        for _ in 1..threads {
            // without another thread, the others do its part
            let _ = std::thread::Builder::new().spawn_scoped(s, work);
        }
        work();
    });
    let state = shared
        .state
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let (mut sums, mut flows) = (state.sums, state.flows);
    // from the order of the plan to that of the unit
    ProgramFlows {
        summaries: plan
            .place
            .iter()
            .map(|p| Arc::unwrap_or_clone(std::mem::take(&mut sums[*p])))
            .collect(),
        flows: plan
            .place
            .iter()
            .map(|p| std::mem::take(&mut flows[*p]))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::callgraph::{CallSite, Edge, Target};
    use crate::contents::END;
    use crate::ir::{
        Callee, Function, MemRef, Operand, Place, Rvalue, ScopeKind, Stmt, StmtKind, SymbolKind,
        Terminator, VarId,
    };
    use std::time::{Duration, Instant};

    /// The order that the scheduler promises, written as plain loops.
    fn one_after_the_other(unit: &Unit, graph: &CallGraph, policy: &dyn Policy) -> ProgramFlows {
        let n = unit.functions.len();
        let nothing = Arc::new(Summary::default());
        let mut sums = vec![nothing; n];
        let mut flows = vec![FunctionFlows::default(); n];
        for scc in graph.sccs() {
            let recursive = scc.len() > 1 || graph.callees(scc[0]).contains(&scc[0]);
            let group: HashSet<FuncId> = scc.iter().copied().collect();
            let mut due: HashMap<FuncId, HashSet<FuncId>> =
                scc.iter().map(|f| (*f, HashSet::new())).collect();
            let mut prepared: HashMap<FuncId, Prepared> = HashMap::new();
            for _ in 0..if recursive { MAX_ROUNDS } else { 1 } {
                for &f in &scc {
                    let Some(changed) = due.remove(&f) else {
                        continue;
                    };
                    let callees = graph.callees(f).into_iter();
                    let seen = callees.map(|g| (g, Arc::clone(&sums[g.index()]))).collect();
                    let prepared = prepared
                        .entry(f)
                        .or_insert_with(|| Prepared::new(&unit.functions[f.index()]));
                    let again = Again {
                        group: &group,
                        changed: &changed,
                    };
                    let fl = analyze_function(unit, f, graph, &seen, policy, prepared, again);
                    let mut s = summary_of(&fl);
                    if recursive {
                        s.include(&sums[f.index()]);
                    }
                    if s != *sums[f.index()] {
                        sums[f.index()] = Arc::new(s);
                        for &c in scc.iter().filter(|c| graph.callees(**c).contains(&f)) {
                            due.entry(c).or_default().insert(f);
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
            summaries: sums.into_iter().map(Arc::unwrap_or_clone).collect(),
            flows,
        }
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            // xorshift
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    /// Functions `f(a, b)` that hand on their parameters, the memory behind the first one and
    /// values from outside. Most calls stay near, some go back, so there are groups of all sizes.
    fn program(seed: u64, n: usize) -> (Unit, CallGraph) {
        let mut r = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut unit = Unit::default();
        let scope = unit.add_scope(ScopeKind::Module, None, "m");
        let mut graph = CallGraph::new(n);
        for i in 0..n {
            let mut f = Function::new(format!("f{i}"), scope);
            f.params = ["a", "b"]
                .map(|p| unit.add_symbol(scope, p, SymbolKind::Param))
                .to_vec();
            let mem = unit.add_symbol(scope, "*a", SymbolKind::Local);
            f.pointees.push((mem, 0));
            let mut vars: Vec<VarId> = f.params.clone();
            let mut stmts = Vec::new();
            for stmt in 0..2 + r.below(6) {
                let dst = unit.add_symbol(scope, "t", SymbolKind::Local);
                let any = |r: &mut Random| Operand::Var(vars[r.below(vars.len())]);
                let from = 8 * r.below(3) as i64;
                let site = CallSite {
                    block: Function::ENTRY,
                    stmt,
                };
                let mut call = |r: &mut Random, name: String, target| {
                    graph.add(Edge::direct(FuncId(i as u32), site, target));
                    StmtKind::Call {
                        dst: Some(dst),
                        callee: Callee::Named(name),
                        args: vec![any(r), any(r)],
                        kwargs: vec![],
                        refs: vec![MemRef {
                            arg: 0,
                            var: mem,
                            from,
                            to: END,
                            exact: true,
                            only: true,
                        }],
                    }
                };
                stmts.push(Stmt::new(match r.below(6) {
                    0 => {
                        let name = format!("out{}", r.below(9));
                        call(&mut r, name.clone(), Target::External(name))
                    }
                    1 => StmtKind::Store {
                        place: Place::Memory {
                            mem,
                            from,
                            to: from + 8,
                            replace: r.below(2) == 0,
                        },
                        value: any(&mut r),
                    },
                    2 => StmtKind::Assign {
                        dst,
                        value: Rvalue::Load {
                            mem,
                            from,
                            to: from + 8,
                            exact: true,
                        },
                    },
                    k => {
                        // to a function before it, or now and then to one after it
                        let g = if k == 3 {
                            (i + r.below(12)).min(n - 1)
                        } else {
                            i.saturating_sub(1 + r.below(20))
                        };
                        call(&mut r, format!("f{g}"), Target::Func(FuncId(g as u32)))
                    }
                }));
                if !matches!(stmts[stmt].kind, StmtKind::Store { .. }) {
                    vars.push(dst);
                }
            }
            let entry = f.block_mut(Function::ENTRY);
            entry.stmts = stmts;
            entry.term = Terminator::Return(Some(Operand::Var(vars[r.below(vars.len())])));
            unit.add_function(f);
        }
        (unit, graph)
    }

    /// Takes a moment for some functions, so that the threads get out of step.
    struct Slow;

    impl Policy for Slow {
        fn is_sanitizer(&self, callee: &str) -> bool {
            if callee == "out3" {
                let start = Instant::now();
                while start.elapsed() < Duration::from_micros(20) {
                    std::thread::yield_now();
                }
            }
            false
        }
    }

    #[test]
    fn threads_do_not_change_the_result() {
        let mut largest = 0;
        for seed in 1..=8 {
            let (unit, graph) = program(seed, 40);
            largest = largest.max(graph.sccs().iter().map(Vec::len).max().unwrap());
            let expected = one_after_the_other(&unit, &graph, &Slow);
            for threads in [1, 2, 8] {
                let found = run(&unit, &graph, &Slow, threads);
                assert_eq!(found.summaries, expected.summaries, "{seed} {threads}");
                assert_eq!(found.flows, expected.flows, "{seed} {threads}");
            }
        }
        assert!(largest > 20, "{largest}");
    }

    #[test]
    fn an_empty_unit_ends() {
        let found = run(&Unit::default(), &CallGraph::new(0), &Slow, 4);
        assert!(found.flows.is_empty());
    }

    struct Panics;

    impl Policy for Panics {
        fn is_sanitizer(&self, callee: &str) -> bool {
            assert_ne!(callee, "out3");
            false
        }
    }

    /// The other threads must not wait for ever for the one that panicked.
    #[test]
    #[should_panic]
    fn a_panic_is_passed_on() {
        let (unit, graph) = program(1, 40);
        run(&unit, &graph, &Panics, 4);
    }
}
