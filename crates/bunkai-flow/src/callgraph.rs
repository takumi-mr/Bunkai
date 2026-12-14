//! The call graph of a unit: who calls whom, from which call site, and how
//! sure the front end is. The front end resolves the calls (it knows the
//! language) and adds the edges; this module keeps them and orders the
//! functions for a bottom-up analysis.

use crate::ir::{BlockId, FuncId};
use std::collections::{BTreeSet, HashMap};

/// What a call may reach.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Target {
    /// A function of the unit.
    Func(FuncId),
    /// A function outside the unit, by qualified name (`os.system`). A method
    /// whose receiver is unknown is written `.name`.
    External(String),
    /// A call nothing is known about.
    Unknown,
}

/// A call statement: the index of the statement in its block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallSite {
    pub block: BlockId,
    pub stmt: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Edge {
    pub caller: FuncId,
    pub site: CallSite,
    pub target: Target,
    /// 1.0 for a direct call to a known function, lower for a target picked
    /// among several candidates (a method found by name).
    pub confidence: f32,
    /// The callee's first parameter receives the receiver of a method call,
    /// so positional arguments start at its second parameter.
    pub bound: bool,
    /// The call creates an object: the callee is its initializer, and the
    /// receiver is the new object.
    pub constructor: bool,
}

impl Edge {
    /// An ordinary call with full confidence.
    pub fn direct(caller: FuncId, site: CallSite, target: Target) -> Self {
        Edge {
            caller,
            site,
            target,
            confidence: 1.0,
            bound: false,
            constructor: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CallGraph {
    functions: usize,
    edges: Vec<Edge>,
    from: Vec<Vec<usize>>,
    at: HashMap<(FuncId, CallSite), Vec<usize>>,
}

impl CallGraph {
    pub fn new(functions: usize) -> Self {
        CallGraph {
            functions,
            edges: Vec::new(),
            from: vec![Vec::new(); functions],
            at: HashMap::new(),
        }
    }

    pub fn add(&mut self, e: Edge) {
        let i = self.edges.len();
        self.from[e.caller.index()].push(i);
        self.at.entry((e.caller, e.site)).or_default().push(i);
        self.edges.push(e);
    }

    /// A graph with only the edges at or above `min` confidence. A call
    /// matched by name alone says little, and a graph that includes it
    /// joins functions that have nothing to do with each other.
    pub fn with_min_confidence(&self, min: f32) -> CallGraph {
        let mut g = CallGraph::new(self.functions);
        for e in self.edges.iter().filter(|e| e.confidence >= min) {
            g.add(e.clone());
        }
        g
    }

    pub fn edges(&self) -> &[Edge] {
        &self.edges
    }

    /// The edges leaving a function.
    pub fn edges_from(&self, f: FuncId) -> impl Iterator<Item = &Edge> {
        self.from[f.index()].iter().map(|&i| &self.edges[i])
    }

    /// The edges of one call site (several when the target is ambiguous).
    pub fn edges_at(&self, f: FuncId, site: CallSite) -> Vec<&Edge> {
        self.at
            .get(&(f, site))
            .map(|v| v.iter().map(|&i| &self.edges[i]).collect())
            .unwrap_or_default()
    }

    /// The functions of the unit that `f` may call.
    pub fn callees(&self, f: FuncId) -> BTreeSet<FuncId> {
        self.edges_from(f)
            .filter_map(|e| match e.target {
                Target::Func(g) => Some(g),
                _ => None,
            })
            .collect()
    }

    /// The functions of the unit that may call `f`.
    pub fn callers(&self, f: FuncId) -> BTreeSet<FuncId> {
        self.edges
            .iter()
            .filter(|e| e.target == Target::Func(f))
            .map(|e| e.caller)
            .collect()
    }

    /// The strongly connected components, callees before callers. A
    /// component of several functions (or one that calls itself) is
    /// recursion. Every function is in exactly one component.
    pub fn sccs(&self) -> Vec<Vec<FuncId>> {
        let n = self.functions;
        let succ: Vec<Vec<usize>> = (0..n)
            .map(|v| {
                self.callees(FuncId(v as u32))
                    .into_iter()
                    .map(FuncId::index)
                    .collect()
            })
            .collect();
        let mut index = vec![usize::MAX; n];
        let mut low = vec![0usize; n];
        let mut on_stack = vec![false; n];
        let mut stack: Vec<usize> = Vec::new();
        let mut out = Vec::new();
        let mut counter = 0;
        for root in 0..n {
            if index[root] != usize::MAX {
                continue;
            }
            index[root] = counter;
            low[root] = counter;
            counter += 1;
            stack.push(root);
            on_stack[root] = true;
            let mut call: Vec<(usize, usize)> = vec![(root, 0)];
            while let Some(&(v, i)) = call.last() {
                if let Some(&w) = succ[v].get(i) {
                    call.last_mut().expect("the stack is not empty").1 += 1;
                    if index[w] == usize::MAX {
                        index[w] = counter;
                        low[w] = counter;
                        counter += 1;
                        stack.push(w);
                        on_stack[w] = true;
                        call.push((w, 0));
                    } else if on_stack[w] {
                        low[v] = low[v].min(index[w]);
                    }
                } else {
                    if low[v] == index[v] {
                        let mut scc = Vec::new();
                        while let Some(w) = stack.pop() {
                            on_stack[w] = false;
                            scc.push(FuncId(w as u32));
                            if w == v {
                                break;
                            }
                        }
                        scc.sort();
                        out.push(scc);
                    }
                    call.pop();
                    if let Some(&(p, _)) = call.last() {
                        low[p] = low[p].min(low[v]);
                    }
                }
            }
        }
        out
    }
}
