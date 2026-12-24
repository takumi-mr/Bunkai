//! Taint analysis of native code (ADR-0069): what is known about the values that the detectors of
//! [`crate::detectors`] flagged, from the whole program.
//!
//! Those detectors look at one function, and follow a value back to an argument, a call or
//! memory. Here every function is lowered to the analysis IR ([`lower`]) and the engine of
//! `bunkai-flow` follows values through memory and calls. For each finding there are then three
//! answers: the value comes from outside (more confidence, and the way it took), it is made of
//! constants and numbers of the program (less), or this is not known (no change).

mod lower;

use crate::{Finding, IrContext, StepKind, TraceStep};
use bunkai_core::{Program, XrefKind};
use bunkai_flow::{
    CallFlow, CallGraph, Catalog, Edge, Effect, FuncId, Label, Policy, ProgramFlows, ScopeId,
    ScopeKind, SymbolKind, Target, Unit, analyze_with_policy,
};
use lower::{Goes, Lowered, UNKNOWN};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// The rules whose findings are looked at again: they ask where a string came from.
const RULES: &[&str] = &["command-injection", "format-string", "unbounded-copy"];

/// The confidence when a value from outside reaches the call.
const REACHED: f32 = 0.9;
/// The same for a copy: the program may check the length in a way that is not seen.
const REACHED_COPY: f32 = 0.85;
/// The most when the value is made of constants and numbers.
const HARMLESS: f32 = 0.2;
/// The same, when that takes every caller of the function into account.
const HARMLESS_CALLERS: f32 = 0.3;

fn catalog() -> &'static Catalog {
    static CATALOG: LazyLock<Catalog> = LazyLock::new(|| {
        Catalog::parse(include_str!("../../catalog/native.txt")).expect("the catalog is valid")
    });
    &CATALOG
}

/// The catalog, for an analysis that only looks at the calls that were flagged.
struct Flagged {
    /// `[@401000]`
    tags: HashSet<String>,
}

impl Policy for Flagged {
    fn is_sanitizer(&self, callee: &str) -> bool {
        catalog().is_sanitizer(callee)
    }

    fn effects(&self, callee: &str) -> Option<&[Effect]> {
        catalog().effects(callee)
    }

    fn is_watched(&self, callee: &str) -> bool {
        callee
            .find("[@")
            .is_some_and(|i| self.tags.contains(&callee[i..]))
            && catalog().is_watched(callee)
    }
}

/// Lowers the functions of a scan, one at a time and from several threads.
pub(crate) struct Taint {
    names: lower::Names,
}

/// One function of the program, ready for [`Taint::refine`].
pub(crate) struct Piece {
    addr: u64,
    lowered: Lowered,
}

impl Taint {
    /// `None` when no rule that needs it is wanted.
    pub(crate) fn new(prog: &Program, cwe: Option<u32>) -> Option<Taint> {
        matches!(cwe, None | Some(78 | 120 | 134)).then(|| Taint {
            names: lower::Names::new(prog),
        })
    }

    pub(crate) fn lower(&self, ctx: &IrContext<'_>) -> Piece {
        Piece {
            addr: ctx.func.addr,
            lowered: lower::lower(ctx, &self.names, catalog()),
        }
    }

    /// Puts the functions together, and says of each finding what is known about its value.
    pub(crate) fn refine(prog: &Program, pieces: Vec<Piece>, findings: &mut [Finding]) {
        if !findings.iter().any(|f| RULES.contains(&f.rule.as_str())) {
            return;
        }
        let tags = findings
            .iter()
            .filter(|f| RULES.contains(&f.rule.as_str()))
            .filter_map(|f| Some(format!("[@{:x}]", f.location.addr?)))
            .collect();
        let flagged = findings
            .iter()
            .filter(|f| RULES.contains(&f.rule.as_str()))
            .filter_map(|f| Some(prog.function_containing(f.location.addr?)?.addr))
            .collect();
        let program = Whole::new(prog, needed(pieces, flagged), &Flagged { tags });
        for f in findings
            .iter_mut()
            .filter(|f| RULES.contains(&f.rule.as_str()))
        {
            program.judge(f);
        }
    }
}

/// What is known about the value that reaches a call.
#[derive(Debug, Clone, PartialEq)]
enum Verdict {
    /// From outside: the origin, and the calls that pass it on (caller's function, address).
    Reached(String, Vec<(FuncId, u64)>),
    Harmless {
        /// it took the callers of the function to know
        callers: bool,
    },
    Unknown,
}

/// `read[@401000]` into the name and the address of the call.
fn split_tag(name: &str) -> (&str, Option<u64>) {
    match name.split_once("[@") {
        Some((n, at)) => (n, u64::from_str_radix(at.trim_end_matches(']'), 16).ok()),
        None => (name, None),
    }
}

/// The functions that can say something about the ones that were flagged: those that call them,
/// directly or not, and everything that these call.
fn needed(pieces: Vec<Piece>, flagged: Vec<u64>) -> Vec<Piece> {
    let mut callees: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
    for p in &pieces {
        for (_, goes, _) in &p.lowered.calls {
            if let Goes::To(a) = goes {
                callees.entry(p.addr).or_default().push(*a);
                callers.entry(*a).or_default().push(p.addr);
            }
        }
    }
    let closure = |from: Vec<u64>, next: &HashMap<u64, Vec<u64>>| {
        let mut seen: HashSet<u64> = from.iter().copied().collect();
        let mut work = from;
        while let Some(a) = work.pop() {
            for &b in next.get(&a).into_iter().flatten() {
                if seen.insert(b) {
                    work.push(b);
                }
            }
        }
        seen
    };
    let above = closure(flagged, &callers);
    let all = closure(above.into_iter().collect(), &callees);
    pieces
        .into_iter()
        .filter(|p| all.contains(&p.addr))
        .collect()
}

/// The functions that may be called in ways that are not in the call graph: exported ones, and
/// those whose address the code or the data holds.
fn open_functions(prog: &Program) -> HashSet<u64> {
    let mut open: HashSet<u64> = prog.bin.exports.iter().map(|e| e.addr).collect();
    for (to, refs) in &prog.xrefs_to {
        if refs.iter().any(|x| x.kind == XrefKind::Data) {
            open.insert(*to);
        }
    }
    let word = if prog.bin.info.bits == 32 { 4 } else { 8 };
    for s in prog.bin.sections.iter().filter(|s| !s.exec) {
        let mut at = s.addr.next_multiple_of(word);
        while at + word <= s.addr.saturating_add(s.file_size) {
            if let Some(p) = prog.bin.read_ptr(at)
                && prog.functions.contains_key(&p)
            {
                open.insert(p);
            }
            at += word;
        }
    }
    open
}

struct Whole<'a> {
    prog: &'a Program,
    addrs: Vec<u64>,
    flows: ProgramFlows,
    callers: HashMap<FuncId, Vec<FuncId>>,
    /// the address of each call, by its place in the analysis IR
    sites: HashMap<(FuncId, bunkai_flow::CallSite), u64>,
    /// functions that code outside the program, or through a pointer, may call as well
    open: HashSet<u64>,
    measured: HashSet<u64>,
}

impl<'a> Whole<'a> {
    fn new(prog: &'a Program, pieces: Vec<Piece>, policy: &Flagged) -> Whole<'a> {
        let id: HashMap<u64, FuncId> = pieces
            .iter()
            .enumerate()
            .map(|(i, p)| (p.addr, FuncId(i as u32)))
            .collect();
        let mut unit = Unit::default();
        let scope = unit.add_scope(ScopeKind::Module, None, "");
        debug_assert_eq!(scope, ScopeId(0));
        // the variables have no names, and are numbered from 0 in every function
        for _ in 0..pieces.iter().map(|p| p.lowered.vars).max().unwrap_or(0) {
            unit.add_symbol(scope, "", SymbolKind::Temp);
        }
        let mut graph = CallGraph::new(pieces.len());
        let mut callers: HashMap<FuncId, Vec<FuncId>> = HashMap::new();
        let mut measured = HashSet::new();
        let mut sites = HashMap::new();
        let mut addrs = Vec::with_capacity(pieces.len());
        for (i, p) in pieces.into_iter().enumerate() {
            let caller = FuncId(i as u32);
            for (site, goes, addr) in p.lowered.calls {
                sites.insert((caller, site), addr);
                let target = match goes {
                    Goes::To(a) => match id.get(&a) {
                        Some(g) => {
                            let c = callers.entry(*g).or_default();
                            if c.last() != Some(&caller) {
                                c.push(caller);
                            }
                            Target::Func(*g)
                        }
                        // it could not be lifted
                        None => Target::External(UNKNOWN.into()),
                    },
                    Goes::Outside(n) => Target::External(n),
                };
                graph.add(Edge::direct(caller, site, target));
            }
            measured.extend(p.lowered.measured);
            addrs.push(p.addr);
            unit.add_function(p.lowered.function);
        }
        let flows = analyze_with_policy(&unit, &graph, policy);
        Whole {
            open: open_functions(prog),
            prog,
            addrs,
            flows,
            callers,
            sites,
            measured,
        }
    }

    fn judge(&self, f: &mut Finding) {
        let Some(addr) = f.location.addr else { return };
        let Some(func) = self
            .prog
            .function_containing(addr)
            .and_then(|f| self.addrs.iter().position(|a| *a == f.addr))
        else {
            return;
        };
        let func = FuncId(func as u32);
        let tag = format!("[@{addr:x}]");
        let Some(sink) = self.flows.flows[func.index()]
            .calls
            .iter()
            .find(|c| c.via.is_none() && c.callee.ends_with(&tag))
        else {
            return;
        };
        let sink = sink.callee.clone();
        match self.follow(&f.rule, &sink, func, None, &mut HashSet::new()) {
            Verdict::Reached(origin, calls) => {
                // a copy whose source is measured first may well be safe
                if f.rule == "unbounded-copy" && self.measured.contains(&addr) {
                    return;
                }
                let (name, at) = split_tag(&origin);
                f.confidence = f.confidence.max(if f.rule == "unbounded-copy" {
                    REACHED_COPY
                } else {
                    REACHED
                });
                f.evidence.note = format!("a value from `{name}` reaches it: {}", f.evidence.note);
                let last = f.evidence.path.pop();
                let mut path = vec![TraceStep {
                    kind: StepKind::Source,
                    addr: at,
                    func: None,
                    func_name: None,
                    ir: None,
                    note: match at {
                        Some(_) => format!("`{name}` gives a value from outside the program"),
                        None => "an argument of the program".into(),
                    },
                }];
                path.extend(calls.into_iter().map(|(g, at)| {
                    TraceStep {
                        kind: StepKind::Call,
                        addr: Some(at).filter(|a| *a != 0),
                        func: Some(self.addrs[g.index()]),
                        func_name: self
                            .prog
                            .functions
                            .get(&self.addrs[g.index()])
                            .map(|f| f.name.clone()),
                        ir: None,
                        note: "passes the value on".into(),
                    }
                }));
                path.extend(last);
                f.evidence.path = path;
            }
            Verdict::Harmless { callers } => {
                let most = if callers { HARMLESS_CALLERS } else { HARMLESS };
                if f.confidence > most {
                    f.confidence = most;
                    f.evidence.note = format!(
                        "{} is made of constants and numbers of the program: {}",
                        if callers {
                            "what every known caller passes"
                        } else {
                            "the value"
                        },
                        f.evidence.note
                    );
                }
            }
            Verdict::Unknown => {}
        }
    }

    /// Where the value of `rule` in the call `sink` comes from, seen from `func`: the function with
    /// the call, or one that passes the value on through `via`.
    fn follow(
        &self,
        rule: &str,
        sink: &str,
        func: FuncId,
        via: Option<FuncId>,
        seen: &mut HashSet<(FuncId, Option<FuncId>)>,
    ) -> Verdict {
        if !seen.insert((func, via)) {
            // the way through a recursion adds nothing of its own
            return Verdict::Harmless { callers: true };
        }
        let mut params = false;
        let mut unknown = false;
        let mut found = false;
        let is_here = |c: &&CallFlow| c.callee == sink && c.via == via;
        for c in self.flows.flows[func.index()].calls.iter().filter(is_here) {
            for (pos, labels) in &c.args {
                if !catalog().is_sink(rule, sink, pos) {
                    continue;
                }
                found = true;
                for l in labels {
                    match l {
                        Label::Param(_) => params = true,
                        Label::Origin(o) if catalog().is_source(o) => {
                            return Verdict::Reached(o.to_string(), vec![]);
                        }
                        Label::Origin(_) => unknown = true,
                    }
                }
            }
        }
        if !params {
            return if unknown || !found {
                Verdict::Unknown
            } else {
                Verdict::Harmless {
                    callers: via.is_some(),
                }
            };
        }
        let callers = self.callers.get(&func).map_or(&[][..], Vec::as_slice);
        // any code may pass anything to a function that is reached in ways not seen here
        unknown |= callers.is_empty() || self.open.contains(&self.addrs[func.index()]);
        for &c in callers {
            match self.follow(rule, sink, c, Some(func), seen) {
                Verdict::Reached(origin, mut calls) => {
                    let site = self.flows.flows[c.index()]
                        .calls
                        .iter()
                        .find(|f| f.callee == sink && f.via == Some(func))
                        .and_then(|f| self.sites.get(&(c, f.site)));
                    calls.push((c, site.copied().unwrap_or(0)));
                    return Verdict::Reached(origin, calls);
                }
                Verdict::Harmless { .. } => {}
                Verdict::Unknown => unknown = true,
            }
        }
        if unknown {
            Verdict::Unknown
        } else {
            Verdict::Harmless { callers: true }
        }
    }
}
