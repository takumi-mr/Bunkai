//! Resolving the calls of a lowered Python unit: names imported from other
//! files of the tree, and methods through the class hierarchy. The result is
//! a call graph for `bunkai-flow`.
//!
//! Approximations:
//! - A module is found by the tail of its path: `proj/pkg/util.py` answers to
//!   `util`, `pkg.util` and `proj.pkg.util`. The first file wins when two
//!   have the same tail.
//! - The method resolution order is a left-to-right depth-first walk of the
//!   bases, not C3.
//! - Decorators are ignored: `@staticmethod` and `@classmethod` calls still
//!   bind their first argument as a receiver.
//! - The class of a receiver is found only for `self`, for the result of a
//!   constructor call (through plain copies), and for `super()`. Any other
//!   `obj.name(...)` is matched by the name alone, to a few candidates at a
//!   low confidence.

use bunkai_flow::{
    Base, CallGraph, CallSite, Callee, Edge, FuncId, Operand, Rvalue, ScopeId, ScopeKind, StmtKind,
    Target, Unit, VarId,
};
use std::collections::{HashMap, HashSet};

/// The most candidates a call matched by name alone may have; a name that
/// common says nothing.
const MAX_NAME_CANDIDATES: usize = 5;
const NAME_CONFIDENCE: f32 = 0.4;
const OVERRIDE_CONFIDENCE: f32 = 0.6;
const COPY_DEPTH: usize = 6;

enum Def {
    Copy(VarId),
    Call(FuncId, CallSite),
}

struct Linker<'u> {
    unit: &'u Unit,
    /// Every tail of a module's dotted path, to its scope.
    modules: HashMap<String, ScopeId>,
    /// The dotted path of a module and whether it is a package.
    paths: HashMap<ScopeId, (Vec<String>, bool)>,
    by_symbol: HashMap<VarId, FuncId>,
    class_of_scope: HashMap<ScopeId, FuncId>,
    /// The resolved bases of a class.
    bases: HashMap<FuncId, Vec<FuncId>>,
    subclasses: HashMap<FuncId, Vec<FuncId>>,
    methods_by_name: HashMap<String, Vec<FuncId>>,
    defs: HashMap<VarId, Vec<Def>>,
}

/// Builds the call graph of a lowered unit.
pub fn call_graph(unit: &Unit) -> CallGraph {
    let mut l = Linker {
        unit,
        modules: HashMap::new(),
        paths: HashMap::new(),
        by_symbol: HashMap::new(),
        class_of_scope: HashMap::new(),
        bases: HashMap::new(),
        subclasses: HashMap::new(),
        methods_by_name: HashMap::new(),
        defs: HashMap::new(),
    };
    l.index();
    l.link_classes();
    l.index_defs();
    let mut g = CallGraph::new(unit.functions.len());
    for (i, f) in unit.functions.iter().enumerate() {
        let fid = FuncId(i as u32);
        for (bi, b) in f.blocks.iter().enumerate() {
            for (si, s) in b.stmts.iter().enumerate() {
                if let StmtKind::Call { callee, .. } = &s.kind {
                    let site = CallSite {
                        block: bunkai_flow::BlockId(bi as u32),
                        stmt: si,
                    };
                    for e in l.resolve_call(fid, site, callee) {
                        g.add(e);
                    }
                }
            }
        }
    }
    g
}

impl Linker<'_> {
    fn is_class(&self, f: FuncId) -> bool {
        self.unit.scope(self.unit.functions[f.index()].scope).kind == ScopeKind::Class
    }

    fn module_of(&self, scope: ScopeId) -> Option<ScopeId> {
        let mut cur = Some(scope);
        while let Some(s) = cur {
            if self.unit.scope(s).kind == ScopeKind::Module {
                return Some(s);
            }
            cur = self.unit.scope(s).parent;
        }
        None
    }

    fn index(&mut self) {
        for (i, f) in self.unit.functions.iter().enumerate() {
            let fid = FuncId(i as u32);
            if let Some(sym) = f.symbol {
                self.by_symbol.entry(sym).or_insert(fid);
            }
            let sc = self.unit.scope(f.scope);
            match sc.kind {
                ScopeKind::Class => {
                    self.class_of_scope.insert(f.scope, fid);
                }
                ScopeKind::Module => {
                    let Some(file) = f.span.map(|s| s.file) else {
                        continue;
                    };
                    let path = self.unit.files[file as usize].replace('\\', "/");
                    let mut parts: Vec<String> = path
                        .split('/')
                        .filter(|p| !p.is_empty() && !p.ends_with(':'))
                        .map(str::to_string)
                        .collect();
                    let last = parts.pop().unwrap_or_default();
                    let stem = last.strip_suffix(".py").unwrap_or(&last).to_string();
                    let is_package = stem == "__init__";
                    if !is_package {
                        parts.push(stem);
                    }
                    for k in 0..parts.len() {
                        self.modules.entry(parts[k..].join(".")).or_insert(f.scope);
                    }
                    self.paths.insert(f.scope, (parts, is_package));
                }
                _ => {}
            }
        }
        // methods, by name
        for (i, f) in self.unit.functions.iter().enumerate() {
            let sc = self.unit.scope(f.scope);
            if sc.kind == ScopeKind::Function
                && let Some(p) = sc.parent
                && self.unit.scope(p).kind == ScopeKind::Class
                && f.name != "<lambda>"
            {
                self.methods_by_name
                    .entry(f.name.clone())
                    .or_default()
                    .push(FuncId(i as u32));
            }
        }
    }

    fn link_classes(&mut self) {
        let mut resolved: Vec<(FuncId, Vec<FuncId>)> = Vec::new();
        for (i, f) in self.unit.functions.iter().enumerate() {
            if f.bases.is_empty() {
                continue;
            }
            let module = self.module_of(f.scope);
            let list = f
                .bases
                .iter()
                .filter_map(|b| match b {
                    Base::Symbol(v) => self.by_symbol.get(v).copied(),
                    Base::Qualified(q) => module.and_then(|m| self.resolve_qualified(m, q)),
                    Base::Unknown => None,
                })
                .filter(|c| self.is_class(*c))
                .collect();
            resolved.push((FuncId(i as u32), list));
        }
        for (c, bs) in resolved {
            for b in &bs {
                self.subclasses.entry(*b).or_default().push(c);
            }
            self.bases.insert(c, bs);
        }
    }

    fn index_defs(&mut self) {
        for (i, f) in self.unit.functions.iter().enumerate() {
            let fid = FuncId(i as u32);
            for (bi, b) in f.blocks.iter().enumerate() {
                for (si, s) in b.stmts.iter().enumerate() {
                    match &s.kind {
                        StmtKind::Assign {
                            dst,
                            value: Rvalue::Use(Operand::Var(w)),
                        } => self.defs.entry(*dst).or_default().push(Def::Copy(*w)),
                        StmtKind::Call { dst: Some(d), .. } => {
                            self.defs.entry(*d).or_default().push(Def::Call(
                                fid,
                                CallSite {
                                    block: bunkai_flow::BlockId(bi as u32),
                                    stmt: si,
                                },
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // ---- names across files ----

    /// The function or class a qualified name written in `module` stands
    /// for, when the tree defines it.
    fn resolve_qualified(&self, module: ScopeId, q: &str) -> Option<FuncId> {
        let parts: Vec<String> = if let Some(rest) = q.strip_prefix('.') {
            let mut level = 1;
            let mut r = rest;
            while let Some(x) = r.strip_prefix('.') {
                level += 1;
                r = x;
            }
            let (comps, is_pkg) = self.paths.get(&module)?;
            let mut pkg = if *is_pkg {
                comps.clone()
            } else {
                comps[..comps.len().saturating_sub(1)].to_vec()
            };
            for _ in 1..level {
                pkg.pop();
            }
            pkg.extend(r.split('.').filter(|s| !s.is_empty()).map(str::to_string));
            pkg
        } else {
            q.split('.').map(str::to_string).collect()
        };
        // the longest prefix that names a module, the rest is a member
        for k in (1..parts.len()).rev() {
            if let Some(&m) = self.modules.get(&parts[..k].join(".")) {
                return self.member(m, &parts[k..]);
            }
        }
        None
    }

    fn member(&self, scope: ScopeId, parts: &[String]) -> Option<FuncId> {
        let v = self.unit.declared(scope, &parts[0])?;
        let g = *self.by_symbol.get(&v)?;
        match parts.len() {
            1 => Some(g),
            2 if self.is_class(g) => self.lookup_method(g, &parts[1]),
            _ => None,
        }
    }

    // ---- classes ----

    /// The method `name` of a class, or of the first base that has it.
    fn lookup_method(&self, class: FuncId, name: &str) -> Option<FuncId> {
        let mut seen = HashSet::new();
        self.lookup_method_in(class, name, &mut seen)
    }

    fn lookup_method_in(
        &self,
        class: FuncId,
        name: &str,
        seen: &mut HashSet<FuncId>,
    ) -> Option<FuncId> {
        if !seen.insert(class) {
            return None;
        }
        let scope = self.unit.functions[class.index()].scope;
        if let Some(v) = self.unit.declared(scope, name)
            && let Some(&g) = self.by_symbol.get(&v)
        {
            return Some(g);
        }
        self.bases
            .get(&class)?
            .iter()
            .find_map(|b| self.lookup_method_in(*b, name, seen))
    }

    /// Methods named `name` in the subclasses of `class` (overrides).
    fn overrides(&self, class: FuncId, name: &str) -> Vec<FuncId> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut work = vec![class];
        while let Some(c) = work.pop() {
            for &s in self.subclasses.get(&c).into_iter().flatten() {
                if !seen.insert(s) {
                    continue;
                }
                let scope = self.unit.functions[s.index()].scope;
                if let Some(v) = self.unit.declared(scope, name)
                    && let Some(&g) = self.by_symbol.get(&v)
                {
                    out.push(g);
                }
                work.push(s);
            }
        }
        out
    }

    // ---- values ----

    /// The functions and classes a variable may hold, through plain copies.
    fn function_values(&self, v: VarId, depth: usize) -> Vec<FuncId> {
        if let Some(&g) = self.by_symbol.get(&v) {
            return vec![g];
        }
        if depth == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for d in self.defs.get(&v).into_iter().flatten() {
            if let Def::Copy(w) = d {
                out.extend(self.function_values(*w, depth - 1));
            }
        }
        out
    }

    /// The function or class a callee names.
    fn callee_functions(&self, caller: FuncId, callee: &Callee) -> Vec<FuncId> {
        match callee {
            Callee::Named(q) => {
                let f = &self.unit.functions[caller.index()];
                self.module_of(f.scope)
                    .and_then(|m| self.resolve_qualified(m, q))
                    .into_iter()
                    .collect()
            }
            Callee::Value(Operand::Var(v)) => self.function_values(*v, COPY_DEPTH),
            _ => Vec::new(),
        }
    }

    /// The classes a receiver may be an instance of.
    fn instance_classes(&self, v: VarId, depth: usize) -> Vec<FuncId> {
        if depth == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for d in self.defs.get(&v).into_iter().flatten() {
            match d {
                Def::Copy(w) => out.extend(self.instance_classes(*w, depth - 1)),
                Def::Call(fid, site) => {
                    let f = &self.unit.functions[fid.index()];
                    if let StmtKind::Call { callee, .. } =
                        &f.block(site.block).stmts[site.stmt].kind
                    {
                        out.extend(
                            self.callee_functions(*fid, callee)
                                .into_iter()
                                .filter(|c| self.is_class(*c)),
                        );
                    }
                }
            }
        }
        out
    }

    /// For a method's first parameter: the class the method belongs to.
    fn self_class(&self, caller: FuncId, v: VarId) -> Option<FuncId> {
        let f = &self.unit.functions[caller.index()];
        if f.params.first() != Some(&v) {
            return None;
        }
        let parent = self.unit.scope(f.scope).parent?;
        self.class_of_scope.get(&parent).copied()
    }

    /// Whether a receiver is `super()`: the class of the method it is in.
    fn super_class(&self, caller: FuncId, v: VarId) -> Option<FuncId> {
        let is_super = self.defs.get(&v).into_iter().flatten().any(|d| {
            let Def::Call(fid, site) = d else {
                return false;
            };
            matches!(
                &self.unit.functions[fid.index()].block(site.block).stmts[site.stmt].kind,
                StmtKind::Call { callee: Callee::Named(n), .. } if n == "super"
            )
        });
        if !is_super {
            return None;
        }
        let f = &self.unit.functions[caller.index()];
        let parent = self.unit.scope(f.scope).parent?;
        self.class_of_scope.get(&parent).copied()
    }

    // ---- calls ----

    fn resolve_call(&self, caller: FuncId, site: CallSite, callee: &Callee) -> Vec<Edge> {
        let mut out = Vec::new();
        match callee {
            Callee::Method { recv, name } => self.method_edges(caller, site, recv, name, &mut out),
            _ => {
                for g in self.callee_functions(caller, callee) {
                    self.function_edge(caller, site, g, 1.0, &mut out);
                }
            }
        }
        out
    }

    /// An edge to a function, or to the initializer of a class.
    fn function_edge(
        &self,
        caller: FuncId,
        site: CallSite,
        g: FuncId,
        confidence: f32,
        out: &mut Vec<Edge>,
    ) {
        if self.is_class(g) {
            if let Some(init) = self.lookup_method(g, "__init__") {
                let mut e = Edge::direct(caller, site, Target::Func(init));
                e.confidence = confidence;
                e.bound = true;
                e.constructor = true;
                out.push(e);
            }
        } else {
            let mut e = Edge::direct(caller, site, Target::Func(g));
            e.confidence = confidence;
            out.push(e);
        }
    }

    fn method_edges(
        &self,
        caller: FuncId,
        site: CallSite,
        recv: &Operand,
        name: &str,
        out: &mut Vec<Edge>,
    ) {
        let bound = |g: FuncId, confidence: f32| {
            let mut e = Edge::direct(caller, site, Target::Func(g));
            e.confidence = confidence;
            e.bound = true;
            e
        };
        let Operand::Var(v) = recv else {
            return;
        };
        let mut classes: Vec<(FuncId, bool)> = Vec::new();
        if let Some(c) = self.self_class(caller, *v) {
            classes.push((c, true));
        }
        if let Some(c) = self.super_class(caller, *v) {
            // `super().m()` starts at the bases
            for b in self.bases.get(&c).into_iter().flatten() {
                if let Some(m) = self.lookup_method(*b, name) {
                    out.push(bound(m, 0.9));
                }
            }
            return;
        }
        for c in self.instance_classes(*v, COPY_DEPTH) {
            classes.push((c, false));
        }
        if !classes.is_empty() {
            let mut seen = HashSet::new();
            for (c, virtual_call) in classes {
                if let Some(m) = self.lookup_method(c, name)
                    && seen.insert(m)
                {
                    out.push(bound(m, if virtual_call { 0.9 } else { 1.0 }));
                }
                for m in self.overrides(c, name) {
                    if seen.insert(m) {
                        out.push(bound(m, OVERRIDE_CONFIDENCE));
                    }
                }
            }
            return;
        }
        // the receiver is unknown: methods of that name, if there are few
        if let Some(ms) = self.methods_by_name.get(name)
            && ms.len() <= MAX_NAME_CANDIDATES
        {
            for m in ms {
                out.push(bound(*m, NAME_CONFIDENCE));
            }
        }
    }
}
