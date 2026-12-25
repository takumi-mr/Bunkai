//! Program model produced by auto-analysis. The analysis itself is a pipeline
//! of [`AnalysisPass`](crate::plugin::AnalysisPass) plugins (see [`crate::passes`]).

use crate::disasm::Insn;
use crate::loader::Binary;
use crate::plugin::{ArchPlugin, CodeDecoder, PluginRegistry};
use crate::strings::{self, StringEntry};
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub insns: Vec<Insn>,
    pub succs: Vec<u64>,
    /// where an exception raised in this block continues
    #[serde(default)]
    pub handlers: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Function {
    pub addr: u64,
    pub name: String,
    /// sum of instruction sizes
    pub size: u64,
    pub blocks: Vec<BasicBlock>,
    /// direct callees
    pub calls: Vec<u64>,
    /// this function only jumps to an import (PLT / IAT thunk / Mach-O stub)
    pub thunk_of: Option<String>,
    /// the indirect jumps that are `switch` tables, by the address of the jump
    #[serde(default)]
    pub jump_tables: BTreeMap<u64, crate::disasm::JumpTable>,
    /// the indirect jumps given the targets a run reached, by the address of the jump:
    /// only in a copy made for decompiling ([`Program::with_observed`], ADR-0062)
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub observed: BTreeMap<u64, Vec<u64>>,
}

impl Function {
    pub fn insns(&self) -> impl Iterator<Item = &Insn> {
        self.blocks.iter().flat_map(|b| b.insns.iter())
    }
    pub fn insn_count(&self) -> usize {
        self.blocks.iter().map(|b| b.insns.len()).sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum XrefKind {
    Call,
    Jump,
    Data,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Xref {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
    /// function containing `from`
    pub func: Option<u64>,
}

pub struct Program {
    pub bin: Binary,
    pub functions: BTreeMap<u64, Function>,
    pub xrefs_to: HashMap<u64, Vec<Xref>>,
    pub xrefs_from: HashMap<u64, Vec<Xref>>,
    /// auto-generated labels (symbols, imports, functions)
    pub labels: HashMap<u64, String>,
    pub strings: Vec<StringEntry>,
    string_at: HashMap<u64, usize>,
    /// exception handler address -> indices into `bin.handlers`
    catches: HashMap<u64, Vec<usize>>,
    /// instruction address -> owning function
    insn_owner: BTreeMap<u64, u64>,
    arch: Arc<dyn ArchPlugin>,
    /// Results of analysis passes, by artifact name.
    pub artifacts: Artifacts,
    /// How long each pass of this program took, in the order they ran. A program that was
    /// restored from a snapshot has none.
    pub pass_times: Vec<(String, std::time::Duration)>,
}

/// Watches the passes of a run: which one starts, which one ends, and whether to stop.
///
/// The observer is called on the thread that runs the passes, between passes; a pass
/// itself is not interrupted. A run that is stopped ends with [`CANCELLED`].
pub trait PassObserver {
    /// the pass is about to run
    fn started(&self, _pass: &str) {}
    /// the pass ran, and took this long
    fn finished(&self, _pass: &str, _elapsed: std::time::Duration) {}
    /// the pass did not run, as its results were there already
    fn skipped(&self, _pass: &str) {}
    /// should the run stop before the next pass?
    fn cancelled(&self) -> bool {
        false
    }
}

/// The error of a run that an observer stopped.
pub const CANCELLED: &str = "cancelled";

struct NoObserver;
impl PassObserver for NoObserver {}

/// Built-in pass output. The loader image and on-demand artifacts are created on open.
#[derive(Serialize, Deserialize)]
pub struct AnalysisSnapshot<'a> {
    functions: Cow<'a, BTreeMap<u64, Function>>,
    xrefs_to: Cow<'a, HashMap<u64, Vec<Xref>>>,
    xrefs_from: Cow<'a, HashMap<u64, Vec<Xref>>>,
    labels: Cow<'a, HashMap<u64, String>>,
    insn_owner: Cow<'a, BTreeMap<u64, u64>>,
}

/// Named results of analysis passes and on-demand analyses.
///
/// Built-in results live in `Program`'s own fields and are only *marked* here;
/// plugin results (an LLVM module, a decompiled AST...) are stored as values.
#[derive(Default)]
pub struct Artifacts {
    present: std::collections::BTreeSet<String>,
    values: HashMap<String, Box<dyn Any + Send + Sync>>,
    shared: std::sync::Mutex<HashMap<String, SharedArtifact>>,
}

type SharedArtifact = Arc<std::sync::OnceLock<Arc<dyn Any + Send + Sync>>>;

impl Artifacts {
    pub fn has(&self, name: &str) -> bool {
        self.present.contains(name)
    }
    /// Record that `name` has been produced.
    pub fn mark(&mut self, name: &str) {
        self.present.insert(name.to_string());
    }
    pub fn insert<T: Any + Send + Sync>(&mut self, name: &str, value: T) {
        self.mark(name);
        self.values.insert(name.to_string(), Box::new(value));
    }
    pub fn get<T: Any>(&self, name: &str) -> Option<&T> {
        self.values.get(name)?.downcast_ref()
    }
    pub fn get_mut<T: Any>(&mut self, name: &str) -> Option<&mut T> {
        self.values.get_mut(name)?.downcast_mut()
    }
    /// Initialize an on-demand artifact once for readers of this program.
    /// On-demand artifacts do not mark any pass as completed.
    /// Each shared artifact name must always be used with the same type.
    pub fn get_or_init_shared<T: Any + Send + Sync>(
        &self,
        name: &str,
        init: impl FnOnce() -> T,
    ) -> Arc<T> {
        let slot = Arc::clone(
            self.shared
                .lock()
                .unwrap()
                .entry(name.to_string())
                .or_default(),
        );
        Arc::clone(slot.get_or_init(|| Arc::new(init())))
            .downcast()
            .unwrap_or_else(|_| panic!("shared artifact `{name}` has a different type"))
    }
    /// Forget a pass-produced or on-demand artifact.
    pub fn invalidate(&mut self, name: &str) {
        self.present.remove(name);
        self.values.remove(name);
        self.shared.get_mut().unwrap().remove(name);
    }
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.present.iter().map(String::as_str)
    }

    fn clear_shared(&mut self) {
        self.shared.get_mut().unwrap().clear();
    }
}

impl Program {
    /// The architecture plugin that decoded this program.
    pub fn arch_plugin(&self) -> &dyn ArchPlugin {
        self.arch.as_ref()
    }

    /// Analyze with the built-in plugins.
    pub fn analyze(bin: Binary) -> Result<Program, String> {
        Program::analyze_with(bin, PluginRegistry::global())
    }

    /// Analyze with the architecture plugin and all passes of `registry`.
    pub fn analyze_with(bin: Binary, registry: &PluginRegistry) -> Result<Program, String> {
        let mut p = Program::new(bin, registry)?;
        p.run_passes(registry, None)?;
        Ok(p)
    }

    /// Borrow the built-in analysis results for serialization without cloning the CFGs.
    pub fn analysis_snapshot(&self) -> AnalysisSnapshot<'_> {
        AnalysisSnapshot {
            functions: Cow::Borrowed(&self.functions),
            xrefs_to: Cow::Borrowed(&self.xrefs_to),
            xrefs_from: Cow::Borrowed(&self.xrefs_from),
            labels: Cow::Borrowed(&self.labels),
            insn_owner: Cow::Borrowed(&self.insn_owner),
        }
    }

    /// Restore built-in pass results for the same binary and analysis version.
    pub fn from_analysis_snapshot(
        bin: Binary,
        snapshot: AnalysisSnapshot<'static>,
    ) -> Result<Self, String> {
        let registry = PluginRegistry::global();
        let mut p = Self::new(bin, registry)?;
        p.functions = snapshot.functions.into_owned();
        p.xrefs_to = snapshot.xrefs_to.into_owned();
        p.xrefs_from = snapshot.xrefs_from.into_owned();
        p.labels = snapshot.labels.into_owned();
        p.insn_owner = snapshot.insn_owner.into_owned();
        for pass in registry.passes() {
            for artifact in pass.provides() {
                p.artifacts.mark(artifact);
            }
        }
        Ok(p)
    }

    /// Run the passes needed for `goals` (all when `None`) in dependency order,
    /// skipping passes whose artifacts are all present already.
    pub fn run_passes(
        &mut self,
        registry: &PluginRegistry,
        goals: Option<&[&str]>,
    ) -> Result<(), String> {
        self.run_passes_observed(registry, goals, &NoObserver)
    }

    /// [`Program::run_passes`], told of each pass and able to stop between them.
    pub fn run_passes_observed(
        &mut self,
        registry: &PluginRegistry,
        goals: Option<&[&str]>,
        observer: &dyn PassObserver,
    ) -> Result<(), String> {
        for pass in registry.pipeline(goals)? {
            let name = pass.info().name;
            let provides = pass.provides();
            if !provides.is_empty() && provides.iter().all(|a| self.artifacts.has(a)) {
                observer.skipped(&name);
                continue;
            }
            if observer.cancelled() {
                return Err(CANCELLED.to_string());
            }
            observer.started(&name);
            let start = std::time::Instant::now();
            self.artifacts.clear_shared();
            pass.run(self).map_err(|e| format!("{name}: {e}"))?;
            for a in provides {
                self.artifacts.mark(a);
            }
            let elapsed = start.elapsed();
            self.pass_times.push((name.clone(), elapsed));
            observer.finished(&name, elapsed);
        }
        Ok(())
    }

    /// [`Program::analyze_with`], told of each pass and able to stop between them.
    pub fn analyze_observed(
        bin: Binary,
        registry: &PluginRegistry,
        observer: &dyn PassObserver,
    ) -> Result<Program, String> {
        Program::analyze_goals(bin, registry, None, observer)
    }

    /// [`Program::analyze_observed`] with only the passes that the artifacts `goals` need (all
    /// passes when `None`).
    pub fn analyze_goals(
        bin: Binary,
        registry: &PluginRegistry,
        goals: Option<&[&str]>,
        observer: &dyn PassObserver,
    ) -> Result<Program, String> {
        let mut p = Program::new(bin, registry)?;
        p.run_passes_observed(registry, goals, observer)?;
        Ok(p)
    }

    /// The artifacts that the passes called `names` provide. A name that no pass has is an error.
    pub fn artifacts_of(
        registry: &PluginRegistry,
        names: &[String],
    ) -> Result<Vec<String>, String> {
        let mut out: Vec<String> = vec![];
        for name in names {
            let pass = registry
                .passes()
                .iter()
                .find(|p| p.info().name == *name)
                .ok_or_else(|| {
                    let known: Vec<String> =
                        registry.passes().iter().map(|p| p.info().name).collect();
                    format!(
                        "no pass named `{name}` (the passes are {})",
                        known.join(", ")
                    )
                })?;
            for a in pass.provides() {
                if !out.iter().any(|x| x == a) {
                    out.push(a.to_string());
                }
            }
        }
        Ok(out)
    }

    /// An unanalyzed program (strings extracted, nothing else).
    pub fn new(bin: Binary, registry: &PluginRegistry) -> Result<Program, String> {
        let arch = registry
            .arch_plugin(bin.info.arch)
            .ok_or_else(|| format!("no architecture plugin for {}", bin.info.arch))?;
        // fail early if the decoder cannot be built
        arch.decoder(&bin)?;
        let strings = strings::extract(&bin, 4);
        let string_at = strings
            .iter()
            .enumerate()
            .map(|(i, s)| (s.addr, i))
            .collect();
        let mut catches: HashMap<u64, Vec<usize>> = HashMap::new();
        for (k, h) in bin.handlers.iter().enumerate() {
            catches.entry(h.target).or_default().push(k);
        }
        Ok(Program {
            bin,
            functions: BTreeMap::new(),
            xrefs_to: HashMap::new(),
            xrefs_from: HashMap::new(),
            labels: HashMap::new(),
            strings,
            string_at,
            catches,
            insn_owner: BTreeMap::new(),
            arch,
            artifacts: Artifacts::default(),
            pass_times: vec![],
        })
    }

    pub fn arch(&self) -> &Arc<dyn ArchPlugin> {
        &self.arch
    }

    /// A fresh instruction decoder for this program's architecture.
    pub fn decoder(&self) -> Result<Box<dyn CodeDecoder>, String> {
        self.arch.decoder(&self.bin)
    }

    /// Add (or replace) a function and index its instructions.
    pub fn add_function(&mut self, func: Function) {
        self.artifacts.clear_shared();
        for b in &func.blocks {
            for i in &b.insns {
                self.insn_owner.entry(i.addr).or_insert(func.addr);
            }
        }
        self.functions.insert(func.addr, func);
    }

    /// Remove the function that starts at `addr`, and what was indexed from its instructions.
    pub fn remove_function(&mut self, addr: u64) -> Option<Function> {
        self.artifacts.clear_shared();
        let f = self.functions.remove(&addr)?;
        for i in f.blocks.iter().flat_map(|b| &b.insns) {
            if self.insn_owner.get(&i.addr) == Some(&addr) {
                self.insn_owner.remove(&i.addr);
            }
        }
        Some(f)
    }

    /// The user says a function starts at `addr` (or that the one there is another one): the
    /// function is found again, and the passes that depend on the functions are made
    /// again, and only those. Returns the names of the passes that ran.
    pub fn define_function(
        &mut self,
        registry: &PluginRegistry,
        addr: u64,
        observer: &dyn PassObserver,
    ) -> Result<Vec<String>, String> {
        crate::passes::functions::define(self, addr)?;
        self.rerun_dependents(registry, "functions", observer)
    }

    /// The user says no function starts at `addr`; see [`Program::define_function`].
    pub fn undefine_function(
        &mut self,
        registry: &PluginRegistry,
        addr: u64,
        observer: &dyn PassObserver,
    ) -> Result<Vec<String>, String> {
        self.remove_function(addr)
            .ok_or_else(|| format!("no function starts at 0x{addr:x}"))?;
        self.rerun_dependents(registry, "functions", observer)
    }

    /// Make the edits of an earlier session again: `(address, defined)` in the order they
    /// were made. One that cannot be made now (the file differs) is left out. The passes
    /// that depend on the functions run once, at the end.
    pub fn replay_function_edits(
        &mut self,
        registry: &PluginRegistry,
        edits: &[(u64, bool)],
        observer: &dyn PassObserver,
    ) -> Result<Vec<String>, String> {
        if edits.is_empty() {
            return Ok(vec![]);
        }
        for &(addr, defined) in edits {
            if defined {
                let _ = crate::passes::functions::define(self, addr);
            } else {
                self.remove_function(addr);
            }
        }
        self.rerun_dependents(registry, "functions", observer)
    }

    /// The names of the passes that depend on `artifact`, directly or not.
    pub fn dependents(registry: &PluginRegistry, artifact: &str) -> Vec<String> {
        let mut stale: std::collections::BTreeSet<String> = [artifact.to_string()].into();
        let mut out: Vec<String> = vec![];
        loop {
            let mut grew = false;
            for pass in registry.passes() {
                let name = pass.info().name;
                if out.contains(&name) || !pass.requires().iter().any(|r| stale.contains(*r)) {
                    continue;
                }
                stale.extend(pass.provides().iter().map(|a| a.to_string()));
                out.push(name);
                grew = true;
            }
            if !grew {
                return out;
            }
        }
    }

    /// Forget what the passes that depend on `artifact` made, and make it again.
    fn rerun_dependents(
        &mut self,
        registry: &PluginRegistry,
        artifact: &str,
        observer: &dyn PassObserver,
    ) -> Result<Vec<String>, String> {
        let stale = Program::dependents(registry, artifact);
        // only what was made before is made again: a pass that was left out stays out
        let mut goals: Vec<String> = vec![];
        for pass in registry.passes() {
            if stale.contains(&pass.info().name) {
                for a in pass.provides() {
                    if self.artifacts.has(a) {
                        goals.push(a.to_string());
                    }
                    self.artifacts.invalidate(a);
                }
            }
        }
        self.artifacts.clear_shared();
        let before = self.pass_times.len();
        let goals: Vec<&str> = goals.iter().map(String::as_str).collect();
        self.run_passes_observed(registry, Some(&goals), observer)?;
        Ok(self.pass_times[before..]
            .iter()
            .map(|(n, _)| n.clone())
            .collect())
    }

    pub fn add_xref(&mut self, x: Xref) {
        self.xrefs_from.entry(x.from).or_default().push(x.clone());
        self.xrefs_to.entry(x.to).or_default().push(x);
    }

    /// The functions that call `addr`, or refer to it from an instruction that
    /// counts it among its calls (a JVM lambda is created, not called, there).
    pub fn callers_of(&self, addr: u64) -> std::collections::BTreeSet<u64> {
        self.xrefs_to
            .get(&addr)
            .into_iter()
            .flatten()
            .filter_map(|x| {
                let from = x.func?;
                let calls = || {
                    self.functions
                        .get(&from)
                        .is_some_and(|f| f.calls.contains(&addr))
                };
                (x.kind == XrefKind::Call || (x.kind == XrefKind::Data && calls())).then_some(from)
            })
            .collect()
    }

    /// Data references made by a function's instructions, as `(insn, address)`.
    pub fn data_refs(&self, f: &Function) -> Vec<(u64, u64)> {
        f.blocks
            .iter()
            .flat_map(|b| self.arch.block_refs(&self.bin, &b.insns))
            .collect()
    }

    // ------------------------------------------------------------ queries

    /// A copy of the function at `addr` whose unresolved indirect jumps have the targets
    /// a run reached (`hints`: jump -> targets), for decompiling; `None` when no hint is
    /// for one of them. The program does not change (ADR-0062).
    pub fn with_observed(
        &self,
        addr: u64,
        hints: &BTreeMap<u64, std::collections::BTreeSet<u64>>,
    ) -> Result<Option<Function>, String> {
        crate::passes::functions::with_observed(self, addr, hints)
    }

    pub fn function_containing(&self, addr: u64) -> Option<&Function> {
        if let Some(f) = self.functions.get(&addr) {
            return Some(f);
        }
        if let Some((_, f)) = self.insn_owner.range(..=addr).next_back() {
            let f = &self.functions[f];
            if f.blocks.iter().any(|b| addr >= b.start && addr < b.end) {
                return Some(f);
            }
        }
        None
    }

    pub fn string_at(&self, addr: u64) -> Option<&StringEntry> {
        self.string_at.get(&addr).map(|&i| &self.strings[i])
    }

    /// Human readable annotation for an instruction (target names, strings).
    pub fn auto_comment(&self, i: &Insn) -> Option<String> {
        self.auto_comment_with(i, &|a| self.labels.get(&a).cloned())
    }

    /// Like [`auto_comment`], with a custom name resolver (e.g. user renames).
    pub fn auto_comment_with(
        &self,
        i: &Insn,
        name_of: &dyn Fn(u64) -> Option<String>,
    ) -> Option<String> {
        let mut parts: Vec<String> = self
            .catches
            .get(&i.addr)
            .into_iter()
            .flatten()
            .map(|&k| {
                let h = &self.bin.handlers[k];
                let class = h.catch.as_deref().unwrap_or("any");
                format!("catch {class} from 0x{:x} to 0x{:x}", h.start, h.end)
            })
            .collect();
        if let Some(t) = i.target
            && let Some(n) = name_of(t)
        {
            parts.push(n);
        }
        let mut refs: Vec<u64> = vec![];
        for x in self.xrefs_from.get(&i.addr).into_iter().flatten() {
            // code that several functions share is referred from by each of them
            if x.kind == XrefKind::Data && !refs.contains(&x.to) {
                refs.push(x.to);
            }
        }
        if let Some(image) = self.bin.dex.as_deref() {
            parts.extend(image.notes_at(i.addr));
        }
        for r in refs {
            if let Some(note) = self.bin.dex.as_deref().and_then(|d| d.notes.get(&r)) {
                parts.push(note.clone());
            }
            if let Some(s) = self.string_at(r) {
                parts.push(format!("{:?}", truncate(&s.value, 60)));
            } else if let Some(n) = name_of(r) {
                parts.push(n);
            } else {
                parts.push(format!("0x{r:x}"));
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        format!("{}…", s.chars().take(n).collect::<String>())
    } else {
        s.to_string()
    }
}
