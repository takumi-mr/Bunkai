//! Vulnerability analysis on lifted LLVM IR (`bunkai-vuln`).
//!
//! Native binaries are analyzed at the LLVM IR level (`bunkai_llvm` → optional `opt` →
//! `bunkai_decomp::ir`), never by regex-matching disassembly or pseudo-C text. Every [`Finding`]
//! carries a CWE identifier, location, structured [`Evidence`] (the triggering IR / machine
//! instruction and the [`TraceStep`] path a value followed), and a confidence score in `0.0..=1.0`.

pub mod detectors;
pub mod eval;
mod memory;
pub mod recovered;
pub mod sarif;
pub mod source;
mod taint;

use bunkai_core::{
    AnalysisPass, Arch, Function, Insn, PluginInfo, PluginKind, PluginRegistry, Program,
};
use bunkai_decomp::ir;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

pub use sarif::{to_sarif, to_sarif_string};

/// Name of the [`Program::artifacts`] entry produced by [`VulnPass`].
pub const ARTIFACT: &str = "vuln.findings";

/// Severity of a vulnerability finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Corresponding SARIF 2.1.0 `result.level`.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Low => "note",
            Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        }
    }

    /// Numeric security severity string used by SARIF consumers (`0.0`–`10.0`).
    pub fn security_severity(self) -> &'static str {
        match self {
            Severity::Low => "3.0",
            Severity::Medium => "6.0",
            Severity::High => "8.0",
            Severity::Critical => "9.5",
        }
    }
}

/// Role of one step along the data- or control-flow path in [`Evidence::path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Source,
    Propagate,
    Branch,
    Call,
    Return,
    Sink,
}

/// One step along the path a value took from origin to sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStep {
    pub kind: StepKind,
    /// Machine or bytecode address of this step, when mapped from IR `!dbg` metadata.
    pub addr: Option<u64>,
    /// Containing function address.
    pub func: Option<u64>,
    /// Containing function name.
    pub func_name: Option<String>,
    /// Lifted LLVM IR instruction or value at this step.
    pub ir: Option<String>,
    /// Explanation of how the value was produced, transformed, or consumed here.
    pub note: String,
}

/// Structured justification for a [`Finding`]: the triggering instruction and the value's path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Triggering LLVM IR instruction (e.g. `%t4 = call i64 @gets(i64 %buf)`).
    pub ir: Option<String>,
    /// Corresponding decoded machine or bytecode instruction at [`Location::addr`].
    pub insn: Option<String>,
    /// Concise summary of why this site is vulnerable.
    pub note: String,
    /// Ordered trace steps showing how data/control reached the defect site.
    #[serde(default)]
    pub path: Vec<TraceStep>,
}

/// What a finding was made from ([ADR-0037]): how far it can be trusted, and what its
/// location means.
///
/// [ADR-0037]: ../../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    /// the machine code or bytecode of a binary, through its lifted IR: the location is an address
    #[default]
    Binary,
    /// source that someone gave: the location is a range of the file
    Original,
    /// source that a decompiler made, which is incomplete: the location is the address of the
    /// statement and its line in the decompiled text
    Recovered,
}

impl Provenance {
    /// The confidence of a finding of this provenance, from the confidence of its rule:
    /// decompiled code has lost names and types, and sometimes whole statements.
    pub fn adjust(self, confidence: f32) -> f32 {
        match self {
            Provenance::Recovered => confidence * 0.9,
            Provenance::Binary | Provenance::Original => confidence,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Provenance::Binary => "binary",
            Provenance::Original => "original",
            Provenance::Recovered => "recovered",
        }
    }
}

/// The start of the `file` of a [`SourceSpan`] in the text of decompiled code (`decompiled:<function>`).
pub const DECOMPILED: &str = "decompiled:";

/// A range of a source file, with 1-based lines and columns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpan {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

/// Where a vulnerability was found: an address of a binary, or a range of a source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// Address of the vulnerable instruction or site (`None` for a finding in a source).
    pub addr: Option<u64>,
    /// Address of the containing function, if inside one.
    pub func: Option<u64>,
    /// Name of the containing function.
    pub func_name: Option<String>,
    /// The range of the source file (`None` for a finding in a binary).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<SourceSpan>,
}

/// One detected vulnerability candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable detector rule identifier (e.g. `"dangerous-api"`).
    pub rule: String,
    /// MITRE CWE number (e.g. `134` for `CWE-134`).
    pub cwe: u32,
    pub severity: Severity,
    /// Confidence in `0.0..=1.0`.
    pub confidence: f32,
    /// Concise English description of the issue.
    pub message: String,
    pub location: Location,
    pub evidence: Evidence,
    /// what the finding was made from
    #[serde(default)]
    pub provenance: Provenance,
}

impl Finding {
    /// Format the CWE tag as `"CWE-<n>"`.
    pub fn cwe_tag(&self) -> String {
        format!("CWE-{}", self.cwe)
    }
}

/// Static metadata describing a vulnerability detector rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMeta {
    pub id: String,
    pub name: String,
    pub cwe: u32,
    pub severity: Severity,
    pub description: String,
}

/// Told how far a long scan is, and able to stop it. A scan that is stopped keeps what it found
/// in the functions it had done (see [`Report::stopped`]).
pub trait ScanObserver: Send + Sync {
    /// `done` of `total` functions were looked at.
    fn done(&self, _done: usize, _total: usize) {}
    /// The scan should end: the functions that have not begun are left out.
    fn cancelled(&self) -> bool {
        false
    }
}

/// Counts the functions that a scan looked at on several threads. The count goes up and is told in
/// one step, so an observer never hears a lower number after a higher one.
pub struct Looked {
    done: std::sync::Mutex<usize>,
    total: usize,
}

impl Looked {
    pub fn new(total: usize) -> Self {
        Looked {
            done: std::sync::Mutex::new(0),
            total,
        }
    }

    pub fn one_more(&self, observer: &dyn ScanObserver) {
        let mut done = self
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *done += 1;
        observer.done(*done, self.total);
    }
}

/// A [`ScanObserver`] in the options of a scan.
#[derive(Clone)]
pub struct Observer(pub Arc<dyn ScanObserver>);

impl std::fmt::Debug for Observer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Observer")
    }
}

/// Filtering and IR preparation options for a vulnerability scan.
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// told of the progress, and asked whether to stop
    pub observer: Option<Observer>,
    /// Scan only the function containing this address (`None`: whole binary).
    pub target: Option<u64>,
    /// Discard findings with `confidence < min_confidence`.
    pub min_confidence: f32,
    /// Keep only findings matching this CWE number.
    pub cwe: Option<u32>,
    /// Language profile ID (`None` or `"auto"`: auto-detect) used to pick the lifting ABI.
    pub lang: Option<String>,
    /// Skip `bunkai_llvm::optimize` and scan raw lifted LLVM IR.
    pub raw_ir: bool,
}

/// Complete output of a vulnerability scan over a [`Program`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub rules: Vec<RuleMeta>,
    pub analyzed_functions: usize,
    pub optimized_ir: bool,
    /// the scan was stopped before it looked at every function
    #[serde(default)]
    pub stopped: bool,
}

/// Parse `"134"` or `"CWE-134"` (case-insensitive) into `134`.
pub fn parse_cwe(text: &str) -> Result<u32, String> {
    let trimmed = text.trim();
    let digits = trimmed
        .strip_prefix("CWE-")
        .or_else(|| trimmed.strip_prefix("cwe-"))
        .unwrap_or(trimmed);
    digits
        .parse::<u32>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("invalid CWE identifier `{trimmed}`"))
}

// ------------------------------------------------------------------ IR context

/// Lifted (and optionally LLVM-optimized) IR view of one native function handed to [`Detector`]s.
pub struct IrContext<'a> {
    pub prog: &'a Program,
    pub func: &'a Function,
    pub ir: &'a ir::Func,
    pub ir_text: &'a str,
    pub optimized: bool,
    base: u64,
    insns: HashMap<u64, &'a Insn>,
    imports_by_slot: HashMap<u64, &'a str>,
    defs: HashMap<&'a str, &'a ir::Inst>,
    /// the address of each global of the module, by the name the IR gives it
    globals: &'a HashMap<String, u64>,
    /// the offset in `%frame` where the caller's stack begins (see `bunkai_llvm::Lifted`)
    pub frame_entry: Option<i64>,
}

impl<'a> IrContext<'a> {
    fn new(
        prog: &'a Program,
        func: &'a Function,
        ir: &'a ir::Func,
        ir_text: &'a str,
        optimized: bool,
        globals: &'a HashMap<String, u64>,
        frame_entry: Option<i64>,
    ) -> Self {
        let base = func
            .blocks
            .iter()
            .map(|b| b.start)
            .min()
            .unwrap_or(func.addr);
        let insns = func.insns().map(|i| (i.addr, i)).collect();
        let imports_by_slot = prog
            .bin
            .imports
            .iter()
            .map(|imp| (imp.slot, imp.name.as_str()))
            .collect();
        let defs = ir
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .filter_map(|i| Some((i.dest.as_deref()?, i)))
            .collect();
        Self {
            prog,
            func,
            ir,
            ir_text,
            optimized,
            base,
            insns,
            imports_by_slot,
            defs,
            globals,
            frame_entry,
        }
    }

    /// The instruction that defines the SSA value `%name`.
    pub fn def(&self, name: &str) -> Option<&'a ir::Inst> {
        self.defs.get(name).copied()
    }

    /// The address a global (`@name`, optionally plus an offset) stands for.
    pub fn global_addr(&self, v: &ir::Value) -> Option<u64> {
        let (name, off) = match v {
            ir::Value::Global(g) => (g, 0),
            ir::Value::GlobalOff(g, o) => (g, *o),
            _ => return None,
        };
        let a = self.globals.get(name).copied().or_else(|| {
            // an unnamed address is `g_<hex>`
            u64::from_str_radix(name.strip_prefix("g_")?, 16).ok()
        })?;
        Some(a.wrapping_add(off as u64))
    }

    /// The text of a NUL-terminated string in the binary's own data that `v` points at.
    /// Data that the program can write is not a constant.
    pub fn c_string(&self, v: &ir::Value) -> Option<String> {
        let addr = self.global_addr(v)?;
        let section = self.prog.bin.section_at(addr)?;
        if section.write || section.exec {
            return None;
        }
        let bytes = self.prog.bin.bytes_at(addr)?;
        let end = bytes.iter().take(4096).position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }

    /// Convert an IR `!dbg` line number (`Inst::loc` or `Block::term_loc`) back to its machine address.
    pub fn insn_addr(&self, loc: Option<u32>) -> Option<u64> {
        let line = u64::from(loc?).checked_sub(1)?;
        self.base.checked_add(line)
    }

    /// Look up the decoded machine instruction in `self.func` at `addr`.
    pub fn insn_at(&self, addr: u64) -> Option<&'a Insn> {
        self.insns.get(&addr).copied()
    }

    /// Format the machine instruction at `addr` as `"mnemonic op_str"`.
    pub fn insn_text(&self, addr: u64) -> Option<String> {
        let i = self.insn_at(addr)?;
        Some(if i.op_str.is_empty() {
            i.mnemonic.clone()
        } else {
            format!("{} {}", i.mnemonic, i.op_str)
        })
    }

    /// Map SSA local names (`%v`) to stack slot names (`rbp-0x14`) from `llvm.dbg.value` records.
    pub fn slot_map(&self) -> HashMap<String, String> {
        let mut slots = HashMap::new();
        for b in &self.ir.blocks {
            for inst in &b.insts {
                if let ir::Op::Dbg {
                    var,
                    v: ir::Value::Local(local),
                } = &inst.op
                {
                    slots.insert(local.clone(), var.clone());
                }
            }
        }
        slots
    }

    /// Resolve an IR call target (`@puts`, `inttoptr (i64 0x... to ptr)`, or thunk) to a symbol name.
    pub fn callee_name(&self, callee: &ir::Value) -> Option<String> {
        match callee {
            ir::Value::Global(g) => Some(g.clone()),
            ir::Value::Int(raw) => {
                let addr = u64::try_from(*raw).ok()?;
                if let Some(f) = self.prog.functions.get(&addr) {
                    return Some(f.thunk_of.clone().unwrap_or_else(|| f.name.clone()));
                }
                if let Some(imp) = self.imports_by_slot.get(&addr) {
                    return Some((*imp).to_string());
                }
                self.prog.labels.get(&addr).cloned()
            }
            _ => None,
        }
    }

    /// Concise textual rendering of a parsed [`ir::Inst`] for [`Evidence::ir`] and [`TraceStep::ir`].
    pub fn format_inst(&self, inst: &ir::Inst) -> String {
        let rhs = match &inst.op {
            ir::Op::Bin { op, a, b } => format!("{op} {}, {}", fmt_val(a), fmt_val(b)),
            ir::Op::Icmp { pred, a, b } => format!("icmp {pred} {}, {}", fmt_val(a), fmt_val(b)),
            ir::Op::Fcmp { pred, a, b } => format!("fcmp {pred} {}, {}", fmt_val(a), fmt_val(b)),
            ir::Op::Cast { op, v } => format!("{op} {}", fmt_val(v)),
            ir::Op::Select { c, a, b } => {
                format!("select {}, {}, {}", fmt_val(c), fmt_val(a), fmt_val(b))
            }
            ir::Op::Load { ptr } => format!("load {}", fmt_val(ptr)),
            ir::Op::Store { val, ptr } => format!("store {}, {}", fmt_val(val), fmt_val(ptr)),
            ir::Op::Gep { ptr, idx } => {
                let indices: Vec<String> = idx.iter().map(fmt_val).collect();
                format!("getelementptr {}, {}", fmt_val(ptr), indices.join(", "))
            }
            ir::Op::Call { callee, args } => {
                let rendered_args: Vec<String> = args.iter().map(fmt_val).collect();
                format!("call {}({})", fmt_val(callee), rendered_args.join(", "))
            }
            ir::Op::Phi { incoming } => {
                let arms: Vec<String> = incoming
                    .iter()
                    .map(|(v, l)| format!("[ {}, %{l} ]", fmt_val(v)))
                    .collect();
                format!("phi {}", arms.join(", "))
            }
            ir::Op::Copy(v) => fmt_val(v),
            ir::Op::Dbg { var, v } => format!("dbg.value {}, \"{var}\"", fmt_val(v)),
            ir::Op::Other(raw) => raw.clone(),
        };
        match &inst.dest {
            Some(d) => format!("%{d} = {rhs}"),
            None => rhs,
        }
    }
}

fn fmt_val(v: &ir::Value) -> String {
    match v {
        ir::Value::Local(n) => format!("%{n}"),
        ir::Value::Int(k) => k.to_string(),
        ir::Value::Float(f) => f.clone(),
        ir::Value::Bool(b) => b.to_string(),
        ir::Value::Global(g) => format!("@{g}"),
        ir::Value::GlobalOff(g, off) => format!("@{g}{off:+}"),
        ir::Value::Undef => "undef".into(),
        ir::Value::Null => "null".into(),
        ir::Value::Raw(r) => r.clone(),
    }
}

// ------------------------------------------------------------------ detectors & scanner

/// A pluggable vulnerability detector operating on lifted LLVM IR or program-wide structures.
pub trait Detector: Send + Sync {
    fn info(&self) -> RuleMeta;

    /// Every rule the detector reports, when it is more than one.
    fn rules(&self) -> Vec<RuleMeta> {
        vec![self.info()]
    }

    /// The families of programs that the rule is for: `native` (lifted machine code) and
    /// `jvm`. A scan runs only the rules that name the family of its program (ADR-0037);
    /// the rules for source files are in [`source`].
    fn languages(&self) -> &'static [&'static str] {
        &["native", "jvm"]
    }

    /// Inspect one native function's parsed LLVM IR.
    fn check_ir(&self, _ctx: &IrContext<'_>, _out: &mut Vec<Finding>) {}

    /// Inspect whole-program or non-native (e.g. JVM) representations.
    fn check_program(&self, _prog: &Program, _out: &mut Vec<Finding>) {}
}

/// Collection of [`Detector`] rules that scans a [`Program`].
#[derive(Clone, Default)]
pub struct Scanner {
    detectors: Vec<Arc<dyn Detector>>,
}

impl Scanner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Scanner populated with all built-in vulnerability detectors.
    pub fn builtin() -> Self {
        Self {
            detectors: detectors::builtin(),
        }
    }

    pub fn add_detector(&mut self, detector: impl Detector + 'static) -> &mut Self {
        self.detectors.push(Arc::new(detector));
        self
    }

    pub fn with_detector(mut self, detector: impl Detector + 'static) -> Self {
        self.add_detector(detector);
        self
    }

    pub fn rules(&self) -> Vec<RuleMeta> {
        self.detectors.iter().flat_map(|d| d.rules()).collect()
    }

    /// Lift (and optimize, when available) target functions to LLVM IR and run all detectors.
    pub fn scan(&self, prog: &Program, opts: &ScanOptions) -> Result<Report, String> {
        let family = if prog.bin.info.arch == Arch::Jvm {
            "jvm"
        } else {
            "native"
        };
        let active: Vec<Arc<dyn Detector>> = self
            .detectors
            .iter()
            .filter(|d| d.languages().contains(&family))
            .cloned()
            .collect();
        let lang = bunkai_lang::select(prog, opts.lang.as_deref())?;
        let abi = lang.abi(prog);
        let can_opt = !opts.raw_ir && bunkai_llvm::opt::backend().is_some();

        let target_func = match opts.target {
            Some(addr) => Some(
                prog.function_containing(addr)
                    .ok_or_else(|| format!("no function at 0x{addr:x}"))?,
            ),
            None => None,
        };

        let candidates: Vec<&Function> = match target_func {
            Some(f) => {
                if f.thunk_of.is_some() {
                    vec![]
                } else {
                    vec![f]
                }
            }
            None => prog
                .functions
                .values()
                .filter(|f| f.thunk_of.is_none())
                .collect(),
        };

        let globals: HashMap<String, u64> = prog
            .labels
            .iter()
            .map(|(a, l)| (bunkai_llvm::ident(l), *a))
            .collect();
        let mut findings = Vec::new();
        let mut analyzed_functions = 0usize;
        let mut used_opt = false;
        let stopped = std::sync::atomic::AtomicBool::new(false);

        if !matches!(prog.bin.info.arch, Arch::Jvm | Arch::Unknown) {
            // not the optimized module that the decompiler keeps: it is made with the built-in
            // calls rewritten
            let pre_opt: Option<&bunkai_llvm::IrModules> = None;
            let pre_raw = if !can_opt && opts.lang.is_none() {
                prog.artifacts.get::<bunkai_llvm::IrModules>("ir.llvm")
            } else {
                None
            };

            // one function after the other would wait for `opt` each time: all cores share them
            let looked = Looked::new(candidates.len());
            let stop = || opts.observer.as_ref().is_some_and(|o| o.0.cancelled());
            let taint = can_opt
                .then(|| taint::Taint::new(prog, opts.cwe))
                .flatten()
                .filter(|_| !active.is_empty());
            type Scanned = (bool, Vec<Finding>, Option<taint::Piece>);
            let per_function: Vec<Option<Scanned>> = candidates
                .par_iter()
                .map(|f| {
                    if stop() {
                        stopped.store(true, std::sync::atomic::Ordering::SeqCst);
                        return None;
                    }
                    if let Some(o) = &opts.observer {
                        looked.one_more(&*o.0);
                    }
                    let (ir_text, is_opt, frame_entry) =
                        if let Some(cached) = pre_opt.and_then(|m| m.0.get(&f.addr)) {
                            (cached.clone(), true, None)
                        } else if let Some(cached) = pre_raw.and_then(|m| m.0.get(&f.addr)) {
                            (cached.clone(), false, None)
                        } else {
                            let lifted = bunkai_llvm::lift_abi(prog, f, true, &abi).ok()?;
                            let entry = Some(lifted.frame_entry);
                            if can_opt
                                && let Ok(opt_ir) = bunkai_llvm::optimize(&keep_calls(&lifted.ir))
                            {
                                (opt_ir, true, entry)
                            } else {
                                (lifted.ir, false, entry)
                            }
                        };
                    let parsed = ir::parse_module(&ir_text).ok()?;
                    let ir_fn = parsed.first()?;
                    let mut found = Vec::new();
                    let mut piece = None;
                    if !active.is_empty() {
                        let ctx =
                            IrContext::new(prog, f, ir_fn, &ir_text, is_opt, &globals, frame_entry);
                        for det in &active {
                            det.check_ir(&ctx, &mut found);
                        }
                        piece = taint.as_ref().filter(|_| is_opt).map(|t| t.lower(&ctx));
                    }
                    Some((is_opt, found, piece))
                })
                .collect();
            let mut pieces = Vec::new();
            for (is_opt, found, piece) in per_function.into_iter().flatten() {
                analyzed_functions += 1;
                used_opt |= is_opt;
                findings.extend(found);
                pieces.extend(piece);
            }
            if taint.is_some() {
                taint::Taint::refine(prog, pieces, &mut findings);
            }
        } else {
            analyzed_functions = candidates.len();
        }

        if target_func.is_none() {
            for det in &active {
                det.check_program(prog, &mut findings);
            }
        }

        normalize_and_filter(prog, &mut findings, opts);

        Ok(Report {
            findings,
            rules: self.rules(),
            analyzed_functions,
            optimized_ir: used_opt,
            stopped: stopped.load(std::sync::atomic::Ordering::SeqCst),
        })
    }
}

/// Mark every call as not a built-in. `opt` otherwise turns the calls this crate looks for into
/// something else (`strcpy` of a constant into `memcpy`, `printf("x\n")` into `puts`).
fn keep_calls(ir: &str) -> String {
    const GROUP: &str = "#9999";
    let mut out = String::with_capacity(ir.len() + ir.len() / 16);
    for line in ir.lines() {
        let t = line.trim_start();
        let is_call = t.starts_with("call ") || t.contains(" = call ");
        if is_call && !t.contains("@llvm.") && !t.contains(" #") {
            let end = line
                .find(", !dbg")
                .or_else(|| line.find(" ;"))
                .unwrap_or(line.len());
            out.push_str(&line[..end]);
            out.push(' ');
            out.push_str(GROUP);
            out.push_str(&line[end..]);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out.push_str("attributes #9999 = { nobuiltin }\n");
    out
}

fn find_insn_text(prog: &Program, func: Option<&Function>, addr: u64) -> Option<String> {
    let f = func.or_else(|| prog.function_containing(addr))?;
    let i = f.insns().find(|i| i.addr == addr)?;
    Some(if i.op_str.is_empty() {
        i.mnemonic.clone()
    } else {
        format!("{} {}", i.mnemonic, i.op_str)
    })
}

fn normalize_and_filter(prog: &Program, findings: &mut Vec<Finding>, opts: &ScanOptions) {
    let min_conf = opts.min_confidence.clamp(0.0, 1.0);
    for f in findings.iter_mut() {
        f.confidence = f.confidence.clamp(0.0, 1.0);
        let owner = f
            .location
            .func
            .and_then(|a| prog.functions.get(&a))
            .or_else(|| f.location.addr.and_then(|a| prog.function_containing(a)));
        if let Some(func) = owner {
            f.location.func.get_or_insert(func.addr);
            f.location
                .func_name
                .get_or_insert_with(|| func.name.clone());
        }
        if f.evidence.insn.is_none()
            && let Some(addr) = f.location.addr
        {
            f.evidence.insn = find_insn_text(prog, owner, addr);
        }
        for step in &mut f.evidence.path {
            if let Some(sa) = step.addr
                && (step.func.is_none() || step.func_name.is_none())
                && let Some(sf) = prog.function_containing(sa)
            {
                step.func.get_or_insert(sf.addr);
                step.func_name.get_or_insert_with(|| sf.name.clone());
            }
        }
    }
    findings.retain(|f| f.confidence >= min_conf && opts.cwe.is_none_or(|wanted| f.cwe == wanted));
    findings.sort_by(|a, b| {
        a.location
            .addr
            .cmp(&b.location.addr)
            .then_with(|| a.cwe.cmp(&b.cwe))
            .then_with(|| a.rule.cmp(&b.rule))
    });
}

/// Run the default built-in vulnerability scanner on `prog`.
pub fn scan(prog: &Program, opts: &ScanOptions) -> Result<Report, String> {
    Scanner::builtin().scan(prog, opts)
}

// ------------------------------------------------------------------ AnalysisPass

/// [`AnalysisPass`] plugin that runs [`Scanner`] and stores [`Report`] under [`ARTIFACT`].
#[derive(Clone, Default)]
pub struct VulnPass {
    scanner: Scanner,
}

impl VulnPass {
    pub fn new() -> Self {
        Self {
            scanner: Scanner::builtin(),
        }
    }

    pub fn with_scanner(scanner: Scanner) -> Self {
        Self { scanner }
    }
}

impl AnalysisPass for VulnPass {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            builtin: false,
            ..PluginInfo::builtin(
                PluginKind::Pass,
                "vuln",
                "Scan lifted LLVM IR for software vulnerabilities",
            )
        }
    }

    fn requires(&self) -> &[&str] {
        &["cfg", "xrefs"]
    }

    fn provides(&self) -> &[&str] {
        &[ARTIFACT]
    }

    fn run(&self, p: &mut Program) -> Result<(), String> {
        let report = self.scanner.scan(p, &ScanOptions::default())?;
        p.artifacts.insert(ARTIFACT, report);
        Ok(())
    }
}

/// Register [`VulnPass`] on a [`PluginRegistry`].
pub fn register(reg: &mut PluginRegistry) {
    reg.add_pass(VulnPass::new());
}

#[cfg(test)]
mod tests {
    use super::*;
    use bunkai_core::{Binary, LoadOptions};

    struct CallDetector {
        target_callee: &'static str,
    }

    impl Detector for CallDetector {
        fn info(&self) -> RuleMeta {
            RuleMeta {
                id: "test-dangerous-call".into(),
                name: "TestDangerousCall".into(),
                cwe: 242,
                severity: Severity::High,
                description: "Call to prohibited library routine".into(),
            }
        }

        fn check_ir(&self, ctx: &IrContext<'_>, out: &mut Vec<Finding>) {
            for block in &ctx.ir.blocks {
                for inst in &block.insts {
                    let ir::Op::Call { callee, args } = &inst.op else {
                        continue;
                    };
                    let Some(name) = ctx.callee_name(callee) else {
                        continue;
                    };
                    if name != self.target_callee {
                        continue;
                    }
                    let addr = ctx.insn_addr(inst.loc).unwrap_or(ctx.func.addr);
                    let ir_stmt = ctx.format_inst(inst);
                    let mut path = Vec::new();
                    if let Some(first_arg) = args.first() {
                        path.push(TraceStep {
                            kind: StepKind::Source,
                            addr: Some(ctx.func.addr),
                            func: Some(ctx.func.addr),
                            func_name: Some(ctx.func.name.clone()),
                            ir: Some(fmt_val(first_arg)),
                            note: "argument value passed into call".into(),
                        });
                    }
                    path.push(TraceStep {
                        kind: StepKind::Sink,
                        addr: Some(addr),
                        func: Some(ctx.func.addr),
                        func_name: Some(ctx.func.name.clone()),
                        ir: Some(ir_stmt.clone()),
                        note: format!("reaches call to `{name}`"),
                    });
                    out.push(Finding {
                        rule: "test-dangerous-call".into(),
                        cwe: 242,
                        severity: Severity::High,
                        confidence: 0.9,
                        message: format!("Call to `{name}`"),
                        location: Location {
                            addr: Some(addr),
                            span: None,
                            func: None,
                            func_name: None,
                        },
                        evidence: Evidence {
                            ir: Some(ir_stmt),
                            insn: None,
                            note: format!("LLVM IR call invokes `{name}`"),
                            path,
                        },
                        provenance: Provenance::Binary,
                    });
                }
            }
        }
    }

    fn sample_program() -> Program {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");
        let bin =
            Binary::load(path, std::fs::read(path).unwrap(), &LoadOptions::default()).unwrap();
        Program::analyze(bin).unwrap()
    }

    struct Count {
        seen: std::sync::atomic::AtomicUsize,
        stop_after: usize,
    }
    impl ScanObserver for Count {
        fn done(&self, _: usize, _: usize) {
            self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn cancelled(&self) -> bool {
            self.seen.load(std::sync::atomic::Ordering::SeqCst) >= self.stop_after
        }
    }

    #[test]
    fn progress_is_told_in_order() {
        #[derive(Default)]
        struct Told(std::sync::Mutex<Vec<usize>>);
        impl ScanObserver for Told {
            fn done(&self, done: usize, _: usize) {
                self.0.lock().unwrap().push(done);
            }
        }
        let (told, looked) = (Told::default(), Looked::new(8000));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| (0..1000).for_each(|_| looked.one_more(&told)));
            }
        });
        assert!(told.0.into_inner().unwrap().into_iter().eq(1..=8000));
    }

    #[test]
    fn a_scan_that_is_stopped_keeps_what_it_looked_at() {
        let prog = sample_program();
        let scan = |stop_after| {
            let watch = Arc::new(Count {
                seen: Default::default(),
                stop_after,
            });
            let o = ScanOptions {
                observer: Some(Observer(watch.clone())),
                ..Default::default()
            };
            (Scanner::builtin().scan(&prog, &o).unwrap(), watch)
        };
        // asked to stop before the first function: nothing was looked at
        let (r, watch) = scan(0);
        assert!(r.stopped && r.analyzed_functions == 0 && r.findings.is_empty());
        assert_eq!(watch.seen.load(std::sync::atomic::Ordering::SeqCst), 0);
        // never asked: all of them, and the progress was told for each
        let (r, watch) = scan(usize::MAX);
        assert!(!r.stopped);
        assert!(watch.seen.load(std::sync::atomic::Ordering::SeqCst) >= r.analyzed_functions);
    }

    #[test]
    fn pass_runs_in_pipeline_and_maps_llvm_ir_calls_to_machine_addresses() {
        let scanner = Scanner::new().with_detector(CallDetector {
            target_callee: "puts",
        });
        let mut reg = PluginRegistry::builtin();
        reg.add_pass(VulnPass::with_scanner(scanner.clone()));

        let order: Vec<String> = reg
            .pipeline(Some(&[ARTIFACT]))
            .unwrap()
            .iter()
            .map(|p| p.info().name)
            .collect();
        assert_eq!(order.last().map(String::as_str), Some("vuln"));

        let mut prog = sample_program();
        prog.run_passes(&reg, Some(&[ARTIFACT])).unwrap();
        let report = prog.artifacts.get::<Report>(ARTIFACT).unwrap();
        assert!(report.analyzed_functions >= 2);
        assert!(!report.findings.is_empty(), "expected puts calls in main");

        for f in &report.findings {
            assert_eq!(f.cwe, 242);
            assert_eq!(f.cwe_tag(), "CWE-242");
            assert_eq!(f.location.func_name.as_deref(), Some("main"));
            // `!dbg` location mapped back to the exact `call` instruction inside `main`.
            let insn = f.evidence.insn.as_deref().unwrap_or("");
            assert!(
                insn.starts_with("call"),
                "mapped insn was `{insn}` at 0x{:x}",
                f.location.addr.unwrap_or(0)
            );
            assert!(
                f.evidence
                    .ir
                    .as_deref()
                    .is_some_and(|s| s.contains("call @puts(")),
                "{:?}",
                f.evidence.ir
            );
            assert_eq!(f.evidence.path.len(), 2);
            assert_eq!(f.evidence.path[0].kind, StepKind::Source);
            assert_eq!(f.evidence.path[1].kind, StepKind::Sink);
        }

        // Filtering by CWE and min_confidence:
        let none_cwe = scanner
            .scan(
                &prog,
                &ScanOptions {
                    cwe: Some(134),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(none_cwe.findings.is_empty());

        let high_conf = scanner
            .scan(
                &prog,
                &ScanOptions {
                    min_confidence: 0.95,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(high_conf.findings.is_empty());
    }

    #[test]
    fn emits_valid_sarif_2_1_0_with_cwe_locations_and_code_flows() {
        let scanner = Scanner::new().with_detector(CallDetector {
            target_callee: "puts",
        });
        let prog = sample_program();
        let report = scanner.scan(&prog, &ScanOptions::default()).unwrap();
        let doc = to_sarif(&report, "samples\\hello_x64.elf");

        assert_eq!(doc["version"], "2.1.0");
        let run = &doc["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "Bunkai");
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["id"],
            "test-dangerous-call"
        );
        assert_eq!(run["taxonomies"][0]["name"], "CWE");
        assert_eq!(run["taxonomies"][0]["taxa"][0]["id"], "CWE-242");
        assert_eq!(
            run["artifacts"][0]["location"]["uri"],
            "samples/hello_x64.elf"
        );

        let res = &run["results"][0];
        assert_eq!(res["ruleId"], "test-dangerous-call");
        assert_eq!(res["level"], "error");
        assert_eq!(res["taxa"][0]["id"], "CWE-242");
        assert!(
            res["locations"][0]["physicalLocation"]["address"]["absoluteAddress"]
                .as_u64()
                .is_some()
        );
        assert_eq!(res["locations"][0]["logicalLocations"][0]["name"], "main");
        let flow_locs = res["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .unwrap();
        assert_eq!(flow_locs.len(), 2);
        assert_eq!(flow_locs[0]["kinds"][0], "source");
        assert_eq!(flow_locs[1]["kinds"][0], "sink");
    }

    #[test]
    fn parses_cwe_strings() {
        assert_eq!(parse_cwe("134"), Ok(134));
        assert_eq!(parse_cwe("CWE-121"), Ok(121));
        assert_eq!(parse_cwe("cwe-416"), Ok(416));
        assert!(parse_cwe("0").is_err());
        assert!(parse_cwe("CWE-abc").is_err());
    }
}
