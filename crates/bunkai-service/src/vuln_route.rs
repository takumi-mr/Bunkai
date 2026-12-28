//! The route of the vulnerability scan of source files ([ADR-0037], [ADR-0029]).
//!
//! The rules that fit the language and the options are chosen first ([`SourceRule::matches`]);
//! what they need decides which stages run. Asking for one CWE that a syntax rule gives
//! never lowers the files, and a scan with only syntax rules never builds the data flow.
//!
//! [ADR-0037]: ../../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md
//! [ADR-0029]: ../../../docs/adr/0029-scan-script-sources-for-vulnerabilities.md

use bunkai_core::stage::{Kind, Need, Route, Stage, Store};
use bunkai_vuln::source::{self, Needs, SourceFile, SourceRule};
use bunkai_vuln::{Finding, Provenance, Report};
use std::path::Path;
use std::sync::Arc;

pub use source::{ANALYSIS_IR, AST, FILES, PACKAGES};
type Files = Arc<[SourceFile]>;
const CHECK_FINDINGS: Kind = Kind("findings:checks");
/// what the syntax rules found (`Vec<Finding>`)
pub const SYNTAX_FINDINGS: Kind = Kind("findings:syntax");
/// what the taint rules found (`Vec<Finding>`)
pub const TAINT_FINDINGS: Kind = Kind("findings:taint");
/// the report ([`Report`])
pub const REPORT: Kind = Kind("report");

struct Request {
    provenance: Provenance,
    manifests: Vec<SourceFile>,
    rules: Vec<SourceRule>,
    min_confidence: f32,
}

struct Parse;
impl Stage<Request> for Parse {
    fn name(&self) -> &'static str {
        "parse"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(FILES)]
    }
    fn gives(&self) -> &[Kind] {
        &[AST]
    }
    fn run(&self, _: &Request, store: &mut Store) -> Result<(), String> {
        let files = store.need::<Files>(FILES)?;
        store.put(AST, source::Parsed::new(Arc::clone(&files)));
        Ok(())
    }
}

struct Lower;
impl Stage<Request> for Lower {
    fn name(&self) -> &'static str {
        "lower"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(FILES)]
    }
    fn gives(&self) -> &[Kind] {
        &[ANALYSIS_IR]
    }
    fn optional(&self) -> &[Kind] {
        &[AST]
    }
    fn run(&self, _: &Request, store: &mut Store) -> Result<(), String> {
        // IR-only scans can still parse one file at a time.
        let lowered = match store.get::<source::Parsed>(AST) {
            Some(parsed) => parsed.lower(),
            None => source::lower(&store.need::<Files>(FILES)?),
        };
        store.put(ANALYSIS_IR, lowered);
        Ok(())
    }
}

struct Manifests;
impl Stage<Request> for Manifests {
    fn name(&self) -> &'static str {
        "manifests"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(FILES)]
    }
    fn gives(&self) -> &[Kind] {
        &[PACKAGES]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        store.put(PACKAGES, source::packages(&cx.manifests));
        Ok(())
    }
}

struct Syntax;
impl Stage<Request> for Syntax {
    fn name(&self) -> &'static str {
        "syntax"
    }
    fn needs(&self) -> &[Need] {
        Needs::Syntax.inputs()
    }
    fn gives(&self) -> &[Kind] {
        &[SYNTAX_FINDINGS]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let files = store.need::<Files>(FILES)?;
        let ast = store.need::<source::Parsed>(AST)?;
        let mut found = source::run_parsed(&files, &ast, &cx.rules);
        found.iter_mut().for_each(|f| f.provenance = cx.provenance);
        store.put(SYNTAX_FINDINGS, found);
        Ok(())
    }
}

struct Taint;
impl Stage<Request> for Taint {
    fn name(&self) -> &'static str {
        "taint"
    }
    fn needs(&self) -> &[Need] {
        Needs::AnalysisIr.inputs()
    }
    fn gives(&self) -> &[Kind] {
        &[TAINT_FINDINGS]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let lowered = store.need::<source::Lowered>(ANALYSIS_IR)?;
        let packages = store.need::<source::Packages>(PACKAGES)?;
        let files = store.need::<Files>(FILES)?;
        let mut found = source::run_taint(&files, &lowered, &packages, &cx.rules);
        found.iter_mut().for_each(|f| f.provenance = cx.provenance);
        store.put(TAINT_FINDINGS, found);
        Ok(())
    }
}

/// Batch checks while resolving each rule's choices independently.
struct Checks {
    needs: Vec<Need>,
}
impl Stage<Request> for Checks {
    fn name(&self) -> &'static str {
        "checks"
    }
    fn needs(&self) -> &[Need] {
        &self.needs
    }
    fn gives(&self) -> &[Kind] {
        &[CHECK_FINDINGS]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        use source::Input;
        let files = store.get::<Files>(FILES);
        let ast = store.get::<source::Parsed>(AST);
        let ir = store.get::<source::Lowered>(ANALYSIS_IR);
        let packages = store.get::<source::Packages>(PACKAGES);
        let resolve = |kind: Kind| match kind {
            FILES => files.as_ref().map(|f| Input::Files(f)),
            AST => ast.as_deref().map(Input::Ast),
            ANALYSIS_IR => ir.as_deref().map(Input::AnalysisIr),
            PACKAGES => packages.as_deref().map(Input::Packages),
            _ => None,
        };
        let mut found = vec![];
        for rule in &cx.rules {
            let Needs::Inputs { required, check } = rule.needs else {
                continue;
            };
            let inputs = required
                .iter()
                .map(|need| {
                    match need {
                        Need::One(k) => resolve(*k),
                        Need::Any(choices) => choices.iter().copied().find_map(resolve),
                    }
                    .ok_or_else(|| format!("missing input {need:?} for {}", rule.meta.id))
                })
                .collect::<Result<Vec<_>, _>>()?;
            found.extend(check(&rule.meta, &inputs));
        }
        found.iter_mut().for_each(|f| f.provenance = cx.provenance);
        store.put(CHECK_FINDINGS, found);
        Ok(())
    }
}

/// Puts what the chosen rules found into one report.
struct Collect {
    needs: Vec<Need>,
}
impl Stage<Request> for Collect {
    fn name(&self) -> &'static str {
        "report"
    }
    fn needs(&self) -> &[Need] {
        &self.needs
    }
    fn gives(&self) -> &[Kind] {
        &[REPORT]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let mut findings: Vec<Finding> = vec![];
        for k in [SYNTAX_FINDINGS, TAINT_FINDINGS, CHECK_FINDINGS] {
            if let Some(f) = store.get::<Vec<Finding>>(k) {
                findings.extend(f.iter().cloned());
            }
        }
        findings.retain(|f| f.confidence >= cx.min_confidence);
        source::sort(&mut findings);
        store.put(
            REPORT,
            Report {
                findings,
                rules: cx.rules.iter().map(|r| r.meta.clone()).collect(),
                analyzed_functions: 0,
                optimized_ir: false,
                stopped: false,
            },
        );
        Ok(())
    }
}

/// The stages that the chosen rules need, and nothing else.
fn route(rules: &[SourceRule]) -> Route<Request> {
    let mut needs = vec![];
    let mut stages: Vec<Box<dyn Stage<Request>>> =
        vec![Box::new(Parse), Box::new(Lower), Box::new(Manifests)];
    if rules.iter().any(|r| matches!(r.needs, Needs::Syntax)) {
        needs.push(Need::One(SYNTAX_FINDINGS));
        stages.push(Box::new(Syntax));
    }
    if rules.iter().any(|r| matches!(r.needs, Needs::AnalysisIr)) {
        needs.push(Need::One(TAINT_FINDINGS));
        stages.push(Box::new(Taint));
    }
    let mut checks = rules
        .iter()
        .filter(|r| matches!(r.needs, Needs::Inputs { .. }))
        .peekable();
    if checks.peek().is_some() {
        needs.push(Need::One(CHECK_FINDINGS));
        stages.push(Box::new(Checks {
            needs: checks.flat_map(|r| r.needs.inputs()).copied().collect(),
        }));
    }
    stages.push(Box::new(Collect { needs }));
    Route::new(stages)
}

/// What a scan of source files takes.
#[derive(Debug, Clone, Default)]
pub struct SourceScan {
    pub min_confidence: f32,
    pub cwe: Option<u32>,
}

/// Scans the files, language by language, with the rules that fit. The dependency
/// manifests among them say which packages the program uses.
///
/// It runs on a thread with a stack for the deepest syntax tree that the front end takes.
pub fn scan_files(files: Vec<SourceFile>, opts: &SourceScan) -> Result<Report, String> {
    scan_files_with_rules(files, opts, &source::source_rules())
}

/// Run a supplied catalog with the same language, CWE and confidence filters.
pub fn scan_files_with_rules(
    files: Vec<SourceFile>,
    opts: &SourceScan,
    rules: &[SourceRule],
) -> Result<Report, String> {
    on_deep_stack(|| scan_files_here(&files, opts, rules))?
}

/// Runs `f` on a thread with a stack for the deepest syntax tree that the front end takes.
pub(crate) fn on_deep_stack<T: Send>(f: impl FnOnce() -> T + Send) -> Result<T, String> {
    const STACK: usize = 256 << 20;
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(s, f)
            .map_err(|e| e.to_string())?
            .join()
            .map_err(|_| "the scan failed".to_string())
    })
}

fn scan_files_here(
    files: &[SourceFile],
    opts: &SourceScan,
    catalog: &[SourceRule],
) -> Result<Report, String> {
    let mut out = Report::default();
    let manifests: Vec<SourceFile> = files
        .iter()
        .filter(|f| source::is_manifest(&f.path))
        .cloned()
        .collect();
    for language in ["python"] {
        let mine: Vec<SourceFile> = files
            .iter()
            .filter(|f| source::language_of(&f.path) == Some(language))
            .cloned()
            .collect();
        let rules: Vec<_> = catalog
            .iter()
            .filter(|r| r.matches(language, opts.cwe))
            .cloned()
            .collect();
        if mine.is_empty() || rules.is_empty() {
            continue;
        }
        let cx = Request {
            provenance: Provenance::Original,
            manifests: manifests.clone(),
            rules,
            min_confidence: opts.min_confidence.clamp(0.0, 1.0),
        };
        let mut store = Store::new();
        store.put(FILES, Files::from(mine));
        let r = route(&cx.rules).run::<Report>(&cx, &mut store, REPORT)?;
        out.analyzed_functions += r.analyzed_functions;
        out.findings.extend(r.findings.iter().cloned());
        out.rules.extend(r.rules.iter().cloned());
    }
    source::sort(&mut out.findings);
    Ok(out)
}

// ------------------------------------------------------------------ binaries

/// what the detectors of the lifted IR found ([`Report`])
pub const IR_FINDINGS: Kind = Kind("findings:ir");
/// what the rules for decompiled code found ([`Report`])
pub const RECOVERED_FINDINGS: Kind = Kind("findings:recovered");

/// What a scan of a binary takes.
#[derive(Debug, Clone, Default)]
pub struct ProgramScan {
    /// scan only the function that contains this address (`None`: the whole program)
    pub target: Option<u64>,
    pub min_confidence: f32,
    pub cwe: Option<u32>,
    /// language profile ID (`None`: detect)
    pub lang: Option<String>,
    /// scan the IR as lifted, without optimization
    pub raw_ir: bool,
    /// also run the rules for decompiled code, which decompile every function
    pub decompiled: bool,
    /// told how far the scan is, and asked whether to stop
    pub observer: Option<bunkai_vuln::Observer>,
}

struct ProgramRequest<'a> {
    p: &'a bunkai_core::Program,
    opts: &'a ProgramScan,
    rules: Vec<bunkai_vuln::RuleMeta>,
}

// Hold only Arc handles to parsed modules across the two program stages.
// Raw LLVM text lives for one worker iteration, even on large programs.
const PREPARED: Kind = Kind("decompile-modules");
type Prepared = std::collections::HashMap<u64, crate::decompile::ParsedModule>;

/// the detectors of the lifted IR (and, for bytecode, of the program as a whole)
struct IrScan {
    share: bool,
}
impl Stage<ProgramRequest<'_>> for IrScan {
    fn name(&self) -> &'static str {
        "ir-scan"
    }
    fn needs(&self) -> &[Need] {
        &[]
    }
    fn gives(&self) -> &[Kind] {
        if self.share {
            &[IR_FINDINGS, PREPARED]
        } else {
            &[IR_FINDINGS]
        }
    }
    fn run(&self, cx: &ProgramRequest, store: &mut Store) -> Result<(), String> {
        let o = bunkai_vuln::ScanOptions {
            target: cx.opts.target,
            min_confidence: cx.opts.min_confidence,
            cwe: cx.opts.cwe,
            lang: cx.opts.lang.clone(),
            raw_ir: cx.opts.raw_ir,
            observer: cx.opts.observer.clone(),
        };
        let report = if self.share {
            let lang = bunkai_lang::select(cx.p, o.lang.as_deref())?;
            let modules = std::sync::Mutex::new(Prepared::new());
            let available = bunkai_llvm::opt::backend().is_some();
            let report =
                bunkai_vuln::Scanner::builtin().scan_with_ir(cx.p, &o, |f, artifacts| {
                    // A failed decompilation must not discard the detector's input.
                    if available
                        && let Ok(Ok(module)) =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                crate::decompile::prepare_module(cx.p, f, lang, artifacts)
                            }))
                    {
                        modules.lock().unwrap().insert(f.addr, module);
                    }
                })?;
            store.put(PREPARED, modules.into_inner().unwrap());
            report
        } else {
            bunkai_vuln::scan(cx.p, &o)?
        };
        store.put(IR_FINDINGS, report);
        Ok(())
    }
}

/// the rules for decompiled code: each function through the decompilation route, then `detect`
struct RecoveredScanStage {
    shared: bool,
}
impl Stage<ProgramRequest<'_>> for RecoveredScanStage {
    fn name(&self) -> &'static str {
        "recovered-scan"
    }
    fn needs(&self) -> &[Need] {
        if self.shared {
            &[Need::One(PREPARED)]
        } else {
            &[]
        }
    }
    fn gives(&self) -> &[Kind] {
        &[RECOVERED_FINDINGS]
    }
    fn run(&self, cx: &ProgramRequest, store: &mut Store) -> Result<(), String> {
        let lang = bunkai_lang::select(cx.p, cx.opts.lang.as_deref())?;
        let o = RecoveredScan {
            min_confidence: cx.opts.min_confidence,
            cwe: cx.opts.cwe,
            target: cx.opts.target,
            observer: cx.opts.observer.clone(),
        };
        let prepared = store.get::<Prepared>(PREPARED);
        store.put(
            RECOVERED_FINDINGS,
            scan_prepared(cx.p, lang, &o, prepared.as_deref()),
        );
        Ok(())
    }
}

/// puts what the stages found into one report, in the order of the addresses
struct Merge {
    needs: Vec<Need>,
}
impl Stage<ProgramRequest<'_>> for Merge {
    fn name(&self) -> &'static str {
        "report"
    }
    fn needs(&self) -> &[Need] {
        &self.needs
    }
    fn gives(&self) -> &[Kind] {
        &[REPORT]
    }
    fn run(&self, cx: &ProgramRequest, store: &mut Store) -> Result<(), String> {
        let mut out = Report::default();
        for k in [IR_FINDINGS, RECOVERED_FINDINGS] {
            if let Some(r) = store.get::<Report>(k) {
                out.findings.extend(r.findings.iter().cloned());
                out.analyzed_functions += r.analyzed_functions;
                out.optimized_ir |= r.optimized_ir;
                out.stopped |= r.stopped;
                for m in &r.rules {
                    if !out.rules.iter().any(|x| x.id == m.id) {
                        out.rules.push(m.clone());
                    }
                }
            }
        }
        if out.rules.is_empty() {
            out.rules = cx.rules.clone();
        }
        out.findings.sort_by(|a, b| {
            a.location
                .addr
                .cmp(&b.location.addr)
                .then_with(|| a.cwe.cmp(&b.cwe))
                .then_with(|| a.rule.cmp(&b.rule))
        });
        store.put(REPORT, out);
        Ok(())
    }
}

/// Scans a binary with the rules that fit it: the detectors of the lifted IR, and, when
/// asked and the program is native code, the rules for decompiled code ([ADR-0037]).
///
/// The rules are chosen first, by the program's family and the CWE; the stages that the
/// chosen rules need are the ones that run. Asking for one CWE that only the rules for
/// decompiled code give never lifts the IR of the whole program for the detectors.
///
/// [ADR-0037]: ../../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md
pub fn scan_program(p: &bunkai_core::Program, opts: &ProgramScan) -> Result<Report, String> {
    let (route, rules) = program_route(p, opts);
    let cx = ProgramRequest { p, opts, rules };
    let mut store = Store::new();
    let report = route.run::<Report>(&cx, &mut store, REPORT)?;
    drop(store);
    Ok(Arc::try_unwrap(report).unwrap_or_else(|r| (*r).clone()))
}

/// The stages that the rules chosen for the program need, and the rules.
fn program_route<'a>(
    p: &bunkai_core::Program,
    opts: &ProgramScan,
) -> (Route<ProgramRequest<'a>>, Vec<bunkai_vuln::RuleMeta>) {
    let wanted = |m: &bunkai_vuln::RuleMeta| opts.cwe.is_none_or(|c| m.cwe == c);
    let ir_rules: Vec<_> = bunkai_vuln::Scanner::builtin()
        .rules()
        .into_iter()
        .filter(wanted)
        .collect();
    // the decompiler's route has the rules' stage for native code only
    let native = p.bin.wasm.is_none() && p.bin.info.arch != bunkai_core::Arch::Jvm;
    let recovered_rules: Vec<_> = if opts.decompiled && native {
        bunkai_vuln::recovered::rules()
            .into_iter()
            .filter(wanted)
            .collect()
    } else {
        vec![]
    };
    let mut needs = vec![];
    let mut stages: Vec<Box<dyn Stage<ProgramRequest>>> = vec![];
    let share = !ir_rules.is_empty()
        && !recovered_rules.is_empty()
        && !crate::decompile::is_java(p)
        && p.bin.info.arch != bunkai_core::Arch::Unknown;
    if !ir_rules.is_empty() {
        needs.push(Need::One(IR_FINDINGS));
        stages.push(Box::new(IrScan { share }));
    }
    if !recovered_rules.is_empty() {
        needs.push(Need::One(RECOVERED_FINDINGS));
        stages.push(Box::new(RecoveredScanStage { shared: share }));
    }
    stages.push(Box::new(Merge { needs }));
    let rules = ir_rules.into_iter().chain(recovered_rules).collect();
    (Route::new(stages), rules)
}

/// What a scan of the decompiled code takes.
#[derive(Debug, Clone, Default)]
pub struct RecoveredScan {
    pub min_confidence: f32,
    pub cwe: Option<u32>,
    /// scan only the function that contains this address
    pub target: Option<u64>,
    pub observer: Option<bunkai_vuln::Observer>,
}

/// Scans the decompiled code of every function with the rules for decompiled code ([ADR-0037]).
///
/// Each function goes through the route of its program (lift, structure, print, detect), on all
/// cores; a function that cannot be decompiled is left out. The findings are those of
/// [`bunkai_vuln::recovered`].
///
/// [ADR-0037]: ../../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md
pub fn scan_decompiled(
    p: &bunkai_core::Program,
    lang: &dyn bunkai_lang::Lang,
    opts: &RecoveredScan,
) -> Report {
    scan_prepared(p, lang, opts, None)
}

fn scan_prepared(
    p: &bunkai_core::Program,
    lang: &dyn bunkai_lang::Lang,
    opts: &RecoveredScan,
    prepared: Option<&Prepared>,
) -> Report {
    use rayon::prelude::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let funcs: Vec<&bunkai_core::Function> = match opts.target {
        Some(a) => p
            .function_containing(a)
            .filter(|f| f.thunk_of.is_none())
            .into_iter()
            .collect(),
        None => p
            .functions
            .values()
            .filter(|f| f.thunk_of.is_none())
            .collect(),
    };
    let looked = bunkai_vuln::Looked::new(funcs.len());
    let stopped = std::sync::atomic::AtomicBool::new(false);
    let per: Vec<(bool, Vec<Finding>)> = funcs
        .par_iter()
        .map(|f| {
            if let Some(o) = &opts.observer {
                if o.0.cancelled() {
                    stopped.store(true, std::sync::atomic::Ordering::SeqCst);
                    return (false, vec![]);
                }
                looked.one_more(&*o.0);
            }
            match catch_unwind(AssertUnwindSafe(|| {
                let module = prepared
                    .map(|modules| modules.get(&f.addr).ok_or("module unavailable"))
                    .transpose()?;
                crate::decompile::recovered_findings(p, f, lang, module)
            })) {
                Ok(Ok(found)) => (true, found.as_ref().clone()),
                _ => (false, vec![]),
            }
        })
        .collect();
    let analyzed = per.iter().filter(|(ok, _)| *ok).count();
    let mut findings: Vec<Finding> = per.into_iter().flat_map(|(_, f)| f).collect();
    findings.retain(|f| {
        f.confidence >= opts.min_confidence.clamp(0.0, 1.0) && opts.cwe.is_none_or(|c| f.cwe == c)
    });
    findings.sort_by(|a, b| {
        a.location
            .addr
            .cmp(&b.location.addr)
            .then_with(|| a.cwe.cmp(&b.cwe))
            .then_with(|| a.rule.cmp(&b.rule))
    });
    Report {
        findings,
        rules: bunkai_vuln::recovered::rules(),
        analyzed_functions: analyzed,
        optimized_ir: false,
        stopped: stopped.load(std::sync::atomic::Ordering::SeqCst),
    }
}

/// The largest source file that is read, in bytes.
pub const MAX_SOURCE: u64 = 4 << 20;

/// The source files under `path` and their dependency manifests: the file itself and the
/// manifests next to it, or the files of a directory. Hidden directories and the places
/// where installed packages live are left out.
pub fn read_sources(path: &Path) -> Result<Vec<SourceFile>, String> {
    const SKIP: &[&str] = &[
        "node_modules",
        "site-packages",
        "__pycache__",
        "venv",
        "env",
        "target",
    ];
    fn walk(dir: &Path, out: &mut Vec<SourceFile>) -> Result<(), String> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .flatten()
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                if !name.starts_with('.') && !SKIP.contains(&name.as_str()) {
                    walk(&p, out)?;
                }
            } else if t.is_file() {
                push(&p, out);
            }
        }
        Ok(())
    }
    fn push(p: &Path, out: &mut Vec<SourceFile>) {
        let path = p.to_string_lossy().to_string();
        if source::language_of(&path).is_none() && !source::is_manifest(&path) {
            return;
        }
        if std::fs::metadata(p).is_ok_and(|m| m.len() > MAX_SOURCE) {
            return;
        }
        if let Ok(text) = std::fs::read_to_string(p) {
            out.push(SourceFile { path, text });
        }
    }
    let mut out = vec![];
    if path.is_dir() {
        walk(path, &mut out)?;
    } else if path.is_file() {
        push(path, &mut out);
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let mut near: Vec<_> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p != path && p.is_file() && source::is_manifest(&p.to_string_lossy()))
            .collect();
        near.sort();
        near.iter().for_each(|p| push(p, &mut out));
    } else {
        return Err(format!("{}: no such file or directory", path.display()));
    }
    Ok(out)
}

/// Is `path` something to scan as source (a script, or a directory)?
pub fn is_source_target(path: &Path) -> bool {
    path.is_dir() || source::language_of(&path.to_string_lossy()).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(text: &str) -> Vec<SourceFile> {
        vec![SourceFile {
            path: "app.py".into(),
            text: text.into(),
        }]
    }

    #[test]
    fn the_stages_follow_the_rules_that_are_chosen() {
        let plan = |cwe| {
            let rules = source::select("python", cwe);
            route(&rules).plan(&[FILES], REPORT).unwrap()
        };
        // a syntax rule alone never lowers the files
        assert_eq!(plan(Some(798)), ["parse", "syntax", "report"]);
        // A taint rule alone does not retain a separate tree artifact.
        assert_eq!(plan(Some(78)), ["lower", "manifests", "taint", "report"]);
        assert_eq!(
            plan(None),
            ["parse", "syntax", "lower", "manifests", "taint", "report"]
        );
    }

    fn probe(id: &str, required: &'static [Need]) -> SourceRule {
        use source::Input;
        let mut rule = source::select("python", Some(798)).remove(0);
        rule.meta.id = id.into();
        rule.needs = Needs::Inputs {
            required,
            check: |meta, inputs| {
                let [Input::Files(files), view] = inputs else {
                    panic!("expected the source followed by one view");
                };
                assert_eq!(files[0].text, "x = 1");
                let message = match view {
                    Input::Ast(ast) => {
                        assert_eq!(ast.root(0).unwrap().kind(), "module");
                        "ast"
                    }
                    Input::AnalysisIr(ir) => {
                        assert_eq!(ir.unit.functions.len(), 1);
                        "ir"
                    }
                    _ => panic!("unexpected view"),
                };
                vec![Finding {
                    rule: meta.id.clone(),
                    cwe: meta.cwe,
                    severity: meta.severity,
                    confidence: 0.5,
                    message: message.into(),
                    location: bunkai_vuln::Location {
                        addr: None,
                        func: None,
                        func_name: None,
                        span: None,
                    },
                    evidence: Default::default(),
                    provenance: Provenance::Binary,
                }]
            },
        };
        rule
    }

    #[test]
    fn checks_receive_only_their_declared_choice_once() {
        let ast = probe("a", &[Need::One(FILES), Need::Any(&[AST, ANALYSIS_IR])]);
        let ir = probe("b", &[Need::One(FILES), Need::Any(&[ANALYSIS_IR, AST])]);
        let plan = |rules: &[SourceRule]| route(rules).plan(&[FILES], REPORT).unwrap();
        assert_eq!(
            plan(std::slice::from_ref(&ast)),
            ["parse", "checks", "report"]
        );
        assert_eq!(
            plan(std::slice::from_ref(&ir)),
            ["lower", "checks", "report"]
        );
        let rules = [ast, ir];
        assert_eq!(plan(&rules), ["parse", "lower", "checks", "report"]);
        let report = scan_files_with_rules(files("x = 1"), &SourceScan::default(), &rules).unwrap();
        let messages: Vec<_> = report.findings.iter().map(|f| f.message.as_str()).collect();
        assert_eq!(messages, ["ast", "ir"]);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.provenance == Provenance::Original)
        );
        let strict = SourceScan {
            min_confidence: 0.6,
            ..Default::default()
        };
        assert!(
            scan_files_with_rules(files("x = 1"), &strict, &rules)
                .unwrap()
                .findings
                .is_empty()
        );
    }

    #[test]
    fn the_same_rule_accepts_ir_when_the_route_has_no_ast_provider() {
        let rule = probe("a", &[Need::One(FILES), Need::Any(&[AST, ANALYSIS_IR])]);
        let route: Route<Request> = Route::new(vec![
            Box::new(Lower),
            Box::new(Checks {
                needs: rule.needs.inputs().to_vec(),
            }),
        ]);
        let cx = Request {
            rules: vec![rule],
            manifests: vec![],
            provenance: Provenance::Original,
            min_confidence: 0.0,
        };
        let mut store = Store::new();
        store.put(FILES, Files::from(files("x = 1")));
        let found = route
            .run::<Vec<Finding>>(&cx, &mut store, CHECK_FINDINGS)
            .unwrap();
        assert_eq!(store.ran(), ["lower", "checks"]);
        assert_eq!(found[0].message, "ir");
    }

    #[test]
    fn only_selected_rules_require_their_inputs() {
        const MISSING: Kind = Kind("unavailable");
        let rules = [probe("missing", &[Need::One(FILES), Need::One(MISSING)])];
        let err =
            scan_files_with_rules(files("x = 1"), &SourceScan::default(), &rules).unwrap_err();
        assert!(err.contains("unavailable"));
        let filtered = SourceScan {
            cwe: Some(78),
            ..Default::default()
        };
        let r = scan_files_with_rules(files("x = 1"), &filtered, &rules).unwrap();
        assert!(r.findings.is_empty() && r.rules.is_empty());
    }

    #[test]
    fn syntax_and_flow_findings_come_in_one_report_with_source_spans() {
        let text = "import subprocess\nfrom flask import request\nSECRET_KEY = \"hunter22\"\n\
def f():\n    subprocess.call(request.args.get('a'), shell=True)\n";
        let r = scan_files(files(text), &SourceScan::default()).unwrap();
        let got: Vec<(&str, u32)> = r
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.location.span.as_ref().unwrap().line))
            .collect();
        assert_eq!(got, [("hardcoded-credential", 3), ("command-injection", 5)]);
        assert!(r.findings.iter().all(|f| f.location.addr.is_none()));
        assert!(
            r.findings
                .iter()
                .all(|f| f.provenance == Provenance::Original)
        );
        assert!(
            r.findings
                .iter()
                .all(|f| f.location.span.as_ref().unwrap().file == "app.py")
        );
    }

    #[test]
    fn the_options_filter_the_findings() {
        let text = "SECRET_KEY = \"hunter22\"\n";
        let by_cwe = |cwe| {
            scan_files(
                files(text),
                &SourceScan {
                    cwe,
                    ..SourceScan::default()
                },
            )
            .unwrap()
            .findings
            .len()
        };
        assert_eq!(by_cwe(Some(798)), 1);
        assert_eq!(by_cwe(Some(78)), 0);
        let strict = scan_files(
            files(text),
            &SourceScan {
                min_confidence: 0.9,
                cwe: None,
            },
        )
        .unwrap();
        assert!(strict.findings.is_empty());
    }

    #[test]
    fn the_manifests_of_the_tree_decide_by_version() {
        let dir = std::env::temp_dir().join(format!("bunkai-manifest-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let app = dir.join("app.py");
        std::fs::write(&app, "import yaml\nyaml.load(input())\n").unwrap();
        std::fs::write(dir.join("sub/notes.txt"), "pyyaml==5.3\n").unwrap();
        let notes = |path: &Path| -> Vec<String> {
            let files = read_sources(path).unwrap();
            scan_files(files, &SourceScan::default())
                .unwrap()
                .findings
                .into_iter()
                .map(|f| f.evidence.note)
                .collect()
        };
        assert!(notes(&dir)[0].contains("the version is not declared"));
        std::fs::write(dir.join("requirements.txt"), "PyYAML==5.3\n").unwrap();
        // for the directory, and for the file next to the manifest
        for target in [dir.as_path(), app.as_path()] {
            let n = notes(target);
            assert!(n[0].contains("requirements.txt declares ==5.3"), "{n:?}");
        }
        std::fs::write(dir.join("requirements.txt"), "PyYAML==6.0.1\n").unwrap();
        assert!(notes(&dir).is_empty() && notes(&app).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn files_of_other_languages_are_left_alone() {
        let f = vec![SourceFile {
            path: "notes.txt".into(),
            text: "password = \"hunter22\"".into(),
        }];
        assert!(
            scan_files(f, &SourceScan::default())
                .unwrap()
                .findings
                .is_empty()
        );
    }
}

#[cfg(test)]
mod program_tests {
    use super::*;
    use bunkai_core::{Binary, LoadOptions, Program};

    fn program(sample: &str) -> Program {
        let path = format!("{}/../../samples/{sample}", env!("CARGO_MANIFEST_DIR"));
        let bin = Binary::load(
            &path,
            std::fs::read(&path).unwrap(),
            &LoadOptions::default(),
        )
        .unwrap();
        Program::analyze(bin).unwrap()
    }

    fn stages(p: &Program, opts: &ProgramScan) -> Vec<&'static str> {
        program_route(p, opts).0.plan(&[], REPORT).unwrap()
    }

    #[test]
    fn the_rules_that_fit_the_program_decide_the_stages() {
        let p = program("vuln_recovered.elf");
        let base = ProgramScan::default();
        assert_eq!(stages(&p, &base), ["ir-scan", "report"]);
        let with = ProgramScan {
            decompiled: true,
            ..base.clone()
        };
        assert_eq!(stages(&p, &with), ["ir-scan", "recovered-scan", "report"]);
        // a CWE that only the rules for decompiled code give: the IR is never lifted
        let seed = ProgramScan {
            cwe: Some(337),
            ..with
        };
        assert_eq!(stages(&p, &seed), ["recovered-scan", "report"]);
        // and without them, no rule gives it
        let none = ProgramScan {
            cwe: Some(337),
            ..base
        };
        assert_eq!(stages(&p, &none), ["report"]);
    }

    #[test]
    fn rules_for_decompiled_code_are_for_native_code_only() {
        let java = program("java/Hello.class");
        let with = ProgramScan {
            decompiled: true,
            ..ProgramScan::default()
        };
        assert_eq!(stages(&java, &with), ["ir-scan", "report"]);
        let wasm = Program::analyze(
            Binary::load(
                "a.wasm",
                wat::parse_str("(module (func))").unwrap(),
                &LoadOptions::default(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(stages(&wasm, &with), ["ir-scan", "report"]);
    }

    #[test]
    fn a_report_names_the_rules_that_ran() {
        let p = program("hello_x64.elf");
        let r = scan_program(&p, &ProgramScan::default()).unwrap();
        assert!(r.rules.iter().any(|m| m.id == "banned-function"));
        assert!(!r.rules.iter().any(|m| m.id == "predictable-seed"));
        let r = scan_program(
            &p,
            &ProgramScan {
                decompiled: true,
                ..ProgramScan::default()
            },
        );
        // without LLVM the decompiler cannot run: the scan still reports, with no finding from it
        let r = r.unwrap();
        assert!(r.rules.iter().any(|m| m.id == "predictable-seed"));
    }
}

#[cfg(test)]
mod recovered_tests {
    use super::*;
    use bunkai_core::{Binary, LoadOptions, Program};

    #[test]
    fn the_decompiled_code_of_a_binary_is_scanned_with_lines_and_addresses() {
        if bunkai_llvm::opt::backend().is_none() {
            return;
        }
        let path = format!(
            "{}/../../samples/vuln_recovered.elf",
            env!("CARGO_MANIFEST_DIR")
        );
        let bin = Binary::load(
            &path,
            std::fs::read(&path).unwrap(),
            &LoadOptions::default(),
        )
        .unwrap();
        let p = Program::analyze(bin).unwrap();
        let lang = bunkai_lang::select(&p, None).unwrap();
        let r = scan_decompiled(&p, lang, &RecoveredScan::default());
        let rules: Vec<&str> = r.findings.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(rules, ["predictable-seed", "hardcoded-credential"], "{r:?}");
        // the rule says 0.75; code that a decompiler made is trusted a tenth less
        assert!((r.findings[0].confidence - 0.675).abs() < 1e-6, "{r:?}");
        for f in &r.findings {
            assert_eq!(f.provenance, Provenance::Recovered);
            let addr = f.location.addr.unwrap();
            assert!(
                p.function_containing(addr)
                    .is_some_and(|g| g.name == "main")
            );
            let span = f.location.span.as_ref().unwrap();
            assert_eq!(span.file, "decompiled:main");
            assert!(span.line >= 1);
        }
        let only = scan_decompiled(
            &p,
            lang,
            &RecoveredScan {
                cwe: Some(337),
                ..RecoveredScan::default()
            },
        );
        assert_eq!(only.findings.len(), 1);
        let strict = scan_decompiled(
            &p,
            lang,
            &RecoveredScan {
                min_confidence: 0.5,
                ..RecoveredScan::default()
            },
        );
        assert_eq!(strict.findings.len(), 1);
    }
}
