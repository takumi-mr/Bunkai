//! The route of the vulnerability scan of source files ([ADR-0037], [ADR-0029]).
//!
//! The rules that fit the language and the options are chosen first ([`bunkai_vuln::source::select`]);
//! what they need decides which stages run. Asking for one CWE that a syntax rule gives
//! never lowers the files, and a scan with only syntax rules never builds the data flow.
//!
//! [ADR-0037]: ../../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md
//! [ADR-0029]: ../../../docs/adr/0029-scan-script-sources-for-vulnerabilities.md

use bunkai_core::stage::{Kind, Need, Route, Stage, Store};
use bunkai_vuln::source::{self, Needs, SourceFile, SourceRule};
use bunkai_vuln::{Finding, Provenance, Report};
use std::path::Path;

/// the files of one language, as someone gave them ([`bunkai_vuln::Provenance::Original`])
pub const FILES: Kind = Kind("source-files");
/// the files lowered to the analysis IR ([`source::Lowered`])
pub const ANALYSIS_IR: Kind = Kind("analysis-ir");
/// what the syntax rules found (`Vec<Finding>`)
pub const SYNTAX_FINDINGS: Kind = Kind("findings:syntax");
/// what the taint rules found (`Vec<Finding>`)
pub const TAINT_FINDINGS: Kind = Kind("findings:taint");
/// the report ([`Report`])
pub const REPORT: Kind = Kind("report");

struct Request {
    files: Vec<SourceFile>,
    rules: Vec<SourceRule>,
    min_confidence: f32,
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
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        store.put(ANALYSIS_IR, source::lower(&cx.files));
        Ok(())
    }
}

struct Syntax;
impl Stage<Request> for Syntax {
    fn name(&self) -> &'static str {
        "syntax"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(FILES)]
    }
    fn gives(&self) -> &[Kind] {
        &[SYNTAX_FINDINGS]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let provenance = *store.need::<Provenance>(FILES)?;
        let mut found = source::run_syntax(&cx.files, &cx.rules);
        found.iter_mut().for_each(|f| f.provenance = provenance);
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
        &[Need::One(ANALYSIS_IR), Need::One(FILES)]
    }
    fn gives(&self) -> &[Kind] {
        &[TAINT_FINDINGS]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let lowered = store.need::<source::Lowered>(ANALYSIS_IR)?;
        let provenance = *store.need::<Provenance>(FILES)?;
        let mut found = source::run_taint(&cx.files, &lowered, &cx.rules);
        found.iter_mut().for_each(|f| f.provenance = provenance);
        store.put(TAINT_FINDINGS, found);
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
        for k in [SYNTAX_FINDINGS, TAINT_FINDINGS] {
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
            },
        );
        Ok(())
    }
}

/// The stages that the chosen rules need, and nothing else.
fn route(rules: &[SourceRule]) -> Route<Request> {
    let wants = |n: Needs| rules.iter().any(|r| r.needs == n);
    let mut needs = vec![];
    let mut stages: Vec<Box<dyn Stage<Request>>> = vec![];
    if wants(Needs::Syntax) {
        needs.push(Need::One(SYNTAX_FINDINGS));
        stages.push(Box::new(Syntax));
    }
    if wants(Needs::AnalysisIr) {
        needs.push(Need::One(TAINT_FINDINGS));
        stages.push(Box::new(Lower));
        stages.push(Box::new(Taint));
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

/// Scans the files, language by language, with the rules that fit.
pub fn scan_files(files: Vec<SourceFile>, opts: &SourceScan) -> Result<Report, String> {
    let mut out = Report::default();
    for language in ["python"] {
        let mine: Vec<SourceFile> = files
            .iter()
            .filter(|f| source::language_of(&f.path) == Some(language))
            .cloned()
            .collect();
        let rules = source::select(language, opts.cwe);
        if mine.is_empty() || rules.is_empty() {
            continue;
        }
        let cx = Request {
            files: mine,
            rules: rules.clone(),
            min_confidence: opts.min_confidence.clamp(0.0, 1.0),
        };
        let mut store = Store::new();
        store.put(FILES, bunkai_vuln::Provenance::Original);
        let r = route(&rules).run::<Report>(&cx, &mut store, REPORT)?;
        out.analyzed_functions += r.analyzed_functions;
        out.findings.extend(r.findings.iter().cloned());
        out.rules.extend(r.rules.iter().cloned());
    }
    source::sort(&mut out.findings);
    Ok(out)
}

/// What a scan of the decompiled code takes.
#[derive(Debug, Clone, Default)]
pub struct RecoveredScan {
    pub min_confidence: f32,
    pub cwe: Option<u32>,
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
    use rayon::prelude::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let funcs: Vec<&bunkai_core::Function> = p
        .functions
        .values()
        .filter(|f| f.thunk_of.is_none())
        .collect();
    let per: Vec<(bool, Vec<Finding>)> = funcs
        .par_iter()
        .map(|f| {
            match catch_unwind(AssertUnwindSafe(|| {
                crate::decompile::recovered_findings(p, f, lang)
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
    }
}

/// The source files under `path`: the file itself, or the files of a directory. Hidden
/// directories and the places where installed packages live are left out.
pub fn read_sources(path: &Path) -> Result<Vec<SourceFile>, String> {
    const SKIP: &[&str] = &[
        "node_modules",
        "site-packages",
        "__pycache__",
        "venv",
        "env",
        "target",
    ];
    const LIMIT: u64 = 4 << 20;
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
        if source::language_of(&path).is_none() {
            return;
        }
        if std::fs::metadata(p).is_ok_and(|m| m.len() > LIMIT) {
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
        assert_eq!(plan(Some(798)), ["syntax", "report"]);
        // a taint rule alone never reads the syntax
        assert_eq!(plan(Some(78)), ["lower", "taint", "report"]);
        assert_eq!(plan(None), ["syntax", "lower", "taint", "report"]);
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
