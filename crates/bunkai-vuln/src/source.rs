//! Vulnerabilities in source files (ADR-0029, ADR-0037).
//!
//! A rule declares its language, required inputs and alternatives.
//! [`select`] keeps the rules that fit the
//! language and the options, so the stages that only the rejected rules need never run.

use crate::{Evidence, Finding, Location, Provenance, RuleMeta, Severity, SourceSpan};
pub use bunkai_core::stage::{Kind, Need};
pub use bunkai_flow::Packages;
use bunkai_flow::Span;
pub use bunkai_py::{Lowered, Parsed, Source as SourceFile, is_manifest};

pub const FILES: Kind = Kind("source-files");
pub const AST: Kind = Kind("source-ast");
pub const ANALYSIS_IR: Kind = Kind("analysis-ir");
pub const PACKAGES: Kind = Kind("packages");

/// One resolved input per requirement, in declaration order.
pub enum Input<'a> {
    Files(&'a [SourceFile]),
    Ast(&'a Parsed),
    AnalysisIr(&'a Lowered),
    Packages(&'a Packages),
}

/// The two built-in batches and checks with their own input declarations.
#[derive(Debug, Clone, Copy)]
pub enum Needs {
    Syntax,
    AnalysisIr,
    /// Run once with one [`Input`] for every requirement. For example,
    /// `&[Need::One(FILES), Need::Any(&[AST, ANALYSIS_IR])]` asks for the
    /// source and the first view the route can supply.
    Inputs {
        required: &'static [Need],
        check: fn(&RuleMeta, &[Input<'_>]) -> Vec<Finding>,
    },
}

impl Needs {
    /// Every requirement must hold. A choice supplies just one input.
    pub fn inputs(self) -> &'static [Need] {
        match self {
            Self::Syntax => &[Need::One(FILES), Need::One(AST)],
            Self::AnalysisIr => &[
                Need::One(FILES),
                Need::One(ANALYSIS_IR),
                Need::One(PACKAGES),
            ],
            Self::Inputs { required, .. } => required,
        }
    }
}

/// A rule for source files.
#[derive(Debug, Clone)]
pub struct SourceRule {
    pub meta: RuleMeta,
    /// the language the rule is for (`python`)
    pub language: &'static str,
    pub needs: Needs,
}

impl SourceRule {
    pub fn matches(&self, language: &str, cwe: Option<u32>) -> bool {
        self.language == language && cwe.is_none_or(|c| self.meta.cwe == c)
    }
}

/// The language of a file, from its name.
pub fn language_of(path: &str) -> Option<&'static str> {
    path.to_ascii_lowercase()
        .ends_with(".py")
        .then_some("python")
}

fn severity(s: bunkai_flow::Severity) -> Severity {
    match s {
        bunkai_flow::Severity::Info | bunkai_flow::Severity::Low => Severity::Low,
        bunkai_flow::Severity::Medium => Severity::Medium,
        bunkai_flow::Severity::High => Severity::High,
        bunkai_flow::Severity::Critical => Severity::Critical,
    }
}

/// Every rule for source files.
pub fn source_rules() -> Vec<SourceRule> {
    let mut out: Vec<SourceRule> = bunkai_py::python_catalog()
        .rules()
        .into_iter()
        .map(|r| SourceRule {
            meta: RuleMeta {
                name: r.rule.clone(),
                id: r.rule,
                cwe: r.cwe,
                severity: severity(r.severity),
                description: "A value from outside reaches a dangerous call".into(),
            },
            language: "python",
            needs: Needs::AnalysisIr,
        })
        .collect();
    out.extend(bunkai_py::syntax_rules().iter().map(|r| SourceRule {
        meta: RuleMeta {
            id: r.id.into(),
            name: r.name.into(),
            cwe: r.cwe,
            severity: severity(r.severity),
            description: r.description.into(),
        },
        language: "python",
        needs: Needs::Syntax,
    }));
    out
}

/// The rules for `language`, and for `cwe` when given.
pub fn select(language: &str, cwe: Option<u32>) -> Vec<SourceRule> {
    source_rules()
        .into_iter()
        .filter(|r| r.matches(language, cwe))
        .collect()
}

/// The range of the source that a span of the lowered files stands for.
pub fn span(files: &[SourceFile], s: Span) -> SourceSpan {
    SourceSpan {
        file: files
            .get(s.file as usize)
            .map(|f| f.path.clone())
            .unwrap_or_default(),
        line: s.line,
        col: s.col,
        end_line: s.end_line,
        end_col: s.end_col,
    }
}

/// Lowers the files of Python to the analysis IR.
pub fn lower(files: &[SourceFile]) -> Lowered {
    bunkai_py::lower(files)
}

/// The packages that the dependency manifests among the files declare.
pub fn packages(manifests: &[SourceFile]) -> Packages {
    let mut out = Packages::default();
    for m in manifests {
        bunkai_py::read_manifest(&m.path, &m.text, &mut out);
    }
    out
}

/// The findings of the syntax rules among `rules`.
pub fn run_syntax(files: &[SourceFile], rules: &[SourceRule]) -> Vec<Finding> {
    syntax_findings(files, rules, |ids| bunkai_py::scan_syntax(files, ids))
}

/// Reuse the trees already supplied by the route.
pub fn run_parsed(files: &[SourceFile], parsed: &Parsed, rules: &[SourceRule]) -> Vec<Finding> {
    syntax_findings(files, rules, |ids| parsed.scan_syntax(ids))
}

fn syntax_findings(
    files: &[SourceFile],
    rules: &[SourceRule],
    scan: impl FnOnce(&[&str]) -> Vec<bunkai_py::SyntaxFinding>,
) -> Vec<Finding> {
    let ids: Vec<&str> = rules
        .iter()
        .filter(|r| matches!(r.needs, Needs::Syntax))
        .map(|r| r.meta.id.as_str())
        .collect();
    if ids.is_empty() {
        return vec![];
    }
    scan(&ids)
        .into_iter()
        .map(|f| Finding {
            rule: f.rule.id.into(),
            cwe: f.rule.cwe,
            severity: severity(f.rule.severity),
            confidence: f.confidence,
            message: f.message.clone(),
            location: Location {
                addr: None,
                func: None,
                func_name: f.function,
                span: Some(span(files, f.span)),
            },
            evidence: Evidence {
                note: f.message,
                ..Evidence::default()
            },
            provenance: Provenance::Original,
        })
        .collect()
}

/// The findings of the taint rules among `rules`, on the lowered files of a
/// program that declares `packages`.
pub fn run_taint(
    files: &[SourceFile],
    lowered: &Lowered,
    packages: &Packages,
    rules: &[SourceRule],
) -> Vec<Finding> {
    let ids: Vec<&str> = rules
        .iter()
        .filter(|r| matches!(r.needs, Needs::AnalysisIr))
        .map(|r| r.meta.id.as_str())
        .collect();
    if ids.is_empty() {
        return vec![];
    }
    bunkai_py::scan_with_packages(lowered, packages)
        .into_iter()
        .filter(|f| ids.contains(&f.rule.as_str()))
        .map(|f| {
            let func = lowered.unit.functions.get(f.function.0 as usize);
            let because = f.package.map(|p| format!(" ({p})")).unwrap_or_default();
            let note = match &f.source {
                Some(src) => format!("a value from `{src}` reaches `{}`{because}", f.sink),
                None => format!("`{}` is called in a dangerous way", f.sink),
            };
            Finding {
                rule: f.rule,
                cwe: f.cwe,
                severity: severity(f.severity),
                confidence: f.confidence,
                message: f.message + &because,
                location: Location {
                    addr: None,
                    func: None,
                    func_name: func.map(|g| g.name.clone()),
                    span: f.span.map(|s| span(files, s)),
                },
                evidence: Evidence {
                    note,
                    ..Evidence::default()
                },
                provenance: Provenance::Original,
            }
        })
        .collect()
}

/// The findings in the order a report shows them: file, line, then rule.
pub fn sort(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        let key = |f: &Finding| {
            f.location
                .span
                .as_ref()
                .map(|s| (s.file.clone(), s.line, s.col))
        };
        key(a)
            .cmp(&key(b))
            .then_with(|| a.cwe.cmp(&b.cwe))
            .then_with(|| a.rule.cmp(&b.rule))
    });
}
