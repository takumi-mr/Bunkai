//! Measuring the vulnerability detectors on a labelled suite (see [`bunkai_vuln::eval`]).
//!
//! The suite is a directory of test cases laid out as the NIST Juliet suite, in any depth:
//!
//! - `CWE<n>_..._<v>.c`, and a `testcasesupport` directory (headers, and `io.c`-like sources that
//!   are linked into every case). Each case is built with `-DINCLUDEMAIN` into its own executable
//!   and analyzed.
//! - `CWE<n>_..._<v>.py`, or a directory `CWE<n>_..._<v>` of Python files (with a
//!   `requirements.txt` if the versions matter). They are scanned as they are.
//!
//! The scans are scored function by function.

use crate::vuln_route::{self, SourceScan};
use crate::{Error, Result, analyze_file};
use bunkai_vuln::eval::{self, CweScore, Observation, Role};
use bunkai_vuln::source::{self, SourceFile};
use bunkai_vuln::{ScanOptions, SourceSpan, scan};
use rayon::prelude::*;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Clone)]
pub struct EvalOptions {
    /// the C compiler
    pub cc: String,
    /// the `-O` level the cases are built with
    pub opt: String,
    /// only the cases about this CWE (and those below it)
    pub cwe: Option<u32>,
    /// the directory of the support sources; default `<suite>/testcasesupport`
    pub support: Option<PathBuf>,
    /// the confidence thresholds the scores are given at
    pub thresholds: Vec<f32>,
}

impl Default for EvalOptions {
    fn default() -> Self {
        EvalOptions {
            cc: "gcc".into(),
            opt: "0".into(),
            cwe: None,
            support: None,
            thresholds: vec![0.0, 0.5, 0.7, 0.9],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Skipped {
    pub file: String,
    pub reason: String,
}

/// A function that the scan got wrong, at the lowest threshold.
#[derive(Debug, Clone, Serialize)]
pub struct Miss {
    pub file: String,
    pub function: String,
    /// the CWE of the case
    pub cwe: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvalReport {
    /// test cases found
    pub cases: usize,
    /// cases that were built and analyzed
    pub analyzed: usize,
    pub skipped: Vec<Skipped>,
    pub scores: Vec<CweScore>,
    /// bad functions with no finding of the case's CWE
    pub missed: Vec<Miss>,
    /// good functions with a finding of the case's CWE
    pub false_alarms: Vec<Miss>,
}

/// How a case is analyzed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// a C file, built into an executable
    C,
    /// a Python file, or a directory of them
    Python,
}

struct Case {
    path: PathBuf,
    kind: Kind,
    cwe: u32,
}

fn cwe_of(p: &Path) -> Option<u32> {
    eval::expected_cwe(&p.file_name()?.to_string_lossy())
}

fn has_extension(p: &Path, ext: &str) -> bool {
    p.extension().is_some_and(|e| e == ext)
}

fn cases_in(dir: &Path, out: &mut Vec<Case>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    // a directory named as a case that holds scripts is one case; one that holds cases only
    // groups them
    if let Some(cwe) = cwe_of(dir)
        && entries.iter().any(|p| has_extension(p, "py"))
        && entries.iter().all(|p| cwe_of(p).is_none())
    {
        out.push(Case {
            path: dir.to_path_buf(),
            kind: Kind::Python,
            cwe,
        });
        return;
    }
    for p in entries {
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n != "testcasesupport") {
                cases_in(&p, out);
            }
            continue;
        }
        let kind = if has_extension(&p, "c") {
            Kind::C
        } else if has_extension(&p, "py") {
            Kind::Python
        } else {
            continue;
        };
        if let Some(cwe) = cwe_of(&p) {
            out.push(Case { path: p, kind, cwe });
        }
    }
}

fn support_dir(root: &Path, given: &Option<PathBuf>) -> Option<PathBuf> {
    if let Some(d) = given {
        return Some(d.clone());
    }
    [
        root.join("testcasesupport"),
        root.join("../testcasesupport"),
    ]
    .into_iter()
    .find(|d| d.is_dir())
}

/// Is the start of `inner` inside `outer`?
fn starts_in(inner: &SourceSpan, outer: &SourceSpan) -> bool {
    inner.file == outer.file
        && (outer.line, outer.col) <= (inner.line, inner.col)
        && (inner.line, inner.col) < (outer.end_line, outer.end_col)
}

/// One case of Python: scan it, and note what was found in each of its bad / good functions.
/// A class counts as a function, so the methods of a `BadHandler` are bad.
fn run_python_case(path: &Path, cwe: u32) -> std::result::Result<Vec<Observation>, String> {
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    // the paths inside the case: where the suite is must not matter to the rules (some leave
    // out the files below a `tests` directory)
    let base = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    let files: Vec<SourceFile> = vuln_route::read_sources(path)?
        .into_iter()
        .map(|f| SourceFile {
            path: Path::new(&f.path)
                .strip_prefix(base)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or(f.path),
            text: f.text,
        })
        .collect();
    let scripts: Vec<SourceFile> = files
        .iter()
        .filter(|f| source::language_of(&f.path).is_some())
        .cloned()
        .collect();
    let lowered = vuln_route::on_deep_stack(|| source::lower(&scripts))?;
    if let Some(e) = lowered.syntax_errors.first() {
        let file = scripts.get(e.file as usize).map_or("", |f| &f.path);
        return Err(format!("does not parse: {file}:{}", e.line));
    }
    let mut observations: Vec<(SourceSpan, Observation)> = lowered
        .unit
        .functions
        .iter()
        .filter_map(|f| {
            let role = eval::role(&f.name)?;
            Some((
                source::span(&scripts, f.span?),
                Observation {
                    file: name.clone(),
                    function: f.name.clone(),
                    cwe,
                    role,
                    findings: vec![],
                },
            ))
        })
        .collect();
    if observations.is_empty() {
        return Err("no function with `bad` or `good` in its name".into());
    }
    for finding in vuln_route::scan_files(files, &SourceScan::default())?.findings {
        let Some(at) = &finding.location.span else {
            continue;
        };
        // the innermost of the functions around it: the last one to start
        if let Some((_, o)) = observations
            .iter_mut()
            .filter(|(span, _)| starts_in(at, span))
            .max_by_key(|(span, _)| (span.line, span.col))
        {
            o.findings.push((finding.cwe, finding.confidence));
        }
    }
    Ok(observations.into_iter().map(|(_, o)| o).collect())
}

/// One case of C: build it, scan it, and note what was found in each of its bad / good functions.
fn run_c_case(
    file: &Path,
    cwe: u32,
    support: &Option<PathBuf>,
    support_sources: &[PathBuf],
    out: &Path,
    opts: &EvalOptions,
) -> std::result::Result<Vec<Observation>, String> {
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    let exe = out.join(name.trim_end_matches(".c"));
    let mut cmd = Command::new(&opts.cc);
    cmd.arg(format!("-O{}", opts.opt)).args([
        "-w",
        "-fno-builtin",
        "-fno-stack-protector",
        "-U_FORTIFY_SOURCE",
        "-DINCLUDEMAIN",
    ]);
    if let Some(s) = support {
        cmd.arg("-I").arg(s);
    }
    // the directory of the case: a multi-file case includes its own headers
    if let Some(d) = file.parent() {
        cmd.arg("-I").arg(d);
    }
    cmd.arg(file).args(support_sources).arg("-o").arg(&exe);
    let built = cmd.output().map_err(|e| format!("{}: {e}", opts.cc))?;
    if !built.status.success() {
        let err = String::from_utf8_lossy(&built.stderr);
        let first = err
            .lines()
            .find(|l| l.contains("error"))
            .or_else(|| err.lines().next())
            .unwrap_or("build failed");
        return Err(format!("build failed: {first}"));
    }
    let prog = analyze_file(&exe.to_string_lossy(), &Default::default()).map_err(|e| e.message)?;
    let report = scan(&prog, &ScanOptions::default())?;
    let observations = prog
        .functions
        .values()
        .filter_map(|f| {
            let role = eval::role(&f.name)?;
            Some(Observation {
                file: name.clone(),
                function: f.name.clone(),
                cwe,
                role,
                findings: report
                    .findings
                    .iter()
                    .filter(|x| x.location.func == Some(f.addr))
                    .map(|x| (x.cwe, x.confidence))
                    .collect(),
            })
        })
        .collect();
    let _ = std::fs::remove_file(&exe);
    Ok(observations)
}

/// Build (C) and scan every case under `root`, and score the scans.
pub fn evaluate(root: &Path, opts: &EvalOptions) -> Result<EvalReport> {
    if !root.is_dir() {
        return Err(Error::not_found(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let mut cases = vec![];
    cases_in(root, &mut cases);
    cases.retain(|c| opts.cwe.is_none_or(|w| eval::covers(w, c.cwe)));
    // the compiler has to be there, or every case of C would be skipped for the same reason
    if cases.iter().any(|c| c.kind == Kind::C) {
        Command::new(&opts.cc)
            .arg("--version")
            .output()
            .map_err(|e| Error::bad(format!("compiler `{}` not found: {e}", opts.cc)))?;
    }

    let support = support_dir(root, &opts.support);
    let mut support_sources = vec![];
    if let Some(s) = &support {
        // the support directory holds sources that every case is linked with
        if let Ok(rd) = std::fs::read_dir(s) {
            let mut v: Vec<_> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "c"))
                .collect();
            v.sort();
            support_sources = v;
        }
    }

    // a directory of its own: another evaluation of this process removes only what it built
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    let out = std::env::temp_dir().join(format!(
        "bunkai-vuln-eval-{}-{}",
        std::process::id(),
        RUNS.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&out).map_err(|e| Error::internal(e.to_string()))?;
    let results: Vec<(PathBuf, std::result::Result<Vec<Observation>, String>)> = cases
        .par_iter()
        .map(|c| {
            let observed = match c.kind {
                Kind::C => run_c_case(&c.path, c.cwe, &support, &support_sources, &out, opts),
                Kind::Python => run_python_case(&c.path, c.cwe),
            };
            (c.path.clone(), observed)
        })
        .collect();
    let _ = std::fs::remove_dir_all(&out);

    let mut observations = vec![];
    let mut skipped = vec![];
    for (file, r) in results {
        match r {
            Ok(o) => observations.extend(o),
            Err(reason) => skipped.push(Skipped {
                file: file
                    .strip_prefix(root)
                    .unwrap_or(&file)
                    .to_string_lossy()
                    .into_owned(),
                reason,
            }),
        }
    }
    let analyzed = cases.len() - skipped.len();

    let at_lowest = |o: &Observation| o.findings.iter().any(|&(c, _)| eval::covers(c, o.cwe));
    let to_miss = |o: &Observation| Miss {
        file: o.file.clone(),
        function: o.function.clone(),
        cwe: o.cwe,
    };
    // a case is missed when none of its bad functions has a finding
    let mut missed: Vec<Miss> = vec![];
    let mut files: Vec<&str> = observations.iter().map(|o| o.file.as_str()).collect();
    files.dedup();
    for file in files {
        let bad: Vec<&Observation> = observations
            .iter()
            .filter(|o| o.file == file && o.role == Role::Bad)
            .collect();
        if !bad.is_empty() && !bad.iter().any(|o| at_lowest(o)) {
            missed.push(to_miss(bad[0]));
        }
    }
    let false_alarms = observations
        .iter()
        .filter(|o| o.role == Role::Good && !eval::is_wrapper(&o.function) && at_lowest(o))
        .map(to_miss)
        .collect();
    Ok(EvalReport {
        cases: cases.len(),
        analyzed,
        skipped,
        scores: eval::score(&observations, &opts.thresholds),
        missed,
        false_alarms,
    })
}
