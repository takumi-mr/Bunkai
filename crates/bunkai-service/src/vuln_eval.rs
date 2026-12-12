//! Measuring the vulnerability detectors on a labelled suite (see [`bunkai_vuln::eval`]).
//!
//! The suite is a directory of C test cases laid out as the NIST Juliet suite: `CWE<n>_..._<v>.c`
//! files in any depth, and a `testcasesupport` directory (headers, and `io.c`-like sources that are
//! linked into every case). Each case is built with `-DINCLUDEMAIN` into its own executable,
//! analyzed, and scored function by function.

use crate::{Error, Result, analyze_file};
use bunkai_vuln::eval::{self, CweScore, Observation, Role};
use bunkai_vuln::{ScanOptions, scan};
use rayon::prelude::*;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;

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

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n != "testcasesupport") {
                sources(&p, out);
            }
        } else if p.extension().is_some_and(|e| e == "c") {
            out.push(p);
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

/// One case: build it, scan it, and note what was found in each of its bad / good functions.
fn run_case(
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

/// Build and scan every case under `root`, and score the scans.
pub fn evaluate(root: &Path, opts: &EvalOptions) -> Result<EvalReport> {
    if !root.is_dir() {
        return Err(Error::not_found(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    // the compiler has to be there, or every case would be skipped for the same reason
    Command::new(&opts.cc)
        .arg("--version")
        .output()
        .map_err(|e| Error::bad(format!("compiler `{}` not found: {e}", opts.cc)))?;

    let mut files = vec![];
    sources(root, &mut files);
    let cases: Vec<(PathBuf, u32)> = files
        .into_iter()
        .filter_map(|f| {
            let cwe = eval::expected_cwe(&f.file_name()?.to_string_lossy())?;
            opts.cwe
                .is_none_or(|w| eval::covers(w, cwe))
                .then_some((f, cwe))
        })
        .collect();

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

    let out = std::env::temp_dir().join(format!("bunkai-vuln-eval-{}", std::process::id()));
    std::fs::create_dir_all(&out).map_err(|e| Error::internal(e.to_string()))?;
    let results: Vec<(PathBuf, std::result::Result<Vec<Observation>, String>)> = cases
        .par_iter()
        .map(|(file, cwe)| {
            (
                file.clone(),
                run_case(file, *cwe, &support, &support_sources, &out, opts),
            )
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
