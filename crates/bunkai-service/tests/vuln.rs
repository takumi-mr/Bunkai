//! The built-in vulnerability detectors, on `samples/vuln_api.c`.

use bunkai_service::{RawOptions, Service, types::VulnFinding};

const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/vuln_api.elf");

fn scan() -> Option<Vec<VulnFinding>> {
    if bunkai_llvm::opt::backend().is_none() {
        eprintln!("LLVM not available: skipping");
        return None;
    }
    let svc = Service::new();
    // from bytes, so that no sidecar file is written next to the sample
    svc.open_bytes(
        "vuln_api.elf",
        std::fs::read(SAMPLE).unwrap(),
        &RawOptions::default(),
    )
    .unwrap();
    Some(svc.vulns(None, None, None).unwrap().findings)
}

fn in_func<'a>(all: &'a [VulnFinding], func: &str, rule: &str) -> Vec<&'a VulnFinding> {
    all.iter()
        .filter(|f| f.rule == rule && f.location.func_name.as_deref() == Some(func))
        .collect()
}

#[test]
fn gets_is_always_a_finding() {
    let Some(all) = scan() else { return };
    let f = in_func(&all, "unsafe_input", "banned-function");
    assert_eq!(f.len(), 1, "{all:#?}");
    assert_eq!(f[0].cwe, "CWE-242");
    assert!(f[0].confidence >= 0.9);
    assert!(
        f[0].location
            .addr
            .as_deref()
            .is_some_and(|a| a.starts_with("0x"))
    );
    assert!(f[0].evidence.insn.as_deref().unwrap_or("").contains("call"));
}

#[test]
fn copies_of_unknown_data_are_stronger_than_copies_of_a_constant() {
    let Some(all) = scan() else { return };
    let copies = in_func(&all, "unsafe_input", "unbounded-copy");
    // strcpy and strcat of what the caller passed
    assert_eq!(copies.len(), 2, "{all:#?}");
    assert!(
        copies
            .iter()
            .all(|f| f.cwe == "CWE-120" && f.confidence > 0.5)
    );
    // the value's path ends at the call
    assert!(copies.iter().all(|f| f.evidence.path.last().is_some()));

    let constant = in_func(&all, "constant_copy", "unbounded-copy");
    assert_eq!(constant.len(), 1, "{all:#?}");
    assert!(constant[0].confidence < 0.4, "{:?}", constant[0]);

    // sprintf of a string conversion is a finding to look at; of a number it is almost none
    let formats = in_func(&all, "format_into", "unbounded-copy");
    assert_eq!(formats.len(), 2, "{all:#?}");
    let strongest = formats.iter().map(|f| f.confidence).fold(0.0, f32::max);
    let weakest = formats.iter().map(|f| f.confidence).fold(1.0, f32::min);
    assert!(strongest >= 0.6 && weakest <= 0.3, "{formats:#?}");
}

#[test]
fn only_a_format_that_is_not_fixed_is_a_finding() {
    let Some(all) = scan() else { return };
    let f = in_func(&all, "print_it", "format-string");
    // printf(user) and fprintf(out, user); the constant formats are left alone
    assert_eq!(f.len(), 2, "{all:#?}");
    for x in &f {
        assert_eq!(x.cwe, "CWE-134");
        assert!(x.confidence >= 0.6, "{x:?}");
        // where the format came from: the argument of the function
        assert!(
            x.evidence.path.iter().any(|s| s.note.contains("argument")),
            "{x:?}"
        );
    }
    assert!(in_func(&all, "main", "format-string").is_empty());
}

/// The measurement on the small suite in the layout of Juliet (`samples/vuln_eval`).
#[test]
fn the_suite_is_scored_per_cwe() {
    use bunkai_service::vuln_eval::{EvalOptions, evaluate};
    let compiler = std::process::Command::new("gcc").arg("--version").output();
    if bunkai_llvm::opt::backend().is_none() || compiler.is_err() {
        eprintln!("LLVM or gcc not available: skipping");
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/vuln_eval");
    let r = evaluate(&root, &EvalOptions::default()).unwrap();
    assert_eq!(r.cases, 23, "{r:#?}");
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    let at = |cwe: u32, min: f32| {
        let c = r.scores.iter().find(|c| c.cwe == cwe).unwrap();
        c.scores
            .iter()
            .find(|s| s.min_confidence == min)
            .unwrap()
            .clone()
    };
    // gets: found in the function and in the sink it is called from, and never in fgets
    let gets = at(242, 0.0);
    assert_eq!((gets.bad_detected, gets.bad_total), (2, 2));
    assert_eq!(gets.good_flagged, 0);
    // a format from outside is found; at a high enough confidence, the constants never are
    let fmt = at(134, 0.5);
    assert!(fmt.bad_detected >= 2 && fmt.good_flagged == 0, "{fmt:?}");
    // the copies of the classic overflow, stack-based included: found, with the safe copies that
    // the detectors cannot tell apart (they do not compare sizes yet) among the false alarms
    let copy = at(120, 0.0);
    assert_eq!(copy.bad_detected, copy.bad_total, "{copy:?}");
    assert!(copy.good_flagged > 0, "{copy:?}");
    // a write that is longer than the room in the frame is found with a high confidence, and the
    // safe writes of the same calls are not flagged. (One bad case overruns by a few bytes, into
    // an object that the compiler put below the buffer: the sizes are not in the binary.)
    let stack = at(121, 0.9);
    assert!(
        stack.bad_detected >= stack.bad_total - 1 && stack.bad_total == 5,
        "{stack:?}"
    );
    assert_eq!(stack.good_flagged, 0, "{stack:?}");
    // a command from the environment or an argument, a block that is too small, a name that
    // is not reserved: found, and the constant commands and the safe sizes are not
    for (cwe, bad) in [(78, 2), (122, 2), (377, 1)] {
        let s = at(cwe, 0.5);
        assert_eq!((s.bad_detected, s.bad_total), (bad, bad), "{cwe}: {s:?}");
        assert_eq!(s.good_flagged, 0, "{cwe}: {s:?}");
    }
    // a block freed twice, a product that wraps around in a size
    for (cwe, bad) in [(415, 2), (190, 1)] {
        let s = at(cwe, 0.5);
        assert_eq!((s.bad_detected, s.bad_total), (bad, bad), "{cwe}: {s:?}");
        assert_eq!(s.good_flagged, 0, "{cwe}: {s:?}");
    }
    // a use of a freed block by a function of the program is less sure than by a library function
    let freed = at(416, 0.0);
    assert_eq!((freed.bad_detected, freed.bad_total), (2, 2), "{freed:?}");
    assert_eq!(freed.good_flagged, 0, "{freed:?}");
    // more confidence: fewer false alarms
    assert!(at(120, 0.5).good_flagged < copy.good_flagged);
}
