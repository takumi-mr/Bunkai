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
    assert!(f[0].location.addr.starts_with("0x"));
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
