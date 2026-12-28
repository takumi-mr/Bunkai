//! Keep the process-wide profile counters isolated from other decompilation tests.
use bunkai_core::{Binary, LoadOptions, Program};
use bunkai_service::profile;
use bunkai_service::vuln_route::{ProgramScan, RecoveredScan, scan_decompiled, scan_program};

fn sample() -> Program {
    let path = format!(
        "{}/../../samples/vuln_recovered.elf",
        env!("CARGO_MANIFEST_DIR")
    );
    Program::analyze(
        Binary::load(
            &path,
            std::fs::read(&path).unwrap(),
            &LoadOptions::default(),
        )
        .unwrap(),
    )
    .unwrap()
}

fn lifts() -> u64 {
    profile::report()
        .into_iter()
        .find(|s| s.name == "lift")
        .unwrap()
        .calls
}

#[test]
fn combined_scan_matches_independent_consumers_without_decompiler_lifts() {
    profile::enable();
    for raw_ir in [false, true] {
        let opts = ProgramScan {
            raw_ir,
            ..Default::default()
        };
        let reference = sample();
        let ir = scan_program(&reference, &opts).unwrap();
        assert!(ir.analyzed_functions > 0);
        let lang = bunkai_lang::select(&reference, None).unwrap();
        let recovered = scan_decompiled(&reference, lang, &RecoveredScan::default());
        if bunkai_llvm::opt::backend().is_some() {
            assert!(!recovered.findings.is_empty());
            assert!(lifts() > 0);
        }
        // A fresh program rules out hits on the reference decompiler's cache.
        let p = sample();
        let before = lifts();
        let combined = scan_program(
            &p,
            &ProgramScan {
                decompiled: true,
                ..opts
            },
        )
        .unwrap();
        assert_eq!(lifts(), before);
        assert_eq!(combined.optimized_ir, ir.optimized_ir);
        assert_eq!(
            combined.analyzed_functions,
            ir.analyzed_functions + recovered.analyzed_functions
        );
        let mut expected = ir.findings;
        expected.extend(recovered.findings);
        expected.sort_by(|a, b| {
            (a.location.addr, a.cwe, &a.rule).cmp(&(b.location.addr, b.cwe, &b.rule))
        });
        assert_eq!(combined.findings, expected);
    }
}
