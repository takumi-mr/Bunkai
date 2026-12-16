//! Aggregate results that the debug information describes come back as values.

const SAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples");

#[test]
fn aggregate_results_are_values_in_the_callee_and_the_callers() {
    if bunkai_llvm::opt::backend().is_none() {
        eprintln!("LLVM not available: skipping");
        return;
    }
    let path = format!("{SAMPLES}/rust_sret.elf");
    let p = bunkai_service::analyze_file(&path, &Default::default()).unwrap();
    let lang = bunkai_lang::select(&p, None).unwrap();
    assert_eq!(lang.id(), "rust");
    let render = |name: &str| {
        let f = p
            .functions
            .values()
            .find(|f| lang.demangle(&f.name).is_some_and(|d| d.ends_with(name)))
            .unwrap();
        bunkai_service::decompile::render(&p, f, lang, Default::default(), &|_| None, &[])
            .unwrap()
            .text
    };

    let text = render("::make_big");
    assert!(text.contains("struct Big rust_sret::make_big("), "{text}");
    for part in ["struct Big result;", "result.a = x;", "return result;"] {
        assert!(text.contains(part), "{part} in {text}");
    }

    let text = render("::wrap");
    assert!(text.contains("struct Big rust_sret::wrap("), "{text}");
    assert!(text.contains("rust_sret::make_big("), "{text}");

    let text = render("::sum");
    assert!(text.contains("big_buf = rust_sret::make_big(x);"), "{text}");
    assert!(!text.contains("make_big(&"), "{text}");
}
