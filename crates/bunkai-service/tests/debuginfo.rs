//! The decompiler prints the parameter names that the debug information gives.

const SAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples");

#[test]
fn parameters_have_the_names_of_the_debug_information() {
    if bunkai_llvm::opt::backend().is_none() {
        eprintln!("LLVM not available: skipping");
        return;
    }
    let path = format!("{SAMPLES}/dbg_nosym.elf");
    let p = bunkai_service::analyze_file(&path, &Default::default()).unwrap();
    let lang = bunkai_lang::by_id("c").unwrap();
    let render = |name: &str| {
        let f = p.functions.values().find(|f| f.name == name).unwrap();
        bunkai_service::decompile::render(&p, f, lang, Default::default(), &|_| None, &[])
            .unwrap()
            .text
    };
    let text = render("scale_sum");
    // (the types are not from the debug information yet)
    for name in ["base", "scale", "label"] {
        assert!(text.contains(&format!(" {name}")), "{name} in {text}");
    }
    assert!(!text.contains("arg0"), "{text}");
    // the body uses them too
    assert!(text.contains("base * scale"), "{text}");
}
