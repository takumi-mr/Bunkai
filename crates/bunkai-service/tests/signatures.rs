//! What one function takes and gives is told to those that call it.

const SAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples");

#[test]
fn a_function_that_gives_what_another_allocates_gives_a_pointer() {
    if bunkai_llvm::opt::backend().is_none() {
        eprintln!("LLVM not available: skipping");
        return;
    }
    let file = format!("{SAMPLES}/msvc_x64_plain.exe");
    let p = bunkai_service::analyze_file(&file, &Default::default()).unwrap();
    let lang = bunkai_lang::by_id("c").unwrap();
    // all functions have been looked at
    bunkai_service::decompile::prepare(&p, lang);
    let render = |addr| {
        let f = &p.functions[&addr];
        bunkai_service::decompile::render(&p, f, lang, Default::default(), &|_| None, &[])
            .unwrap()
            .text
    };
    // it returns what `HeapAlloc` gives
    let allocates = render(0x1_4000_8170);
    assert!(allocates.contains("void *sub_140008170("), "{allocates}");
    // the array of the environment, which it asks that function for
    let copies = render(0x1_4000_6d38);
    assert!(copies.contains("void *sub_140006d38("), "{copies}");
}
