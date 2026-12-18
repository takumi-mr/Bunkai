use bunkai_core::{Binary, LoadOptions, Program};
use bunkai_service::decompile::model_for;

#[test]
#[ignore = "set POSIX_PE to a 64-bit Cygwin or MSYS2 executable"]
fn posix_pe_uses_lp64() {
    let path = std::env::var("POSIX_PE").unwrap();
    let bin = Binary::load(
        &path,
        std::fs::read(&path).unwrap(),
        &LoadOptions::default(),
    )
    .unwrap();
    assert_eq!(bin.info.format, bunkai_core::Format::Pe);
    assert!(
        bin.info.libraries.iter().any(|lib| {
            lib.eq_ignore_ascii_case("cygwin1.dll") || lib.eq_ignore_ascii_case("msys-2.0.dll")
        }),
        "{path}: {:?}",
        bin.info.libraries
    );
    let model = model_for(&Program::analyze(bin).unwrap());
    assert_eq!(
        (model.name, model.long, model.pointer, model.wchar),
        ("lp64", 64, 64, 2)
    );
}
