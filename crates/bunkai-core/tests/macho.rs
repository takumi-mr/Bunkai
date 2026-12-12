use bunkai_core::{Binary, LoadOptions};

#[test]
fn resolves_chained_imports_and_class_pointer() {
    let data = include_bytes!("../../../samples/objc_arm64.macho").to_vec();
    let bin = Binary::load("objc_arm64.macho", data, &LoadOptions::default()).unwrap();
    let objc_send = bin
        .imports
        .iter()
        .find(|i| i.name == "_objc_msgSend")
        .unwrap();
    assert_eq!(objc_send.library, "/usr/lib/libobjc.A.dylib");
    assert_eq!(
        bin.section_at(objc_send.slot).unwrap().name,
        "__DATA_CONST.__got"
    );
    assert_eq!(bin.imports.len(), 12);

    let list = bin
        .sections
        .iter()
        .find(|s| s.name.ends_with(".__objc_classlist"))
        .unwrap();
    let class = bin
        .symbols
        .iter()
        .find(|s| s.name == "_OBJC_CLASS_$_BunkaiCounter")
        .unwrap();
    assert_eq!(bin.read_ptr(list.addr), Some(class.addr));
}

#[test]
fn resolves_swift_chained_imports() {
    let data = include_bytes!("../../../samples/swift_arm64.macho").to_vec();
    let bin = Binary::load("swift_arm64.macho", data, &LoadOptions::default()).unwrap();
    assert!(
        bin.imports
            .iter()
            .any(|i| i.name == "_swift_allocObject" && i.library.ends_with("/libswiftCore.dylib"))
    );
    assert!(bin.imports.iter().any(|i| i.name.starts_with("_$ss5print")));
}
