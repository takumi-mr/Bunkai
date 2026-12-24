//! What a dynamically linked ELF says about its libraries: symbol versions, slots of the GOT.

use bunkai_core::{Binary, LoadOptions};

fn load(name: &str) -> Binary {
    let path = format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"));
    Binary::load(
        &path,
        std::fs::read(&path).unwrap(),
        &LoadOptions::default(),
    )
    .unwrap()
}

#[test]
fn slots_of_the_got_are_known_before_the_program_runs() {
    let b = load("got.so");
    let shared = b.symbols.iter().find(|s| s.name == "shared").unwrap().addr;
    // the slot itself has a packed relocation (`DT_RELR`)
    assert!(b.got.values().any(|&a| a == shared), "{:x?}", b.got);
    let mut imports = b.got_imports.values();
    let stdout = imports.next().unwrap();
    assert_eq!((stdout.name.as_str(), stdout.function), ("stdout", false));
    // `__cxa_finalize` is weak, and may stay null
    assert_eq!(imports.next(), None);
}

#[test]
fn a_dynamic_elf_lists_the_versions_it_needs() {
    let b = load("hello_x64.elf");
    println!("{:?}", b.symbol_versions);
    assert!(b.info.libraries.iter().any(|l| l == "libc.so.6"));
    assert!(
        b.symbol_versions.iter().any(|v| v.starts_with("GLIBC_2.")),
        "{:?}",
        b.symbol_versions
    );
    let mut sorted = b.symbol_versions.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, b.symbol_versions);
}

#[test]
fn a_binary_without_version_needs_lists_none() {
    // a bare-metal image links nothing
    assert!(load("emu_rv32.elf").symbol_versions.is_empty());
}
