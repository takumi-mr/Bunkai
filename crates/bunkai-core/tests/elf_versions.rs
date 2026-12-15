//! The symbol versions a dynamically linked ELF needs.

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
