//! What a file says about the system and the tools that made it.

use bunkai_core::{Binary, LoadOptions, PeEnvironment};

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
fn an_elf_names_its_os_abi_and_compiler() {
    let b = load("hello_x64.elf");
    assert!(b.toolchain.is_linux_elf());
    assert!(
        b.toolchain.compilers.iter().any(|c| c.starts_with("GCC:")),
        "{:?}",
        b.toolchain.compilers
    );
    // the strings are kept once each
    let mut sorted = b.toolchain.compilers.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), b.toolchain.compilers.len());
}

#[test]
fn an_x32_elf_is_a_32_bit_file_with_x86_64_code() {
    let b = load("hello_x32.elf");
    assert_eq!(b.info.arch, bunkai_core::Arch::X86_64);
    assert_eq!(b.info.bits, 32);
}

#[test]
fn a_pe_records_its_linker_version() {
    let b = load("hello.exe");
    assert_eq!(b.toolchain.linker, Some((14, 0)));
    assert_eq!(
        b.toolchain.pe_environment(&b.info.libraries),
        PeEnvironment::Msvc
    );
}

#[test]
fn the_environment_of_a_pe_comes_from_its_libraries_and_linker() {
    use bunkai_core::Toolchain;
    let t = |major| Toolchain {
        linker: Some((major, 41)),
        ..Default::default()
    };
    let libs = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let win = libs(&["KERNEL32.dll", "msvcrt.dll"]);
    assert_eq!(t(2).pe_environment(&win), PeEnvironment::MinGw);
    assert_eq!(t(14).pe_environment(&win), PeEnvironment::Msvc);
    assert_eq!(
        Toolchain::default().pe_environment(&win),
        PeEnvironment::Msvc
    );
    // the POSIX layer wins over the linker
    assert_eq!(
        t(2).pe_environment(&libs(&["cygwin1.dll", "KERNEL32.dll"])),
        PeEnvironment::Cygwin
    );
    assert_eq!(
        t(2).pe_environment(&libs(&["msys-2.0.dll"])),
        PeEnvironment::Cygwin
    );
}
