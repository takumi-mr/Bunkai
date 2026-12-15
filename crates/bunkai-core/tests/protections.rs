//! The protections that the scanner reads from the sample binaries (checked against
//! `readelf` and the PE header when the expectations were written).

use bunkai_core::protections::{Report, Status, scan};

fn report(name: &str) -> Report {
    let path = format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"));
    scan(&std::fs::read(&path).unwrap()).unwrap()
}

fn status(r: &Report, id: &str) -> Status {
    r.get(id)
        .unwrap_or_else(|| panic!("no check `{id}` in {:?}", r.checks))
        .status
}

#[test]
fn a_hardened_x86_64_executable() {
    let r = report("hello_x64.elf");
    assert_eq!(r.format, "elf");
    for id in ["nx", "pie", "relro", "cet", "rpath", "fortify"] {
        assert_eq!(status(&r, id), Status::Enabled, "{id}");
    }
    // it has no stack canary
    assert_eq!(status(&r, "canary"), Status::Disabled);
    assert!(r.get("relro").unwrap().detail.contains("BIND_NOW"));
}

#[test]
fn partial_relro_has_no_bind_now() {
    let r = report("hello_arm64.elf");
    assert_eq!(status(&r, "relro"), Status::Partial);
    assert_eq!(status(&r, "pie"), Status::Enabled);
    // an AArch64 file without the feature note
    assert_eq!(status(&r, "bti"), Status::Disabled);
    assert!(r.get("cet").is_none());
}

#[test]
fn a_fixed_address_executable_without_relro() {
    let r = report("emu_rv32.elf");
    assert_eq!(status(&r, "pie"), Status::Disabled);
    assert_eq!(status(&r, "relro"), Status::Disabled);
    assert_eq!(status(&r, "nx"), Status::Enabled);
    // no CET or BTI check for an architecture that has neither
    assert!(r.get("cet").is_none() && r.get("bti").is_none());
}

#[test]
fn pie_does_not_apply_to_a_shared_library() {
    let r = report("libgreet.so");
    assert_eq!(status(&r, "pie"), Status::NotApplicable);
    assert_eq!(status(&r, "relro"), Status::Partial);
}

#[test]
fn a_windows_executable_reads_the_dll_characteristics() {
    let r = report("hello.exe");
    assert_eq!(r.format, "pe");
    assert_eq!(status(&r, "aslr"), Status::Enabled);
    assert_eq!(status(&r, "dep"), Status::Enabled);
    assert_eq!(status(&r, "cfg"), Status::Disabled);
    // no load configuration, so no stack cookie
    assert_eq!(status(&r, "gs"), Status::Disabled);
    assert_eq!(status(&r, "seh"), Status::NotApplicable);
}

#[test]
fn a_macho_executable() {
    let r = report("hello_arm64.macho");
    assert_eq!(r.format, "macho");
    assert_eq!(status(&r, "pie"), Status::Enabled);
    assert_eq!(status(&r, "nx"), Status::Enabled);
    // linked by lld, which signs ad hoc
    assert_eq!(status(&r, "codesign"), Status::Partial);
    assert_eq!(status(&r, "canary"), Status::Disabled);
}

#[test]
fn files_that_are_not_executables_have_no_report() {
    for name in ["hello.c", "build.sh"] {
        let path = format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"));
        assert!(scan(&std::fs::read(path).unwrap()).is_err(), "{name}");
    }
}

/// A 64-bit little-endian shared object that has one `PT_NOTE` with a
/// `GNU_PROPERTY` of `kind` and `bits`.
fn elf_with_property(machine: u16, kind: u32, bits: u32) -> Vec<u8> {
    let mut b = vec![0x7f, b'E', b'L', b'F', 2, 1, 1];
    b.resize(16, 0);
    b.extend(3u16.to_le_bytes()); // ET_DYN
    b.extend(machine.to_le_bytes());
    b.extend(1u32.to_le_bytes());
    b.extend(0u64.to_le_bytes()); // entry
    b.extend(64u64.to_le_bytes()); // program headers
    b.extend(0u64.to_le_bytes()); // section headers
    b.extend(0u32.to_le_bytes()); // flags
    b.extend(64u16.to_le_bytes());
    b.extend(56u16.to_le_bytes());
    b.extend(1u16.to_le_bytes());
    b.extend([0u8; 6]); // no sections
    assert_eq!(b.len(), 64);
    // PT_NOTE
    b.extend(4u32.to_le_bytes());
    b.extend(4u32.to_le_bytes());
    b.extend(120u64.to_le_bytes());
    b.extend(0u64.to_le_bytes());
    b.extend(0u64.to_le_bytes());
    b.extend(32u64.to_le_bytes());
    b.extend(32u64.to_le_bytes());
    b.extend(8u64.to_le_bytes());
    assert_eq!(b.len(), 120);
    // the note: owner "GNU", type NT_GNU_PROPERTY_TYPE_0, one property of 4 bytes
    b.extend(4u32.to_le_bytes());
    b.extend(16u32.to_le_bytes());
    b.extend(5u32.to_le_bytes());
    b.extend(b"GNU\0");
    b.extend(kind.to_le_bytes());
    b.extend(4u32.to_le_bytes());
    b.extend(bits.to_le_bytes());
    b.extend(0u32.to_le_bytes());
    b
}

#[test]
fn the_feature_note_of_aarch64_gives_bti_and_pac() {
    const AARCH64: u16 = 183;
    const FEATURE: u32 = 0xc000_0000;
    for (bits, status_, detail) in [
        (3, Status::Enabled, "BTI and PAC"),
        (1, Status::Partial, "BTI only"),
        (2, Status::Partial, "PAC only"),
        (0, Status::Disabled, "no AArch64 feature note"),
    ] {
        let r = scan(&elf_with_property(AARCH64, FEATURE, bits)).unwrap();
        let c = r.get("bti").unwrap();
        assert_eq!((c.status, c.detail.as_str()), (status_, detail), "{bits}");
    }
    // a property of another architecture does not count
    let r = scan(&elf_with_property(AARCH64, 0xc000_0002, 3)).unwrap();
    assert_eq!(status(&r, "bti"), Status::Disabled);
}

#[test]
fn the_feature_note_of_x86_gives_cet() {
    const X86_64: u16 = 62;
    const FEATURE: u32 = 0xc000_0002;
    for (bits, status_) in [
        (3, Status::Enabled),
        (1, Status::Partial),
        (2, Status::Partial),
        (0, Status::Disabled),
    ] {
        let r = scan(&elf_with_property(X86_64, FEATURE, bits)).unwrap();
        assert_eq!(status(&r, "cet"), status_, "{bits}");
    }
}

// The `msvc_*` files were built with Visual Studio 2022 (`samples/build_msvc.bat`), and the
// expectations come from `dumpbin /headers /loadconfig`: the cookie and call-target counts,
// the SafeSEH table, the extended DLL flags.

#[test]
fn an_msvc_x64_image_with_every_option_on() {
    let r = report("msvc_x64_signed.exe");
    for id in ["aslr", "dep", "cfg", "gs", "ehcont", "cet", "signature"] {
        assert_eq!(status(&r, id), Status::Enabled, "{id}");
    }
    assert_eq!(status(&r, "seh"), Status::NotApplicable);
    // 0x33 call targets and 0xd continuation targets in the load configuration
    assert!(
        r.get("cfg")
            .unwrap()
            .detail
            .contains("51 valid call targets")
    );
    assert!(r.get("ehcont").unwrap().detail.starts_with("13 targets"));
}

#[test]
fn an_msvc_x64_image_with_the_options_off() {
    let r = report("msvc_x64_plain.exe");
    for id in ["aslr", "dep", "cfg", "ehcont", "cet", "signature"] {
        assert_eq!(status(&r, id), Status::Disabled, "{id}");
    }
    // the static part of the CRT still uses the cookie; only `main` was left out
    assert_eq!(status(&r, "gs"), Status::Enabled);
}

#[test]
fn an_msvc_x86_image_has_its_safeseh_table_read() {
    // the data directory says 0x40 bytes, the structure itself 0xc0: the table is past the cut
    let r = report("msvc_x86_hardened.exe");
    assert_eq!(status(&r, "seh"), Status::Enabled);
    assert_eq!(status(&r, "cfg"), Status::Enabled);
    assert!(
        r.get("cfg")
            .unwrap()
            .detail
            .contains("53 valid call targets")
    );
    assert_eq!(status(&r, "gs"), Status::Enabled);
    assert_eq!(status(&r, "ehcont"), Status::NotApplicable);
}

// The three `protect_*` files are freestanding and stripped: no symbol tells how they were
// built, so these are read from the machine code. The expectations were checked against
// `objdump -d` (`%fs:0x28` reads, `sub $0x1000,%rsp` with `orq $0,(%rsp)`, `paciasp`).

#[test]
fn a_stripped_file_shows_its_stack_guard_and_probes_in_the_code() {
    let r = report("protect_x64.elf");
    assert_eq!(status(&r, "canary"), Status::Enabled);
    assert!(
        r.get("canary")
            .unwrap()
            .detail
            .contains("reads of the stack guard")
    );
    assert_eq!(status(&r, "clash"), Status::Enabled);
    assert!(r.get("clash").unwrap().detail.starts_with("2 stack probes"));
}

#[test]
fn a_stripped_file_without_protections_stays_unknown() {
    let r = report("protect_x64_plain.elf");
    // nothing to read, and nothing to say it is absent
    assert_eq!(status(&r, "canary"), Status::Unknown);
    assert_eq!(status(&r, "clash"), Status::Unknown);
}

#[test]
fn bti_and_pac_are_read_from_a_real_aarch64_file() {
    let r = report("protect_arm64.elf");
    assert_eq!(status(&r, "bti"), Status::Enabled);
    // no probes: GCC probes on AArch64 only above 64 KiB
    assert_eq!(status(&r, "clash"), Status::Unknown);
}

// The `macho_*` files were built on a Mac with Xcode's clang (`samples/build_macho.sh`); the
// expectations were checked against `codesign -dvv`, `nm -u` and `otool -h`.

#[test]
fn a_hardened_runtime_with_risky_entitlements() {
    let r = report("macho_hardened.macho");
    assert_eq!(status(&r, "runtime"), Status::Enabled);
    assert_eq!(status(&r, "canary"), Status::Enabled);
    // signed by `codesign -s -`: no one is named
    assert_eq!(status(&r, "codesign"), Status::Partial);
    assert_eq!(status(&r, "entitlements"), Status::Disabled);
    let detail = &r.get("entitlements").unwrap().detail;
    assert!(detail.contains("get-task-allow") && detail.contains("disable-library-validation"));
}

#[test]
fn a_file_the_linker_signed_has_no_hardened_runtime() {
    let r = report("macho_plain.macho");
    assert_eq!(status(&r, "runtime"), Status::Disabled);
    assert!(r.get("codesign").unwrap().detail.contains("linker"));
    assert_eq!(status(&r, "canary"), Status::Disabled);
    // no entitlements, so nothing to say about them
    assert!(r.get("entitlements").is_none());
}

#[test]
fn an_unsigned_mach_o_file() {
    let r = report("macho_unsigned.macho");
    assert_eq!(status(&r, "codesign"), Status::Disabled);
    assert_eq!(status(&r, "runtime"), Status::Disabled);
}

#[test]
fn arc_is_told_by_the_retain_and_release_calls() {
    assert_eq!(status(&report("macho_arc.macho"), "arc"), Status::Enabled);
    assert_eq!(
        status(&report("macho_noarc.macho"), "arc"),
        Status::Disabled
    );
    assert_eq!(
        status(&report("macho_plain.macho"), "arc"),
        Status::NotApplicable
    );
}

#[test]
fn arm64e_signs_pointers() {
    assert_eq!(
        status(&report("macho_arm64e.macho"), "pac"),
        Status::Enabled
    );
    assert_eq!(
        status(&report("macho_plain.macho"), "pac"),
        Status::Disabled
    );
}

#[test]
fn every_slice_of_a_universal_file_is_read() {
    // the x86-64 slice is unsigned, the arm64 one is signed by the linker
    let r = report("macho_universal.macho");
    assert_eq!(status(&r, "codesign"), Status::Disabled);
    let detail = &r.get("codesign").unwrap().detail;
    assert!(detail.contains("x86_64: no LC_CODE_SIGNATURE"), "{detail}");
    assert!(detail.contains("arm64: ad hoc"), "{detail}");
    // both slices have the guard
    assert_eq!(status(&r, "canary"), Status::Enabled);
}
