//! A jump table is decompiled as a `switch`.

const SAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples");

fn decompile(file: &str, name: &str) -> Option<String> {
    if bunkai_llvm::opt::backend().is_none() {
        eprintln!("LLVM not available: skipping");
        return None;
    }
    let p =
        bunkai_service::analyze_file(&format!("{SAMPLES}/{file}"), &Default::default()).unwrap();
    let lang = bunkai_lang::by_id("c").unwrap();
    let f = p.functions.values().find(|f| f.name == name).unwrap();
    Some(
        bunkai_service::decompile::render(&p, f, lang, Default::default(), &|_| None, &[])
            .unwrap()
            .text,
    )
}

#[test]
fn the_cases_of_a_table_are_a_switch() {
    // gcc jumps with `notrack jmp`, clang with `jmp`
    for file in ["switch_gcc.elf", "switch_clang.elf"] {
        let Some(text) = decompile(file, "calc") else {
            return;
        };
        assert!(text.contains("switch ("), "{file}: {text}");
        assert!(!text.contains("__bunkai_indirect_jump"), "{file}: {text}");
        // the range was checked before the jump: no default that cannot be reached
        assert!(!text.contains("default:"), "{file}: {text}");
        // the body of the last case, which was unreachable before the table was resolved
        assert!(
            text.contains("case 8:") && text.contains("puts(\"eight\")"),
            "{file}: {text}"
        );
        // each case keeps its own operation
        for op in [" & ", " | ", " ^ ", " * ", " - "] {
            assert!(text.contains(op), "{file}: {op} in {text}");
        }
    }
}

#[test]
fn a_switch_of_strings_keeps_its_default() {
    let Some(text) = decompile("switch_gcc.elf", "name") else {
        return;
    };
    assert!(text.contains("switch ("), "{text}");
    for s in ["\"three\"", "\"four\"", "\"seven\"", "\"many\""] {
        assert!(text.contains(s), "{s} in {text}");
    }
}

/// 12 cases, each calling its own function and adding its number
#[test]
fn tables_of_aarch64_and_riscv_are_a_switch() {
    for file in [
        "switch_arm64.elf",
        "switch_rv64_gcc.elf",
        "switch_rv64_clang.elf",
    ] {
        let Some(text) = decompile(file, "dispatch") else {
            return;
        };
        assert!(text.contains("switch ("), "{file}: {text}");
        assert!(!text.contains("__bunkai_indirect_jump"), "{file}: {text}");
        for case in ["case 0:", "case 5:", "case 0xb:"] {
            assert!(text.contains(case), "{file}: {case} in {text}");
        }
        // each case calls its own function
        for f in ["f0(", "f5(", "f11("] {
            assert!(text.contains(f), "{file}: {f} in {text}");
        }
    }
}
