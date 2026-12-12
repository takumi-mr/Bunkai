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
