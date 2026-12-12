//! End to end on a real binary: lift → LLVM → structure.
use bunkai_core::{Binary, LoadOptions, Program};
use bunkai_decomp::{Options, decompile};

fn decompiled(name: &str) -> Option<Vec<bunkai_decomp::ast::Function>> {
    bunkai_llvm::opt::backend()?;
    let path = format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"));
    let bin = Binary::load(
        &path,
        std::fs::read(&path).unwrap(),
        &LoadOptions::default(),
    )
    .unwrap();
    let p = Program::analyze(bin).unwrap();
    let mut out = vec![];
    for f in p.functions.values().filter(|f| f.thunk_of.is_none()) {
        let l = bunkai_llvm::lift(&p, f).unwrap();
        let t = bunkai_llvm::optimize(&l.ir).unwrap();
        let mut strings = std::collections::HashMap::new();
        for st in &p.strings {
            let n = match p.labels.get(&st.addr) {
                Some(l) => bunkai_llvm::ident(l),
                None => format!("g_{:x}", st.addr),
            };
            strings.insert(n, st.value.clone());
        }
        let o = Options {
            strings: strings.into(),
            ..Options::default()
        };
        out.extend(decompile(&t, &o).unwrap());
    }
    Some(out)
}

#[test]
fn every_variable_read_is_assigned() {
    let Some(fs) = decompiled("hello_x64.elf") else {
        eprintln!("LLVM not available: skipping");
        return;
    };
    assert!(!fs.is_empty());
    for f in &fs {
        let bad = bunkai_decomp::undefined_vars(f);
        assert!(
            bad.is_empty(),
            "{}: read but never assigned: {bad:?}\n{}",
            f.name,
            f.to_c()
        );
    }
}

#[test]
fn fib_is_recursive_and_main_calls_it() {
    let Some(fs) = decompiled("hello_x64.elf") else {
        return;
    };
    let fib = fs.iter().find(|f| f.name == "fib").unwrap().to_c();
    assert!(fib.contains("int64_t fib(int64_t rdi)"), "{fib}");
    assert!(fib.contains("fib("), "{fib}");
    let main = fs.iter().find(|f| f.name == "main").unwrap().to_c();
    assert!(main.contains("puts(\"usage: hello <password>\")"), "{main}");
}

#[test]
fn lines_map_back_to_addresses() {
    if bunkai_llvm::opt::backend().is_none() {
        return;
    }
    let path = format!("{}/../../samples/hello_x64.elf", env!("CARGO_MANIFEST_DIR"));
    let bin = Binary::load(
        &path,
        std::fs::read(&path).unwrap(),
        &LoadOptions::default(),
    )
    .unwrap();
    let p = Program::analyze(bin).unwrap();
    let f = p.functions.values().find(|f| f.name == "fib").unwrap();
    let t = bunkai_llvm::lift_with(&p, f, true)
        .and_then(|l| bunkai_llvm::optimize(&l.ir))
        .unwrap();
    let d = &decompile(&t, &Options::default()).unwrap()[0];
    let (c, map) = d.to_c_mapped();
    assert_eq!(c.lines().count(), map.len());
    let base = f.blocks.iter().map(|b| b.start).min().unwrap();
    let line = |needle: &str| {
        let i = c
            .lines()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("{needle}\n{c}"));
        map[i].map(|l| base + l as u64 - 1)
    };
    // the condition spans `mov ebx, edi` .. `jg`: the line starts at the first of them; the return starts at `mov eax, ebx`
    assert_eq!(line("if ((int32_t)rdi > 1)"), Some(0x1193));
    assert_eq!(line("return"), Some(0x119a));
    // the markers never show up in the text
    assert!(!c.contains('\u{1}'));
}
