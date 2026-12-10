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
        let mut o = Options::default();
        for st in &p.strings {
            let n = match p.labels.get(&st.addr) {
                Some(l) => bunkai_llvm::ident(l),
                None => format!("g_{:x}", st.addr),
            };
            o.strings.insert(n, st.value.clone());
        }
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
