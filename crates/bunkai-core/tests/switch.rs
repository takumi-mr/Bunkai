use bunkai_core::{Arch, Binary, Flow, Function, LoadOptions, Program};

fn load(name: &str) -> Program {
    let path = format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(&path).unwrap();
    Program::analyze(Binary::load(&path, data, &LoadOptions::default()).unwrap()).unwrap()
}

fn function<'a>(p: &'a Program, name: &str) -> &'a Function {
    p.functions
        .values()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("no function {name}"))
}

/// The block that ends in an indirect jump.
fn dispatch(f: &Function) -> &bunkai_core::BasicBlock {
    f.blocks
        .iter()
        .find(|b| b.insns.last().unwrap().flow == Flow::IndirectJump)
        .expect("an indirect jump")
}

fn check_table(p: &Program, name: &str, cases: usize) {
    let f = function(p, name);
    let b = dispatch(f);
    let jump = b.insns.last().unwrap();
    assert_eq!(jump.targets.len(), cases, "{name}: {:x?}", jump.targets);
    assert_eq!(b.succs, jump.targets, "{name}: the blocks follow the table");
    // the cases are blocks of the function, each reached now
    for t in &jump.targets {
        assert!(f.blocks.iter().any(|x| x.start == *t), "{name}: {t:#x}");
    }
    // and each is a reference from the jump
    for t in &jump.targets {
        assert!(
            p.xrefs_to[t].iter().any(|x| x.from == jump.addr),
            "{name}: {t:#x}"
        );
    }
}

#[test]
fn gcc_tables_with_notrack_are_resolved() {
    let p = load("switch_gcc.elf");
    // `notrack jmp` is a jump, not a conditional one that falls through
    check_table(&p, "calc", 9);
    // 1..=7 and index 0, which is the default
    check_table(&p, "name", 8);
}

#[test]
fn clang_tables_are_resolved() {
    let p = load("switch_clang.elf");
    check_table(&p, "calc", 9);
    // clang turns `name` into a table of strings instead: nothing to resolve
    assert!(
        function(&p, "name")
            .blocks
            .iter()
            .all(|b| b.insns.last().unwrap().flow != Flow::IndirectJump)
    );
}

fn raw(code: &[u8]) -> Program {
    let opts = LoadOptions {
        raw_arch: Some(Arch::X86_64),
        raw_base: 0x1000,
        raw_big_endian: false,
    };
    Program::analyze(Binary::load("test", code.to_vec(), &opts).unwrap()).unwrap()
}

#[test]
fn a_table_of_addresses_is_resolved() {
    // cmp edi, 2 ; ja 0x1013 ; jmp qword ptr [rdi*8 + 0x1100] ; ... 4 x ret ; table
    let mut code = vec![
        0x83, 0xff, 0x02, 0x77, 0x0e, 0xff, 0x24, 0xfd, 0x00, 0x11, 0x00, 0x00,
    ];
    code.resize(0x10, 0xcc);
    code.extend([0xc3; 4]);
    code.resize(0x100, 0xcc);
    for t in [0x1010u64, 0x1011, 0x1012] {
        code.extend(t.to_le_bytes());
    }
    let p = raw(&code);
    let f = &p.functions[&0x1000];
    let jump = dispatch(f).insns.last().unwrap();
    assert_eq!(jump.targets, [0x1010, 0x1011, 0x1012]);
    assert_eq!(f.blocks.len(), 6, "{:#?}", f.blocks);
}

#[test]
fn a_table_without_a_bound_or_with_data_entries_is_left_alone() {
    // no compare before the jump
    let mut code = vec![0xff, 0x24, 0xfd, 0x00, 0x11, 0x00, 0x00];
    code.resize(0x100, 0xcc);
    code.extend(0x1010u64.to_le_bytes());
    let p = raw(&code);
    assert!(
        dispatch(&p.functions[&0x1000])
            .insns
            .last()
            .unwrap()
            .targets
            .is_empty()
    );

    // a bound, but the entries are not code
    let mut code = vec![
        0x83, 0xff, 0x02, 0x77, 0x0e, 0xff, 0x24, 0xfd, 0x00, 0x11, 0x00, 0x00,
    ];
    code.resize(0x10, 0xcc);
    code.extend([0xc3; 4]);
    code.resize(0x100, 0xcc);
    for t in [0x1010u64, 0x1011, 0xdead_0000] {
        code.extend(t.to_le_bytes());
    }
    let p = raw(&code);
    assert!(
        dispatch(&p.functions[&0x1000])
            .insns
            .last()
            .unwrap()
            .targets
            .is_empty()
    );
}
