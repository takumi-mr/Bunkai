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
    // the table keeps the order of the indices, and says where the index is read
    let table = &f.jump_tables[&jump.addr];
    let mut sorted = table.entries.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, jump.targets, "{name}");
    assert!(table.entries.len() >= cases, "{name}");
    assert!(
        table.index_at <= jump.addr && b.insns.iter().any(|i| i.addr == table.index_at),
        "{name}"
    );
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
    // the jump itself reads the index
    assert_eq!(f.jump_tables[&jump.addr].index_at, jump.addr);
    assert_eq!(f.jump_tables[&jump.addr].entries, [0x1010, 0x1011, 0x1012]);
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

/// `dispatch` of `switch_calls.c`: 12 cases, one per function `f0`..`f11`
fn check_dispatch(file: &str) {
    let p = load(file);
    let f = function(&p, "dispatch");
    let b = dispatch(f);
    let jump = b.insns.last().unwrap();
    let table = &f.jump_tables[&jump.addr];
    assert_eq!(table.entries.len(), 12, "{file}: {:x?}", table.entries);
    assert!(table.index_reg.is_some(), "{file}");
    check_table(&p, "dispatch", 12);
}

#[test]
fn aarch64_tables_are_resolved() {
    // gcc: ldrb + adr + add ..., sxtb #2
    check_dispatch("switch_arm64.elf");
}

#[test]
fn riscv_tables_are_resolved() {
    // gcc and clang: slli + add + lw + add + jr, in the 16-bit forms
    check_dispatch("switch_rv64_gcc.elf");
    check_dispatch("switch_rv64_clang.elf");
}

fn raw_switch(arch: Arch, big: bool, bytes: Vec<u8>) -> Program {
    let opts = LoadOptions {
        raw_arch: Some(arch),
        raw_base: 0x1000,
        raw_big_endian: big,
    };
    Program::analyze(Binary::load("switch.raw", bytes, &opts).unwrap()).unwrap()
}

#[test]
fn thumb_table_branches_scale_offsets_and_preserve_duplicate_cases() {
    for half in [false, true] {
        // cmp r0,#2; bhi default; tbb/tbh [pc,r0]; table; bx lr x 3
        let mut code = vec![
            2,
            0x28,
            if half { 6 } else { 5 },
            0xd8,
            0xdf,
            0xe8,
            if half { 0x10 } else { 0 },
            0xf0,
        ];
        if half {
            code.extend([4, 0, 3, 0, 4, 0]);
        } else {
            code.extend([3, 2, 3, 0]);
        }
        code.extend([0x70, 0x47].repeat(3));
        let p = raw_switch(Arch::Thumb, false, code);
        let f = &p.functions[&0x1000];
        let a = if half { 0x100e } else { 0x100c };
        let b = dispatch(f);
        assert_eq!(f.jump_tables[&0x1004].entries, [a + 2, a, a + 2]);
        assert_eq!(b.succs, [a, a + 2]);
        assert!(p.xrefs_to[&a].iter().any(|x| x.from == 0x1004));
    }
}

#[test]
fn arm_indexed_pc_load_keeps_the_default() {
    for conditional in [false, true] {
        // cmp r0,#1; [bhi default]; ldr[ls] pc,[pc,r0,lsl #2]; bx lr
        let mut words = vec![0xe3500001u32];
        if !conditional {
            words.push(0x8a000000);
        }
        let jump = 0x1000 + 4 * words.len() as u64;
        let a = jump + 16;
        words.extend([
            if conditional { 0x979ff100 } else { 0xe79ff100 },
            0xe12fff1e,
            a as u32,
            a as u32 + 4,
            0xe12fff1e,
            0xe12fff1e,
        ]);
        let p = raw_switch(
            Arch::Arm,
            false,
            words.into_iter().flat_map(u32::to_le_bytes).collect(),
        );
        let f = &p.functions[&0x1000];
        assert_eq!(f.jump_tables[&jump].entries, [a, a + 4]);
        let b = f
            .blocks
            .iter()
            .find(|b| b.insns.last().unwrap().addr == jump)
            .unwrap();
        assert_eq!(b.succs.contains(&(jump + 4)), conditional);
        assert!(b.succs.contains(&a) && b.succs.contains(&(a + 4)));
    }
}

#[test]
fn mips_switch_keeps_edges_on_the_block_with_the_delay_slot() {
    for big in [false, true] {
        let words = [
            0x2c810002u32, // sltiu at,a0,2
            0x10200006,    // beqz at,default
            0x00044080,    // sll t0,a0,2
            0x3c090000,    // lui t1,0
            0x01094021,    // addu t0,t0,t1
            0x8d081038,    // lw t0,0x1038(t0)
            0x01000008,
            0, // jr t0; nop
            0x03e00008,
            0,
            0x03e00008,
            0,
            0x03e00008,
            0,
            0x1030,
            0x1028,
        ];
        let bytes = words
            .into_iter()
            .flat_map(|w| {
                if big {
                    w.to_be_bytes()
                } else {
                    w.to_le_bytes()
                }
            })
            .collect();
        let p = raw_switch(Arch::Mips, big, bytes);
        let f = &p.functions[&0x1000];
        let t = &f.jump_tables[&0x1018];
        assert_eq!(t.index_at, 0x1008);
        assert_eq!(t.index_reg, Some((4, 32)));
        assert_eq!(t.entries, [0x1030, 0x1028]);
        let b = f.blocks.iter().find(|b| b.end == 0x1020).unwrap();
        assert_eq!(b.succs, [0x1028, 0x1030]);
        assert!(p.xrefs_to[&0x1030].iter().any(|x| x.from == 0x1018));
    }
}

#[test]
fn arm_clang_register_base_and_mismatched_guard() {
    // cmp r0,#1; bhi default; add r2,pc,#0; ldr pc,[r2,r0,lsl #2]
    let mut words = [
        0xe3500001u32,
        0x8a000004,
        0xe28f2000,
        0xe792f100,
        0x1018,
        0x101c,
        0xe12fff1e,
        0xe12fff1e,
        0xe12fff1e,
    ];
    let analyze = |w: &[u32]| {
        raw_switch(
            Arch::Arm,
            false,
            w.iter().copied().flat_map(u32::to_le_bytes).collect(),
        )
    };
    let p = analyze(&words);
    assert_eq!(
        p.functions[&0x1000].jump_tables[&0x100c].entries,
        [0x1018, 0x101c]
    );
    words[0] = 0xe3510001; // compare r1 instead
    assert!(analyze(&words).functions[&0x1000].jump_tables.is_empty());
}

#[test]
fn thumb_rejects_missing_bounds_truncated_halfwords_and_invalid_targets() {
    for bytes in [
        vec![0xdf, 0xe8, 0, 0xf0, 1, 1, 0x70, 0x47],
        vec![1, 0x28, 3, 0xd8, 0xdf, 0xe8, 0x10, 0xf0, 2, 0, 2],
        vec![1, 0x28, 3, 0xd8, 0xdf, 0xe8, 0, 0xf0, 1, 255, 0x70, 0x47],
    ] {
        let p = raw_switch(Arch::Thumb, false, bytes);
        assert!(p.functions[&0x1000].jump_tables.is_empty());
    }
}

#[test]
fn mips_clang_prologue_and_overwritten_index() {
    let mut words = [
        0x2c810002u32,
        0x1020000b,
        0, // sltiu, beqz, nop
        0x27bdffe8,
        0xafbf0014,
        0xafbe0010,
        0x03a0f025, // frame setup
        0x00040880,
        0x3c020000,
        0x00220821,
        0x8c21104c,
        0x00200008,
        0,
        0x03e00008,
        0,
        0x03e00008,
        0,
        0x03e00008,
        0,
        0x103c,
        0x1044,
    ];
    let analyze = |w: &[u32]| {
        raw_switch(
            Arch::Mips,
            false,
            w.iter().copied().flat_map(u32::to_le_bytes).collect(),
        )
    };
    let p = analyze(&words);
    assert_eq!(
        p.functions[&0x1000].jump_tables[&0x102c].entries,
        [0x103c, 0x1044]
    );
    words[2] = 0x3c040001; // lui a0,1 in the delay slot invalidates the guard
    assert!(analyze(&words).functions[&0x1000].jump_tables.is_empty());
}

#[test]
fn mips64_absolute_doubleword_table() {
    let words = [
        0x2c810002u32,
        0x1020000a,
        0, // sltiu, beqz, nop
        0x7c81f803,
        0x000108f8, // dext at,a0,0,32; dsll at,at,3
        0x3c020000,
        0x00021438,
        0x00021438, // lui, dsll twice
        0x0022082d,
        0xdc211048,
        0x00200008,
        0, // daddu, ld, jr, nop
        0x03e00008,
        0,
        0x03e00008,
        0,
        0x03e00008,
        0,
        0x1038,
        0,
        0x1040,
        0,
    ];
    let p = raw_switch(
        Arch::Mips64,
        false,
        words.into_iter().flat_map(u32::to_le_bytes).collect(),
    );
    assert_eq!(
        p.functions[&0x1000].jump_tables[&0x1028].entries,
        [0x1038, 0x1040]
    );
}

#[test]
fn thumb_indexed_word_load_clears_the_mode_bit() {
    // cmp r0,#1; bhi default; adr r2,table; ldr.w pc,[r2,r0,lsl #2]
    let bytes = vec![
        1, 0x28, 9, 0xd8, 1, 0xa2, 0x52, 0xf8, 0x20, 0xf0, 0, 0xbf, 0x15, 0x10, 0, 0, 0x17, 0x10,
        0, 0, 0x70, 0x47, 0x70, 0x47, 0x70, 0x47,
    ];
    let p = raw_switch(Arch::Thumb, false, bytes);
    let f = &p.functions[&0x1000];
    assert_eq!(
        f.jump_tables.get(&0x1006).map(|t| t.entries.as_slice()),
        Some([0x1014, 0x1016].as_slice()),
        "{:?}",
        f.blocks
    );
}

#[test]
fn conditional_default_returns_before_frame_setup() {
    // Clang dispatch_at: subs; cmp; itt hi; mov.w; bx lr; push; mov; tbb
    let bytes = vec![
        0x14, 0x38, 1, 0x28, 0x84, 0xbf, 0x4f, 0xf0, 0xff, 0x30, 0x70, 0x47, 0x80, 0xb5, 0x6f,
        0x46, 0xdf, 0xe8, 0, 0xf0, 1, 2, 0x80, 0xbd, 0x80, 0xbd,
    ];
    let p = raw_switch(Arch::Thumb, false, bytes);
    let f = &p.functions[&0x1000];
    assert_eq!(f.jump_tables[&0x1010].entries, [0x1016, 0x1018]);
    assert_eq!(f.blocks[0].succs, [0x100c]);

    // cmp; mvnhi; bxhi lr; push; mov; add; ldr pc
    let words = [
        0xe3500001u32,
        0x83e00000,
        0x812fff1e,
        0xe92d4800,
        0xe1a0b00d,
        0xe28f2000,
        0xe792f100,
        0x1024,
        0x1028,
        0xe8bd8800,
        0xe8bd8800,
    ];
    let p = raw_switch(
        Arch::Arm,
        false,
        words.into_iter().flat_map(u32::to_le_bytes).collect(),
    );
    assert_eq!(
        p.functions[&0x1000].jump_tables[&0x1018].entries,
        [0x1024, 0x1028]
    );
}

/// `lea r12, [rip + table]` set before a loop, far from the jump; `between` comes after
/// it, then 30 bytes of `nop`s and the dispatch of three cases.
fn hoisted(between: &[u8]) -> Program {
    let mut code = vec![0x4c, 0x8d, 0x25, 0xf9, 0x00, 0x00, 0x00]; // lea r12, [rip + 0xf9] (0x1100)
    code.extend(between);
    code.resize(0x25, 0x90); // nop
    code.extend([
        0x83, 0xff, 0x02, // cmp edi, 2
        0x77, 0x09, // ja 0x1033
        0x49, 0x63, 0x04, 0xbc, // movsxd rax, dword ptr [r12 + rdi*4]
        0x4c, 0x01, 0xe0, // add rax, r12
        0xff, 0xe0, // jmp rax
    ]);
    code.resize(0x33, 0xcc);
    code.extend([0xc3; 4]);
    code.resize(0x100, 0xcc);
    for t in [0x1034i32, 0x1035, 0x1036] {
        code.extend((t - 0x1100).to_le_bytes());
    }
    raw(&code)
}

#[test]
fn a_table_base_set_before_a_loop_is_found() {
    let p = hoisted(&[]);
    let f = &p.functions[&0x1000];
    assert_eq!(f.jump_tables[&0x1031].entries, [0x1034, 0x1035, 0x1036]);
    assert_eq!(
        dispatch(f).insns.last().unwrap().targets,
        [0x1034, 0x1035, 0x1036]
    );
}

#[test]
fn a_table_base_written_on_the_way_is_left_alone() {
    // mov r12, rsi
    let p = hoisted(&[0x49, 0x89, 0xf4]);
    assert!(p.functions[&0x1000].jump_tables.is_empty());
}

/// A jump nothing resolves, at 0x1006, and two blocks after it that only a run finds.
fn unresolved() -> Program {
    let mut code = vec![
        0x48, 0x8b, 0x07, // mov rax, [rdi]
        0x48, 0x01, 0xf8, // add rax, rdi
        0xff, 0xe0, // jmp rax: no table says where
    ];
    code.resize(0x10, 0xcc);
    code.extend([0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]); // 0x1010: mov eax, 1; ret
    code.resize(0x20, 0xcc);
    code.extend([0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]); // 0x1020: mov eax, 2; ret
    raw(&code)
}

#[test]
fn observed_targets_make_a_copy_with_their_blocks() {
    let p = unresolved();
    let hints = std::collections::BTreeMap::from([(
        0x1006u64,
        std::collections::BTreeSet::from([0x1010u64, 0x1020, 0xdead_0000]),
    )]);
    let g = p.with_observed(0x1000, &hints).unwrap().expect("a copy");
    // what is code is taken
    assert_eq!(g.observed[&0x1006], [0x1010, 0x1020]);
    for t in [0x1010, 0x1020] {
        assert!(g.blocks.iter().any(|b| b.start == t), "{:#?}", g.blocks);
    }
    // the program stays as the analysis left it
    let f = &p.functions[&0x1000];
    assert!(f.observed.is_empty());
    assert!(!f.blocks.iter().any(|b| b.start == 0x1010));
    // no hint for this function: no copy
    let elsewhere = std::collections::BTreeMap::from([(
        0x2000u64,
        std::collections::BTreeSet::from([0x1010u64]),
    )]);
    assert!(p.with_observed(0x1000, &elsewhere).unwrap().is_none());
}

/// `code` at 0x1000, padded with `int3` up to the table of `cases` entries at 0x1040,
/// each relative to the table and pointing at the `ret`s from `first` on.
fn with_table(code: &[u8], first: u64, cases: u64) -> Program {
    let mut code = code.to_vec();
    code.resize(0x40, 0xcc);
    for t in first..first + cases {
        code.extend(((t as i64 - 0x1040) as i32).to_le_bytes());
    }
    raw(&code)
}

#[test]
fn cases_below_zero_are_shifted_up_to_it() {
    let code = [
        0x8d, 0x47, 0x05, // lea eax, [rdi + 5]
        0x83, 0xff, 0xfb, // cmp edi, -5
        0x72, 0x10, // jb 0x1018
        0x48, 0x8d, 0x15, 0x31, 0x00, 0x00, 0x00, // lea rdx, [rip + 0x31] (0x1040)
        0x48, 0x63, 0x04, 0x82, // movsxd rax, dword ptr [rdx + rax*4]
        0x48, 0x01, 0xd0, // add rax, rdx
        0xff, 0xe0, // jmp rax
        0xc3, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3, // the default, then cases -5..-1
    ];
    let p = with_table(&code, 0x1019, 5);
    let f = &p.functions[&0x1000];
    assert_eq!(
        f.jump_tables[&0x1016].entries,
        [0x1019, 0x101a, 0x101b, 0x101c, 0x101d]
    );
}

/// The table base is set in the prologue, and an early return pops it before the
/// dispatch: on another path. With `bypass`, a path reaches the dispatch without it.
fn prologue_base(bypass: bool) -> Program {
    let code: &[u8] = if bypass {
        &[
            0x41, 0x54, // push r12
            0x85, 0xff, // test edi, edi
            0x75, 0x07, // jne 0x100d
            0x4c, 0x8d, 0x25, 0x33, 0x00, 0x00, 0x00, // lea r12, [rip + 0x33] (0x1040)
            0x83, 0xff, 0x02, // cmp edi, 2
            0x77, 0x09, // ja 0x101b
            0x49, 0x63, 0x04, 0xbc, // movsxd rax, dword ptr [r12 + rdi*4]
            0x4c, 0x01, 0xe0, // add rax, r12
            0xff, 0xe0, // jmp rax
            0x41, 0x5c, 0xc3, // pop r12; ret
            0xc3, 0xc3, 0xc3, // 0x101e: three cases
        ]
    } else {
        &[
            0x41, 0x54, // push r12
            0x4c, 0x8d, 0x25, 0x37, 0x00, 0x00, 0x00, // lea r12, [rip + 0x37] (0x1040)
            0x85, 0xff, // test edi, edi
            0x75, 0x03, // jne 0x1010
            0x41, 0x5c, 0xc3, // pop r12; ret
            0x83, 0xff, 0x02, // cmp edi, 2
            0x77, 0x09, // ja 0x101e
            0x49, 0x63, 0x04, 0xbc, // movsxd rax, dword ptr [r12 + rdi*4]
            0x4c, 0x01, 0xe0, // add rax, r12
            0xff, 0xe0, // jmp rax
            0x41, 0x5c, 0xc3, // pop r12; ret
            0xc3, 0xc3, 0xc3, // 0x1021: three cases
        ]
    };
    with_table(code, if bypass { 0x101e } else { 0x1021 }, 3)
}

#[test]
fn a_table_base_is_followed_along_the_paths_to_the_jump() {
    let p = prologue_base(false);
    assert_eq!(
        p.functions[&0x1000].jump_tables[&0x101c].entries,
        [0x1021, 0x1022, 0x1023]
    );
    let p = prologue_base(true);
    assert!(p.functions[&0x1000].jump_tables.is_empty());
}

#[test]
fn a_byte_compare_is_carried_to_the_index_it_makes() {
    // signed char cases -9..-1: the branch leaves for the default below 0xf7, so it
    // bounds nothing by itself; `lea` and `movzx` make the index 0..9 from it
    let code = [
        0x40, 0x80, 0xff, 0xf7, // cmp dil, 0xf7
        0x72, 0x16, // jb 0x101c
        0x8d, 0x47, 0x09, // lea eax, [rdi + 9]
        0x0f, 0xb6, 0xc0, // movzx eax, al
        0x48, 0x8d, 0x15, 0x2d, 0x00, 0x00, 0x00, // lea rdx, [rip + 0x2d] (0x1040)
        0x48, 0x63, 0x04, 0x82, // movsxd rax, dword ptr [rdx + rax*4]
        0x48, 0x01, 0xd0, // add rax, rdx
        0xff, 0xe0, // jmp rax
        0xc3, // the default
        0xc3, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3, 0xc3, // nine cases
    ];
    let p = with_table(&code, 0x101d, 9);
    let t = &p.functions[&0x1000].jump_tables[&0x101a];
    assert_eq!(t.entries, (0x101d..0x1026).collect::<Vec<u64>>());
}

#[test]
fn a_compare_in_another_block_of_a_value_read_again_bounds_the_table() {
    let code = [
        0x83, 0x7f, 0x04, 0x02, // cmp dword ptr [rdi + 4], 2
        0x77, 0x02, // ja 0x1008
        0xeb, 0x04, // jmp 0x100c
        0xc3, // the default
        0xc3, 0xc3, 0xc3, // three cases
        0x8b, 0x47, 0x04, // mov eax, dword ptr [rdi + 4]
        0x48, 0x8d, 0x15, 0x2a, 0x00, 0x00, 0x00, // lea rdx, [rip + 0x2a] (0x1040)
        0x48, 0x63, 0x04, 0x82, // movsxd rax, dword ptr [rdx + rax*4]
        0x48, 0x01, 0xd0, // add rax, rdx
        0xff, 0xe0, // jmp rax
    ];
    let p = with_table(&code, 0x1009, 3);
    let t = &p.functions[&0x1000].jump_tables[&0x101d];
    assert_eq!(t.entries, [0x1009, 0x100a, 0x100b]);
}

/// The entries of the tables that the function at 0x1000 of raw code has.
fn tables(arch: Arch, bytes: Vec<u8>) -> Vec<Vec<u64>> {
    let p = raw_switch(arch, false, bytes);
    let f = &p.functions[&0x1000];
    f.jump_tables.values().map(|t| t.entries.clone()).collect()
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().copied().flat_map(u32::to_le_bytes).collect()
}

#[test]
fn riscv_bounds_come_in_several_forms() {
    // `li a3, 2; bgeu a0, a3, default`, then slli, auipc + addi, add, lw, add, jr
    let code = words(&[
        0x00200693, 0x02d57463, 0x00251793, 0x00000717, 0x02470713, 0x00e787b3, 0x0007a783,
        0x00e787b3, 0x00078067, 0x00008067, 0x00008067, 0x00008067, 0xfffffff4, 0xfffffff8,
    ]);
    assert_eq!(tables(Arch::RiscV64, code), [[0x1024, 0x1028]]);
    // `li a3, 1; bgeu a3, a0, 1f; j default; 1:` enters the table over a jump
    let code = words(&[
        0x00100693, 0x00a6f463, 0x0280006f, 0x00251793, 0x00000717, 0x02470713, 0x00e787b3,
        0x0007a783, 0x00e787b3, 0x00078067, 0x00008067, 0x00008067, 0x00008067, 0xfffffff4,
        0xfffffff8,
    ]);
    assert_eq!(tables(Arch::RiscV64, code), [[0x1028, 0x102c]]);
    // `andi a0, a0, 1` leaves two values
    let code = words(&[
        0x00157513, 0x00251793, 0x00000717, 0x02470713, 0x00e787b3, 0x0007a783, 0x00e787b3,
        0x00078067, 0x00008067, 0x00008067, 0x00008067, 0xfffffff4, 0xfffffff8,
    ]);
    assert_eq!(tables(Arch::RiscV64, code), [[0x1020, 0x1024]]);
    // `bgeu a1, a3, default` says nothing about the index a0
    let code = words(&[
        0x00200693, 0x02d5f463, 0x00251793, 0x00000717, 0x02470713, 0x00e787b3, 0x0007a783,
        0x00e787b3, 0x00078067, 0x00008067, 0x00008067, 0x00008067, 0xfffffff4, 0xfffffff8,
    ]);
    assert!(tables(Arch::RiscV64, code).is_empty());
}

#[test]
fn riscv_table_and_bound_are_set_before_the_loop() {
    // s2 = table, s3 = 1; loop: lbu a0, 0(a1); ...; bltu s3, a0, loop; ...; c0: j loop
    let code = words(&[
        0x00000917, 0x03490913, 0x00100993, 0x0005c503, 0x00158593, 0xfea9ece3, 0x00251793,
        0x012787b3, 0x0007a783, 0x012787b3, 0x00078067, 0xfe1ff06f, 0x00008067, 0xfffffff8,
        0xfffffffc,
    ]);
    assert_eq!(tables(Arch::RiscV64, code), [[0x102c, 0x1030]]);
}

#[test]
fn aarch64_bounds_are_looked_for_along_the_path() {
    // cmp w0, #1; b.ls 1f; ret x 3; 1: adr, ldrb, adr, add, br
    let code = words(&[
        0x7100041f, 0x54000089, 0xd65f03c0, 0xd65f03c0, 0xd65f03c0, 0x100000a2, 0x38604841,
        0x10ffff83, 0x8b218861, 0xd61f0020, 0x00000100,
    ]);
    assert_eq!(tables(Arch::Arm64, code), [[0x100c, 0x1010]]);
    // x19 = table; loop: ldrb w0, [x4], #1; cmp w0, #1; b.hi loop; ...; c0: b loop
    let code = words(&[
        0x10000153, 0x38401480, 0x7100041f, 0x54ffffc8, 0x38604a61, 0x10000063, 0x8b218861,
        0xd61f0020, 0x17fffff9, 0xd65f03c0, 0x00000100,
    ]);
    assert_eq!(tables(Arch::Arm64, code), [[0x1020, 0x1024]]);
    // and w0, w0, #1; ...
    let code = words(&[
        0x12000000, 0x100000e2, 0x38604841, 0x10000063, 0x8b218861, 0xd61f0020, 0xd65f03c0,
        0xd65f03c0, 0x00000100,
    ]);
    assert_eq!(tables(Arch::Arm64, code), [[0x1018, 0x101c]]);
}

#[test]
fn x86_masked_index_needs_no_compare() {
    // mov eax, edi; lea rdx, [rip + table]; and eax, 1; movsxd, add, jmp rax; ret x 2; table
    let code = vec![
        0x89, 0xf8, 0x48, 0x8d, 0x15, 0x0e, 0x00, 0x00, 0x00, 0x83, 0xe0, 0x01, 0x48, 0x63, 0x04,
        0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0, 0xc3, 0xc3, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff,
    ];
    assert_eq!(tables(Arch::X86_64, code), [[0x1015, 0x1016]]);
}

#[test]
fn x86_mask_yields_to_a_compare_of_the_same_value() {
    // mov ecx, edi; and cl, 3; cmp cl, 1; ja 1f; mov eax, edi; lea rdx, [rip + table];
    // and eax, 3; movsxd rax, [rdx + rax*4]; add rax, rdx; jmp rax; 1: ret x 3; table
    let guard = |compared: [u8; 2]| {
        let mut code = compared.to_vec();
        code.extend([0x80, 0xe1, 0x03, 0x80, 0xf9, 0x01, 0x77, 0x17]);
        code.extend([0x89, 0xf8, 0x48, 0x8d, 0x15, 0x0f, 0, 0, 0]);
        code.extend([0x83, 0xe0, 0x03, 0x48, 0x63, 0x04, 0x82]);
        code.extend([0x48, 0x01, 0xd0, 0xff, 0xe0, 0xc3, 0xc3, 0xc3]);
        for _ in 0..4 {
            code.extend((-2i32).to_le_bytes());
        }
        code
    };
    let entries = |code| tables(Arch::X86_64, code).concat().len();
    assert_eq!(entries(guard([0x89, 0xf9])), 2);
    // mov ecx, esi: another value, which says nothing about the index
    assert_eq!(entries(guard([0x89, 0xf1])), 4);
}
