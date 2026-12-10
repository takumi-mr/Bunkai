use bunkai_core::{Arch, Binary, LoadOptions, PluginRegistry, Program};

fn sample(name: &str) -> Program {
    let path = format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"));
    let bin = Binary::load(
        &path,
        std::fs::read(&path).unwrap(),
        &LoadOptions::default(),
    )
    .unwrap();
    Program::analyze(bin).unwrap()
}

fn raw(code: &[u8]) -> Program {
    raw_arch(Arch::X86_64, code)
}

fn raw_arch(arch: Arch, code: &[u8]) -> Program {
    let opts = LoadOptions {
        raw_arch: Some(arch),
        raw_base: 0x1000,
        raw_big_endian: false,
    };
    Program::analyze(Binary::load("test", code.to_vec(), &opts).unwrap()).unwrap()
}

#[test]
fn aarch64_and_riscv_samples_lift_with_and_without_locations() {
    let optimize = llvm();
    for (file, main, fib, triple, arg) in [
        ("hello_arm64.elf", "main", "fib", "aarch64", "x0"),
        ("hello_arm64.macho", "_main", "_fib", "aarch64", "x0"),
        ("hello_rv64.elf", "main", "fib", "riscv64", "a0"),
    ] {
        let p = sample(file);
        for f in p.functions.values().filter(|f| f.thunk_of.is_none()) {
            for locs in [false, true] {
                let l = bunkai_llvm::lift_with(&p, f, locs).unwrap();
                assert!(l.ir.contains(&format!("target triple = \"{triple}-")));
                assert!(l.ir.contains(&format!("i64 %arg_{arg}")));
                if f.name == main || f.name == fib {
                    assert_eq!(
                        l.unlifted, 0,
                        "{file} {}: {:?}",
                        f.name, l.unlifted_mnemonics
                    );
                    assert!(l.ir.contains("br i1"));
                    assert!(l.ir.contains("%frame"));
                }
                if optimize {
                    let optimized = bunkai_llvm::optimize(&l.ir)
                        .unwrap_or_else(|e| panic!("{file} {} (locs={locs}): {e}", f.name));
                    if f.name == fib {
                        assert!(
                            optimized.contains(&format!("call i64 @{fib}(")),
                            "{optimized}"
                        );
                        assert!(!optimized.contains("alloca"), "{optimized}");
                    }
                }
            }
        }
    }
}

#[test]
fn riscv32_uses_a_32_bit_word_and_hardwired_zero() {
    // addi a0, zero, -1; ret
    let p = raw_arch(
        Arch::RiscV32,
        &[0x13, 0x05, 0xf0, 0xff, 0x67, 0x80, 0x00, 0x00],
    );
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
    assert!(l.ir.contains("target triple = \"riscv32-"));
    assert!(l.ir.contains("i32 %arg_a0"));
    assert!(!l.ir.contains("ptr %zero"), "{}", l.ir);
    if llvm() {
        let optimized = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(optimized.contains("ret i32 -1"), "{optimized}");
    }
}

#[test]
fn aarch64_does_not_reuse_flags_across_an_unlifted_comparison() {
    let p = raw_arch(
        Arch::Arm64,
        &[
            0x1f, 0x00, 0x00, 0x71, // cmp w0, #0
            0x00, 0x20, 0x60, 0x1e, // fcmp d0, d0
            0x60, 0x00, 0x00, 0x54, // b.eq 0x1014
            0x20, 0x00, 0x80, 0x52, // mov w0, #1
            0xc0, 0x03, 0x5f, 0xd6, // ret
            0x40, 0x00, 0x80, 0x52, // mov w0, #2
            0xc0, 0x03, 0x5f, 0xd6, // ret
        ],
    );
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted_mnemonics, ["fcmp"]);
    if llvm() {
        let optimized = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(
            optimized.contains("call i8 @__bunkai_unknown_nzcv(i64 4100)"),
            "{optimized}"
        );
    }
}

fn func<'a>(p: &'a Program, n: &str) -> &'a bunkai_core::Function {
    p.functions.values().find(|f| f.name == n).unwrap()
}

/// LLVM is optional: the optimizing half runs only where `opt` or the `llvm` feature is there.
fn llvm() -> bool {
    let ok = bunkai_llvm::opt::backend().is_some();
    if !ok {
        eprintln!("LLVM not available: skipping the optimization checks");
    }
    ok
}

#[test]
fn lifts_the_sample_completely() {
    let p = sample("hello_x64.elf");
    for f in p.functions.values().filter(|f| f.thunk_of.is_none()) {
        let l = bunkai_llvm::lift(&p, f).unwrap();
        assert_eq!(l.unlifted, 0, "{}: {:?}", f.name, l.unlifted_mnemonics);
        assert!(l.ir.contains(&format!("define i64 @\"{}\"", f.name)));
    }
    let fib = bunkai_llvm::lift(&p, func(&p, "fib")).unwrap();
    assert!(
        fib.ir.contains("call i64 @\"fib\""),
        "recursion is a direct call"
    );
}

#[test]
fn llvm_simplifies_registers_and_flags() {
    if !llvm() {
        return;
    }
    let p = sample("hello_x64.elf");
    let fib = bunkai_llvm::optimize(&bunkai_llvm::lift(&p, func(&p, "fib")).unwrap().ir).unwrap();
    // cmp edi, 1 ; jg  =>  one signed compare, no flag or register memory left
    assert!(fib.contains("icmp sgt i32"), "{fib}");
    assert!(!fib.contains("alloca"), "{fib}");
    let main = bunkai_llvm::optimize(&bunkai_llvm::lift(&p, func(&p, "main")).unwrap().ir).unwrap();
    assert!(
        main.contains("icmp eq i32 %") && main.contains(", 1445"),
        "the password checksum constant: {main}"
    );
    assert!(main.contains("@s_Correct_password_"), "{main}");
}

#[test]
fn removes_opaque_branch_but_keeps_input_dependent_branches() {
    if !llvm() {
        return;
    }
    let ir = r#"
declare void @rejected()
declare void @accepted()
declare void @junk()

define void @check(i32 %a, i32 %b, i32 %c) {
entry:
  %ab = icmp ult i32 %a, %b
  br i1 %ab, label %next, label %reject
next:
  %bc = icmp ult i32 %b, %c
  br i1 %bc, label %guard, label %reject
guard:
  %ac = icmp ult i32 %a, %c
  br i1 %ac, label %accept, label %dead
accept:
  call void @accepted()
  ret void
reject:
  call void @rejected()
  ret void
dead:
  call void @junk()
  ret void
}
"#;
    let optimized = bunkai_llvm::optimize(ir).unwrap();
    assert!(!optimized.contains("call void @junk"), "{optimized}");
    assert!(optimized.contains("call void @accepted"), "{optimized}");
    assert!(optimized.contains("call void @rejected"), "{optimized}");
}

#[test]
fn stack_spills_become_values() {
    // -O0 style: push rbp ; mov rbp, rsp ; mov [rbp-0x14], edi ; mov eax, [rbp-0x14]
    // add eax, eax ; mov [rbp-4], eax ; mov eax, [rbp-4] ; pop rbp ; ret
    let code = [
        0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xec, 0x8b, 0x45, 0xec, 0x01, 0xc0, 0x89, 0x45, 0xfc,
        0x8b, 0x45, 0xfc, 0x5d, 0xc3,
    ];
    let p = raw(&code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{}", l.ir);
    assert!(
        l.ir.contains("getelementptr inbounds i8, ptr %frame"),
        "{}",
        l.ir
    );
    if !llvm() {
        return;
    }
    let o = bunkai_llvm::optimize(&l.ir).unwrap();
    assert!(
        !o.contains("alloca") && !o.contains("load") && !o.contains("store"),
        "{o}"
    );
    assert!(
        o.contains("shl i64 %arg_rdi, 1") && o.contains("4294967294"),
        "edi * 2, zero-extended: {o}"
    );
}

#[test]
fn conditional_tail_call_and_noreturn() {
    // 0x1000: test edi, edi ; jne 0x1010 (another function) ; ud2
    // 0x1010: xor eax, eax ; ret
    let mut code = vec![0x85, 0xff, 0x75, 0x0c, 0x0f, 0x0b];
    code.resize(0x10, 0x90);
    code.extend([0x31, 0xc0, 0xc3]);
    let mut p = raw(&code);
    // make 0x1010 a function of its own (as if it had a symbol)
    if !p.functions.contains_key(&0x1010) {
        let mut f = p.functions[&0x1000].clone();
        f.addr = 0x1010;
        f.name = "callee".into();
        f.blocks.retain(|b| b.start == 0x1010);
        p.functions
            .get_mut(&0x1000)
            .unwrap()
            .blocks
            .retain(|b| b.start != 0x1010);
        p.add_function(f);
    }
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert!(l.ir.contains("unreachable"), "{}", l.ir);
    if llvm() {
        bunkai_llvm::optimize(&l.ir).unwrap();
    }
}

#[test]
fn passes_in_the_pipeline() {
    let mut reg = PluginRegistry::builtin();
    bunkai_llvm::register(&mut reg);
    let order: Vec<String> = reg
        .pipeline(Some(&["ir.llvm"]))
        .unwrap()
        .iter()
        .map(|p| p.info().name)
        .collect();
    assert_eq!(order.last().map(String::as_str), Some("lift.llvm"));
    let mut p = sample("hello_x64.elf");
    p.run_passes(&reg, Some(&["ir.llvm"])).unwrap();
    let ir = p
        .artifacts
        .get::<bunkai_llvm::IrModules>("ir.llvm")
        .unwrap();
    assert!(ir.0.values().any(|m| m.contains("@\"main\"")));
    assert!(
        !p.artifacts.has("ir.llvm.opt"),
        "only what the goal needs runs"
    );
}

#[test]
fn zero_idiom_is_a_constant() {
    // xor eax, eax; ret: eax is 0 even though rax starts out undefined
    let p = raw(&[0x31, 0xc0, 0xc3]);
    let f = p.functions.values().next().unwrap();
    let l = bunkai_llvm::lift(&p, f).unwrap();
    assert!(l.ir.contains("xor i32 0, 0"), "{}", l.ir);
}

#[test]
fn calling_convention_decides_the_parameters() {
    use bunkai_llvm::Abi;
    let p = sample("hello_x64.elf");
    let f = func(&p, "fib");
    let sig = |a: &Abi| {
        let ir = bunkai_llvm::lift_abi(&p, f, false, a).unwrap().ir;
        ir.lines()
            .find(|l| l.starts_with("define"))
            .unwrap()
            .to_string()
    };
    assert!(sig(&Abi::sysv()).contains("%arg_rdi, i64 %arg_rsi"));
    assert!(
        sig(&Abi::win64()).starts_with(
            "define i64 @\"fib\"(i64 %arg_rcx, i64 %arg_rdx, i64 %arg_r8, i64 %arg_r9)"
        )
    );
    assert!(sig(&Abi::go()).contains("%arg_rax, i64 %arg_rbx"));
}

#[test]
fn go_calls_return_in_several_registers_and_panics_end_the_block() {
    use bunkai_llvm::Abi;
    let p = sample("hello_x64.elf");
    let main = func(&p, "main");
    let sysv = bunkai_llvm::lift_abi(&p, main, false, &Abi::sysv())
        .unwrap()
        .ir;
    assert!(!sysv.contains("__bunkai_ret"), "{sysv}");
    let go = bunkai_llvm::lift_abi(&p, main, false, &Abi::go())
        .unwrap()
        .ir;
    assert!(go.contains("call i64 @__bunkai_ret1(i64 "), "{go}");
    assert!((Abi::go().never_returns)("runtime.morestack_noctxt"));
    assert!((Abi::go().never_returns)("runtime.panicIndex"));
    assert!(!(Abi::go().never_returns)("runtime.printstring"));
}
