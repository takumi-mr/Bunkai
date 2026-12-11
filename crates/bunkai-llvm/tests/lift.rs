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
    let returns =
        l.ir.lines()
            .any(|line| line.trim_start().starts_with("ret i64"));
    assert!(returns, "{}", l.ir);
    p.labels.insert(0x1010, "callee".into());
    let abi = bunkai_llvm::Abi {
        never_returns: |name| name == "callee",
        ..bunkai_llvm::Abi::sysv()
    };
    let never = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &abi).unwrap();
    assert!(never.ir.contains("call i64 @\"callee\""), "{}", never.ir);
    assert!(!never.ir.contains("ret i64 "), "{}", never.ir);
    if llvm() {
        bunkai_llvm::optimize(&l.ir).unwrap();
        bunkai_llvm::optimize(&never.ir).unwrap();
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

/// `sub rsp, 0x38`, stores 5 and 6 above the shadow space, 1..4 in rcx rdx r8 r9, then `call`.
fn six_arguments(call: &[u8], rest: &[u8]) -> Program {
    let mut code = vec![
        0x48, 0x83, 0xec, 0x38, // sub rsp, 0x38
        0xc7, 0x44, 0x24, 0x28, 6, 0, 0, 0, // mov dword [rsp+0x28], 6
        0x48, 0xc7, 0x44, 0x24, 0x20, 5, 0, 0, 0, // mov qword [rsp+0x20], 5
        0x41, 0xb9, 4, 0, 0, 0, // mov r9d, 4
        0x41, 0xb8, 3, 0, 0, 0, // mov r8d, 3
        0xba, 2, 0, 0, 0, // mov edx, 2
        0xb9, 1, 0, 0, 0, // mov ecx, 1
    ];
    code.extend_from_slice(call);
    code.extend_from_slice(rest);
    raw(&code)
}

fn win64_ir(p: &Program, addr: u64) -> String {
    let abi = bunkai_llvm::Abi::win64();
    bunkai_llvm::lift_abi(p, &p.functions[&addr], false, &abi)
        .unwrap()
        .ir
}

/// The arguments of the first call in optimized IR.
fn call_args(ir: &str) -> String {
    let opt = bunkai_llvm::optimize(ir).unwrap();
    let call = opt.lines().find(|l| l.contains("call i64")).unwrap();
    call[call.find('(').unwrap()..=call.rfind(')').unwrap()].replace("noundef ", "")
}

#[test]
fn win64_passes_further_arguments_above_the_shadow_space() {
    let p = six_arguments(
        &[0xe8, 5, 0, 0, 0], // call 0x1035
        &[
            0x48, 0x83, 0xc4, 0x38, 0xc3, // add rsp, 0x38; ret
            0x89, 0x4c, 0x24, 0x08, // mov [rsp+8], ecx (home space)
            0x8b, 0x44, 0x24, 0x28, // mov eax, [rsp+0x28]
            0x03, 0x44, 0x24, 0x30, // add eax, [rsp+0x30]
            0xc3,
        ],
    );
    let callee = win64_ir(&p, 0x1035);
    assert!(
        callee.contains("i64 %arg_r9, i64 %arg_a5, i64 %arg_a6)"),
        "{callee}"
    );
    let caller = win64_ir(&p, 0x1000);
    // the caller reads nothing above its own frame: no stack parameters
    assert!(caller.contains("i64 %arg_r9) {"), "{caller}");
    if llvm() {
        assert_eq!(
            call_args(&caller),
            "(i64 1, i64 2, i64 3, i64 4, i64 5, i64 6)"
        );
        let callee = bunkai_llvm::optimize(&callee).unwrap();
        assert!(callee.contains("%arg_a5"), "{callee}");
        assert!(!callee.contains("alloca"), "{callee}");
    }
}

#[test]
fn win64_guesses_the_stack_arguments_of_an_indirect_call() {
    if !llvm() {
        return;
    }
    // call qword ptr [rip+0x100], as an import is called
    let call = [0xff, 0x15, 0, 1, 0, 0];
    // add rsp, 0x38; ret
    let p = six_arguments(&call, &[0x48, 0x83, 0xc4, 0x38, 0xc3]);
    assert_eq!(
        call_args(&win64_ir(&p, 0x1000)),
        "(i64 1, i64 2, i64 3, i64 4, i64 5, i64 6)"
    );
    // a slot that is read back is a local variable, not an argument:
    // mov eax, [rsp+0x20]; add rsp, 0x38; ret
    let p = six_arguments(
        &call,
        &[0x8b, 0x44, 0x24, 0x20, 0x48, 0x83, 0xc4, 0x38, 0xc3],
    );
    assert_eq!(
        call_args(&win64_ir(&p, 0x1000)),
        "(i64 1, i64 2, i64 3, i64 4)"
    );
}

#[test]
fn go_abi_handles_abi0_suffixes_live_in_context_and_write_barriers() {
    use bunkai_llvm::Abi;

    let go = Abi::go();
    assert!((go.never_returns)("runtime.morestack_noctxt.abi0"));
    assert!((go.never_returns)("runtime.morestack.abi0"));
    assert!((go.never_returns)("runtime.morestack.abiinternal"));

    // Defer wrapper prologue + closure capture load:
    //   mov r12, [r14+0x20]; test r12, r12; jne skip; mov rax, [rdx+8]; call target; ret
    //   skip: ...; ret; morestack: call runtime.morestack.abi0; jmp entry
    // Simplified:
    // 0x1000: mov r12, [r14+0x20] (4d 8b 66 20)
    // 0x1004: test r12, r12       (4d 85 e4)
    // 0x1007: jne 0x1013          (75 0a) -> at 0x1009 + 0x0a = 0x1013
    // 0x1009: mov rax, [rdx+8]    (48 8b 42 08)
    // 0x100d: call 0x1020         (e8 0e 00 00 00) -> 0x1012 + 0xe = 0x1020
    // 0x1012: ret                 (c3)
    // 0x1013: call 0x1030         (e8 18 00 00 00) -> 0x1018 + 0x18 = 0x1030 (morestack.abi0)
    // 0x1018: jmp 0x1000          (eb e6)
    let mut code = vec![
        0x4d, 0x8b, 0x66, 0x20, 0x4d, 0x85, 0xe4, 0x75, 0x0a, 0x48, 0x8b, 0x42, 0x08, 0xe8, 0x0e,
        0x00, 0x00, 0x00, 0xc3, 0xe8, 0x18, 0x00, 0x00, 0x00, 0xeb, 0xe6,
    ];
    code.resize(0x30, 0x90);
    // 0x1020: target; 0x1030: morestack stub
    code.extend([0xc3]);
    code.resize(0x30 + 0x10, 0x90);
    code.extend([0xc3]);
    let mut p = raw(&code);
    p.labels.insert(0x1020, "main.one".into());
    p.labels.insert(0x1030, "runtime.morestack.abi0".into());

    let l = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &go).unwrap();
    assert!(l.ir.contains("call i64 @__bunkai_reg_r14()"), "{}", l.ir);
    assert!(l.ir.contains("call i64 @__bunkai_reg_rdx()"), "{}", l.ir);
    assert!(l.ir.contains("unreachable"), "{}", l.ir);

    if llvm() {
        let opt = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(opt.contains("call i64 @main.one("), "{opt}");
        assert!(!opt.contains("entry:\n  unreachable"), "{opt}");
    }

    // Write barrier: call runtime.gcWriteBarrier1 preserves rax and writes r11
    // 0x1000: mov rax, rdi (48 89 f8); call 0x1020 (e8 18 00 00 00); mov [r11], rbx (49 89 1b); ret (c3)
    let mut wb = vec![
        0x48, 0x89, 0xf8, 0xe8, 0x18, 0x00, 0x00, 0x00, 0x49, 0x89, 0x1b, 0xc3,
    ];
    wb.resize(0x20, 0x90);
    wb.extend([0xc3]);
    let mut p = raw(&wb);
    p.labels.insert(0x1020, "runtime.gcWriteBarrier1".into());
    let l = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &go).unwrap();
    assert!(!l.ir.contains("store i64 undef, ptr %rax"), "{}", l.ir);
    assert!(!l.ir.contains("store i64 poison, ptr %rax"), "{}", l.ir);
    if llvm() {
        let opt = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(opt.contains("inttoptr i64 %"), "{opt}");
        assert!(opt.contains("store i64 %arg_rbx, ptr"), "{opt}");
        assert!(opt.contains("ret i64 %arg_rdi"), "{opt}");
    }
}

#[test]
fn calls_through_the_import_table_are_named() {
    let p = sample("hello.exe");
    let l = bunkai_llvm::lift(&p, func(&p, "entry")).unwrap();
    assert!(l.ir.contains("call i64 @\"MessageBoxA\""), "{}", l.ir);
    // a `jmp` through the table is a tail call, and ExitProcess does not return
    assert!(l.ir.contains("call i64 @\"ExitProcess\""), "{}", l.ir);
    assert!(!l.ir.contains("__imp_"), "{}", l.ir);
    assert!(!l.ir.contains("__bunkai_indirect_jump"), "{}", l.ir);
}

#[test]
fn a_byte_written_into_an_unknown_register_survives() {
    if !llvm() {
        return;
    }
    // cmp rdi, rsi; setl al; movzx eax, al; ret
    let p = raw(&[0x48, 0x39, 0xf7, 0x0f, 0x9c, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]);
    let f = p.functions.values().next().unwrap();
    let ir = bunkai_llvm::optimize(&bunkai_llvm::lift(&p, f).unwrap().ir).unwrap();
    assert!(ir.contains("icmp slt"), "{ir}");
}

/// The registers the first call of the function at 0x1000 leaves unknown.
fn lost_by_the_first_call(p: &Program) -> Vec<String> {
    let ir = bunkai_llvm::lift(p, &p.functions[&0x1000]).unwrap().ir;
    ir.lines()
        .skip_while(|l| !l.contains("= call i64 @\""))
        .skip(1)
        .map_while(|l| l.trim().strip_prefix("store i64 undef, ptr %"))
        .map(str::to_string)
        .collect()
}

/// `mov esi, 3; call first; call second; ret`, where `second` reads esi.
fn two_calls(first: &[u8]) -> Program {
    let second = 0x10 + first.len() as u8;
    let mut code = vec![0xbe, 3, 0, 0, 0, 0xe8, 6, 0, 0, 0];
    code.extend([0xe8, second - 0x0f, 0, 0, 0, 0xc3]);
    code.extend(first);
    code.extend([0x89, 0xf0, 0xc3]); // mov eax, esi; ret
    raw(&code)
}

#[test]
fn a_register_the_callee_leaves_alone_survives_if_it_is_read_later() {
    // add dword ptr [rdi], 1; ret
    let lost = lost_by_the_first_call(&two_calls(&[0x83, 0x07, 0x01, 0xc3]));
    assert!(!lost.contains(&"rsi".to_string()), "{lost:?}");
    // nobody reads rdx: it is unknown, as the calling convention says
    assert!(lost.contains(&"rdx".to_string()), "{lost:?}");

    // mov esi, 1; ret
    let lost = lost_by_the_first_call(&two_calls(&[0xbe, 1, 0, 0, 0, 0xc3]));
    assert!(lost.contains(&"rsi".to_string()), "{lost:?}");

    // jmp rax: what it ends up changing is unknown
    let lost = lost_by_the_first_call(&two_calls(&[0xff, 0xe0]));
    assert!(lost.contains(&"rsi".to_string()), "{lost:?}");
}

#[test]
fn aarch64_keeps_an_argument_across_a_call_that_leaves_it_alone() {
    let words: [u32; 7] = [
        0x5280_0061, // mov w1, #3
        0x9400_0003, // bl first
        0x9400_0003, // bl second
        0xd65f_03c0, // ret
        0xd65f_03c0, // first: ret
        0x2a01_03e0, // second: mov w0, w1
        0xd65f_03c0, // ret
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let lost = lost_by_the_first_call(&raw_arch(Arch::Arm64, &code));
    assert!(!lost.contains(&"x1".to_string()), "{lost:?}");
    assert!(lost.contains(&"x2".to_string()), "{lost:?}");
}

#[test]
fn a_value_stays_in_rax_across_a_call_that_does_not_write_it() {
    if !llvm() {
        return;
    }
    // mov eax, 7; call f; ret; f: add dword ptr [rdi], 1; ret
    let p = raw(&[
        0xb8, 7, 0, 0, 0, 0xe8, 1, 0, 0, 0, 0xc3, 0x83, 0x07, 0x01, 0xc3,
    ]);
    let lifted = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    let ir = bunkai_llvm::optimize(&lifted.ir).unwrap();
    assert!(ir.contains("ret i64 7"), "{ir}");
}

#[test]
fn go_stack_calls_transfer_narrow_arguments_and_multiple_results() {
    use bunkai_core::loader::{Symbol, SymbolKind};
    let bytes = [
        // caller: write two byte arguments, call pair, add its two results.
        0x48, 0x83, 0xec, 0x18, 0xc6, 0x04, 0x24, 0x02, 0xc6, 0x44, 0x24, 0x01, 0x05, 0xe8, 0x1e, 0,
        0, 0, 0x0f, 0xb6, 0x44, 0x24, 0x08, 0x0f, 0xb6, 0x4c, 0x24, 0x09, 0x01, 0xc8, 0x48, 0x83,
        0xc4, 0x18, 0x89, 0x44, 0x24, 0x08, 0xc3,
    ];
    let mut bytes = bytes.to_vec();
    bytes.resize(0x30, 0xcc);
    // pair: two byte arguments, two byte results. The first result is read
    // after it is stored and must not be mistaken for an incoming argument.
    bytes.extend([
        0x8a, 0x44, 0x24, 0x08, // mov al, [rsp+8]
        0x02, 0x44, 0x24, 0x09, // add al, [rsp+9]
        0x88, 0x44, 0x24, 0x10, // mov [rsp+16], al
        0x8a, 0x44, 0x24, 0x10, // mov al, [rsp+16]
        0x04, 0x03, // add al, 3
        0x88, 0x44, 0x24, 0x11, // mov [rsp+17], al
        0xc3,
    ]);
    let mut bin = bunkai_core::Binary::load(
        "stack-abi.raw",
        bytes,
        &bunkai_core::LoadOptions {
            raw_arch: Some(bunkai_core::Arch::X86_64),
            raw_base: 0x1000,
            ..Default::default()
        },
    )
    .unwrap();
    bin.symbols.push(Symbol {
        name: "pair".into(),
        addr: 0x1030,
        size: 0,
        kind: SymbolKind::Function,
    });
    let p = bunkai_core::Program::analyze(bin).unwrap();
    let abi = bunkai_llvm::Abi::go_stack();
    let callee = bunkai_llvm::lift_abi(&p, &p.functions[&0x1030], false, &abi)
        .unwrap()
        .ir;
    let caller = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &abi)
        .unwrap()
        .ir;
    assert!(
        callee.contains("define i64 @\"pair\"(i64 %arg_a1, i64 %arg_a2)"),
        "{callee}"
    );
    assert!(
        callee.contains("call i64 @__bunkai_go_return_2"),
        "{callee}"
    );
    assert!(
        caller.contains("declare i64 @\"pair\"(i64, i64)"),
        "{caller}"
    );
    assert!(caller.contains("call i64 @__bunkai_ret1"), "{caller}");
    if bunkai_llvm::opt::backend().is_some() {
        let caller = bunkai_llvm::optimize(&caller).unwrap();
        assert!(
            caller.contains("@pair(i64 2, i64 5)") || caller.contains("@\"pair\"(i64 2, i64 5)"),
            "{caller}"
        );
        assert!(caller.contains("@__bunkai_ret1"), "{caller}");
        let callee = bunkai_llvm::optimize(&callee).unwrap();
        assert!(callee.contains("@__bunkai_go_return_2"), "{callee}");
    }
}

/// x86-64 code at 0x1000 with a GOT slot at 0x1100 that leads to `target`.
fn with_got_slot(code: &[u8], target: u64) -> Program {
    let opts = LoadOptions {
        raw_arch: Some(Arch::X86_64),
        raw_base: 0x1000,
        raw_big_endian: false,
    };
    let mut bin = Binary::load("test", code.to_vec(), &opts).unwrap();
    bin.got.insert(0x1100, target);
    Program::analyze(bin).unwrap()
}

#[test]
fn calls_through_the_got_to_this_binary_are_direct() {
    let p = with_got_slot(
        &[
            0xbe, 3, 0, 0, 0, // mov esi, 3
            0xff, 0x15, 0xf5, 0, 0, 0, // call qword ptr [rip + slot]
            0xe8, 0x0a, 0, 0, 0, // call second
            0xe8, 0x01, 0, 0, 0,    // call first
            0xc3, // ret
            0x83, 0x07, 0x01, 0xc3, // first: add dword ptr [rdi], 1; ret
            0x89, 0xf0, 0xc3, // second: mov eax, esi; ret
        ],
        0x1016,
    );
    let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
    assert_eq!(ir.matches("call i64 @\"sub_1016\"").count(), 2, "{ir}");
    // and what the callee leaves alone is known to survive
    let lost = lost_by_the_first_call(&p);
    assert!(!lost.contains(&"rsi".to_string()), "{lost:?}");

    // a `jmp` through the slot is a tail call
    let p = with_got_slot(
        &[
            0xe8, 0x07, 0, 0, 0, // call 0x100c
            0xff, 0x25, 0xf5, 0, 0, 0,    // jmp qword ptr [rip + slot]
            0x90, // nop
            0xc3, // ret
        ],
        0x100c,
    );
    let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
    assert_eq!(ir.matches("call i64 @\"sub_100c\"").count(), 2, "{ir}");
    assert!(!ir.contains("__bunkai_indirect_jump"), "{ir}");
}
