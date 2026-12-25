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
fn add_with_carry_chains_at_the_operand_width() {
    for (arch, code, expected) in [
        (
            Arch::X86_64,
            &[
                0xb8, 0xff, 0xff, 0xff, 0xff, // mov eax, -1
                0x83, 0xc0, 0x01, // add eax, 1 (carry out)
                0xba, 0x00, 0x00, 0x00, 0x00, // mov edx, 0 (preserves carry)
                0x83, 0xd2, 0xff, // adc edx, -1 (carry out, unchanged result)
                0x83, 0xd0, 0x00, // adc eax, 0
                0xc3, // ret
            ][..],
            1,
        ),
        (
            Arch::Arm64,
            &[
                0x00, 0x00, 0x80, 0x12, // mov w0, -1
                0x00, 0x04, 0x00, 0x31, // adds w0, w0, 1 (carry out)
                0x01, 0x00, 0x80, 0x12, // mov w1, -1
                0x21, 0x00, 0x1f, 0x3a, // adcs w1, w1, wzr (carry out)
                0xe2, 0x03, 0x1f, 0x1a, // adc w2, wzr, wzr (preserves carry)
                0x40, 0x00, 0x1f, 0x1a, // adc w0, w2, wzr
                0xc0, 0x03, 0x5f, 0xd6, // ret
            ][..],
            2,
        ),
    ] {
        let p = raw_arch(arch, code);
        let lifted = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
        assert_eq!(lifted.unlifted, 0, "{:?}", lifted.unlifted_mnemonics);
        if llvm() {
            let optimized = bunkai_llvm::optimize(&lifted.ir).unwrap();
            assert!(
                optimized.contains(&format!("ret i64 {expected}")),
                "{optimized}"
            );
        }
    }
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
            0x00, 0x42, 0x1b, 0xd5, // msr nzcv, x0 (unlifted system reg write)
            0x60, 0x00, 0x00, 0x54, // b.eq 0x1014
            0x20, 0x00, 0x80, 0x52, // mov w0, #1
            0xc0, 0x03, 0x5f, 0xd6, // ret
            0x40, 0x00, 0x80, 0x52, // mov w0, #2
            0xc0, 0x03, 0x5f, 0xd6, // ret
        ],
    );
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted_mnemonics, ["msr"]);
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

/// `f(1, 2, 3, 4, 5, 6, 7, 8)` as gcc calls it on System V: the last two are pushed, and freed
/// right after the call.
fn sysv_eight_arguments(call: &[u8], rest: &[u8]) -> Program {
    let mut code = vec![
        0x6a, 8, // push 8
        0x6a, 7, // push 7
        0x41, 0xb9, 6, 0, 0, 0, // mov r9d, 6
        0x41, 0xb8, 5, 0, 0, 0, // mov r8d, 5
        0xb9, 4, 0, 0, 0, // mov ecx, 4
        0xba, 3, 0, 0, 0, // mov edx, 3
        0xbe, 2, 0, 0, 0, // mov esi, 2
        0xbf, 1, 0, 0, 0, // mov edi, 1
    ];
    code.extend_from_slice(call);
    code.extend_from_slice(rest);
    raw(&code)
}

fn sysv_ir(p: &Program, addr: u64) -> String {
    let abi = bunkai_llvm::Abi::sysv();
    bunkai_llvm::lift_abi(p, &p.functions[&addr], false, &abi)
        .unwrap()
        .ir
}

#[test]
fn sysv_passes_the_seventh_and_later_arguments_on_the_stack() {
    let p = sysv_eight_arguments(
        &[0xe8, 5, 0, 0, 0], // call 0x102e
        &[
            0x48, 0x83, 0xc4, 0x10, 0xc3, // add rsp, 0x10; ret
            0x48, 0x8b, 0x44, 0x24, 0x08, // mov rax, [rsp+8]
            0x48, 0x03, 0x44, 0x24, 0x10, // add rax, [rsp+0x10]
            0xc3,
        ],
    );
    let callee = sysv_ir(&p, 0x102e);
    assert!(
        callee.contains("i64 %arg_r9, i64 %arg_a7, i64 %arg_a8)"),
        "{callee}"
    );
    let caller = sysv_ir(&p, 0x1000);
    assert!(caller.contains("i64 %arg_r9) {"), "{caller}");
    if llvm() {
        assert_eq!(
            call_args(&caller),
            "(i64 1, i64 2, i64 3, i64 4, i64 5, i64 6, i64 7, i64 8)"
        );
        let callee = bunkai_llvm::optimize(&callee).unwrap();
        assert!(callee.contains("add i64 %arg_a7, %arg_a8"), "{callee}");
    }
}

#[test]
fn sysv_counts_only_the_pushes_a_call_frees_as_its_arguments() {
    if !llvm() {
        return;
    }
    // call qword ptr [rip+0x100], as an import is called
    let call = [0xff, 0x15, 0, 1, 0, 0];
    let p = sysv_eight_arguments(&call, &[0x48, 0x83, 0xc4, 0x10, 0xc3]);
    assert_eq!(
        call_args(&sysv_ir(&p, 0x1000)),
        "(i64 1, i64 2, i64 3, i64 4, i64 5, i64 6, i64 7, i64 8)"
    );
    // a register the prologue saves is not an argument:
    // push rbx; mov edi, 1; call [rip+0x100]; pop rbx; ret
    let p = raw(&[0x53, 0xbf, 1, 0, 0, 0, 0xff, 0x15, 0, 1, 0, 0, 0x5b, 0xc3]);
    let args = call_args(&sysv_ir(&p, 0x1000));
    assert_eq!(args.matches("i64").count(), 6, "{args}");
}

#[test]
fn win64_follows_a_large_frame_probed_by_chkstk_and_freed_through_r11() {
    let p = raw(&[
        0x53, // push rbx
        0xb8, 0x50, 0x10, 0, 0, // mov eax, 0x1050
        0xe8, 0x20, 0, 0, 0, // call 0x102b (__chkstk)
        0x48, 0x2b, 0xe0, // sub rsp, rax
        0x48, 0x89, 0x8c, 0x24, 0, 0x10, 0, 0, // mov [rsp+0x1000], rcx
        0x48, 0x8b, 0x84, 0x24, 0, 0x10, 0, 0, // mov rax, [rsp+0x1000]
        0x4c, 0x8d, 0x9c, 0x24, 0x50, 0x10, 0, 0, // lea r11, [rsp+0x1050]
        0x49, 0x8b, 0xe3, // mov rsp, r11
        0x5b, // pop rbx
        0xc3, // ret
        0xc3, // 0x102b: ret
    ]);
    let l = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &bunkai_llvm::Abi::win64())
        .unwrap();
    assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
    assert!(l.frame_entry >= 0x1058, "{}", l.ir);
    // the probe is no call
    assert!(!l.ir.contains("sub_102b"), "{}", l.ir);
    if llvm() {
        let opt = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(opt.contains("ret i64 %arg_rcx"), "{opt}");
    }
}

#[test]
fn win64_takes_a_frame_pointer_into_the_middle_of_the_frame() {
    let p = raw(&[
        0x55, // push rbp
        0x48, 0x83, 0xec, 0x40, // sub rsp, 0x40
        0x48, 0x8d, 0x6c, 0x24, 0x20, // lea rbp, [rsp+0x20]
        0x48, 0x89, 0x4d, 0x10, // mov [rbp+0x10], rcx
        0x48, 0x8b, 0x45, 0x10, // mov rax, [rbp+0x10]
        0x48, 0x8d, 0x65, 0x20, // lea rsp, [rbp+0x20]
        0x5d, // pop rbp
        0xc3, // ret
    ]);
    let l = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &bunkai_llvm::Abi::win64())
        .unwrap();
    assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
    // the slot is in the frame, not at an address computed from rbp
    assert!(!l.ir.contains("inttoptr"), "{}", l.ir);
    if llvm() {
        let opt = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(opt.contains("ret i64 %arg_rcx"), "{opt}");
    }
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

/// The catalog of prototypes, for [`lost_before_an_import`].
fn int_imports(name: &str) -> Option<bunkai_llvm::FloatSig> {
    let params = match name {
        "strcpy" => vec![None, None],
        "abort" => vec![],
        _ => return None,
    };
    Some(bunkai_llvm::FloatSig {
        params,
        ..Default::default()
    })
}

/// The registers the first call leaves unknown in `mov esi, 3; call first; call name; ret`, where
/// `first` (`xor eax, eax; ret`) leaves esi alone and `name` is an import.
fn lost_before_an_import(name: &str) -> Vec<String> {
    let mut p = raw(&[
        0xbe, 3, 0, 0, 0, 0xe8, 6, 0, 0, 0, 0xe8, 4, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3, 0xc3,
    ]);
    p.functions.get_mut(&0x1013).unwrap().thunk_of = Some(name.into());
    p.labels.insert(0x1013, name.into());
    let abi = bunkai_llvm::Abi {
        import_floats: int_imports,
        ..bunkai_llvm::Abi::sysv()
    };
    let ir = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &abi)
        .unwrap()
        .ir;
    ir.lines()
        .skip_while(|l| !l.contains("= call i64 @\""))
        .skip(1)
        .map_while(|l| l.trim().strip_prefix("store i64 undef, ptr %"))
        .map(str::to_string)
        .collect()
}

#[test]
fn an_argument_kept_across_a_call_reaches_an_import() {
    // strcpy takes rdi and rsi
    let lost = lost_before_an_import("strcpy");
    assert!(!lost.contains(&"rsi".to_string()), "{lost:?}");
    assert!(lost.contains(&"rdx".to_string()), "{lost:?}");
    // abort takes nothing
    assert!(lost_before_an_import("abort").contains(&"rsi".to_string()));
    // an import of unknown arity may take the registers up to the last one the caller set
    let lost = lost_before_an_import("mystery");
    assert!(!lost.contains(&"rsi".to_string()), "{lost:?}");
    assert!(!lost.contains(&"rdi".to_string()), "{lost:?}");
    assert!(lost.contains(&"rdx".to_string()), "{lost:?}");
}

/// The IR of the function at 0x1000 of `code`, as an ELF file of the OS ABI `os_abi`.
fn lifted_elf(arch: Arch, code: &[u8], os_abi: u8) -> String {
    let mut p = raw_arch(arch, code);
    p.bin.info.format = bunkai_core::Format::Elf;
    p.bin.toolchain.os_abi = Some(os_abi);
    bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir
}

#[test]
fn linux_system_calls_return_their_result_and_change_only_what_the_kernel_does() {
    // mov eax, 39; syscall; ret
    let x86 = [0xb8, 39, 0, 0, 0, 0x0f, 0x05, 0xc3];
    let ir = lifted_elf(Arch::X86_64, &x86, 3);
    assert!(ir.contains("call i64 @__bunkai_syscall(i64 %"), "{ir}");
    assert!(ir.contains("store i64 undef, ptr %rcx"), "{ir}");
    assert!(ir.contains("store i64 undef, ptr %r11"), "{ir}");
    assert!(!ir.contains("__bunkai_unlifted"), "{ir}");
    // a system whose convention is not known (Solaris): the instruction stays unknown
    let ir = lifted_elf(Arch::X86_64, &x86, 6);
    assert!(ir.contains("__bunkai_unlifted"), "{ir}");
    assert!(!ir.contains("__bunkai_syscall"), "{ir}");

    // mov x8, #172; svc #0; ret
    let words: [u32; 3] = [0xd280_1588, 0xd400_0001, 0xd65f_03c0];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let ir = lifted_elf(Arch::Arm64, &code, 0);
    assert!(ir.contains("call i64 @__bunkai_syscall(i64 %"), "{ir}");
    assert!(ir.contains("ptr %x0"), "{ir}");
    assert!(!ir.contains("__bunkai_unlifted"), "{ir}");

    // li a7, 172; ecall; ret
    let words: [u32; 3] = [0x0ac0_0893, 0x0000_0073, 0x0000_8067];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let ir = lifted_elf(Arch::RiscV64, &code, 0);
    assert!(ir.contains("call i64 @__bunkai_syscall(i64 %"), "{ir}");
    assert!(!ir.contains("__bunkai_unlifted"), "{ir}");
    if llvm() {
        let opt = bunkai_llvm::optimize(&ir).unwrap();
        assert!(opt.contains("@__bunkai_syscall(i64 172"), "{opt}");
    }
}

#[test]
fn bsd_system_calls_say_they_failed_in_the_carry_flag_and_return_a_second_result() {
    // FreeBSD: mov eax, 42 (pipe); syscall; ret
    let ir = lifted_elf(Arch::X86_64, &[0xb8, 42, 0, 0, 0, 0x0f, 0x05, 0xc3], 9);
    assert!(ir.contains("call i64 @__bunkai_syscall(i64 %"), "{ir}");
    assert!(ir.contains("ptr %cf"), "{ir}");
    assert!(ir.contains("@__bunkai_syscall_second("), "{ir}");
    assert!(ir.contains("ptr %rdx"), "{ir}");
    assert!(!ir.contains("__bunkai_unlifted"), "{ir}");
    // NetBSD and OpenBSD say who they are in a note only; their OS ABI is what the note says
    assert!(!lifted_elf(Arch::X86_64, &[0x0f, 0x05, 0xc3], 12).contains("__bunkai_unlifted"));

    // Darwin: mov x16, #4; svc #0x80; ret
    let words: [u32; 3] = [0xd280_0090, 0xd400_1001, 0xd65f_03c0];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut p = raw_arch(Arch::Arm64, &code);
    p.bin.info.format = bunkai_core::Format::MachO;
    let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
    assert!(ir.contains("call i64 @__bunkai_syscall(i64 %"), "{ir}");
    assert!(ir.contains("ptr %x16"), "{ir}");
    assert!(ir.contains("ptr %cf"), "{ir}");
    assert!(!ir.contains("__bunkai_unlifted"), "{ir}");

    // FreeBSD on RISC-V: li t0, 20 (getpid); ecall; ret. t0 says whether it failed
    let words: [u32; 3] = [0x0140_0293, 0x0000_0073, 0x0000_8067];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let ir = lifted_elf(Arch::RiscV64, &code, 9);
    assert!(ir.contains("call i64 @__bunkai_syscall(i64 %"), "{ir}");
    assert!(!ir.contains("__bunkai_unlifted"), "{ir}");
    if llvm() {
        let opt = bunkai_llvm::optimize(&ir).unwrap();
        assert!(opt.contains("@__bunkai_syscall(i64 20"), "{opt}");
    }
}

#[test]
fn exit_group_does_not_return() {
    if !llvm() {
        return;
    }
    // mov eax, 231; syscall; ret
    let ir = lifted_elf(Arch::X86_64, &[0xb8, 231, 0, 0, 0, 0x0f, 0x05, 0xc3], 3);
    let opt = bunkai_llvm::optimize(&ir).unwrap();
    assert!(opt.contains("@__bunkai_syscall(i64 231"), "{opt}");
    assert!(opt.contains("unreachable"), "{opt}");
    assert!(!opt.contains("ret i64"), "{opt}");
    // mov eax, 39; syscall; ret: getpid returns
    let ir = lifted_elf(Arch::X86_64, &[0xb8, 39, 0, 0, 0, 0x0f, 0x05, 0xc3], 3);
    let opt = bunkai_llvm::optimize(&ir).unwrap();
    assert!(!opt.contains("unreachable"), "{opt}");
    // li a7, 94; ecall; ret
    let words: [u32; 3] = [0x05e0_0893, 0x0000_0073, 0x0000_8067];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let opt = bunkai_llvm::optimize(&lifted_elf(Arch::RiscV64, &code, 0)).unwrap();
    assert!(opt.contains("unreachable"), "{opt}");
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

fn words_le(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn synthetic_go_elf(arch: Arch, code: Vec<u8>, syms: Vec<(u64, &str, u64)>) -> Program {
    use bunkai_core::loader::{BinaryInfo, Endian, Format, Section, Symbol, SymbolKind};
    let bin = Binary {
        info: BinaryInfo {
            path: "go_synth.elf".into(),
            format: Format::Elf,
            arch,
            endian: Endian::Little,
            bits: 64,
            entry: 0x1000,
            base: 0x1000,
            file_size: code.len() as u64,
            libraries: vec![],
            search_paths: vec![],
            reexports: vec![],
        },
        symbol_versions: vec![],
        toolchain: Default::default(),
        arm_modes: vec![],
        handlers: vec![],
        jvm: None,
        dex: None,
        wasm: None,
        sections: vec![Section {
            name: ".text".into(),
            addr: 0x1000,
            size: code.len() as u64,
            file_offset: 0,
            file_size: code.len() as u64,
            read: true,
            write: false,
            exec: true,
        }],
        symbols: syms
            .into_iter()
            .map(|(addr, name, size)| Symbol {
                name: name.into(),
                addr,
                size,
                kind: SymbolKind::Function,
            })
            .collect(),
        imports: vec![],
        got: Default::default(),
        got_imports: Default::default(),
        thread_data: Default::default(),
        resolvers: Default::default(),
        rebases: Default::default(),
        exports: vec![],
        debug: Default::default(),
        data: code,
    };
    Program::analyze(bin).unwrap()
}

#[test]
fn aarch64_lifts_bitfields_and_bitmanip() {
    let code = words_le(&[
        0xd344_2c00, // ubfx x0, x0, #4, #8
        0x9348_4c21, // sbfx x1, x1, #8, #12
        0xb37c_1c20, // bfi x0, x1, #4, #8
        0x93c1_2000, // extr x0, x0, x1, #8
        0xdac0_0c00, // rev x0, x0
        0xdac0_0000, // rbit x0, x0
        0xdac0_1000, // clz x0, x0
        0x9ac1_2c00, // ror x0, x0, x1
        0xd65f_03c0, // ret
    ]);
    let p = raw_arch(Arch::Arm64, &code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
    assert!(l.ir.contains("@llvm.bswap.i64"), "{}", l.ir);
    assert!(l.ir.contains("@llvm.bitreverse.i64"), "{}", l.ir);
    assert!(l.ir.contains("@llvm.ctlz.i64"), "{}", l.ir);
    assert!(l.ir.contains("@llvm.fshr.i64"), "{}", l.ir);
    if llvm() {
        let opt = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(!opt.contains("alloca"), "{opt}");
    }
}

#[test]
fn aarch64_lifts_floating_point_and_neon() {
    let code = words_le(&[
        0x9e62_0000, // scvtf d0, x0
        0x9e62_0021, // scvtf d1, x1
        0x1e61_2800, // fadd d0, d0, d1
        0x1f41_0800, // fmadd d0, d0, d1, d2
        0x1e61_2000, // fcmp d0, d1
        0x5400_004c, // b.gt +8 (skip fcvtzs)
        0x9e78_0000, // fcvtzs x0, d0
        0x6f00_e402, // movi v2.2d, #0
        0x6e22_1c00, // eor v0.16b, v0.16b, v2.16b
        0x0e20_5800, // cnt v0.8b, v0.8b
        0x0e31_b800, // addv b0, v0.8b
        0x0e01_3c00, // umov w0, v0.b[0]
        0xd65f_03c0, // ret
    ]);
    let p = raw_arch(Arch::Arm64, &code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
    assert!(l.ir.contains("sitofp i64"), "{}", l.ir);
    assert!(l.ir.contains("fadd double"), "{}", l.ir);
    assert!(l.ir.contains("call double @llvm.fma.double"), "{}", l.ir);
    assert!(l.ir.contains("fcmp ogt double"), "{}", l.ir);
    assert!(l.ir.contains("@vcnt_u8(i64"), "{}", l.ir);
    assert!(l.ir.contains("@vaddv_u8(i64"), "{}", l.ir);
    if llvm() {
        let opt = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(!opt.contains("alloca"), "{opt}");
    }
}

#[test]
fn aarch64_lifts_packed_neon_to_calls() {
    // the end of `strlen`: which of 16 bytes are zero, four bits each
    let code = words_le(&[
        0x6e21_8c00, // cmeq v0.16b, v0.16b, v1.16b
        0x0f0c_8400, // shrn v0.8b, v0.8h, #4
        0x9e66_0000, // fmov x0, d0
        0xd65f_03c0, // ret
    ]);
    let p = raw_arch(Arch::Arm64, &code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
    assert!(l.ir.contains("@vceqq_u8(i128"), "{}", l.ir);
    assert!(l.ir.contains("@vshrn_n_u16(i128"), "{}", l.ir);
}

#[test]
fn riscv_reserves_the_whole_frame() {
    // only a callee writes the buffer: nothing else shows how far down it goes
    let code = words_le(&[
        0xc001_0113, // addi sp, sp, -1024
        0x0000_8067, // ret
    ]);
    let p = raw_arch(Arch::RiscV64, &code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert!(l.ir.contains("%frame = alloca [1088 x i8]"), "{}", l.ir);
}

#[test]
fn aarch64_lifts_atomics_and_fences() {
    let code = words_le(&[
        0xd503_3bbf, // dmb ish
        0xf8e1_0002, // ldaddal x1, x2, [x0]
        0xf8e1_8003, // swpal x1, x3, [x0]
        0xc8e1_fc04, // casal x1, x4, [x0]
        0xc85f_fc05, // ldaxr x5, [x0]
        0xc806_fc04, // stlxr w6, x4, [x0]
        0xaa02_03e0, // mov x0, x2
        0xd65f_03c0, // ret
    ]);
    let p = raw_arch(Arch::Arm64, &code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
    assert!(l.ir.contains("fence seq_cst"), "{}", l.ir);
    assert!(l.ir.contains("atomicrmw add ptr"), "{}", l.ir);
    assert!(l.ir.contains("atomicrmw xchg ptr"), "{}", l.ir);
    assert!(l.ir.contains("cmpxchg ptr"), "{}", l.ir);
    assert!(l.ir.contains("load atomic i64, ptr"), "{}", l.ir);
    assert!(l.ir.contains("store atomic i64"), "{}", l.ir);
    if llvm() {
        let opt = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(!opt.contains("alloca"), "{opt}");
    }
}

#[test]
fn aarch64_recovers_stack_arguments_for_caller_and_callee() {
    // 0x1000 caller -> calls 0x1028 callee which takes stack args at [sp], [sp, #8]
    let code = words_le(&[
        0xd100_83ff, // sub sp, sp, #0x20
        0xf900_0bfe, // str x30, [sp, #0x10]
        0xd280_0228, // mov x8, #0x11
        0xf900_03e8, // str x8, [sp]
        0xd280_0449, // mov x9, #0x22
        0xf900_07e9, // str x9, [sp, #8]
        0x9400_0004, // bl 0x1028
        0xf940_0bfe, // ldr x30, [sp, #0x10]
        0x9100_83ff, // add sp, sp, #0x20
        0xd65f_03c0, // ret
        // 0x1028 callee:
        0xf940_03e0, // ldr x0, [sp]
        0xf940_07e1, // ldr x1, [sp, #8]
        0x8b01_0000, // add x0, x0, x1
        0xd65f_03c0, // ret
    ]);
    let p = raw_arch(Arch::Arm64, &code);
    let callee = bunkai_llvm::lift(&p, &p.functions[&0x1028]).unwrap();
    assert!(
        callee.ir.contains("i64 %arg_a9, i64 %arg_a10"),
        "{}",
        callee.ir
    );
    let caller = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    if llvm() {
        let cal_opt = bunkai_llvm::optimize(&callee.ir).unwrap();
        assert!(
            cal_opt.contains("add i64 %arg_a10, %arg_a9")
                || cal_opt.contains("add i64 %arg_a9, %arg_a10"),
            "{cal_opt}"
        );
        let clr_opt = bunkai_llvm::optimize(&caller.ir).unwrap();
        assert!(clr_opt.contains(", i64 17, i64 34)"), "{clr_opt}");
    }
}

#[test]
fn riscv64_lifts_m_extension() {
    let code = words_le(&[
        0x02b5_0533, // mul a0, a0, a1
        0x02b5_1633, // mulh a2, a0, a1
        0x02b5_36b3, // mulhu a3, a0, a1
        0x02b5_4533, // div a0, a0, a1
        0x02b5_5733, // divu a4, a0, a1
        0x02b5_6533, // rem a0, a0, a1
        0x02b5_7633, // remu a2, a0, a1
        0x02b5_453b, // divw a0, a0, a1
        0x02b5_653b, // remw a0, a0, a1
        0x00b6_0533, // add a0, a2, a1 (keeps divu/mul results used)
        0x00c6_8533, // add a0, a3, a2
        0x00e5_0533, // add a0, a0, a4
        0x0000_8067, // ret
    ]);
    let p = raw_arch(Arch::RiscV64, &code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
    assert!(l.ir.contains("sdiv i64"), "{}", l.ir);
    assert!(l.ir.contains("udiv i64"), "{}", l.ir);
    assert!(l.ir.contains("srem i64"), "{}", l.ir);
    assert!(l.ir.contains("urem i64"), "{}", l.ir);
    assert!(l.ir.contains("sdiv i32"), "{}", l.ir);
    assert!(l.ir.contains("srem i32"), "{}", l.ir);
    assert!(l.ir.contains("sext i64"), "{}", l.ir);
    assert!(l.ir.contains("zext i64"), "{}", l.ir);
    if llvm() {
        let opt = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(!opt.contains("alloca"), "{opt}");
    }
}

#[test]
fn riscv64_lifts_floating_point_and_atomics() {
    let code = words_le(&[
        0xf205_0553, // fmv.d.x fa0, a0
        0xd225_85d3, // fcvt.d.l fa1, a1, rne
        0x02b5_7553, // fadd.d fa0, fa0, fa1
        0xa2b5_1553, // flt.d a0, fa0, fa1
        0xc225_1653, // fcvt.l.d a2, fa0, rtz
        0x0ff0_000f, // fence iorw, iorw
        0x06c5_35af, // amoadd.d.aqrl a1, a2, (a0)
        0x08c5_25af, // amoswap.w a1, a2, (a0)
        0x1405_35af, // lr.d.aq a1, (a0)
        0x1ac5_35af, // sc.d.rl a1, a2, (a0)
        0x0000_8067, // ret
    ]);
    let p = raw_arch(Arch::RiscV64, &code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
    assert!(l.ir.contains("sitofp i64"), "{}", l.ir);
    assert!(l.ir.contains("fadd double"), "{}", l.ir);
    assert!(l.ir.contains("fcmp olt double"), "{}", l.ir);
    assert!(l.ir.contains("fptosi double"), "{}", l.ir);
    assert!(l.ir.contains("fence seq_cst"), "{}", l.ir);
    assert!(l.ir.contains("atomicrmw add ptr"), "{}", l.ir);
    assert!(l.ir.contains("atomicrmw xchg ptr"), "{}", l.ir);
    assert!(l.ir.contains("load atomic i64, ptr"), "{}", l.ir);
    assert!(l.ir.contains("store atomic i64"), "{}", l.ir);
    if llvm() {
        let opt = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(!opt.contains("alloca"), "{opt}");
    }
}

#[test]
fn riscv64_recovers_stack_arguments_for_caller_and_callee() {
    // 0x1000 caller -> jal 0x1028 callee (10 words * 4 = 0x28 -> callee at 0x1028)
    let code = words_le(&[
        0xfe01_0113, // addi sp, sp, -32
        0x0011_3823, // sd ra, 16(sp)
        0x0110_0293, // addi t0, zero, 17
        0x0051_3023, // sd t0, 0(sp)
        0x0220_0313, // addi t1, zero, 34
        0x0061_3423, // sd t1, 8(sp)
        0x0100_00ef, // jal ra, 0x1028
        0x0101_3083, // ld ra, 16(sp)
        0x0201_0113, // addi sp, sp, 32
        0x0000_8067, // ret
        // 0x1028 callee:
        0x0001_3503, // ld a0, 0(sp)
        0x0081_3583, // ld a1, 8(sp)
        0x00b5_0533, // add a0, a0, a1
        0x0000_8067, // ret
    ]);
    let p = raw_arch(Arch::RiscV64, &code);
    let callee = bunkai_llvm::lift(&p, &p.functions[&0x1028]).unwrap();
    assert!(
        callee.ir.contains("i64 %arg_a9, i64 %arg_a10"),
        "{}",
        callee.ir
    );
    let caller = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    if llvm() {
        let cal_opt = bunkai_llvm::optimize(&callee.ir).unwrap();
        assert!(
            cal_opt.contains("add i64 %arg_a10, %arg_a9")
                || cal_opt.contains("add i64 %arg_a9, %arg_a10"),
            "{cal_opt}"
        );
        let clr_opt = bunkai_llvm::optimize(&caller.ir).unwrap();
        assert!(clr_opt.contains(", i64 17, i64 34)"), "{clr_opt}");
    }
}

#[test]
fn go_arm64_and_go_riscv64_abis_wire_regs_stack_and_write_barrier() {
    // Go arm64: uses x15 (16th reg arg), x28 (goroutine), [sp, #8] (stack arg), preserves x0 across gcWriteBarrier1.
    let arm_code = words_le(&[
        0xf940_07e1, // ldr x1, [sp, #8]
        0xf940_0b82, // ldr x2, [x28, #0x10]
        0x8b0f_0000, // add x0, x0, x15
        0x8b01_0000, // add x0, x0, x1
        0x8b02_0000, // add x0, x0, x2
        0x9400_0002, // bl 0x101c (runtime.gcWriteBarrier1)
        0xd65f_03c0, // ret (0x1018)
        0xd65f_03c0, // 0x101c: ret
    ]);
    let p_arm = synthetic_go_elf(
        Arch::Arm64,
        arm_code,
        vec![
            (0x1000, "main.f", 0x1c),
            (0x101c, "runtime.gcWriteBarrier1", 4),
        ],
    );
    let l_arm = bunkai_llvm::lift_abi(
        &p_arm,
        &p_arm.functions[&0x1000],
        false,
        &bunkai_llvm::Abi::go_arm64(),
    )
    .unwrap();
    assert!(
        l_arm.ir.contains("i64 %arg_x15, i64 %arg_a17"),
        "{}",
        l_arm.ir
    );
    assert!(l_arm.ir.contains("@__bunkai_reg_x28()"), "{}", l_arm.ir);
    if llvm() {
        let opt = bunkai_llvm::optimize(&l_arm.ir).unwrap();
        assert!(opt.contains("call i64 @runtime.gcWriteBarrier1("), "{opt}");
        assert!(!opt.contains("ret i64 undef"), "{opt}");
    }

    // Go riscv64: uses s7 (16th reg arg), s11 (goroutine), 8(sp) (stack arg), preserves a0 across gcWriteBarrier1.
    let rv_code = words_le(&[
        0x0081_3583, // ld a1, 8(sp)
        0x010d_b603, // ld a2, 16(s11)
        0x0175_0533, // add a0, a0, s7
        0x00b5_0533, // add a0, a0, a1
        0x00c5_0533, // add a0, a0, a2
        0x0080_00ef, // jal ra, 0x101c (runtime.gcWriteBarrier1)
        0x0000_8067, // ret (0x1018)
        0x0000_8067, // 0x101c: ret
    ]);
    let p_rv = synthetic_go_elf(
        Arch::RiscV64,
        rv_code,
        vec![
            (0x1000, "main.f", 0x1c),
            (0x101c, "runtime.gcWriteBarrier1", 4),
        ],
    );
    let l_rv = bunkai_llvm::lift_abi(
        &p_rv,
        &p_rv.functions[&0x1000],
        false,
        &bunkai_llvm::Abi::go_riscv64(),
    )
    .unwrap();
    assert!(l_rv.ir.contains("i64 %arg_s7, i64 %arg_a17"), "{}", l_rv.ir);
    assert!(l_rv.ir.contains("@__bunkai_reg_s11()"), "{}", l_rv.ir);
    if llvm() {
        let opt = bunkai_llvm::optimize(&l_rv.ir).unwrap();
        assert!(opt.contains("call i64 @runtime.gcWriteBarrier1("), "{opt}");
        assert!(!opt.contains("ret i64 undef"), "{opt}");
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
fn a_jump_to_a_loaded_address_is_a_tail_call_unless_an_index_chose_it() {
    let ir = |arch, code: &[u8]| {
        let opts = LoadOptions {
            raw_arch: Some(arch),
            raw_base: 0x1000,
            raw_big_endian: false,
        };
        let p = Program::analyze(Binary::load("test", code.to_vec(), &opts).unwrap()).unwrap();
        bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir
    };
    let pointer = ir(
        Arch::Arm64,
        &[
            0x02, 0x0c, 0x40, 0xf9, // ldr x2, [x0, #0x18]
            0x40, 0x00, 0x1f, 0xd6, // br x2
        ],
    );
    assert!(!pointer.contains("__bunkai_indirect_jump"), "{pointer}");
    assert!(pointer.contains("call i64 %t"), "{pointer}");
    let table = ir(
        Arch::Arm64,
        &[
            0x22, 0x78, 0x60, 0xf8, // ldr x2, [x1, x0, lsl #3]
            0x40, 0x00, 0x1f, 0xd6, // br x2
        ],
    );
    assert!(table.contains("__bunkai_indirect_jump"), "{table}");
    let pointer = ir(
        Arch::RiscV64,
        &[
            0x83, 0x37, 0x85, 0x01, // ld a5, 24(a0)
            0x67, 0x80, 0x07, 0x00, // jr a5
        ],
    );
    assert!(!pointer.contains("__bunkai_indirect_jump"), "{pointer}");
    let table = ir(
        Arch::RiscV64,
        &[
            0xb3, 0x07, 0xb5, 0x00, // add a5, a0, a1
            0x83, 0xb7, 0x07, 0x00, // ld a5, 0(a5)
            0x67, 0x80, 0x07, 0x00, // jr a5
        ],
    );
    assert!(table.contains("__bunkai_indirect_jump"), "{table}");
}

#[test]
fn a_load_from_the_got_gives_the_address_the_slot_is_for() {
    use bunkai_core::loader::GotImport;
    let bin = |arch, code: &[u8]| {
        let opts = LoadOptions {
            raw_arch: Some(arch),
            raw_base: 0x1000,
            raw_big_endian: false,
        };
        Binary::load("test", code.to_vec(), &opts).unwrap()
    };
    let ir = |mut b: Binary, name: &str, function| {
        let name = name.to_string();
        b.got_imports.insert(
            0x1100,
            GotImport {
                name,
                function,
                thread: false,
            },
        );
        let p = Program::analyze(b).unwrap();
        bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir
    };
    let x86 = [
        0x48, 0x8b, 0x05, 0xf9, 0, 0, 0, // mov rax, [rip + slot]
        0x48, 0x8b, 0, 0xc3, // mov rax, [rax]; ret
    ];
    let arm = [
        0x00, 0x00, 0x00, 0x90, // adrp x0, 0x1000
        0x00, 0x80, 0x40, 0xf9, // ldr x0, [x0, #0x100]
        0x00, 0x00, 0x40, 0xf9, // ldr x0, [x0]
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    for (arch, code) in [(Arch::X86_64, &x86[..]), (Arch::Arm64, &arm[..])] {
        let var = ir(bin(arch, code), "stdout", false);
        assert!(var.contains("ptrtoint ptr @\"stdout\" to i64"), "{var}");
        assert!(
            var.contains("@\"stdout\" = external global i64, align 8"),
            "{var}"
        );
        assert!(!var.contains("g_1100"), "{var}");
        let function = ir(bin(arch, code), "free", true);
        assert!(function.contains("declare i64 @\"free\"("), "{function}");
        assert!(
            function.contains("ptrtoint ptr @\"free\" to i64"),
            "{function}"
        );
    }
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

#[test]
fn rep_movs_and_stos_become_memcpy_and_memset_or_a_loop() {
    // rep movsq; rep stosb; rep stosq; movsb; stosd; ret
    let code = [
        0xf3, 0x48, 0xa5, 0xf3, 0xaa, 0xf3, 0x48, 0xab, 0xa4, 0xab, 0xc3,
    ];
    let p = raw(&code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(
        l.unlifted,
        0,
        "{}: {}",
        l.unlifted_mnemonics.join(","),
        l.ir
    );
    assert!(l.ir.contains("call i64 @\"memcpy\"("), "{}", l.ir);
    assert!(l.ir.contains("call i64 @\"memset\"("), "{}", l.ir);
    // rep stosq has no memset form for a 64-bit value: a loop
    assert!(l.ir.contains("rep_head_"), "{}", l.ir);
    if llvm() {
        bunkai_llvm::optimize(&l.ir).unwrap();
    }
}

#[test]
fn eight_bit_mul_and_div_use_ax() {
    // mul cl; imul cl; div cl; idiv cl; ret
    let code = [0xf6, 0xe1, 0xf6, 0xe9, 0xf6, 0xf1, 0xf6, 0xf9, 0xc3];
    let p = raw(&code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(
        l.unlifted,
        0,
        "{}: {}",
        l.unlifted_mnemonics.join(","),
        l.ir
    );
    assert!(l.ir.contains("mul i16"), "{}", l.ir);
    assert!(
        l.ir.contains("udiv i16") && l.ir.contains("srem i16"),
        "{}",
        l.ir
    );
    if llvm() {
        bunkai_llvm::optimize(&l.ir).unwrap();
    }
}

#[test]
fn scalar_sse_arithmetic_conversions_and_comparisons_are_lifted() {
    let code: &[&[u8]] = &[
        &[0xf3, 0x0f, 0x58, 0xc1],       // addss xmm0, xmm1
        &[0xf2, 0x0f, 0x5c, 0xc1],       // subsd xmm0, xmm1
        &[0xf3, 0x0f, 0x59, 0xc1],       // mulss xmm0, xmm1
        &[0xf2, 0x0f, 0x5e, 0xc1],       // divsd xmm0, xmm1
        &[0xf2, 0x0f, 0x5f, 0xc1],       // maxsd xmm0, xmm1
        &[0xf3, 0x0f, 0x51, 0xc1],       // sqrtss xmm0, xmm1
        &[0xf2, 0x0f, 0x2a, 0xc7],       // cvtsi2sd xmm0, edi
        &[0xf3, 0x48, 0x0f, 0x2a, 0xc7], // cvtsi2ss xmm0, rdi
        &[0xf2, 0x0f, 0x2c, 0xc0],       // cvttsd2si eax, xmm0
        &[0xf3, 0x0f, 0x2c, 0xc0],       // cvttss2si eax, xmm0
        &[0xf3, 0x0f, 0x5a, 0xc1],       // cvtss2sd xmm0, xmm1
        &[0xf2, 0x0f, 0x5a, 0xc1],       // cvtsd2ss xmm0, xmm1
        &[0x0f, 0x5b, 0xc1],             // cvtdq2ps xmm0, xmm1
        &[0xf3, 0x0f, 0xe6, 0xc1],       // cvtdq2pd xmm0, xmm1
        &[0xf3, 0x0f, 0xe6, 0x07],       // cvtdq2pd xmm0, [rdi]
        &[0x0f, 0x2f, 0xc1],             // comiss xmm0, xmm1
        &[0x7a, 0x01],                   // jp +1
        &[0x66, 0x0f, 0x2e, 0xc1],       // ucomisd xmm0, xmm1
        &[0x77, 0x01],                   // ja +1
        &[0x66, 0x0f, 0x6c, 0xc1],       // punpcklqdq xmm0, xmm1
        &[0x66, 0x0f, 0x6d, 0xc1],       // punpckhqdq xmm0, xmm1
        &[0x0f, 0x16, 0xc1],             // movlhps xmm0, xmm1
        &[0x0f, 0x12, 0xc1],             // movhlps xmm0, xmm1
        &[0x0f, 0x16, 0x07],             // movhps xmm0, [rdi]
        &[0x0f, 0x12, 0x07],             // movlps xmm0, [rdi]
        &[0x66, 0x0f, 0x6c, 0x07],       // punpcklqdq xmm0, [rdi]
        &[0x0f, 0x17, 0x07],             // movhps [rdi], xmm0
        &[0xc5, 0xf3, 0x58, 0xc2],       // vaddss xmm0, xmm1, xmm2
        &[0xc3],
    ];
    let code: Vec<u8> = code.concat();
    let p = raw(&code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(
        l.unlifted,
        0,
        "{}: {}",
        l.unlifted_mnemonics.join(","),
        l.ir
    );
    for s in [
        "fadd float",
        "fsub double",
        "fdiv double",
        "llvm.sqrt.f32",
        "sitofp i32",
        "sitofp i64",
        "fptosi double",
        "fpext float",
        "fptrunc double",
        "fcmp uno double",
    ] {
        assert!(l.ir.contains(s), "{s}: {}", l.ir);
    }
    if llvm() {
        bunkai_llvm::optimize(&l.ir).unwrap();
    }
}

#[test]
fn lifts_x87_packed_rounding_and_string_comparisons() {
    for (code, expected) in [
        (
            &[
                0xdb, 0x2f, 0xd9, 0x06, 0xd9, 0xc9, 0xdb, 0xf1, 0xdf, 0xe9, 0xdb, 0x3f, 0xc3,
            ][..],
            "fcmp uno x86_fp80",
        ),
        (
            &[
                0xdb, 0x07, 0xd9, 0xe8, 0xd8, 0xc1, 0xdc, 0xc9, 0xde, 0xf1, 0xdd, 0x1f, 0xc3,
            ],
            "fdiv x86_fp80",
        ),
        (
            &[
                0x66, 0x0f, 0x62, 0xc1, 0x66, 0x0f, 0x70, 0xc1, 0x1b, 0x66, 0x0f, 0xd4, 0xc1, 0x66,
                0x0f, 0x76, 0xc1, 0x66, 0x0f, 0x73, 0xd8, 16, 0x66, 0x0f, 0xc6, 0xc1, 1, 0xc3,
            ],
            "sext i1",
        ),
        (
            &[0xf3, 0x0f, 0x2d, 0xc0, 0xc3],
            "call float @llvm.roundeven.f32",
        ),
        (
            &[
                0xf3, 0xa6, 0xf2, 0xae, 0xf3, 0x48, 0xa7, 0xf2, 0x66, 0xaf, 0xc3,
            ],
            "rep_end_",
        ),
    ] {
        let p = raw(code);
        let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
        assert_eq!(
            l.unlifted, 0,
            "{:?} {:?}",
            l.unlifted_mnemonics, p.functions[&0x1000].blocks[0].insns
        );
        assert!(l.ir.contains(expected), "{}", l.ir);
        if llvm() {
            bunkai_llvm::optimize(&l.ir).unwrap();
        }
    }
}

/// The IR of a single function, with every instruction lifted, and what LLVM makes of it.
fn words_ir(arch: Arch, words: &[u32]) -> (String, Option<String>) {
    let p = raw_arch(arch, &words_le(words));
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
    let optimized = llvm().then(|| bunkai_llvm::optimize(&l.ir).unwrap());
    (l.ir, optimized)
}

#[test]
fn aarch64_conditional_compares_and_selects() {
    // cmp x0, #5; ccmp x1, #3, #4, ne; cset w0, eq; ret: x0 == 5 || x1 == 3
    let code = [0xf100_141f, 0xfa43_1824, 0x1a9f_17e0, 0xd65f_03c0];
    if let (_, Some(o)) = words_ir(Arch::Arm64, &code) {
        assert!(
            o.contains("icmp eq i64 %arg_x0, 5")
                && o.contains("icmp eq i64 %arg_x1, 3")
                && !o.contains("icmp slt"),
            "{o}"
        );
    }
    // cmp x0, #0; cneg x0, x0, lt; ret
    let code = [0xf100_001f, 0xda80_a400, 0xd65f_03c0];
    if let (_, Some(o)) = words_ir(Arch::Arm64, &code) {
        assert!(o.contains("@llvm.abs.i64"), "{o}");
    }
}

#[test]
fn aarch64_operands_that_are_also_the_destination() {
    // bic x0, x1, x0; ret
    if let (_, Some(o)) = words_ir(Arch::Arm64, &[0x8a20_0020, 0xd65f_03c0]) {
        assert!(o.contains("xor i64 %arg_x0, -1"), "{o}");
    }
    // ldp x0, x1, [x0]; add x0, x0, x1; ret: both words come from the pointer that was passed
    let (ir, optimized) = words_ir(Arch::Arm64, &[0xa940_0400, 0x8b01_0000, 0xd65f_03c0]);
    assert!(ir.contains("%scratch0"), "{ir}");
    if let Some(o) = optimized {
        assert!(o.contains("inttoptr i64 %arg_x0 to ptr"), "{o}");
        assert_eq!(o.matches("load i64").count(), 2, "{o}");
    }
}

#[test]
fn system_registers_and_rounding_modes() {
    // mrs x0, tpidr_el0; ret
    let (ir, _) = words_ir(Arch::Arm64, &[0xd53b_d040, 0xd65f_03c0]);
    assert!(ir.contains("call i64 @__builtin_thread_pointer()"), "{ir}");
    // fcvtms x0, d0; ret
    let (ir, _) = words_ir(Arch::Arm64, &[0x9e70_0000, 0xd65f_03c0]);
    assert!(ir.contains("@llvm.floor."), "{ir}");
    // frflags a0; ret
    let (ir, _) = words_ir(Arch::RiscV64, &[0x0010_2573, 0x0000_8067]);
    assert!(ir.contains("call i64 @__read_fflags()"), "{ir}");
    // fcvt.l.d a0, fa0, rdn; ret
    let (ir, _) = words_ir(Arch::RiscV64, &[0xc225_2553, 0x0000_8067]);
    assert!(ir.contains("@llvm.floor."), "{ir}");
    // andn a0, a0, a1; ret (Zbb)
    let (ir, _) = words_ir(Arch::RiscV64, &[0x40b5_7533, 0x0000_8067]);
    assert!(ir.contains("%scratch0"), "{ir}");
}

/// What works on many lanes is a pure call with the name of the intrinsic; two lanes are written
/// out, and a register combined with itself is no input.
#[test]
fn packed_operations_are_pure_calls() {
    for (code, expected) in [
        // paddb xmm0, xmm1; movdqu [rdi], xmm0
        (
            &[0x66, 0x0f, 0xfc, 0xc1, 0xf3, 0x0f, 0x7f, 0x07, 0xc3][..],
            "call i128 @_mm_add_epi8(i128",
        ),
        // packuswb xmm0, xmm0; movdqu [rdi], xmm0
        (
            &[0x66, 0x0f, 0x67, 0xc0, 0xf3, 0x0f, 0x7f, 0x07, 0xc3],
            "call i128 @_mm_packus_epi16(i128",
        ),
        // mulpd xmm0, xmm1; movdqu [rdi], xmm0
        (
            &[0x66, 0x0f, 0x59, 0xc1, 0xf3, 0x0f, 0x7f, 0x07, 0xc3],
            "fmul double",
        ),
        // lock xadd [rdi], eax
        (&[0xf0, 0x0f, 0xc1, 0x07, 0xc3], "atomicrmw add ptr"),
        // lock cmpxchg [rdi], esi
        (&[0xf0, 0x0f, 0xb1, 0x37, 0xc3], "cmpxchg ptr"),
    ] {
        let p = raw(code);
        let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
        assert_eq!(l.unlifted, 0, "{:?}", l.unlifted_mnemonics);
        assert!(l.ir.contains(expected), "{}", l.ir);
        if llvm() {
            let o = bunkai_llvm::optimize(&l.ir).unwrap();
            assert!(o.contains(expected), "{o}");
        }
    }
}

#[test]
fn x86_constant_results_after_optimization() {
    for (code, expected) in [
        // Zero iterations preserve ZF from xor, even when the pointers are unknown.
        (
            &[0x31, 0xc0, 0x31, 0xc9, 0xf2, 0xae, 0x0f, 0x94, 0xc0, 0xc3][..],
            1,
        ),
        // fldz, fld1, fxch, fcomip, fstp st(0), setb: 0 < 1.
        (
            &[
                0x31, 0xc0, 0xd9, 0xee, 0xd9, 0xe8, 0xd9, 0xc9, 0xdf, 0xf1, 0xdd, 0xd8, 0x0f, 0x92,
                0xc0, 0xc3,
            ],
            1,
        ),
        // Round 3.5f to the nearest even integer.
        (
            &[
                0xb8, 0, 0, 0x60, 0x40, 0x66, 0x0f, 0x6e, 0xc0, 0xf3, 0x0f, 0x2d, 0xc0, 0xc3,
            ],
            4,
        ),
        // Broadcast 7, double each qword and extract the top dword.
        (
            &[
                0xb8, 7, 0, 0, 0, 0x66, 0x0f, 0x6e, 0xc0, 0x66, 0x0f, 0x70, 0xc0, 0, 0x66, 0x0f,
                0xd4, 0xc0, 0x66, 0x0f, 0x73, 0xd8, 12, 0x66, 0x0f, 0x7e, 0xc0, 0xc3,
            ],
            14,
        ),
    ] {
        let p = raw(code);
        let lifted = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
        assert_eq!(lifted.unlifted, 0, "{:?}", lifted.unlifted_mnemonics);
        if llvm() {
            let ir = bunkai_llvm::optimize(&lifted.ir).unwrap();
            assert!(ir.contains(&format!("ret i64 {expected}")), "{ir}");
        }
    }
}

#[test]
fn x86_floating_point_arguments_are_parameters_and_calls_change_them() {
    // comisd xmm0, xmm1; seta al; movzx eax, al; ret
    let p = raw(&[
        0x66, 0x0f, 0x2f, 0xc1, 0x0f, 0x97, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3,
    ]);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert!(
        l.ir.contains("double %arg_xmm0, double %arg_xmm1)"),
        "{}",
        l.ir
    );
    // the ones it does not take are still unknown values, not undefined ones
    assert!(l.ir.contains("call i128 @__bunkai_reg_xmm2()"), "{}", l.ir);
    if llvm() {
        // two unknown arguments: nothing to fold the comparison to
        let o = bunkai_llvm::optimize(&l.ir).unwrap();
        assert!(o.contains("fcmp"), "{o}");
    }

    // xorpd xmm0, xmm0; call 0x1010; movq rax, xmm0; ret; int3; callee at 0x1010
    let caller = [
        0x66, 0x0f, 0x57, 0xc0, 0xe8, 0x07, 0x00, 0x00, 0x00, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0xc3,
        0xcc,
    ];
    for (callee, changes) in [
        // addsd xmm0, xmm0; ret
        (&[0xf2, 0x0f, 0x58, 0xc0, 0xc3][..], true),
        // ret: GCC's -fipa-ra keeps values in registers a local callee leaves alone
        (&[0xc3][..], false),
    ] {
        let p = raw(&[&caller[..], callee].concat());
        let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
        assert_eq!(
            l.ir.contains("store i128 undef, ptr %xmm0"),
            changes,
            "{}",
            l.ir
        );
    }
}

#[test]
fn x86_floating_point_parameters_and_results() {
    for (mul, convert, ty) in [(0xf2, 0xf2, "double"), (0xf3, 0xf3, "float")] {
        // call 0x1010; cvttsd2si eax, xmm0; ret; ...; 0x1010: mulsd xmm0, xmm1; ret
        let mut code = vec![
            0xe8, 0x0b, 0x00, 0x00, 0x00, convert, 0x0f, 0x2c, 0xc0, 0xc3,
        ];
        code.resize(0x10, 0xcc);
        code.extend([mul, 0x0f, 0x59, 0xc1, 0xc3]);
        let p = raw(&code);
        let callee = bunkai_llvm::lift(&p, &p.functions[&0x1010]).unwrap();
        let define = callee.ir.lines().find(|l| l.starts_with("define")).unwrap();
        assert!(define.starts_with(&format!("define {ty} ")), "{define}");
        assert!(
            define.contains(&format!("i64 %arg_r9, {ty} %arg_xmm0, {ty} %arg_xmm1)")),
            "{define}"
        );
        assert!(callee.ir.contains(&format!("ret {ty} ")), "{}", callee.ir);
        // the caller hands its own xmm0 and xmm1 on, and reads the result
        let caller = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
        assert!(
            caller
                .ir
                .contains(&format!("{ty} %arg_xmm0, {ty} %arg_xmm1)")),
            "{}",
            caller.ir
        );
        assert!(
            caller.ir.contains(&format!("call {ty} @\"sub_1010\"(")),
            "{}",
            caller.ir
        );
        if llvm() {
            bunkai_llvm::optimize(&caller.ir).unwrap();
            bunkai_llvm::optimize(&callee.ir).unwrap();
        }
    }
}

#[test]
fn the_check_of_the_stack_canary_is_no_result() {
    // mulsd xmm0, xmm1; mov rax, [rsp - 8]; sub rax, <what>; ret
    let define = |what: &[u8]| {
        let mut code = vec![0xf2, 0x0f, 0x59, 0xc1, 0x48, 0x8b, 0x44, 0x24, 0xf8];
        code.extend(what);
        code.push(0xc3);
        let p = raw(&code);
        let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
        ir.lines()
            .find(|l| l.starts_with("define"))
            .unwrap()
            .to_string()
    };
    let guard = [0x64, 0x48, 0x2b, 0x04, 0x25, 0x28, 0, 0, 0];
    let got = define(&guard);
    assert!(got.starts_with("define double "), "{got}");
    // sub rax, [rsp - 0x10]
    let got = define(&[0x48, 0x2b, 0x44, 0x24, 0xf0]);
    assert!(got.starts_with("define i64 "), "{got}");
}

#[test]
fn an_argument_that_may_be_returned_as_it_is_is_a_result() {
    let define = |code: &[u8]| {
        let p = raw(code);
        let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
        ir.lines()
            .find(|l| l.starts_with("define"))
            .unwrap()
            .to_string()
    };
    // ucomisd xmm0, xmm1; ja over; movapd xmm0, xmm1; over: ret
    let got = define(&[
        0x66, 0x0f, 0x2e, 0xc1, 0x77, 0x04, 0x66, 0x0f, 0x28, 0xc1, 0xc3,
    ]);
    assert!(got.starts_with("define double "), "{got}");
    // it is only stored: movsd [rdi], xmm0; ret
    let got = define(&[0xf2, 0x0f, 0x11, 0x07, 0xc3]);
    assert!(got.starts_with("define i64 "), "{got}");
    // ucomisd xmm0, xmm1; ja over; mulsd xmm0, xmm0; over: movsd [rdi], xmm0; ret
    let got = define(&[
        0x66, 0x0f, 0x2e, 0xc1, 0x77, 0x04, 0xf2, 0x0f, 0x59, 0xc0, 0xf2, 0x0f, 0x11, 0x07, 0xc3,
    ]);
    assert!(got.starts_with("define i64 "), "{got}");
}

#[test]
fn x87_values_are_long_double_parameters_and_results() {
    let ir = |code: &[u8]| {
        let p = raw(code);
        bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir
    };
    // fld xword ptr [rsp + 8]; fabs; ret
    let got = ir(&[0xdb, 0x6c, 0x24, 0x08, 0xd9, 0xe1, 0xc3]);
    assert!(got.contains("define x86_fp80 @"), "{got}");
    assert!(got.contains("i64 %arg_r9, x86_fp80 %arg_a7)"), "{got}");
    assert!(got.contains("ret x86_fp80 "), "{got}");
    // the value is stored: fld xword ptr [rsp + 8]; fstp qword ptr [rdi]; ret
    let got = ir(&[0xdb, 0x6c, 0x24, 0x08, 0xdd, 0x1f, 0xc3]);
    assert!(got.contains("define i64 @"), "{got}");
    // call over; ret; over: fld1; ret
    let got = ir(&[0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xd9, 0xe8, 0xc3]);
    assert!(got.contains("call x86_fp80 @"), "{got}");
    assert!(got.contains("ret x86_fp80 "), "{got}");
}

#[test]
fn win64_floating_point_parameters_keep_their_positions() {
    // call 0x1010; ret; ...; 0x1010: cvtss2sd xmm2, xmm2; addsd xmm0, xmm2;
    // cvtsi2sd xmm2, edx; addsd xmm0, xmm2; ret
    let mut code = vec![0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3];
    code.resize(0x10, 0xcc);
    code.extend([
        0xf3, 0x0f, 0x5a, 0xd2, 0xf2, 0x0f, 0x58, 0xc2, 0xf2, 0x0f, 0x2a, 0xd2, 0xf2, 0x0f, 0x58,
        0xc2, 0xc3,
    ]);
    let p = raw(&code);
    // the first argument is a double, the second an integer, the third a float: each in the
    // register of its position, in place of the integer one
    let params = "(double %arg_xmm0, i64 %arg_rdx, float %arg_xmm2, i64 %arg_r9)";
    let callee = win64_ir(&p, 0x1010);
    assert!(
        callee.contains(&format!("define double @\"sub_1010\"{params}")),
        "{callee}"
    );
    let caller = win64_ir(&p, 0x1000);
    assert!(
        caller.contains(&format!("define double @\"sub_1000\"{params}")),
        "{caller}"
    );
    assert!(
        caller.contains("call double @\"sub_1010\"(double "),
        "{caller}"
    );
    if llvm() {
        let opt = bunkai_llvm::optimize(&caller).unwrap();
        // the caller hands its own arguments on in the same places
        assert!(opt.contains(&format!("@sub_1010{params}")), "{opt}");
        bunkai_llvm::optimize(&callee).unwrap();
    }
}

#[test]
fn x86_a_call_through_a_pointer_shows_its_floating_point_arguments_and_result() {
    let ir = |code: &[u8]| {
        let p = raw(code);
        bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir
    };
    // addsd xmm0, xmm1; call [rdi]; cvttsd2si eax, xmm0; ret
    let double = ir(&[
        0xf2, 0x0f, 0x58, 0xc1, 0xff, 0x17, 0xf2, 0x0f, 0x2c, 0xc0, 0xc3,
    ]);
    let call = double
        .lines()
        .find(|l| l.contains("= call double"))
        .unwrap();
    assert_eq!(call.matches("double").count(), 2, "{double}");
    // the same with addss and cvttss2si
    let single = ir(&[
        0xf3, 0x0f, 0x58, 0xc1, 0xff, 0x17, 0xf3, 0x0f, 0x2c, 0xc0, 0xc3,
    ]);
    let call = single.lines().find(|l| l.contains("= call float")).unwrap();
    assert_eq!(call.matches("float").count(), 2, "{single}");
    // addsd xmm0, xmm1; movsd [rsi], xmm0; call [rdi]; xor eax, eax; ret: the sum is stored, and
    // nothing looks at xmm0 after the call
    let none = ir(&[
        0xf2, 0x0f, 0x58, 0xc1, 0xf2, 0x0f, 0x11, 0x06, 0xff, 0x17, 0x31, 0xc0, 0xc3,
    ]);
    let call = none.lines().find(|l| l.contains("= call i64")).unwrap();
    assert!(!call.contains("double"), "{none}");
}

#[test]
fn x86_a_value_left_in_xmm0_is_no_result() {
    // call 0x1010; xor eax, eax; ret; ...; 0x1010: addsd xmm0, xmm0; movsd [rdi], xmm0; ret
    let mut code = vec![0xe8, 0x0b, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xc3];
    code.resize(0x10, 0xcc);
    code.extend([0xf2, 0x0f, 0x58, 0xc0, 0xf2, 0x0f, 0x11, 0x07, 0xc3]);
    let p = raw(&code);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1010]).unwrap();
    let define = l.ir.lines().find(|l| l.starts_with("define")).unwrap();
    assert!(define.starts_with("define i64 "), "{define}");
    assert!(define.ends_with("double %arg_xmm0) {"), "{define}");
}

#[test]
fn x86_a_copied_parameter_has_the_type_its_copy_is_used_as() {
    // movaps xmm2, xmm0; pxor xmm0, xmm0; mulss xmm0, xmm2; movd eax, xmm0; ret
    let p = raw(&[
        0x0f, 0x28, 0xd0, 0x66, 0x0f, 0xef, 0xc0, 0xf3, 0x0f, 0x59, 0xc2, 0x66, 0x0f, 0x7e, 0xc0,
        0xc3,
    ]);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    let define = l.ir.lines().find(|l| l.starts_with("define")).unwrap();
    assert!(
        define.ends_with("i64 %arg_r9, float %arg_xmm0) {"),
        "{define}"
    );
}

#[test]
fn x86_a_function_nobody_calls_returns_what_it_computes_last() {
    for (code, ret) in [
        // mulsd xmm0, xmm1; ret
        (&[0xf2, 0x0f, 0x59, 0xc1, 0xc3][..], "double"),
        // addsd xmm0, xmm0; cvttsd2si eax, xmm0; ret: an integer result
        (
            &[0xf2, 0x0f, 0x58, 0xc0, 0xf2, 0x0f, 0x2c, 0xc0, 0xc3][..],
            "i64",
        ),
        // addsd xmm0, xmm0; movsd [rdi], xmm0; ret: what it computed is stored
        (
            &[0xf2, 0x0f, 0x58, 0xc0, 0xf2, 0x0f, 0x11, 0x07, 0xc3][..],
            "i64",
        ),
    ] {
        let p = raw(code);
        let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
        let define = l.ir.lines().find(|l| l.starts_with("define")).unwrap();
        assert!(define.starts_with(&format!("define {ret} ")), "{define}");
    }
}

fn float_imports(name: &str) -> Option<bunkai_llvm::FloatSig> {
    match name {
        "sqrt" => Some(bunkai_llvm::FloatSig {
            params: vec![Some("double")],
            result: Some("double"),
            ..Default::default()
        }),
        "printf" => Some(bunkai_llvm::FloatSig {
            variadic: true,
            ..Default::default()
        }),
        _ => None,
    }
}

/// `code` with the function at 0x1010 made the PLT stub of the import `name`.
fn with_import(code: &[u8], name: &str) -> Program {
    let mut code = code.to_vec();
    code.resize(0x10, 0xcc);
    code.push(0xc3);
    let mut p = raw(&code);
    p.functions.get_mut(&0x1010).unwrap().thunk_of = Some(name.into());
    p.labels.insert(0x1010, name.into());
    p
}

#[test]
fn x86_imports_take_and_return_floating_point_values_by_their_prototypes() {
    let abi = bunkai_llvm::Abi {
        import_floats: float_imports,
        ..bunkai_llvm::Abi::sysv()
    };
    // call sqrt; cvttsd2si eax, xmm0; ret
    let p = with_import(
        &[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xf2, 0x0f, 0x2c, 0xc0, 0xc3],
        "sqrt",
    );
    let l = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &abi).unwrap();
    assert!(l.ir.contains("call double @\"sqrt\"("), "{}", l.ir);
    assert!(l.ir.contains("declare double @\"sqrt\"(i64, i64, i64, i64, i64, i64, double)"));
    // the caller hands its own argument on
    assert!(l.ir.contains("double %arg_xmm0) {"), "{}", l.ir);
    if llvm() {
        bunkai_llvm::optimize(&l.ir).unwrap();
    }

    // jmp [rip+0xa] through the import table slot of sqrt: returns what sqrt does
    let mut code = vec![0xff, 0x25, 0x0a, 0x00, 0x00, 0x00];
    code.resize(0x18, 0);
    let mut p = raw(&code);
    p.labels.insert(0x1010, "__imp_sqrt".into());
    let l = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &abi).unwrap();
    let define = l.ir.lines().find(|l| l.starts_with("define")).unwrap();
    assert!(define.starts_with("define double "), "{define}");

    // mov eax, 1; call printf; ret: one double among the varargs
    let p = with_import(
        &[
            0xb8, 0x01, 0x00, 0x00, 0x00, 0xe8, 0x06, 0x00, 0x00, 0x00, 0xc3,
        ],
        "printf",
    );
    let l = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &abi).unwrap();
    let call = l.ir.lines().find(|l| l.contains("call i64 (")).unwrap();
    assert!(
        call.contains("call i64 (i64, i64, i64, i64, i64, i64, ...) @\"printf\"("),
        "{call}"
    );
    assert_eq!(call.matches("double ").count(), 1, "{call}");
    if llvm() {
        bunkai_llvm::optimize(&l.ir).unwrap();
    }
}

#[test]
fn aarch64_and_riscv64_functions_take_and_return_floating_point_values() {
    // caller: stp x29, x30, [sp, #-16]!; fmov d1, #2.5; bl scale; fadd d0, d0, d0;
    // ldp x29, x30, [sp], #16; ret
    // scale (0x1018): fmul d0, d0, d1; ret
    let arm = words_le(&[
        0xa9bf_7bfd,
        0x1e60_9001,
        0x9400_0004,
        0x1e60_2800,
        0xa8c1_7bfd,
        0xd65f_03c0,
        0x1e61_0800,
        0xd65f_03c0,
    ]);
    // caller: addi sp, sp, -16; sd ra, 8(sp); fmv.d fa1, fa0; jal scale; ld ra, 8(sp);
    // addi sp, sp, 16; ret
    // scale (0x101c): fmul.d fa0, fa0, fa1; ret
    let riscv = words_le(&[
        0xff01_0113,
        0x0011_3423,
        0x22a5_05d3,
        0x0100_00ef,
        0x0081_3083,
        0x0101_0113,
        0x0000_8067,
        0x12b5_7553,
        0x0000_8067,
    ]);
    for (arch, code, scale, regs) in [
        (Arch::Arm64, arm, 0x1018, ["v0", "v1"]),
        (Arch::RiscV64, riscv, 0x101c, ["fa0", "fa1"]),
    ] {
        let p = raw_arch(arch, &code);
        let [a, b] = regs;
        let l = bunkai_llvm::lift(&p, &p.functions[&scale]).unwrap();
        let define = l.ir.lines().find(|l| l.starts_with("define")).unwrap();
        assert!(define.starts_with("define double "), "{define}");
        assert!(
            define.contains(&format!("double %arg_{a}, double %arg_{b})")),
            "{define}"
        );
        // the caller passes both, gets the result back, and takes its own first one
        let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
        let define = l.ir.lines().find(|l| l.starts_with("define")).unwrap();
        assert!(define.starts_with("define double "), "{define}");
        assert!(
            define.ends_with(&format!("double %arg_{a}) {{")),
            "{define}"
        );
        let call = l.ir.lines().find(|l| l.contains("call double @")).unwrap();
        assert_eq!(call.matches("double ").count(), 3, "{call}");
        if llvm() {
            let opt = bunkai_llvm::optimize(&l.ir).unwrap();
            assert!(
                opt.contains("double 2.500000e+00") || arch != Arch::Arm64,
                "{opt}"
            );
        }
    }
    // fadd s0, s0, s1; ret / fadd.s fa0, fa0, fa1; ret: `float`s
    for (arch, code) in [
        (Arch::Arm64, words_le(&[0x1e21_2800, 0xd65f_03c0])),
        (Arch::RiscV64, words_le(&[0x00b5_7553, 0x0000_8067])),
    ] {
        let p = raw_arch(arch, &code);
        let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
        let define = l.ir.lines().find(|l| l.starts_with("define")).unwrap();
        assert!(define.starts_with("define float "), "{define}");
        assert_eq!(define.matches("float %arg_").count(), 2, "{define}");
    }
}

#[test]
fn aarch64_variadic_calls_pass_the_vector_registers_set_for_them() {
    let abi = bunkai_llvm::Abi {
        import_floats: float_imports,
        ..bunkai_llvm::Abi::aapcs64()
    };
    // stp x29, x30, [sp, #-16]!; fmul d1, d0, d0; bl printf; ldp x29, x30, [sp], #16; ret;
    // nop x3; printf (0x1020): ret
    let code = words_le(&[
        0xa9bf_7bfd,
        0x1e60_0801,
        0x9400_0006,
        0xa8c1_7bfd,
        0xd65f_03c0,
        0xd503_201f,
        0xd503_201f,
        0xd503_201f,
        0xd65f_03c0,
    ]);
    let mut p = raw_arch(Arch::Arm64, &code);
    p.bin.info.format = bunkai_core::loader::Format::Elf;
    p.functions.get_mut(&0x1020).unwrap().thunk_of = Some("printf".into());
    p.labels.insert(0x1020, "printf".into());
    let l = bunkai_llvm::lift_abi(&p, &p.functions[&0x1000], false, &abi).unwrap();
    let call = l.ir.lines().find(|l| l.contains("call i64 (")).unwrap();
    // d1 is set for the call, so d0 (passed on as it came) is an argument too
    assert_eq!(call.matches("double ").count(), 2, "{call}");
    if llvm() {
        bunkai_llvm::optimize(&l.ir).unwrap();
    }
}

/// x86-64 code at 0x1000 with a data object `counter` of `size` bytes at 0x2000.
fn with_object(code: &[u8], size: u64) -> Program {
    let opts = LoadOptions {
        raw_arch: Some(Arch::X86_64),
        raw_base: 0x1000,
        raw_big_endian: false,
    };
    let mut bin = Binary::load("test", code.to_vec(), &opts).unwrap();
    bin.symbols.push(bunkai_core::loader::Symbol {
        name: "counter".into(),
        addr: 0x2000,
        size,
        kind: bunkai_core::loader::SymbolKind::Object,
    });
    Program::analyze(bin).unwrap()
}

#[test]
fn a_data_object_whose_address_is_taken_has_the_width_of_its_symbol() {
    // position-independent code reaches a global through its address
    let code = [
        0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, // lea rax, [rip + 0xff9] (0x2000)
        0x8b, 0x00, // mov eax, [rax]
        0xc3, // ret
    ];
    let p = with_object(&code, 4);
    let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
    assert!(ir.contains("external global i32, align 4"), "{ir}");
}

#[test]
fn a_data_object_read_with_another_width_stays_a_byte() {
    let code = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // mov rax, [rip + 0xff9] (0x2000)
        0xc3, // ret
    ];
    let p = with_object(&code, 4);
    let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
    assert!(ir.contains("external global i8"), "{ir}");
    assert!(!ir.contains("external global i8, align"), "{ir}");
}

#[test]
fn a_global_reached_through_its_address_has_a_width_without_symbols() {
    // stripped position-independent code: the register `lea` sets is followed into the
    // blocks after it
    let code = [
        0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, // lea rax, [rip + 0xff9] (0x2000)
        0x85, 0xff, // test edi, edi
        0x74, 0x03, // je 0x100e
        0x8b, 0x00, // mov eax, [rax]
        0xc3, // ret
        0xc7, 0x00, 0x01, 0x00, 0x00, 0x00, // mov dword ptr [rax], 1
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    let p = raw(&code);
    let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
    assert!(ir.contains("external global i32, align 4"), "{ir}");
}

#[test]
fn a_global_whose_address_is_passed_on_stays_a_byte() {
    let code = [
        0x48, 0x8d, 0x3d, 0xf9, 0x0f, 0x00, 0x00, // lea rdi, [rip + 0xff9] (0x2000)
        0x8b, 0x07, // mov eax, [rdi]
        0xe8, 0x02, 0x00, 0x00, 0x00, // call 0x1010: it may read it another way
        0xc3, // ret
        0xcc, //
        0xc3, // 0x1010: ret
    ];
    let p = raw(&code);
    let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
    assert!(!ir.contains("external global i32"), "{ir}");
    assert!(!ir.contains("external global i8, align"), "{ir}");
}

#[test]
fn a_jump_through_a_pointer_once_the_frame_is_gone_is_a_tail_call() {
    let code = [
        0x48, 0x8b, 0x47, 0x08, // mov rax, [rdi + 8]
        0xff, 0xe0, // jmp rax
    ];
    let p = raw(&code);
    let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
    assert!(!ir.contains("__bunkai_indirect_jump"), "{ir}");
    // a call of the loaded address, then a return of what it returns
    assert!(ir.contains("= call i64 %t6("), "{ir}");
    assert!(ir.contains("ret i64"), "{ir}");
}

#[test]
fn a_jump_with_the_frame_in_place_or_into_a_table_stays_a_jump() {
    for code in [
        // push rbx; mov rax, [rdi]; jmp rax: something is still on the stack
        &[0x53, 0x48, 0x8b, 0x07, 0xff, 0xe0][..],
        // add rax, rdx; jmp rax: an entry of a table nothing bounds
        &[0x48, 0x01, 0xd0, 0xff, 0xe0][..],
    ] {
        let p = raw(code);
        let ir = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir;
        assert!(ir.contains("call void @__bunkai_indirect_jump"), "{ir}");
    }
}

#[test]
fn observed_targets_are_a_switch_that_keeps_the_jump() {
    let mut code = vec![
        0x48, 0x8b, 0x07, // mov rax, [rdi]
        0x48, 0x01, 0xf8, // add rax, rdi
        0xff, 0xe0, // jmp rax: no table says where
    ];
    code.resize(0x10, 0xcc);
    code.extend([0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]); // 0x1010: mov eax, 1; ret
    code.resize(0x20, 0xcc);
    code.extend([0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]); // 0x1020: mov eax, 2; ret
    let p = raw(&code);
    let hints = std::collections::BTreeMap::from([(
        0x1006u64,
        std::collections::BTreeSet::from([0x1010u64, 0x1020]),
    )]);
    let g = p.with_observed(0x1000, &hints).unwrap().unwrap();
    let ir = bunkai_llvm::lift(&p, &g).unwrap().ir;
    assert!(ir.contains("call i64 @__bunkai_observed("), "{ir}");
    assert!(
        ir.contains("i64 4112, label %bb_1010") && ir.contains("i64 4128, label %bb_1020"),
        "{ir}"
    );
    // anything else jumps as before
    assert!(ir.contains("unknown_1006:"), "{ir}");
    assert!(ir.contains("call void @__bunkai_indirect_jump"), "{ir}");
}

#[test]
fn a_leftover_in_the_result_register_is_no_result() {
    let mut code = vec![
        0xe8, 0x1b, 0x00, 0x00, 0x00, // call 0x1020
        0xe8, 0x26, 0x00, 0x00, 0x00, // call 0x1030
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    code.resize(0x20, 0xcc);
    // mov eax, [rdi]; mov [rsi], eax; ret: a copy
    code.extend([0x8b, 0x07, 0x89, 0x06, 0xc3]);
    code.resize(0x30, 0xcc);
    // mov eax, 1; ret: a result, although the caller ignores it
    code.extend([0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    let p = raw(&code);
    let ir = |a: u64| bunkai_llvm::lift(&p, &p.functions[&a]).unwrap().ir;
    assert!(ir(0x1020).contains("ret i64 undef"), "{}", ir(0x1020));
    assert!(!ir(0x1030).contains("ret i64 undef"), "{}", ir(0x1030));
    assert!(!ir(0x1000).contains("ret i64 undef"), "{}", ir(0x1000));
}

#[test]
fn the_check_of_the_stack_canary_is_left_out() {
    let mut code = vec![
        0x48, 0x83, 0xec, 0x18, // sub rsp, 0x18
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // mov rax, fs:[0x28]
        0x48, 0x89, 0x44, 0x24, 0x08, // mov [rsp+8], rax
        0x48, 0x8b, 0x44, 0x24, 0x08, // mov rax, [rsp+8]
        0x64, 0x48, 0x2b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // sub rax, fs:[0x28]
        0x75, 0x05, // jne fail
        0x48, 0x83, 0xc4, 0x18, // add rsp, 0x18
        0xc3, // ret
        0xe8, 0x14, 0x00, 0x00, 0x00, // fail: call 0x1040
    ];
    code.resize(0x40, 0xcc);
    code.push(0xc3);
    let mut p = raw(&code);
    p.functions.get_mut(&0x1040).unwrap().thunk_of = Some("__stack_chk_fail".into());
    p.labels.insert(0x1040, "__stack_chk_fail".into());
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{}", l.ir);
    assert!(!l.ir.contains("br i1"), "{}", l.ir);
    assert!(!l.ir.contains("__bunkai_tls"), "{}", l.ir);
}

#[test]
fn a_thread_local_variable_is_named_by_its_slot() {
    let ir = |arch, code: &[u8]| {
        let opts = LoadOptions {
            raw_arch: Some(arch),
            raw_base: 0x1000,
            raw_big_endian: false,
        };
        let mut b = Binary::load("test", code.to_vec(), &opts).unwrap();
        let import = bunkai_core::loader::GotImport {
            name: "errno".into(),
            function: false,
            thread: true,
        };
        b.got_imports.insert(0x1100, import);
        let p = Program::analyze(b).unwrap();
        bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir
    };
    let x86 = [
        0x48, 0x8b, 0x05, 0xf9, 0, 0, 0, // mov rax, [rip + slot]
        0x64, 0x8b, 0, 0xc3, // mov eax, fs:[rax]; ret
    ];
    let arm = [
        0x00, 0x00, 0x00, 0x90, // adrp x0, 0x1000
        0x00, 0x80, 0x40, 0xf9, // ldr x0, [x0, #0x100]
        0x41, 0xd0, 0x3b, 0xd5, // mrs x1, tpidr_el0
        0x20, 0x68, 0x60, 0xb8, // ldr w0, [x1, x0]
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];
    let riscv = [
        0x17, 0x05, 0x00, 0x00, // auipc a0, 0
        0x03, 0x35, 0x05, 0x10, // ld a0, 0x100(a0)
        0x33, 0x05, 0x45, 0x00, // add a0, a0, tp
        0x03, 0x25, 0x05, 0x00, // lw a0, 0(a0)
        0x67, 0x80, 0x00, 0x00, // ret
    ];
    for (arch, code) in [
        (Arch::X86_64, &x86[..]),
        (Arch::Arm64, &arm[..]),
        (Arch::RiscV64, &riscv[..]),
    ] {
        let ir = ir(arch, code);
        assert!(
            ir.contains("@\"errno\" = external global i32, align 4"),
            "{ir}"
        );
        assert!(ir.contains("call i64 @__builtin_thread_pointer()"), "{ir}");
        assert!(!ir.contains("g_1100"), "{ir}");
    }
}

#[test]
fn a_return_through_a_copy_of_the_return_address_is_one() {
    let ir = |code: &[u8]| {
        let opts = LoadOptions {
            raw_arch: Some(Arch::RiscV64),
            raw_base: 0x1000,
            raw_big_endian: false,
        };
        let p = Program::analyze(Binary::load("test", code.to_vec(), &opts).unwrap()).unwrap();
        bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap().ir
    };
    let back = ir(&[
        0x86, 0x82, // mv t0, ra
        0x7d, 0x55, // li a0, -1
        0x82, 0x82, // jr t0
    ]);
    assert!(back.contains("ret i64"), "{back}");
    assert!(!back.contains("inttoptr"), "{back}");
    // a copy of something else is a pointer to a function
    let on = ir(&[
        0xae, 0x82, // mv t0, a1
        0x7d, 0x55, // li a0, -1
        0x82, 0x82, // jr t0
    ]);
    assert!(on.contains("inttoptr"), "{on}");
}

#[test]
fn a_thread_local_read_at_an_offset_in_a_register_is_lifted() {
    // mov rax, rdi; mov rax, qword ptr fs:[rax]; ret: initial-exec TLS reads its offset first
    let p = raw(&[0x48, 0x89, 0xf8, 0x64, 0x48, 0x8b, 0x00, 0xc3]);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{}", l.ir);
    assert!(
        l.ir.contains("call i64 @__builtin_thread_pointer()"),
        "{}",
        l.ir
    );
}

#[test]
fn the_stack_below_a_buffer_of_a_size_known_at_run_time_is_lifted() {
    let p = raw(&[
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x29, 0xfc, // sub rsp, rdi
        0x48, 0x89, 0xe0, // mov rax, rsp
        0xc6, 0x04, 0x24, 0x01, // mov byte ptr [rsp], 1
        0xc9, // leave
        0xc3, // ret
    ]);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{}", l.ir);
    // rsp is the frame's address less rdi: what `mov rax, rsp` reads, and where the byte goes
    assert!(
        l.ir.contains("store i64 %") && l.ir.contains("ptr %rsp"),
        "{}",
        l.ir
    );
    assert!(l.ir.contains("load i64, ptr %rsp"), "{}", l.ir);
}

#[test]
fn bit_tests_scans_and_counts_are_lifted() {
    let p = raw(&[
        0x48, 0x0f, 0xba, 0xfe, 0x3f, // btc rsi, 0x3f
        0x48, 0x0f, 0xab, 0xf8, // bts rax, rdi
        0x48, 0x0f, 0xb3, 0xf0, // btr rax, rsi
        0x48, 0x0f, 0xbd, 0xcf, // bsr rcx, rdi
        0xf3, 0x48, 0x0f, 0xbc, 0xd6, // tzcnt rdx, rsi
        0xc3, // ret
    ]);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{}", l.ir);
    assert!(
        l.ir.contains("@llvm.ctlz.i64(i64 %") && l.ir.contains("i1 true)"),
        "{}",
        l.ir
    );
    assert!(
        l.ir.contains("@llvm.cttz.i64(i64 %") && l.ir.contains("i1 false)"),
        "{}",
        l.ir
    );
}

/// A ymm register is two halves of 128 bits, which the operations work on alone.
#[test]
fn avx_on_256_bits_is_done_in_two_halves() {
    let ir = |code: &[&[u8]]| {
        let p = raw(&code.concat());
        let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
        assert_eq!(l.unlifted, 0, "{}", l.unlifted_mnemonics.join(","));
        l.ir
    };
    let two = ir(&[
        &[0xc5, 0xfe, 0x6f, 0x06],             // vmovdqu ymm0, [rsi]
        &[0xc5, 0xfd, 0xfc, 0x46, 0x20],       // vpaddb ymm0, ymm0, [rsi + 0x20]
        &[0xc4, 0xe3, 0xfd, 0x00, 0xc0, 0x4e], // vpermq ymm0, ymm0, 0x4e
        &[0xc5, 0xfe, 0x7f, 0x07],             // vmovdqu [rdi], ymm0
        &[0xc5, 0xfd, 0xd7, 0xc0],             // vpmovmskb eax, ymm0
        &[0xc5, 0xf8, 0x77],                   // vzeroupper
        &[0xc3],
    ]);
    assert_eq!(two.matches("call i128 @_mm_add_epi8(").count(), 2, "{two}");
    assert_eq!(two.matches("@_mm_movemask_epi8(i128 %").count(), 2, "{two}");
    // without a ymm operand there are no upper halves
    let one = ir(&[&[0xc5, 0xf9, 0xfc, 0xc1], &[0xc3]]); // vpaddb xmm0, xmm0, xmm1
    assert!(!one.contains("_high"), "{one}");
}

/// `fnstenv` stores the control word, and masks the exceptions; `fldenv` reads it back.
#[test]
fn the_x87_environment_is_stored_and_loaded() {
    // sub rsp, 0x28; fnstenv [rsp]; fldenv [rsp]; add rsp, 0x28; ret
    let p = raw(&[
        0x48, 0x83, 0xec, 0x28, 0xd9, 0x34, 0x24, 0xd9, 0x24, 0x24, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ]);
    let l = bunkai_llvm::lift(&p, &p.functions[&0x1000]).unwrap();
    assert_eq!(l.unlifted, 0, "{}", l.unlifted_mnemonics.join(","));
    assert!(l.ir.contains("store i32 65535"), "{}", l.ir);
}
