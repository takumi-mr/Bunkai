use bunkai_core::{Arch, Binary, Flow, LoadOptions, Program};

fn raw(arch: Arch, base: u64, code: &[u8]) -> Program {
    let opts = LoadOptions {
        raw_arch: Some(arch),
        raw_base: base,
        raw_big_endian: false,
    };
    Program::analyze(Binary::load("test", code.to_vec(), &opts).unwrap()).unwrap()
}

#[test]
fn x86_64_cfg_and_calls() {
    // 0x1000: test edi,edi ; je +5 ; call 0x1010 ; ret ... 0x1010: xor eax,eax ; ret
    let mut code = vec![0x85, 0xff, 0x74, 0x05, 0xe8, 0x07, 0x00, 0x00, 0x00, 0xc3];
    code.resize(0x10, 0x90);
    code.extend([0x31, 0xc0, 0xc3]);
    let p = raw(Arch::X86_64, 0x1000, &code);
    let main = &p.functions[&0x1000];
    assert_eq!(main.calls, vec![0x1010]);
    assert_eq!(main.blocks.len(), 3, "{:#?}", main.blocks);
    assert!(p.functions.contains_key(&0x1010));
    let x = &p.xrefs_to[&0x1010];
    assert_eq!(x[0].from, 0x1004);
}

#[test]
fn arm64_branch_and_ret() {
    // cbz x0, +8 ; bl +8 ; ret ; ret
    let code = [
        0x40, 0x00, 0x00, 0xb4, 0x02, 0x00, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6, 0xc0, 0x03, 0x5f,
        0xd6,
    ];
    let p = raw(Arch::Arm64, 0x4000, &code);
    let f = &p.functions[&0x4000];
    let last = f.blocks.iter().flat_map(|b| &b.insns).last().unwrap();
    assert_eq!(last.flow, Flow::Ret);
    assert_eq!(f.calls, vec![0x400c]);
}

#[test]
fn riscv_jal_is_call() {
    // jal ra, +8 ; ret(c.jr ra) ; nop ; ret
    let code = [0xef, 0x00, 0x80, 0x00, 0x82, 0x80, 0x01, 0x00, 0x82, 0x80];
    let p = raw(Arch::RiscV64, 0x100, &code);
    assert_eq!(p.functions[&0x100].calls, vec![0x108]);
}

#[test]
fn a_landing_pad_before_an_aligned_frame_setup_is_part_of_the_function() {
    for (arch, endbr, mov) in [
        (Arch::X86_64, 0xfa, &[0x48, 0x89, 0xe5][..]),
        (Arch::X86, 0xfb, &[0x89, 0xe5][..]),
    ] {
        // ret ; padding up to 0x100c: endbr ; at 0x1010: push rbp ; mov rbp,rsp ; pop rbp ; ret
        let mut code = vec![0xc3];
        code.resize(0xc, 0x90);
        code.extend([0xf3, 0x0f, 0x1e, endbr, 0x55]);
        code.extend(mov);
        code.extend([0x5d, 0xc3]);
        let p = raw(arch, 0x1000, &code);
        assert!(!p.functions.contains_key(&0x1010), "{arch}: split in two");
        let f = &p.functions[&0x100c];
        assert_eq!(f.insn_count(), 5, "{arch}: {:#?}", f.blocks);
    }
}
