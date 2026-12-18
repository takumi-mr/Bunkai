use bunkai_emu::{Goal, Machine, Stop};
fn machine(code: &[u8]) -> Machine {
    let mut m = Machine::new("x86_64").unwrap();
    m.mem.load(0, code).unwrap();
    m.reset(0, 4096);
    m
}

#[test]
fn write_and_exit() {
    let mut m = machine(&[
        0xb8, 1, 0, 0, 0, 0x0f, 5, 0x89, 0xc7, 0xb8, 60, 0, 0, 0, 0x0f, 5,
    ]);
    m.mem.load(128, b"ok").unwrap();
    m.cpu_mut().set_reg(7, 1);
    m.cpu_mut().set_reg(6, 128);
    m.cpu_mut().set_reg(2, 2);
    assert_eq!(m.run(5), Stop::Exited);
    assert_eq!(m.info(), 2);
    assert_eq!(m.take_output(), b"ok");
}

#[test]
fn call_rewind_and_flags() {
    // call; int3; sub eax,1; ret
    let mut m = machine(&[0xe8, 1, 0, 0, 0, 0xcc, 0x83, 0xe8, 1, 0xc3]);
    m.set_history(10);
    m.set_goal(Goal::Over);
    assert_eq!(m.run(10), Stop::Reached);
    assert_eq!(m.cpu().pc(), 5);
    assert_eq!(m.cpu().reg(0), 0xffff_ffff);
    assert_eq!(m.cpu().reg(16) & 1, 1);
    m.back(3);
    assert_eq!(m.cpu().reg(16), 2);
    assert_eq!(m.cpu().reg(4), 4096);
    assert_eq!(m.mem.peek(4088, 8), [0; 8]);
}

#[test]
fn rip_relative_store_and_extended_register() {
    let mut m = machine(&[
        0x48, 0xc7, 5, 117, 0, 0, 0, 255, 255, 255, 255, 0x4c, 0x8b, 5, 110, 0, 0, 0, 0xcc,
    ]);
    assert_eq!(m.run(3), Stop::Trap);
    assert_eq!(m.cpu().reg(8), u64::MAX);
    assert_eq!(m.mem.peek(128, 8), [255; 8]);
}

#[test]
fn truncated_instruction_does_not_commit() {
    let mut m = machine(&[]);
    m.mem.load(4095, &[0xe8]).unwrap();
    m.cpu_mut().set_pc(4095);
    assert_eq!(m.run(1), Stop::Fault);
    assert_eq!(m.cpu().pc(), 4095);
    assert_eq!(m.cpu().reg(4), 4096);
}

#[test]
fn high_bytes_and_rex_low_bytes() {
    let mut m = machine(&[
        0xb4, 0x80, 0x40, 0xb4, 0x11, 0x88, 0xe3, 0x48, 0x0f, 0xbe, 0xcb, 0x0f, 0xb6, 0xd4,
    ]);
    m.cpu_mut().set_reg(0, 0xabcd_1234);
    assert_eq!(m.run(5), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 0xabcd_8034);
    assert_eq!(m.cpu().reg(4), 0x1011);
    assert_eq!(m.cpu().reg(1), (-128i64) as u64);
    assert_eq!(m.cpu().reg(2), 128);
}
#[test]
fn word_writes_and_byte_flags() {
    let mut m = machine(&[
        0x66, 0xb8, 0xff, 0xff, 0x04, 1, 0x66, 0x83, 0xc0, 1, 0x66, 0x48, 0x0f, 0xbf, 0xc8,
    ]);
    m.cpu_mut().set_reg(0, 0x1234_0000);
    m.run(2);
    assert_eq!(m.cpu().reg(16) & 0x41, 0x41);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 0x1234_ff01);
    assert_eq!(m.cpu().reg(1), (-255i64) as u64);
}
#[test]
fn word_rip_relative_and_byte_memory_rewind() {
    let mut m = machine(&[
        0x66, 0xc7, 5, 119, 0, 0, 0, 0xff, 0x7f, 0x80, 5, 112, 0, 0, 0, 1,
    ]);
    m.set_history(4);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(m.mem.peek(128, 3), [0, 127, 0]);
    m.back(1);
    assert_eq!(m.mem.peek(128, 3), [255, 127, 0]);
}

#[test]
fn division_faults_restart_without_retiring() {
    for (code, lo, hi, divisor) in [
        (0xf1, 12, 0, 0),
        (0xf1, 0, 1, 1),
        (0xf9, 1 << 63, u64::MAX, u64::MAX),
        (0xf9, 0, 1 << 63, u64::MAX),
    ] {
        let mut m = machine(&[0x48, 0xf7, code]);
        m.set_history(2);
        for (i, v) in [lo, divisor, hi].into_iter().enumerate() {
            m.cpu_mut().set_reg(i, v);
        }
        assert_eq!(m.run(1), Stop::Divide);
        assert_eq!((m.cpu().pc(), m.steps(), m.history_len()), (0, 0, 0));
        assert_eq!((m.cpu().reg(0), m.cpu().reg(2)), (lo, hi));
    }
}
#[test]
fn implicit_products_quotients_and_remainders() {
    let mut m = machine(&[0xf6, 0xe1, 0xf6, 0xf1, 0x48, 0x99, 0x48, 0xf7, 0xf9]);
    m.cpu_mut().set_reg(0, 200);
    m.cpu_mut().set_reg(1, 3);
    m.run(1);
    assert_eq!(m.cpu().reg(0), 600);
    assert_eq!(m.cpu().reg(16) & 0x801, 0x801);
    m.run(1);
    assert_eq!(m.cpu().reg(0), 200);
    m.cpu_mut().set_reg(0, (-17i64) as u64);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(m.cpu().reg(0), (-5i64) as u64);
    assert_eq!(m.cpu().reg(2), (-2i64) as u64);
}
#[test]
fn rotate_through_carry_shift_mask_and_imul() {
    let mut m = machine(&[
        0xd0, 0xd0, 0x66, 0xc1, 0xf8, 1, 0x48, 0xd3, 0xe0, 0x48, 0x6b, 0xc0, 0xff,
    ]);
    m.cpu_mut().set_reg(0, 0x8080);
    m.cpu_mut().set_reg(1, 64);
    m.cpu_mut().set_reg(16, 3);
    m.run(1);
    assert_eq!(m.cpu().reg(0), 0x8001);
    assert_eq!(m.cpu().reg(16) & 1, 1);
    m.run(1);
    assert_eq!(m.cpu().reg(0), 0xc000);
    let flags = m.cpu().reg(16);
    m.run(1);
    assert_eq!(m.cpu().reg(16), flags);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(0), (-0xc000i64) as u64);
}

#[test]
fn scalar_sse_preserves_upper_bits_except_memory_load() {
    // addss xmm0,xmm1; movss xmm0,[rax]; mulsd xmm0,xmm1
    let mut m = machine(&[
        0xf3, 15, 0x58, 0xc1, 0xf3, 15, 0x10, 0, 0xf2, 15, 0x59, 0xc1,
    ]);
    m.cpu_mut().set_reg(0, 128);
    m.mem.poke(128, &1f32.to_le_bytes()).unwrap();
    m.cpu_mut().set_reg(17, 0xffff_ffff_3f80_0000);
    m.cpu_mut().set_reg(18, 123);
    m.cpu_mut().set_reg(19, 2f32.to_bits() as u64);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        (m.cpu().reg(17), m.cpu().reg(18)),
        (0xffff_ffff_4040_0000, 123)
    );
    m.run(1);
    assert_eq!((m.cpu().reg(17), m.cpu().reg(18)), (0x3f80_0000, 0));
    m.cpu_mut().set_reg(17, 2f64.to_bits());
    m.cpu_mut().set_reg(19, 3f64.to_bits());
    m.run(1);
    assert_eq!(m.cpu().reg(17), 6f64.to_bits());
}

#[test]
fn packed_double_extended_registers_and_undo() {
    // divpd xmm15,xmm8; movupd [rax],xmm15; xorps xmm15,xmm15
    let mut m = machine(&[
        0x66, 0x45, 15, 0x5e, 0xf8, 0x66, 0x44, 15, 0x11, 0x38, 0x45, 15, 0x57, 0xff,
    ]);
    m.cpu_mut().set_reg(0, 129);
    for (i, v) in [(47, 9f64), (48, -8.), (33, 3.), (34, 4.)] {
        m.cpu_mut().set_reg(i, v.to_bits());
    }
    m.set_history(4);
    assert_eq!(m.run(3), Stop::Limit);
    assert_eq!(m.mem.peek(129, 8), 3f64.to_le_bytes());
    assert_eq!(m.mem.peek(137, 8), (-2f64).to_le_bytes());
    assert_eq!(m.cpu().reg(48), 0);
    m.back(3);
    assert_eq!(m.cpu().reg(48), (-8f64).to_bits());
    assert_eq!(m.mem.peek(129, 16), [0; 16]);
}

#[test]
fn aligned_and_cross_page_stores_fault_before_writing() {
    for (op, stop) in [(0x29, Stop::Misaligned), (0x11, Stop::Fault)] {
        let mut m = machine(&[15, op, 0]);
        m.cpu_mut().set_reg(0, 4088);
        m.cpu_mut().set_reg(17, 123);
        assert_eq!(m.run(1), stop);
        assert_eq!(m.cpu().pc(), 0);
        assert_eq!(m.mem.peek(4088, 8), [0; 8]);
    }
}

#[test]
fn carry_and_borrow_boundaries() {
    for (op, a, b, result, flags) in [
        (0x14, 0xff, 0, 0, 0x41),
        (0x14, 0x7f, 0, 0x80, 0x880),
        (0x1c, 0, 0, 255, 0x81),
        (0x1c, 128, 0, 127, 0x800),
    ] {
        let mut m = machine(&[0xf9, op, b]);
        m.cpu_mut().set_reg(0, a);
        assert_eq!(m.run(2), Stop::Limit);
        assert_eq!(m.cpu().reg(0), result);
        assert_eq!(m.cpu().reg(16) & 0x8c1, flags);
    }
    let mut m = machine(&[0xf9, 0x48, 0x11, 0xc8, 0x48, 0x83, 0xd8, 0xff]);
    m.cpu_mut().set_reg(1, u64::MAX);
    m.run(2);
    assert_eq!((m.cpu().reg(0), m.cpu().reg(16) & 1), (0, 1));
    m.run(1);
    assert_eq!((m.cpu().reg(0), m.cpu().reg(16) & 1), (0, 1));
}

#[test]
fn double_shifts_mask_counts_and_restore_flags() {
    let mut m = machine(&[
        0x48, 15, 0xa4, 0xd0, 1, 0x48, 15, 0xad, 0xd0, 0x66, 15, 0xac, 0xd0, 16,
    ]);
    m.set_history(3);
    m.cpu_mut().set_reg(0, 1 << 63);
    m.cpu_mut().set_reg(2, (1 << 63) | 7);
    m.cpu_mut().set_reg(1, 64);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 1);
    assert_eq!(m.cpu().reg(16) & 0x801, 0x801);
    m.run(1);
    assert_eq!(m.cpu().reg(0), 7);
    m.back(3);
    assert_eq!(m.cpu().reg(0), 1 << 63);
    assert_eq!(m.cpu().reg(16), 2);
}

#[test]
fn scalar_rounding_truncation_and_mxcsr_rewind() {
    // ldmxcsr [rbx]; cvtsd2si eax,xmm1; cvttsd2si ecx,xmm1; stmxcsr [rbx]
    let mut m = machine(&[
        15, 0xae, 0x13, 0xf2, 15, 0x2d, 0xc1, 0xf2, 15, 0x2c, 0xc9, 15, 0xae, 0x1b,
    ]);
    m.cpu_mut().set_reg(3, 128);
    m.mem.poke(128, &0x3f80u32.to_le_bytes()).unwrap();
    m.cpu_mut().set_reg(19, (-1.25f64).to_bits());
    m.set_history(4);
    assert_eq!(m.run(4), Stop::Limit);
    assert_eq!((m.cpu().reg(0), m.cpu().reg(1)), (0xffff_fffe, 0xffff_ffff));
    assert_eq!(m.mem.read_u32(128).unwrap(), 0x3fa0);
    m.back(4);
    assert_eq!(m.cpu().reg(49), 0x1f80);
    assert_eq!(m.mem.read_u32(128).unwrap(), 0x3f80);
}

#[test]
fn unordered_compare_and_invalid_conversion() {
    let mut m = machine(&[15, 0x2e, 0xc1, 15, 0x2f, 0xc1, 0xf3, 0x48, 15, 0x2c, 0xc1]);
    m.cpu_mut().set_reg(19, f32::NAN.to_bits() as u64);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(16) & 0x8d5, 0x45);
    assert_eq!(m.cpu().reg(49), 0x1f80);
    m.run(1);
    assert_eq!(m.cpu().reg(49), 0x1f81);
    m.run(1);
    assert_eq!(m.cpu().reg(0), 1 << 63);
}

#[test]
fn scalar_conversions_preserve_untouched_lanes() {
    let mut m = machine(&[
        0xf3, 15, 0x2a, 0xc0, 0xf3, 15, 0x5a, 0xc8, 0xf2, 15, 0x5a, 0xd1,
    ]);
    m.cpu_mut().set_reg(0, 0xffff_fffd);
    m.cpu_mut().set_reg(17, u64::MAX);
    m.cpu_mut().set_reg(20, 123);
    assert_eq!(m.run(3), Stop::Limit);
    assert_eq!(m.cpu().reg(17) >> 32, 0xffff_ffff);
    assert_eq!(m.cpu().reg(19), (-3f64).to_bits());
    assert_eq!(m.cpu().reg(20), 123);
    assert_eq!(m.cpu().reg(21), (-3f32).to_bits() as u64);
}

#[test]
fn avx_wide_store_and_zero_upper_rewind() {
    let mut m = machine(&[
        0xc5, 0xf4, 0x58, 0xc2, 0xc5, 0xfc, 0x11, 0, 0xc5, 0xf8, 0x77,
    ]);
    m.cpu_mut().set_reg(0, 129);
    for i in [19, 20, 21, 22, 52, 53, 54, 55] {
        m.cpu_mut().set_reg(i, 0x3f800000_3f800000);
    }
    m.set_history(3);
    assert_eq!(m.run(3), Stop::Limit);
    assert_eq!(m.mem.peek(129, 32), 2f32.to_le_bytes().repeat(8));
    assert_eq!(m.cpu().reg(50), 0);
    m.back(1);
    assert_eq!(m.cpu().reg(50), 0x40000000_40000000);
    m.back(2);
    assert_eq!(m.mem.peek(129, 32), [0; 32]);
    assert_eq!(m.cpu().reg(50), 0);
}
#[test]
fn vex_extended_registers_and_scalar_merge() {
    let mut m = machine(&[
        0xc4, 0x41, 0x3d, 0x59, 0xf9, 0xc5, 0xf2, 0x5c, 0xc2, 0xc5, 0xfc, 0x77,
    ]);
    for i in [33, 35, 67, 69] {
        m.cpu_mut().set_reg(i, 3f64.to_bits());
    }
    m.cpu_mut().set_reg(19, 0x11111111_40400000);
    m.cpu_mut().set_reg(21, 0x3f800000);
    m.cpu_mut().set_reg(50, 123);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(m.cpu().reg(47), 9f64.to_bits());
    assert_eq!(m.cpu().reg(81), 9f64.to_bits());
    assert_eq!(m.cpu().reg(17), 0x11111111_40000000);
    assert_eq!(m.cpu().reg(50), 0);
    m.run(1);
    assert_eq!(m.cpu().reg(47), 0);
}
#[test]
fn vex_cross_page_store_is_atomic_on_fault() {
    let mut m = machine(&[0xc5, 0xfc, 0x11, 0]);
    m.cpu_mut().set_reg(0, 4080);
    m.cpu_mut().set_reg(17, 123);
    assert_eq!(m.run(1), Stop::Fault);
    assert_eq!(m.mem.peek(4080, 16), [0; 16]);
    assert_eq!(m.cpu().pc(), 0);
}

#[test]
fn x87_pop_arithmetic_and_rewind() {
    // fld qword [rbx]; fld1; fsubp; fsqrt; fstp dword [rbx]
    let mut m = machine(&[0xdd, 3, 0xd9, 0xe8, 0xde, 0xe9, 0xd9, 0xfa, 0xd9, 0x1b]);
    m.mem.poke(128, &10f64.to_le_bytes()).unwrap();
    m.cpu_mut().set_reg(3, 128);
    m.set_history(5);
    assert_eq!(m.run(5), Stop::Limit);
    assert_eq!(m.mem.peek(128, 4), 3f32.to_le_bytes());
    assert_eq!(m.cpu().reg(90), 0);
    m.back(3);
    assert_eq!(m.cpu().reg(90), 2);
    assert_eq!(m.cpu().reg(82), 1f64.to_bits());
    assert_eq!(m.cpu().reg(83), 10f64.to_bits());
    assert_eq!(m.mem.peek(128, 8), 10f64.to_le_bytes());
}

#[test]
fn x87_store_fault_keeps_top_and_stack_boundaries_are_checked() {
    let mut m = machine(&[0xd9, 0xe8, 0xdd, 0x1b]);
    m.cpu_mut().set_reg(3, 4092);
    assert_eq!(m.run(2), Stop::Fault);
    assert_eq!((m.cpu().pc(), m.cpu().reg(90)), (2, 1));
    assert_eq!(m.cpu().reg(82), 1f64.to_bits());
    let mut m = machine(&[0xd9, 0xee].repeat(9));
    assert_eq!(m.run(9), Stop::Illegal);
    assert_eq!((m.cpu().pc(), m.cpu().reg(90)), (16, 8));
    assert_eq!(machine(&[0xde, 0xc1]).run(1), Stop::Illegal);
}

#[test]
fn x87_stack_alias_and_reset() {
    let mut m = machine(&[0xd9, 0xe8, 0xd9, 0xc0, 0xde, 0xc1, 0xd9, 0xe0, 0xdb, 0xe3]);
    assert_eq!(m.run(4), Stop::Limit);
    assert_eq!(m.cpu().reg(82), (-2f64).to_bits());
    m.run(1);
    assert_eq!(m.cpu().reg(90), 0);
}

#[test]
fn bit_string_negative_offsets_and_undo() {
    // bts [rax],rcx; btr [rax],rcx; btc [rax],rcx; bt [rax],rcx
    let mut m = machine(&[
        0x48, 15, 0xab, 8, 0x48, 15, 0xb3, 8, 0x48, 15, 0xbb, 8, 0x48, 15, 0xa3, 8,
    ]);
    m.cpu_mut().set_reg(0, 136);
    m.cpu_mut().set_reg(1, u64::MAX);
    m.set_history(4);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.mem.peek(135, 2), [128, 0]);
    m.run(1);
    assert_eq!(m.mem.peek(135, 1), [0]);
    assert_eq!(m.cpu().reg(16) & 1, 1);
    m.run(2);
    assert_eq!(m.cpu().reg(16) & 1, 1);
    m.back(4);
    assert_eq!(m.mem.peek(135, 1), [0]);
    assert_eq!(m.cpu().reg(16), 2);
}
#[test]
fn bit_immediate_and_condition_destinations() {
    // bt eax,33; setc ah; cmovc edx,eax; cmovnc esi,eax
    let mut m = machine(&[
        15, 0xba, 0xe0, 33, 15, 0x92, 0xc4, 15, 0x42, 0xd0, 15, 0x43, 0xf0,
    ]);
    m.cpu_mut().set_reg(0, 2);
    m.cpu_mut().set_reg(6, u64::MAX);
    assert_eq!(m.run(4), Stop::Limit);
    assert_eq!(m.cpu().reg(2), 258);
    assert_eq!(m.cpu().reg(6), 0xffff_ffff);
}
#[test]
fn false_cmov_reads_memory_before_writeback() {
    let mut m = machine(&[15, 0x44, 8]);
    m.cpu_mut().set_reg(0, 4096);
    m.cpu_mut().set_reg(1, u64::MAX);
    assert_eq!(m.run(1), Stop::Fault);
    assert_eq!(m.cpu().reg(1), u64::MAX);
    assert_eq!(m.cpu().pc(), 0);
}

#[test]
fn compare_masks_nan_signaling_and_scalar_merge() {
    for (pred, lo, hi, invalid) in [
        (0, 0xffff_ffff, 0, false),
        (1, 0, 0xffff_ffff, true),
        (3, 0xffff_ffff_0000_0000, 0, false),
        (7, 0xffff_ffff, u64::MAX, false),
    ] {
        let mut m = machine(&[15, 0xc2, 0xc1, pred]);
        m.cpu_mut().set_reg(17, 0x7fc00000_80000000);
        m.cpu_mut().set_reg(18, 0x40000000_00000000);
        m.cpu_mut().set_reg(20, 0x3f800000_3f800000);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(17), m.cpu().reg(18)), (lo, hi));
        assert_eq!(m.cpu().reg(49) & 1, invalid as u64);
    }
    let mut m = machine(&[0xf3, 15, 0xc2, 0xc1, 0]);
    m.cpu_mut().set_reg(17, 0x12345678_00000000);
    m.run(1);
    assert_eq!(m.cpu().reg(17), 0x12345678_ffffffff);
}
#[test]
fn packed_conversions_use_exact_source_width_and_clear_unused_lanes() {
    // cvtps2pd xmm0,[rax]; cvttpd2dq xmm1,xmm0; cvtpd2dq xmm2,xmm0
    let mut m = machine(&[15, 0x5a, 0, 0x66, 15, 0xe6, 0xc8, 0xf2, 15, 0xe6, 0xd0]);
    m.cpu_mut().set_reg(0, 4088);
    m.cpu_mut().set_reg(20, u64::MAX);
    m.mem
        .poke(4088, &0xbfe00000_40200000u64.to_le_bytes())
        .unwrap();
    m.set_history(3);
    assert_eq!(m.run(3), Stop::Limit);
    assert_eq!(m.cpu().reg(19), 0xffff_ffff_0000_0002);
    assert_eq!(m.cpu().reg(20), 0);
    assert_eq!(m.cpu().reg(21), 0xffff_fffe_0000_0002);
    assert_eq!(m.cpu().reg(49), 0x1fa0);
    m.back(3);
    assert_eq!(m.cpu().reg(49), 0x1f80);
    assert_eq!(m.cpu().reg(20), u64::MAX);
}

#[test]
fn vex_shuffle_selectors_and_upper_halves() {
    let mut m = machine(&[0xc5, 0xf5, 0xc6, 0xc2, 6, 0xc5, 0xfd, 0x70, 0xc1, 27]);
    for (i, v) in [
        (19, 1),
        (20, 2),
        (21, 3),
        (22, 4),
        (52, 5),
        (53, 6),
        (54, 7),
        (55, 8),
    ] {
        m.cpu_mut().set_reg(i, v);
    }
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!([17, 18, 50, 51].map(|i| m.cpu().reg(i)), [1, 4, 6, 7]);
    m.run(1);
    assert_eq!(
        [17, 18, 50, 51].map(|i| m.cpu().reg(i)),
        [2 << 32, 1 << 32, 6 << 32, 5 << 32]
    );
}

#[test]
fn avx2_shuffle_bytes_and_signed_compare() {
    let mut m = machine(&[0xc4, 0xe2, 0x75, 0, 0xc2, 0xc4, 0xe2, 0x75, 0x37, 0xc2]);
    m.cpu_mut().set_reg(19, 0x1234);
    m.cpu_mut().set_reg(21, 0x8001);
    m.cpu_mut().set_reg(52, u64::MAX);
    m.cpu_mut().set_reg(54, 0x8000);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(17) & 65535, 0x12);
    assert_eq!(m.cpu().reg(50) & 65535, 255);
    m.run(1);
    assert_eq!(m.cpu().reg(50), 0);
}
#[test]
fn vex_conversions_and_byte_add_are_lane_local() {
    let mut m = machine(&[
        0xc5, 0xfe, 0xe6, 0xc1, 0xc5, 0xfd, 0xe6, 0xd0, 0xc5, 0xf5, 0xfc, 0xc2,
    ]);
    m.cpu_mut().set_reg(19, 0x00000002_ffffffff);
    m.cpu_mut().set_reg(20, 0x00000004_00000003);
    m.cpu_mut().set_reg(54, u64::MAX);
    m.set_history(3);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(51), 4f64.to_bits());
    m.run(1);
    assert_eq!(m.cpu().reg(21), m.cpu().reg(19));
    assert_eq!(m.cpu().reg(54), 0);
    m.run(1);
    assert_eq!(m.cpu().reg(17), 0x00000004_fefefefe);
    m.back(3);
    assert_eq!(m.cpu().reg(54), u64::MAX);
}

#[test]
fn x87_round_control_store_and_history() {
    // fldcw [rax]; fnstcw [rbx]; fld qword [rcx]; fistp dword [rdx]; fnstsw ax
    let mut m = machine(&[0xd9, 0x28, 0xd9, 0x3b, 0xdd, 1, 0xdb, 0x1a, 0xdf, 0xe0]);
    for (i, v) in [128, 144, 152, 160].into_iter().enumerate() {
        m.cpu_mut().set_reg(i, v);
    }
    m.mem.poke(128, &0x077fu16.to_le_bytes()).unwrap();
    m.mem.poke(144, &(-1.25f64).to_le_bytes()).unwrap();
    m.set_history(5);
    assert_eq!(m.run(5), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 32);
    assert_eq!(m.mem.peek(160, 2), 0x077fu16.to_le_bytes());
    assert_eq!(m.mem.peek(152, 4), (-2i32).to_le_bytes());
    m.back(5);
    assert_eq!((m.cpu().reg(91), m.cpu().reg(92)), (0x37f, 0));
    assert_eq!(m.mem.peek(152, 4), [0; 4]);
}
#[test]
fn x87_truncate_indefinite_and_fault() {
    for (v, result, status) in [(-1.9f64, -1i32, 32), (f64::NAN, i32::MIN, 1)] {
        let mut m = machine(&[0xdb, 0x0b]);
        m.cpu_mut().set_reg(3, 4094);
        m.cpu_mut().set_reg(82, v.to_bits());
        m.cpu_mut().set_reg(90, 1);
        m.cpu_mut().set_reg(91, 0x77f);
        assert_eq!(m.run(1), Stop::Fault);
        assert_eq!(m.cpu().reg(92), 7 << 11);
        m.cpu_mut().set_reg(3, 128);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(m.mem.peek(128, 4), result.to_le_bytes());
        assert_eq!(m.cpu().reg(92), status);
    }
}
#[test]
fn x87_sincos_stack_and_range_flag() {
    let mut m = machine(&[0xd9, 0xee, 0xd9, 0xfb, 0xd9, 0xfe]);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!((m.cpu().reg(82), m.cpu().reg(83)), (1f64.to_bits(), 0));
    assert_eq!(m.cpu().reg(90), 2);
    let huge = ((1u64 << 63) as f64).to_bits();
    m.cpu_mut().set_reg(82, huge);
    m.run(1);
    assert_eq!(m.cpu().reg(82), huge);
    assert_ne!(m.cpu().reg(92) & 1024, 0);
}

#[test]
fn group_instructions_and_sign_extension() {
    // movsxd rax,ebx; neg rax; inc rax; not rax; test eax,1; push -2; pop rcx
    let mut m = machine(&[
        0x48, 0x63, 0xc3, 0x48, 0xf7, 0xd8, 0x48, 0xff, 0xc0, 0x48, 0xf7, 0xd0, 0xf7, 0xc0, 1, 0,
        0, 0, 0x6a, 0xfe, 0x59,
    ]);
    m.cpu_mut().set_reg(3, 0xffff_fffb);
    assert_eq!(m.run(7), Stop::Limit);
    assert_eq!(m.cpu().reg(0), !6u64);
    assert_eq!(m.cpu().reg(1), -2i64 as u64);
}

#[test]
fn a_thread_local_read_uses_the_fs_base() {
    // mov rax, fs:[0x28]; lea rcx, fs:[0x28]
    let mut m = machine(&[
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0x64, 0x48, 0x8d, 0x0c, 0x25, 0x28, 0, 0, 0,
    ]);
    m.mem.load(0x200 + 0x28, &7u64.to_le_bytes()).unwrap();
    m.cpu_mut().set_reg(93, 0x200);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 7);
    // LEA computes the offset, not the linear address
    assert_eq!(m.cpu().reg(1), 0x28);
}

#[test]
fn rep_runs_one_element_per_step_and_rewinds() {
    // rep stosb; int3
    let mut m = machine(&[0xf3, 0xaa, 0xcc]);
    m.set_history(10);
    m.cpu_mut().set_reg(0, 0x41);
    m.cpu_mut().set_reg(1, 3);
    m.cpu_mut().set_reg(7, 0x100);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!((m.cpu().pc(), m.cpu().reg(1)), (0, 1));
    assert_eq!(m.run(10), Stop::Trap);
    assert_eq!(m.mem.peek(0x100, 4), b"AAA\0");
    m.back(10);
    assert_eq!(m.mem.peek(0x100, 4), [0; 4]);
    assert_eq!(m.cpu().reg(1), 3);
}

#[test]
fn integer_simd_moves_unpacks_and_masks() {
    // movd xmm0,eax; punpcklbw xmm0,xmm0; pshufd xmm0,xmm0,0; pmovmskb ecx,xmm0; rep ret
    let mut m = machine(&[
        0x66, 0x0f, 0x6e, 0xc0, 0x66, 0x0f, 0x60, 0xc0, 0x66, 0x0f, 0x70, 0xc0, 0, 0x66, 0x0f,
        0xd7, 0xc8, 0xf3, 0xc3,
    ]);
    m.mem.load(4096 - 8, &0x800u64.to_le_bytes()).unwrap();
    m.cpu_mut().set_reg(4, 4096 - 8);
    m.cpu_mut().set_reg(0, 0x0180);
    assert_eq!(m.run(5), Stop::Limit);
    assert_eq!(m.cpu().pc(), 0x800);
    assert_eq!(m.cpu().reg(1), 0x3333);
}

#[test]
fn packed_saturation_preserves_legacy_upper_and_rewinds() {
    for (op, a, b, expected) in [
        (0xec, 0x7f80_2001, 0x01ff_01fe, 0x7f80_21ff),
        (0xed, 0x7fff_8000, 0x0001_ffff, 0x7fff_8000),
        (0xe8, 0x807f_1000, 0x01ff_0101, 0x807f_0fff),
        (0xe9, 0x8000_7fff, 0x0001_ffff, 0x8000_7fff),
        (0xdc, 0x80fe, 0x9002, 0xffff),
        (0xdd, 0x8000_fffe, 0x9000_0002, 0xffff_ffff),
        (0xd8, 0x8001, 0x0102, 0x7f00),
        (0xd9, 0x8000_0001, 0x0001_0002, 0x7fff_0000),
    ] {
        let mut m = machine(&[0x66, 0x0f, op, 0xc1]);
        m.cpu_mut().set_reg(17, a);
        m.cpu_mut().set_reg(19, b);
        m.cpu_mut().set_reg(50, 42);
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(17), m.cpu().reg(50)), (expected, 42), "{op:x}");
        m.back(1);
        assert_eq!(m.cpu().reg(17), a);
    }
}

#[test]
fn vex_saturation_both_halves_and_memory() {
    // VPADDUSB YMM0,YMM1,YMM2 then VPSUBUSW XMM0,XMM1,[RAX].
    let mut m = machine(&[0xc5, 0xf5, 0xdc, 0xc2, 0xc5, 0xf1, 0xd9, 0]);
    m.mem.load(4096, &[1; 16]).unwrap();
    m.cpu_mut().set_reg(0, 4096);
    m.cpu_mut().set_reg(19, 0xff00_0001);
    m.cpu_mut().set_reg(21, 0x0101_0001);
    m.cpu_mut().set_reg(52, 0xf0);
    m.cpu_mut().set_reg(54, 0x20);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(17), m.cpu().reg(50)), (0xff01_0002, 255));
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(17), m.cpu().reg(50)), (0xfdff_0000, 0));
}

#[test]
fn vex_immediate_shifts_stay_in_each_128_bit_lane() {
    // VPSLLW, VPSRLDQ, VPSLLDQ (the last count exceeds the lane).
    let mut m = machine(&[
        0xc5, 0xfd, 0x71, 0xf1, 3, 0xc5, 0xfd, 0x73, 0xd9, 8, 0xc5, 0xfd, 0x73, 0xf9, 255,
    ]);
    m.cpu_mut().set_reg(19, 0x8001);
    m.cpu_mut().set_reg(20, 7);
    m.cpu_mut().set_reg(52, 0x4002);
    m.cpu_mut().set_reg(53, 9);
    for expected in [[8, 56, 16, 72], [7, 0, 9, 0], [0; 4]] {
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!([17, 18, 50, 51].map(|i| m.cpu().reg(i)), expected);
    }
}

#[test]
fn vex_shared_count_uses_only_low_qword_and_reads_16_bytes() {
    let mut m = machine(&[0xc5, 0xf5, 0xe2, 0xc2, 0xc5, 0xf5, 0xf3, 0]);
    m.cpu_mut().set_reg(19, 0x8000_0000);
    m.cpu_mut().set_reg(52, 0xffff_ffff_0000_0001);
    m.cpu_mut().set_reg(21, 32);
    m.cpu_mut().set_reg(54, 1);
    // Place the count immediately before an unmapped page.
    m.cpu_mut().set_reg(0, 4080);
    m.mem
        .load(4080, &[1, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        (m.cpu().reg(17), m.cpu().reg(50)),
        (0xffff_ffff, 0xffff_ffff_0000_0000)
    );
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        (m.cpu().reg(17), m.cpu().reg(50)),
        (1 << 32, 0xffff_fffe_0000_0002)
    );
}

#[test]
fn avx2_variable_counts_do_not_wrap() {
    for (op, lo, hi) in [
        (0x47, 0x8000_0000_8000_0000, 0),
        (0x45, 0x8000_0000, 0),
        (0x46, 0x8000_0000, 0xffff_ffff_0000_0000),
    ] {
        let mut m = machine(&[0xc4, 0xe2, 0x75, op, 0xc2]);
        m.cpu_mut().set_reg(19, 0x0000_0001_8000_0000);
        m.cpu_mut().set_reg(21, 31 << 32);
        m.cpu_mut().set_reg(52, 0x8000_0000_0000_0001);
        m.cpu_mut().set_reg(54, 0xffff_ffff_0000_0020);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(17), m.cpu().reg(50)), (lo, hi));
    }
    let mut m = machine(&[0xc4, 0xe2, 0xf1, 0x45, 0xc2]);
    m.cpu_mut().set_reg(19, 1 << 63);
    m.cpu_mut().set_reg(20, u64::MAX);
    m.cpu_mut().set_reg(21, 63);
    m.cpu_mut().set_reg(22, 1 << 32);
    m.cpu_mut().set_reg(50, 123);
    m.set_history(1);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!([17, 18, 50].map(|i| m.cpu().reg(i)), [1, 0, 0]);
    m.back(1);
    assert_eq!(m.cpu().reg(50), 123);
}

#[test]
fn reserved_vex_shift_forms_are_illegal() {
    for bytes in [
        [0xc4, 0xe2, 0xf1, 0x46, 0xc2],
        [0xc5, 0xfd, 0x73, 0xe1, 1],
        [0xc5, 0xfd, 0x71, 0x30, 1],
    ] {
        assert_eq!(machine(&bytes).run(1), Stop::Illegal);
    }
}

#[test]
fn vex_cross_lane_permutations() {
    for (control, op, mr, imm, dest, expected) in [
        (0x75, 0x06, 0xc2, 0x13, 0, [7, 8, 3, 4]),
        (0x75, 0x46, 0xca, 0x82, 1, [5, 6, 0, 0]),
        (0xfd, 0x00, 0xc1, 0x1b, 0, [4, 3, 2, 1]),
        (0xfd, 0x01, 0xc1, 0x55, 0, [2, 2, 2, 2]),
        (0x75, 0x18, 0xc2, 1, 0, [1, 2, 5, 6]),
        (0x7d, 0x19, 0xca, 1, 2, [3, 4, 0, 0]),
    ] {
        let mut m = machine(&[0xc4, 0xe3, control, op, mr, imm]);
        for (n, idx) in [19, 20, 52, 53, 21, 22, 54, 55].into_iter().enumerate() {
            m.cpu_mut().set_reg(idx, n as u64 + 1);
        }
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            [17, 18, 50, 51].map(|i| m.cpu().reg(i + dest * 2)),
            expected
        );
    }
}

#[test]
fn lane_transfers_use_exactly_16_bytes_and_rewind_stores() {
    // Insert [RAX] into the low half, then extract the high half to [RAX].
    let mut m = machine(&[0xc4, 0xe3, 0x75, 0x38, 8, 0, 0xc4, 0xe3, 0x7d, 0x39, 8, 1]);
    m.mem.load(4080, &[42; 16]).unwrap();
    m.cpu_mut().set_reg(0, 4080);
    m.cpu_mut().set_reg(52, 123);
    m.set_history(2);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(m.cpu().reg(19), u64::from_le_bytes([42; 8]));
    let mut bytes = [0; 16];
    m.mem.read(4080, &mut bytes).unwrap();
    assert_eq!(u128::from_le_bytes(bytes), 123);
    m.back(1);
    m.mem.read(4080, &mut bytes).unwrap();
    assert_eq!(bytes, [42; 16]);
}

#[test]
fn lane_transfers_reject_reserved_widths_and_sources() {
    for (control, op) in [
        (0x71, 0x18),
        (0xf5, 0x38),
        (0x75, 0x19),
        (0x7d, 0),
        (0xf5, 1),
    ] {
        let mut m = machine(&[0xc4, 0xe3, control, op, 0xc2, 0]);
        assert_eq!(m.run(1), Stop::Illegal);
    }
}

#[test]
fn sse_insert_extract_mask_indices_and_zero_extend() {
    for (code, expected) in [
        (
            &[
                0x66, 15, 0x3a, 0x20, 0xc8, 0xff, 0x66, 15, 0x3a, 0x14, 0xc8, 15,
            ][..],
            0x88,
        ),
        (&[0x66, 15, 0xc4, 0xc8, 13, 0x66, 15, 0xc5, 0xc1, 5], 0x7788),
        (
            &[0x66, 15, 0x3a, 0x22, 0xc8, 6, 0x66, 15, 0x3a, 0x16, 0xc8, 2],
            0x55667788,
        ),
        (
            &[
                0x66, 0x48, 15, 0x3a, 0x22, 0xc8, 3, 0x66, 0x48, 15, 0x3a, 0x16, 0xc8, 1,
            ],
            0x1122334455667788,
        ),
    ] {
        let mut m = machine(code);
        m.cpu_mut().set_reg(0, 0x1122334455667788);
        m.cpu_mut().set_reg(19, 123);
        m.cpu_mut().set_reg(52, 456);
        assert_eq!(m.run(1), Stop::Limit);
        m.cpu_mut().set_reg(0, u64::MAX);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!([0, 19, 52].map(|i| m.cpu().reg(i)), [expected, 123, 456]);
    }
}

#[test]
fn sse_extract_byte_and_rip_relative_insert_rewind() {
    // PEXTRB [RAX],XMM1,1; PINSRB XMM0,[RIP+4079],0.
    let mut m = machine(&[
        0x66, 15, 0x3a, 0x14, 8, 1, 0x66, 15, 0x3a, 0x20, 5, 0xef, 15, 0, 0, 0,
    ]);
    m.cpu_mut().set_reg(0, 4095);
    m.cpu_mut().set_reg(19, 0xab00);
    m.set_history(2);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(m.cpu().reg(17), 0xab);
    m.back(2);
    let mut byte = [0];
    m.mem.read(4095, &mut byte).unwrap();
    assert_eq!(byte, [0]);
}

#[test]
fn insertps_selects_before_zero_mask() {
    let mut m = machine(&[
        0x66, 15, 0x3a, 0x21, 0xca, 0x95, 0x66, 15, 0x3a, 0x17, 0xc8, 1,
    ]);
    m.cpu_mut().set_reg(19, u64::MAX);
    m.cpu_mut().set_reg(20, u64::MAX);
    m.cpu_mut().set_reg(22, 123);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(
        [0, 19, 20].map(|i| m.cpu().reg(i)),
        [123, 123 << 32, 0xffffffff00000000]
    );
}

#[test]
fn vex_insert_merges_from_vvvv_and_extract_preserves_vectors() {
    // VPINSRQ XMM0,XMM1,RAX,1; VPEXTRB EAX,XMM0,8.
    let mut m = machine(&[
        0xc4, 0xe3, 0xf1, 0x22, 0xc0, 1, 0xc4, 0xe3, 0x79, 0x14, 0xc0, 8,
    ]);
    m.cpu_mut().set_reg(0, 0x1122334455667788);
    m.cpu_mut().set_reg(19, 123);
    m.cpu_mut().set_reg(50, 99);
    m.set_history(2);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(
        [0, 17, 18, 50].map(|i| m.cpu().reg(i)),
        [0x88, 123, 0x1122334455667788, 0]
    );
    m.back(2);
    assert_eq!(m.cpu().reg(50), 99);
    for code in [[0xc5, 0xf5, 0xc4, 0xc0, 1], [0xc5, 0xf1, 0xc5, 0xc1, 1]] {
        assert_eq!(machine(&code).run(1), Stop::Illegal);
    }
}

#[test]
fn avx2_permute_uses_full_source_before_overwriting_indices() {
    for op in [0x16, 0x36] {
        let mut m = machine(&[0xc4, 0xe2, 0x75, op, 0xca]);
        for (i, reg) in [21, 22, 54, 55].into_iter().enumerate() {
            let n = (i * 2) as u64;
            m.cpu_mut().set_reg(reg, n | ((n + 1) << 32));
        }
        m.cpu_mut().set_reg(19, 0xffff_ffff_0000_000c);
        m.cpu_mut().set_reg(52, 0x0000_0001_0000_0002);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            [19, 20, 52, 53].map(|i| m.cpu().reg(i)),
            [7 << 32 | 4, 0, 1 << 32 | 2, 0]
        );
    }
}

#[test]
fn broadcasts_read_exactly_one_element_at_page_end() {
    for (op, size) in [
        (0x78, 1),
        (0x79, 2),
        (0x58, 4),
        (0x59, 8),
        (0x18, 4),
        (0x19, 8),
        (0x1a, 16),
        (0x5a, 16),
    ] {
        let mut m = machine(&[0xc4, 0xe2, 0x7d, op, 0]);
        let addr = 4096 - size;
        let bytes: Vec<_> = (1..=size as u8).collect();
        m.mem.load(addr, &bytes).unwrap();
        m.cpu_mut().set_reg(0, addr);
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        let actual: Vec<_> = [17, 18, 50, 51]
            .into_iter()
            .flat_map(|i| m.cpu().reg(i).to_le_bytes())
            .collect();
        assert_eq!(actual, bytes.repeat(32 / size as usize));
        m.back(1);
        assert_eq!(m.cpu().reg(50), 0);
    }
}

#[test]
fn register_broadcast_clears_upper_and_rejects_invalid_forms() {
    let mut m = machine(&[0xc4, 0xe2, 0x79, 0x78, 0xc1]);
    m.cpu_mut().set_reg(19, 0xabcd);
    m.cpu_mut().set_reg(50, 1);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(17), m.cpu().reg(50)), (0xcdcdcdcdcdcdcdcd, 0));
    for (control, op) in [
        (0x79, 0x19),
        (0x7d, 0x1a),
        (0x75, 0x78),
        (0x79, 0x36),
        (0xfd, 0x16),
    ] {
        assert_eq!(
            machine(&[0xc4, 0xe2, control, op, 0xc1]).run(1),
            Stop::Illegal
        );
    }
}

#[test]
fn avx_scalar_conversions_merge_from_first_source() {
    for (code, expected) in [
        (
            &[0xc4, 0xe1, 0xf2, 0x2a, 0xc0][..],
            0x12345678_00000000 | (-4294967296f32).to_bits() as u64,
        ),
        (&[0xc5, 0xf3, 0x2a, 0xc0], 0),
        (&[0xc5, 0xf2, 0x5a, 0xc2], 1.5f64.to_bits()),
    ] {
        let mut m = machine(code);
        m.cpu_mut().set_reg(0, 0xffffffff00000000);
        m.cpu_mut().set_reg(19, 0x1234567800000000);
        m.cpu_mut().set_reg(20, 123);
        m.cpu_mut().set_reg(21, 1.5f32.to_bits() as u64);
        m.cpu_mut().set_reg(50, 99);
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!([17, 18, 50].map(|i| m.cpu().reg(i)), [expected, 123, 0]);
        m.back(1);
        assert_eq!(m.cpu().reg(50), 99);
    }
}

#[test]
fn avx_scalar_integer_conversion_obeys_width_and_rounding() {
    for (code, input, expected, flags) in [
        (
            &[0xc4, 0xe1, 0xfa, 0x2c, 0xc1][..],
            (-2.75f32).to_bits() as u64,
            (-2i64) as u64,
            32,
        ),
        (
            &[0xc5, 0xfb, 0x2d, 0xc1],
            (-2.75f64).to_bits(),
            0xffff_fffd,
            32,
        ),
        (
            &[0xc5, 0xfb, 0x2d, 0xc1],
            f64::INFINITY.to_bits(),
            0x8000_0000,
            1,
        ),
    ] {
        let mut m = machine(code);
        m.cpu_mut().set_reg(19, input);
        m.cpu_mut().set_reg(49, 0x3f80);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            (m.cpu().reg(0), m.cpu().reg(49)),
            (expected, 0x3f80 | flags)
        );
    }
    assert_eq!(machine(&[0xc5, 0xf3, 0x2d, 0xc1]).run(1), Stop::Illegal);
}

#[test]
fn avx_unordered_compare_sets_flags_but_only_comi_signals_quiet_nan() {
    let mut m = machine(&[0xc5, 0xf8, 0x2e, 0xca, 0xc5, 0xf9, 0x2f, 0xca]);
    m.cpu_mut().set_reg(19, 0x7ff80000_7fc00000);
    for invalid in [0, 1] {
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(m.cpu().reg(16) & 0x8d5, 0x45);
        assert_eq!(m.cpu().reg(49) & 1, invalid);
    }
}

#[test]
fn vcmpps_all_predicates_and_quiet_nan_signaling() {
    // From least to most significant: less, equal, greater, unordered.
    let expected = [2, 1, 3, 8, 13, 14, 12, 7, 10, 9, 11, 0, 5, 6, 4, 15];
    for imm in 0..32 {
        let mut m = machine(&[0xc5, 0xf4, 0xc2, 0xc2, imm | 0xe0]);
        m.cpu_mut().set_reg(19, 0xbf800000);
        m.cpu_mut().set_reg(20, 0x7fc00000_3f800000);
        m.cpu_mut().set_reg(52, 0xbf800000);
        m.cpu_mut().set_reg(53, 0x7fc00000_3f800000);
        assert_eq!(m.run(1), Stop::Limit);
        let mask = expected[(imm & 15) as usize];
        for (i, reg) in [17, 18, 50, 51].into_iter().enumerate() {
            let pair = mask >> ((i % 2) * 2) & 3;
            assert_eq!(
                m.cpu().reg(reg),
                [0, 0xffffffff, 0xffffffff00000000, u64::MAX][pair],
                "{imm}"
            );
        }
        let invalid = matches!(
            imm,
            1 | 2 | 5 | 6 | 9 | 10 | 13 | 14 | 16 | 19 | 20 | 23 | 24 | 27 | 28 | 31
        );
        assert_eq!(m.cpu().reg(49) & 1, u64::from(invalid), "{imm}");
    }
}

#[test]
fn scalar_vcmp_merges_and_rewinds_with_page_end_operand() {
    let mut m = machine(&[0xc5, 0xf2, 0xc2, 0, 29, 0xc5, 0xf3, 0xc2, 0xc2, 17]);
    m.cpu_mut().set_reg(0, 4092);
    m.mem.load(4092, &1f32.to_le_bytes()).unwrap();
    m.cpu_mut().set_reg(19, 0x12345678_40000000);
    m.cpu_mut().set_reg(20, 42);
    m.cpu_mut().set_reg(50, 99);
    m.cpu_mut().set_reg(21, 0x7ff00000_00000001);
    m.set_history(2);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        [17, 18, 50].map(|i| m.cpu().reg(i)),
        [0x12345678_ffffffff, 42, 0]
    );
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!([17, 18, 49].map(|i| m.cpu().reg(i)), [0, 42, 0x1f81]);
    m.back(2);
    assert_eq!((m.cpu().reg(49), m.cpu().reg(50)), (0x1f80, 99));
}

#[test]
fn vcmppd_alias_reads_both_halves_before_write() {
    let mut m = machine(&[0xc5, 0xf5, 0xc2, 0xca, 12]);
    m.cpu_mut().set_reg(19, 1f64.to_bits());
    m.cpu_mut().set_reg(52, f64::NAN.to_bits());
    m.cpu_mut().set_reg(53, (-1f64).to_bits());
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        [19, 20, 52, 53].map(|i| m.cpu().reg(i)),
        [u64::MAX, 0, 0, u64::MAX]
    );
}

#[test]
fn masked_load_suppresses_faults_and_watches_only_selected_lanes() {
    // VMASKMOVPS YMM0,YMM1,[RAX]. The last two lanes are unmapped.
    let mut m = machine(&[0xc4, 0xe2, 0x75, 0x2c, 0]);
    m.cpu_mut().set_reg(0, 4072);
    m.mem.load(4072, &[0x42; 24]).unwrap();
    m.cpu_mut().set_reg(19, 0x7fffffff_80000000);
    m.cpu_mut().set_reg(52, 1 << 63);
    m.cpu_mut().set_reg(53, 1);
    m.cpu_mut().set_reg(18, u64::MAX);
    m.add_watch(bunkai_emu::Watch {
        addr: 4076,
        len: 16,
        read: true,
        write: true,
    });
    m.set_history(1);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        [17, 18, 50, 51].map(|i| m.cpu().reg(i)),
        [0x42424242, 0, 0x42424242_00000000, 0]
    );
    m.back(1);
    assert_eq!(m.cpu().reg(18), u64::MAX);
    m.add_watch(bunkai_emu::Watch {
        addr: 4092,
        len: 4,
        read: true,
        write: false,
    });
    assert_eq!(m.run(1), Stop::Watch);
}

#[test]
fn masked_stores_keep_disabled_bytes_and_rewind() {
    for (control, op) in [(0x71, 0x2f), (0xf5, 0x8e)] {
        let mut m = machine(&[0xc4, 0xe2, control, op, 0]);
        m.cpu_mut().set_reg(0, 4080);
        m.cpu_mut().set_reg(19, 1);
        m.cpu_mut().set_reg(20, 1 << 63);
        m.cpu_mut().set_reg(18, 123);
        m.mem.load(4080, &[0xaa; 16]).unwrap();
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(m.mem.peek(4080, 8), [0xaa; 8]);
        assert_eq!(m.mem.peek(4088, 8), 123u64.to_le_bytes());
        m.back(1);
        assert_eq!(m.mem.peek(4080, 16), [0xaa; 16]);
    }
}

#[test]
fn masked_move_fault_does_not_partially_commit() {
    for op in [0x8c, 0x8e] {
        let mut m = machine(&[0xc4, 0xe2, 0x71, op, 0]);
        m.cpu_mut().set_reg(0, 4092);
        m.cpu_mut().set_reg(17, 123);
        m.cpu_mut().set_reg(19, u64::MAX);
        m.cpu_mut().set_reg(50, 456);
        m.mem.load(4092, &[42; 4]).unwrap();
        assert_eq!(m.run(1), Stop::Fault);
        assert_eq!(m.mem.peek(4092, 4), [42; 4]);
        assert_eq!((m.cpu().reg(17), m.cpu().reg(50)), (123, 456));
        m.cpu_mut().set_reg(0, 4096);
        m.cpu_mut().set_reg(19, 0);
        assert_eq!(m.run(1), Stop::Limit);
        if op == 0x8c {
            assert_eq!((m.cpu().reg(17), m.cpu().reg(50)), (0, 0));
        }
    }
    assert_eq!(
        machine(&[0xc4, 0xe2, 0x71, 0x8c, 0xc0]).run(1),
        Stop::Illegal
    );
}

#[test]
fn vector_tests_reduce_selected_bits_and_preserve_registers() {
    for (code, expected) in [
        (&[0x66, 0x0f, 0x38, 0x17, 0xca][..], 1), // PTEST, bit 0 overlaps
        (&[0xc4, 0xe2, 0x7d, 0x17, 0xca], 0),     // VPTEST also sees upper non-overlap
        (&[0xc4, 0xe2, 0x79, 0x0e, 0xca], 0x41),
        (&[0xc4, 0xe2, 0x7d, 0x0e, 0xca], 0x40),
        (&[0xc4, 0xe2, 0x7d, 0x0f, 0xca], 0x41),
    ] {
        let mut m = machine(code);
        m.cpu_mut().set_reg(16, 0xcd5);
        m.cpu_mut().set_reg(19, 1);
        m.cpu_mut().set_reg(21, 1);
        m.cpu_mut().set_reg(54, 1 << 31);
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            [16, 19, 21, 54].map(|i| m.cpu().reg(i)),
            [0x400 | expected, 1, 1, 1 << 31]
        );
        m.back(1);
        assert_eq!(m.cpu().reg(16), 0xcd5);
    }
}

#[test]
fn vtest_memory_width_and_reserved_encodings() {
    for (prefix, stop, flags) in [(0x79, Stop::Limit, 1), (0x7d, Stop::Fault, 0x8d5)] {
        let mut m = machine(&[0xc4, 0xe2, prefix, 0x0f, 8]);
        m.cpu_mut().set_reg(0, 4080);
        m.cpu_mut().set_reg(16, 0x8d5);
        m.cpu_mut().set_reg(19, 1 << 63);
        m.mem.load(4080, &(1u64 << 63).to_le_bytes()).unwrap();
        assert_eq!(m.run(1), stop);
        assert_eq!(m.cpu().reg(16), flags);
    }
    for control in [0x71, 0xf9, 0x78] {
        assert_eq!(
            machine(&[0xc4, 0xe2, control, 0x0e, 0xca]).run(1),
            Stop::Illegal
        );
    }
}

#[test]
fn x87_compare_integer_flags_quiet_nan_and_rewind() {
    for (op, mr, value, flags, invalid) in [
        (0xdb, 0xf1, 0f64.to_bits(), 1, 0),
        (0xdf, 0xf1, 1f64.to_bits(), 64, 0),
        (0xdb, 0xe9, 2f64.to_bits(), 0, 0),
        (0xdf, 0xe9, f64::NAN.to_bits(), 69, 0),
        (0xdb, 0xf1, f64::NAN.to_bits(), 69, 1),
        (0xdf, 0xe9, 0x7ff0000000000001, 69, 1),
    ] {
        let mut m = machine(&[op, mr]);
        for (r, v) in [
            (16, 0xcd5),
            (82, value),
            (83, 1f64.to_bits()),
            (90, 2),
            (92, 0x4700),
        ] {
            m.cpu_mut().set_reg(r, v);
        }
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(m.cpu().reg(16), 0x400 | flags);
        assert_eq!(m.cpu().reg(92) & 0x47ff, 0x4500 | invalid);
        assert_eq!(m.cpu().reg(90), if op == 0xdf { 1 } else { 2 });
        m.back(1);
        assert_eq!([16, 82, 90].map(|r| m.cpu().reg(r)), [0xcd5, value, 2]);
    }
}

#[test]
fn x87_status_compare_pop_counts_and_integer_memory() {
    for (op, mr, left, right, status, pops) in [
        (0xd8, 0xd1, -1.0, 0.0, 0x100, 0),
        (0xdd, 0xe9, f64::NAN, 0.0, 0x4500, 1),
        (0xde, 0xd9, -0.0, 0.0, 0x4000, 2),
        (0xda, 0xe9, 2.0, 1.0, 0, 2),
        (0xd9, 0xe4, 0.0, 2.0, 0x4000, 0),
        (0xde, 0x10, -2.0, 0.0, 0x100, 0),
        (0xda, 0x18, -1.0, 0.0, 0x4000, 1),
        (0xdc, 0x18, 0.0, 0.0, 0x4501, 1),
    ] {
        let mut m = machine(&[op, mr]);
        m.mem.load(4096, &[0xff; 8]).unwrap();
        for (r, v) in [
            (0, 4096),
            (16, 0x8d5),
            (82, left.to_bits()),
            (83, f64::to_bits(right)),
            (90, 2),
            (92, 0x4700),
        ] {
            m.cpu_mut().set_reg(r, v);
        }
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            (m.cpu().reg(92) & 0x47ff, m.cpu().reg(90), m.cpu().reg(16)),
            (status, 2 - pops, 0x8d5)
        );
    }
}

#[test]
fn x87_compare_fault_and_unmasked_invalid_keep_stack() {
    for (code, stop) in [([0xdf, 0xf1], Stop::Illegal), ([0xdc, 0x18], Stop::Fault)] {
        let mut m = machine(&code);
        for (r, v) in [
            (0, 0x100000),
            (16, 0x800),
            (82, f64::NAN.to_bits()),
            (90, 2),
            (91, 0x37e),
        ] {
            m.cpu_mut().set_reg(r, v);
        }
        assert_eq!(m.run(1), stop);
        assert_eq!(
            [16, 82, 90].map(|r| m.cpu().reg(r)),
            [0x800, f64::NAN.to_bits(), 2]
        );
    }
}

#[test]
fn x87_conditional_moves_follow_comparison_flags() {
    for (index, flag) in [1, 64, 64, 4].into_iter().enumerate() {
        for op in [0xda, 0xdb] {
            let mut m = machine(&[op, 0xc1 + (index as u8) * 8]);
            m.cpu_mut().set_reg(16, flag);
            m.cpu_mut().set_reg(90, 2);
            m.cpu_mut().set_reg(83, 1f64.to_bits());
            assert_eq!(m.run(1), Stop::Limit);
            assert_eq!(m.cpu().reg(82), if op == 0xda { 1f64.to_bits() } else { 0 });
        }
    }
}

#[test]
fn loops_use_address_width_preserve_flags_and_rewind() {
    for (code, count, flags, after, pc) in [
        (&[0xe2, 0xfe][..], 0, 0, u64::MAX, 0),
        (&[0xe2, 0xfe], 1, 64, 0, 2),
        (&[0xe1, 0xfe], 2, 64, 1, 0),
        (&[0xe1, 0xfe], 2, 0, 1, 2),
        (&[0xe0, 0xfe], 2, 0, 1, 0),
        (&[0xe0, 0xfe], 2, 64, 1, 2),
        (&[0x67, 0xe2, 0xfd], 1 << 32, 64, 0xffffffff, 0),
        (&[0xe3, 5], 1 << 32, 0, 1 << 32, 2),
        (&[0x67, 0xe3, 5], 1 << 32, 0, 1 << 32, 8),
    ] {
        let mut m = machine(code);
        m.cpu_mut().set_reg(1, count);
        m.cpu_mut().set_reg(16, flags);
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            (m.cpu().reg(1), m.cpu().reg(16), m.cpu().pc()),
            (after, flags, pc)
        );
        m.back(1);
        assert_eq!((m.cpu().reg(1), m.cpu().pc()), (count, 0));
    }
}

#[test]
fn lahf_sahf_transfer_only_the_five_status_flags() {
    let mut m = machine(&[0x9f, 0x9e]);
    m.cpu_mut().set_reg(0, 0x12345678);
    m.cpu_mut().set_reg(16, 0xfff);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 0x1234d778);
    m.cpu_mut().set_reg(0, 0x0100);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(16), 0xf2b);
}

#[test]
fn xlat_wraps_before_adding_segment_and_preserves_rax_on_fault() {
    let mut m = machine(&[0x64, 0x67, 0xd7, 0xd7]);
    m.cpu_mut().set_reg(93, 128);
    m.cpu_mut().set_reg(3, 0xffff_ffff);
    m.cpu_mut().set_reg(0, 0x1234_5602);
    m.mem.load(129, &[0x42]).unwrap();
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 0x1234_5642);
    assert_eq!(m.run(1), Stop::Fault);
    assert_eq!(m.cpu().reg(0), 0x1234_5642);
    assert_eq!(machine(&[0x67, 0x8b, 0x00]).run(1), Stop::Illegal);
}

#[test]
fn adx_carries_are_unsigned_independent_and_reversible() {
    // ADCX EAX,ECX; ADOX R8,R9; ADCX EAX,ECX.
    let mut m = machine(&[
        0x66, 15, 0x38, 0xf6, 0xc1, 0xf3, 0x4d, 15, 0x38, 0xf6, 0xc1, 0x66, 15, 0x38, 0xf6, 0xc1,
    ]);
    m.cpu_mut().set_reg(0, u64::MAX);
    m.cpu_mut().set_reg(8, i64::MAX as u64);
    m.cpu_mut().set_reg(16, 0xcd5);
    m.set_history(3);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(0), m.cpu().reg(16)), (0, 0xcd5));
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(8), m.cpu().reg(16)), (1 << 63, 0x4d5));
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(0), m.cpu().reg(16)), (1, 0x4d4));
    m.back(3);
    assert_eq!((m.cpu().reg(0), m.cpu().reg(16)), (u64::MAX, 0xcd5));
}

#[test]
fn adox_memory_wrap_and_fault() {
    let mut m = machine(&[0xf3, 0x48, 15, 0x38, 0xf6, 3]);
    m.cpu_mut().set_reg(0, u64::MAX);
    m.cpu_mut().set_reg(3, 4096);
    m.cpu_mut().set_reg(16, 1);
    assert_eq!(m.run(1), Stop::Fault);
    assert_eq!((m.cpu().reg(0), m.cpu().reg(16)), (u64::MAX, 1));
    m.mem.load(4096, &1u64.to_le_bytes()).unwrap();
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(0), m.cpu().reg(16)), (0, 0x801));
}

#[test]
fn crc32c_matches_check_string_at_each_source_width() {
    for code in [
        &[0xf2, 0x48, 15, 0x38, 0xf1, 3, 0xf2, 15, 0x38, 0xf0, 0x43, 8][..],
        &[
            0xf2, 15, 0x38, 0xf1, 3, 0x66, 0xf2, 15, 0x38, 0xf1, 0x43, 4, 0x66, 0xf2, 15, 0x38,
            0xf1, 0x43, 6, 0xf2, 15, 0x38, 0xf0, 0xc5,
        ],
    ] {
        let mut m = machine(code);
        m.mem.load(4087, b"123456789").unwrap();
        m.cpu_mut().set_reg(0, u64::MAX);
        m.cpu_mut().set_reg(1, 0x3900); // CH supplies the final byte in the second sequence.
        m.cpu_mut().set_reg(3, 4087);
        m.cpu_mut().set_reg(16, 0xcd5);
        m.set_history(4);
        let steps = if code.len() == 12 { 2 } else { 4 };
        assert_eq!(m.run(steps), Stop::Limit);
        assert_eq!((m.cpu().reg(0), m.cpu().reg(16)), (0x1cf96d7c, 0xcd5));
        m.back(steps);
        assert_eq!(m.cpu().reg(0), u64::MAX);
    }
}

#[test]
fn bmi1_low_bits_and_defined_flags() {
    for (control, mr, input, expected, flags) in [
        (0x78, 0xd9, 0xffff_ffff_8000_0000, 0x80000000, 0x81),
        (0x78, 0xd9, 0, 0, 0x40),
        (0x78, 0xd1, 0, 0xffffffff, 0x81),
        (0x78, 0xd1, 0x28, 15, 0),
        (0xf8, 0xc9, 0, 0, 0x41),
        (0xf8, 0xc9, 0x8000_0000_0000_0010, 1 << 63, 0x80),
    ] {
        let mut m = machine(&[0xc4, 0xe2, control, 0xf3, mr]);
        m.cpu_mut().set_reg(1, input);
        m.cpu_mut().set_reg(16, 0xcc1);
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(0), m.cpu().reg(16)), (expected, 0x400 | flags));
        m.back(1);
        assert_eq!(m.cpu().reg(16), 0xcc1);
    }
}

#[test]
fn bmi1_extract_clips_instead_of_wrapping() {
    for (control, result) in [
        (0, 0),
        (0x0804, 0x21),
        (0xff3f, 1),
        (0x0140, 0),
        (0xffff, 0),
        (0x4000, 0x8000000000000210),
    ] {
        let mut m = machine(&[0xc4, 0xe2, 0xe8, 0xf7, 0xc1]);
        m.cpu_mut().set_reg(1, 0x8000000000000210);
        m.cpu_mut().set_reg(2, control);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(m.cpu().reg(0), result);
        assert_eq!(m.cpu().reg(16) & 0x841, if result == 0 { 64 } else { 0 });
    }
}

#[test]
fn bmi1_extended_registers_faults_and_reserved_groups() {
    let mut m = machine(&[0xc4, 0x42, 0xb0, 0xf2, 2, 0xc4, 0xc2, 0x38, 0xf3, 0xd1]);
    m.cpu_mut().set_reg(8, 11);
    m.cpu_mut().set_reg(9, 0x28);
    m.cpu_mut().set_reg(10, 4096);
    m.cpu_mut().set_reg(16, 0x841);
    assert_eq!(m.run(1), Stop::Fault);
    assert_eq!((m.cpu().reg(8), m.cpu().reg(16)), (11, 0x841));
    m.mem.load(4096, &[255; 8]).unwrap();
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(8), !0x28);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(8), 15);
    for code in [
        [0xc4, 0xe2, 0x78, 0xf3, 0xc1],
        [0xc4, 0xe2, 0x74, 0xf2, 0xc2],
    ] {
        assert_eq!(machine(&code).run(1), Stop::Illegal);
    }
}

#[test]
fn bmi2_shifts_rotate_and_pack_preserve_flags() {
    for (control, op, mr, a, b, expected) in [
        (0xe9, 0xf7, 0xc1, 3, 65, 6),
        (0x6b, 0xf7, 0xc1, u64::MAX, 33, 0x7fffffff),
        (0xea, 0xf7, 0xc1, 1 << 63, 63, u64::MAX),
        (0x7b, 0xf0, 0xc1, 1, 0, 1 << 29),
        (0xf2, 0xf5, 0xc2, 0b10001010, 0b11001010, 0b1011),
        (0x73, 0xf5, 0xc2, 0b1011, 0b11001010, 0b10001010),
        (0xf3, 0xf5, 0xc2, u64::MAX, u64::MAX, u64::MAX),
        (0xf2, 0xf5, 0xc2, u64::MAX, 0, 0),
    ] {
        let mut m = machine(&[
            0xc4,
            if op == 0xf0 { 0xe3 } else { 0xe2 },
            control,
            op,
            mr,
            35,
        ]);
        m.cpu_mut().set_reg(1, a);
        m.cpu_mut().set_reg(2, b);
        m.cpu_mut().set_reg(16, 0xcd5);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(0), m.cpu().reg(16)), (expected, 0xcd5));
    }
}

#[test]
fn bzhi_uses_low_byte_without_modulo_and_sets_carry() {
    for (index, expected, flags) in [
        (256, 0, 64),
        (31, 0x7fffffff, 0),
        (32, 0xffffffff, 129),
        (255, 0xffffffff, 129),
    ] {
        let mut m = machine(&[0xc4, 0xe2, 0x68, 0xf5, 0xc1]);
        m.cpu_mut().set_reg(1, u64::MAX);
        m.cpu_mut().set_reg(2, index);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(0), m.cpu().reg(16) & 0x8c1), (expected, flags));
    }
}

#[test]
fn mulx_writes_both_halves_after_reading_aliased_operands() {
    let mut m = machine(&[0xc4, 0x62, 0xb3, 0xf6, 0xc1, 0xc4, 0xe2, 0x73, 0xf6, 0xc2]);
    m.cpu_mut().set_reg(1, 2);
    m.cpu_mut().set_reg(2, u64::MAX);
    m.cpu_mut().set_reg(16, 0xcd5);
    m.set_history(2);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(8), m.cpu().reg(9)), (1, u64::MAX - 1));
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!([0, 1, 16].map(|r| m.cpu().reg(r)), [0xfffffffe, 1, 0xcd5]);
    m.back(2);
    assert_eq!([0, 1, 8, 9].map(|r| m.cpu().reg(r)), [0, 2, 0, 0]);
}

#[test]
fn rorx_accounts_for_trailing_immediate_and_rejects_reserved_vvvv() {
    let mut m = machine(&[0xc4, 0xe3, 0x7b, 0xf0, 5, 0, 0, 0, 0, 1, 1, 0, 0, 0]);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 1 << 31);
    assert_eq!(
        machine(&[0xc4, 0xe3, 0x73, 0xf0, 0xc1, 3]).run(1),
        Stop::Illegal
    );
}

#[test]
fn roundps_and_roundpd_set_sticky_flags_and_rewind() {
    let mut m = machine(&[0x66, 0x0f, 0x3a, 8, 0xc1, 0, 0x66, 0x0f, 0x3a, 9, 0xc1, 1]);
    m.cpu_mut().set_reg(19, 0xc0200000_3fc00000);
    m.cpu_mut().set_reg(20, 0x7f800123_80000000);
    m.set_history(2);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(17), 0xc0000000_40000000);
    assert_eq!(m.cpu().reg(18), 0x7fc00123_80000000);
    assert_eq!(m.cpu().reg(49), 0x1fa1);
    m.cpu_mut().set_reg(19, (-1.1f64).to_bits());
    m.cpu_mut().set_reg(20, 3.9f64.to_bits());
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(17), (-2f64).to_bits());
    assert_eq!(m.cpu().reg(18), 3f64.to_bits());
    m.back(2);
    assert_eq!(m.cpu().reg(49), 0x1f80);
    assert_eq!(m.cpu().reg(17), 0);
}
#[test]
fn round_scalar_memory_width_and_mxcsr_control() {
    let mut m = machine(&[0x66, 0x0f, 0x3a, 10, 0, 2, 0x66, 0x0f, 0x3a, 11, 0xc1, 12]);
    m.cpu_mut().set_reg(0, 4092);
    m.mem.load(4092, &1.1f32.to_le_bytes()).unwrap();
    m.cpu_mut().set_reg(17, u64::MAX);
    m.cpu_mut().set_reg(18, 99);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(17), 0xffffffff40000000);
    m.cpu_mut().set_reg(49, 0x3f80);
    m.cpu_mut().set_reg(19, (-1.1f64).to_bits());
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(17), (-2f64).to_bits());
    assert_eq!(m.cpu().reg(18), 99);
    assert_eq!(m.cpu().reg(49), 0x3f80);
}
#[test]
fn roundss_daz_and_precision_suppression_do_not_mask_invalid() {
    for (input, output, flags) in [
        (0x80000001, 0x80000000, 0),
        (0x7f801234, 0x7fc01234, 1),
        (0xbfc00000, 0xbf800000, 0),
    ] {
        let mut m = machine(&[0x66, 0x0f, 0x3a, 10, 0xc1, 11]);
        m.cpu_mut().set_reg(49, 0x1fc0);
        m.cpu_mut().set_reg(19, input);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(17), m.cpu().reg(49)), (output, 0x1fc0 | flags));
    }
}

#[test]
fn blend_immediates_select_whole_lanes_and_preserve_upper_ymm() {
    for (op, imm, lo, hi) in [
        (12, 0xf5, 0xffffffff, 0xffffffff),
        (13, 2, 0, u64::MAX),
        (14, 0x55, 0xffff0000ffff, 0xffff0000ffff),
    ] {
        let mut m = machine(&[0x66, 0x0f, 0x3a, op, 0xc1, imm]);
        m.set_history(1);
        for reg in [19, 20] {
            m.cpu_mut().set_reg(reg, u64::MAX);
        }
        m.cpu_mut().set_reg(50, 42);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            (m.cpu().reg(17), m.cpu().reg(18), m.cpu().reg(50)),
            (lo, hi, 42)
        );
        m.back(1);
        assert_eq!((m.cpu().reg(17), m.cpu().reg(18)), (0, 0));
    }
}
#[test]
fn blend_variable_masks_use_only_sign_bits_including_aliased_xmm0() {
    for (op, mr, dst, lo, hi) in [
        (0x10, 0xd1, 21, 0xff000000ff000000, 0xff00000000),
        (0x14, 0xc1, 17, u64::MAX, 0x0000008000000001),
        (0x15, 0xd1, 21, u64::MAX, 0),
    ] {
        let mut m = machine(&[0x66, 0x0f, 0x38, op, mr]);
        m.cpu_mut().set_reg(17, 0x800000008000007f);
        m.cpu_mut().set_reg(18, 0x0000008000000001);
        for reg in [19, 20] {
            m.cpu_mut().set_reg(reg, u64::MAX);
        }
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(dst), m.cpu().reg(dst + 1)), (lo, hi), "{op:x}");
    }
}
#[test]
fn blendpd_rip_relative_counts_trailing_control_byte() {
    let mut m = machine(&[0x66, 0x0f, 0x3a, 13, 5, 6, 0, 0, 0, 3]);
    m.mem.load(16, &1234u128.to_le_bytes()).unwrap();
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(17), 1234);
}
