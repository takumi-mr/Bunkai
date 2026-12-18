use bunkai_emu::{Machine, Stop};
fn machine(code: &[u32]) -> Machine {
    let mut m = Machine::new("arm64").unwrap();
    m.mem
        .load(
            0,
            &code
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<_>>(),
        )
        .unwrap();
    m.reset(0, 4096);
    m
}

#[test]
fn flags_and_stack_rewind() {
    let mut m = machine(&[
        0xa9bf7bfd, 0x7100041f, 0x5400004b, 0, 0xa8c17bfd, 0xd4200000,
    ]);
    m.cpu_mut().set_reg(30, 1234);
    m.set_history(10);
    assert_eq!(m.run(10), Stop::Trap);
    assert_eq!(m.cpu().reg(31), 4096);
    assert_eq!(m.cpu().reg(32), 1 << 31);
    m.back(5);
    assert_eq!(m.cpu().reg(32), 0);
    assert_eq!(m.mem.peek(4080, 16), [0; 16]);
    assert_eq!(m.run(10), Stop::Trap);
}

#[test]
fn svc_write_and_exit() {
    let mut m = machine(&[0xd2800808, 0xd4000001, 0xd2800ba8, 0xd4000001]);
    m.mem.load(128, b"ok").unwrap();
    for (i, v) in [1, 128, 2].into_iter().enumerate() {
        m.cpu_mut().set_reg(i, v);
    }
    assert_eq!(m.run(4), Stop::Exited);
    assert_eq!(m.info(), 2);
    assert_eq!(m.take_output(), b"ok");
}

#[test]
fn bitfield_boundaries_and_shifted_registers() {
    for (word, expected) in [
        (0x93401c20, 0xffff_ffff_ffff_ff81), // sxtb
        (0xb3781c20, 0x128134),              // bfi x0,x1,8,8
        (0xd340fc20, 0x81),                  // full-width ubfx
        (0x8bc10020, 0),                     // reserved rotate on sub
        (0x4ac10420, 0x800000c1),            // eor w0,w1,w1,ror 1
        (0x9ac22020, 0x102),                 // lslv
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(0, 0x120034);
        m.cpu_mut().set_reg(1, 0x81);
        m.cpu_mut().set_reg(2, 65);
        if word == 0x8bc10020 {
            assert_eq!(m.run(1), Stop::Illegal);
            continue;
        }
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(m.cpu().reg(0), expected, "{word:x}");
    }
}

#[test]
fn neon_load_add_store_and_rewind_last_register() {
    // ldr q31,[x0,#16]; fadd v31.4s,v31.4s,v31.4s; str q31,[x0,#32]
    let mut m = machine(&[0x3dc0041f, 0x4e3fd7ff, 0x3d80081f]);
    m.set_history(8);
    m.cpu_mut().set_reg(0, 128);
    let bytes = |vs: [f32; 4]| {
        vs.into_iter()
            .flat_map(f32::to_le_bytes)
            .collect::<Vec<_>>()
    };
    m.mem.poke(144, &bytes([1., 2., 3., 4.])).unwrap();
    assert_eq!(m.run(3), Stop::Limit);
    assert_eq!(m.mem.peek(160, 16), bytes([2., 4., 6., 8.]));
    assert_eq!(m.cpu().reg_names()[96], "v31_hi");
    m.back(2);
    assert_eq!(m.cpu().reg(96), 0x40800000_40400000);
    assert_eq!(m.mem.peek(160, 16), [0; 16]);
    m.back(1);
    assert_eq!((m.cpu().reg(95), m.cpu().reg(96)), (0, 0));
}

#[test]
fn scalar_double_and_integer_lanes() {
    let mut m = machine(&[0x9e670021, 0x9e670042, 0x1e621820, 0x9e660000, 0x4ea28420]);
    m.cpu_mut().set_reg(1, 9f64.to_bits());
    m.cpu_mut().set_reg(2, 2f64.to_bits());
    m.cpu_mut().set_reg(34, u64::MAX);
    assert_eq!(m.run(4), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 4.5f64.to_bits());
    assert_eq!(m.cpu().reg(34), 0);
    m.cpu_mut().set_reg(35, u64::MAX);
    m.cpu_mut().set_reg(37, 1);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(33), 0xffff_ffff_0000_0000);
}

#[test]
fn logical_immediates_and_stack_destination() {
    let mut m = machine(&[0x92089c20, 0x320107ff, 0x7201003f]);
    m.cpu_mut().set_reg(1, u64::MAX);
    assert_eq!(m.run(3), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 0xff00_ff00_ff00_ff00);
    assert_eq!(m.cpu().reg(31), 0x8000_0001);
    assert_eq!(m.cpu().reg(32), 1 << 31);
    for w in [0x9240fc20, 0x12400020, 0x1200f820] {
        let mut m = machine(&[w]);
        assert_eq!(m.run(1), Stop::Illegal);
        assert_eq!(m.cpu().pc(), 0);
    }
}
#[test]
fn select_transforms_only_the_false_operand() {
    for (word, z, expected) in [
        (0x9a820020, true, 7),
        (0x9a820020, false, 3),
        (0xda820020, false, !3u64),
        (0x1a820420, false, 4),
        (0x5a821420, true, 0xffff_fffd),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(1, 7);
        m.cpu_mut().set_reg(2, 3);
        m.cpu_mut().set_reg(32, u64::from(z) << 30);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(m.cpu().reg(0), expected);
        assert_eq!(m.cpu().reg(32), u64::from(z) << 30);
    }
}

#[test]
fn neon_lane_permutations() {
    for (word, lo, hi) in [
        (0x4e823820, 0x13121110_03020100, 0x17161514_07060504),
        (0x4e425820, 0x0f0e0b0a_07060302, 0x1f1e1b1a_17161312),
        (0x0e022820, 0x16061404_12021000, 0),
        (0x6e022820, 0x0c0b0a09_08070605, 0x14131211_100f0e0d),
    ] {
        let mut m = machine(&[word]);
        for i in 0..4 {
            m.cpu_mut()
                .set_reg(35 + i, 0x07060504_03020100 + i as u64 * 0x08080808_08080808);
        }
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (lo, hi), "{word:x}");
    }
}

#[test]
fn compare_unordered_and_rewind_fpsr() {
    let mut m = machine(&[0x1e622030, 0xd53b4420, 0xd51b443f]);
    m.cpu_mut().set_reg(35, f64::NAN.to_bits());
    m.set_history(3);
    assert_eq!(m.run(3), Stop::Limit);
    assert_eq!(
        (m.cpu().reg(32), m.cpu().reg(0), m.cpu().reg(98)),
        (3 << 28, 1, 0)
    );
    m.back(1);
    assert_eq!(m.cpu().reg(98), 1);
    m.back(2);
    assert_eq!(m.cpu().reg(98), 0);
}

#[test]
fn scalar_conversion_saturates_and_truncates() {
    for (v, result, flags) in [
        (-3.75f64, (-3i64) as u64, 16),
        (f64::INFINITY, i64::MAX as u64, 1),
        (f64::NAN, 0, 1),
    ] {
        let mut m = machine(&[0x9e780020, 0x9e620001]);
        m.cpu_mut().set_reg(35, v.to_bits());
        assert_eq!(m.run(2), Stop::Limit);
        assert_eq!((m.cpu().reg(0), m.cpu().reg(98)), (result, flags));
        assert_eq!(m.cpu().reg(35), (result as i64 as f64).to_bits());
    }
}

#[test]
fn conditional_compare_register_and_immediate() {
    let mut m = machine(&[0xfa42002a, 0x3a451823]);
    m.cpu_mut().set_reg(1, 0x7fff_ffff);
    m.cpu_mut().set_reg(2, 0x7fff_ffff);
    m.set_history(2);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(32), 0xa000_0000);
    m.run(1);
    assert_eq!(m.cpu().reg(32), 0x9000_0000);
    m.back(2);
    m.cpu_mut().set_reg(32, 1 << 30);
    m.run(1);
    assert_eq!(m.cpu().reg(32), 0x6000_0000);
    m.run(1);
    assert_eq!(m.cpu().reg(32), 0x3000_0000);
}
#[test]
fn neon_tables_wrap_and_keep_out_of_range_bytes_only_for_tbx() {
    let mut m = machine(&[0x4e032020, 0x0e0233e0]);
    m.cpu_mut().set_reg(35, 0x11);
    m.cpu_mut().set_reg(38, 0x2200_0000_0000_0000);
    m.cpu_mut().set_reg(39, 0xffff_ffff_ff20_1f00);
    m.cpu_mut().set_reg(40, 0xffff_ffff_ffff_ff1f);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (0x2211, 0x22));
    m.cpu_mut().set_reg(95, 0x66);
    m.cpu_mut().set_reg(37, 0x1010ff00);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (0x6666666611112266, 0));
}

#[test]
fn neon_compare_masks_and_nan_status() {
    let mut m = machine(&[0x4e22e420, 0x2e22e420]);
    m.cpu_mut().set_reg(35, 0x7fc00000_80000000);
    m.cpu_mut().set_reg(36, 0x3f800000_40000000);
    m.cpu_mut().set_reg(38, 0x3f800000_3f800000);
    m.set_history(2);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        (m.cpu().reg(33), m.cpu().reg(34)),
        (0xffff_ffff, 0xffff_ffff_0000_0000)
    );
    assert_eq!(m.cpu().reg(98), 0);
    m.run(1);
    assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (0xffff_ffff, 0));
    assert_eq!(m.cpu().reg(98), 1);
    m.back(1);
    assert_eq!(m.cpu().reg(98), 0);
}
#[test]
fn neon_double_zero_and_absolute_comparisons() {
    for (word, expected) in [
        (0x6ee2e420, 0),
        (0x6ee2ec20, u64::MAX),
        (0x6ee0d820, u64::MAX),
        (0x4ee0e820, u64::MAX),
        (0x4ee0d820, 0),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(35, (-3f64).to_bits());
        m.cpu_mut().set_reg(37, 2f64.to_bits());
        assert_eq!(m.run(1), Stop::Limit, "{word:x}");
        assert_eq!(m.cpu().reg(33), expected);
    }
    assert_eq!(machine(&[0x0e62e420]).run(1), Stop::Illegal);
}

#[test]
fn conditional_fp_compare_skips_signaling_nan_and_rewinds() {
    // FCCMP S1,S2,#13,EQ then FCCMPE D1,D2,#9,NE.
    let mut m = machine(&[0x1e22042d, 0x1e621439]);
    m.cpu_mut().set_reg(35, 0x7ff8_0000_7f80_0001);
    m.set_history(2);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(32), m.cpu().reg(98)), (13 << 28, 0));
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(32), m.cpu().reg(98)), (9 << 28, 0));
    m.back(2);
    m.cpu_mut().set_reg(32, 4 << 28);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!((m.cpu().reg(32), m.cpu().reg(98)), (3 << 28, 1));
    m.back(2);
    assert_eq!((m.cpu().reg(32), m.cpu().reg(98)), (4 << 28, 0));
}

#[test]
fn half_precision_comparisons() {
    for (word, a, b, nzcv, invalid) in [
        (0x1ee2e420, 0x8000, 0, 6, 0),
        (0x1ee2e420, 0x03ff, 0x0400, 8, 0),
        (0x1ee2e420, 0x7e00, 0, 3, 0),
        (0x1ee2e420, 0x7c01, 0, 3, 1),
        (0x1ee02028, 1, 0, 2, 0),
        (0x1ee22030, 0x7e00, 0, 3, 1),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(35, a);
        m.cpu_mut().set_reg(37, b);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(32), m.cpu().reg(98)), (nzcv << 28, invalid));
    }
}

#[test]
fn neon_half_masks_and_scalar_clear() {
    for (word, lo, hi) in [
        (0x4e422420, 0x0000_ffff_0000_ffff, u64::MAX),
        (0x2ec22c20, 0x0000_0000_ffff_0000, 0),
        (0x6ef8c820, 0x0000_ffff_0000_ffff, u64::MAX),
        (0x0ef8e820, 0x0000_0000_ffff_0000, 0),
        (0x5e422420, 0xffff, 0),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(35, 0x7e00_7c00_bc00_8000);
        m.cpu_mut().set_reg(37, 0x0000_7c00_0000_0000);
        m.cpu_mut().set_reg(34, u64::MAX);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (lo, hi), "{word:x}");
    }
}

#[test]
fn half_conversions_round_once_and_restore_flags() {
    let tie = 1.0f64 + 1.0 / 2048.0;
    for (x, mode, bits, flags) in [
        (tie, 0, 0x3c00, 16),
        (tie.next_up(), 0, 0x3c01, 16),
        (tie, 1, 0x3c01, 16),
        (-tie, 2, 0xbc01, 16),
        (65536.0, 3, 0x7bff, 20),
        (65520.0, 0, 0x7c00, 20),
        (-1.0 / 33554432.0, 0, 0x8000, 24),
        (1.0 / 16777216.0, 0, 1, 0),
    ] {
        // FCVT H0,D1; FMOV W1,H0; FMOV H0,W1.
        let mut m = machine(&[0x1e63c020, 0x1ee60001, 0x1ee70020]);
        m.cpu_mut().set_reg(35, x.to_bits());
        m.cpu_mut().set_reg(97, mode << 22);
        m.set_history(4);
        assert_eq!(m.run(3), Stop::Limit);
        assert_eq!(
            (m.cpu().reg(33), m.cpu().reg(1), m.cpu().reg(98)),
            (bits, bits, flags)
        );
        m.back(3);
        assert_eq!(m.cpu().reg(98), 0);
    }
}

#[test]
fn neon_half_conversion_selects_the_correct_half() {
    let mut m = machine(&[0x4e217820, 0x4e216800, 0x0e216800]);
    m.cpu_mut().set_reg(36, 0x4000_3c00_8000_0001);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(33), 0x80000000_33800000);
    assert_eq!(m.cpu().reg(34), 0x40000000_3f800000);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(33), 0x80000000_33800000);
    assert_eq!(m.cpu().reg(34), 0x4000_3c00_8000_0001);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(34), 0);
}

#[test]
fn half_math_scalar_rounding_and_exceptions() {
    for (op, x, y, mode, result, flags) in [
        (0x1ee22820, 0x3c00, 0x1000, 1, 0x3c01, 16),
        (0x1ee23820, 0x3c00, 0x3c00, 2, 0x8000, 0),
        (0x1ee20820, 0x7bff, 0x4000, 0, 0x7c00, 20),
        (0x1ee21820, 0xbc00, 0, 0, 0xfc00, 2),
        (0x1ee21820, 0, 0, 0, 0x7e00, 1),
        (0x1ee22820, 0x7e01, 0xfc02, 0, 0xfe02, 1),
        (0x1ee21820, 0x3c00, 0x4200, 0, 0x3555, 16),
    ] {
        let mut m = machine(&[op]);
        m.cpu_mut().set_reg(34, u64::MAX);
        m.cpu_mut().set_reg(35, x);
        m.cpu_mut().set_reg(37, y);
        m.cpu_mut().set_reg(97, mode << 22);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!([33, 34, 98].map(|i| m.cpu().reg(i)), [result, 0, flags]);
    }
}

#[test]
fn neon_half_math_accumulates_flags_and_rewinds() {
    // FDIV V0.8H,V1.8H,V2.8H; FSUB V0.4H,V1.4H,V2.4H.
    let mut m = machine(&[0x6e423c20, 0x0ec21420]);
    m.cpu_mut().set_reg(35, 0x3c00_4000_0000_3c00);
    m.cpu_mut().set_reg(37, 0x4000_3c00_0000_0000);
    m.cpu_mut().set_reg(36, 0x3c00);
    m.cpu_mut().set_reg(38, 0x4200);
    m.set_history(2);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(33), 0x3800_4000_7e00_7c00);
    assert_eq!(m.cpu().reg(34) & 65535, 0x3555);
    assert_eq!(m.cpu().reg(98), 19);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        (m.cpu().reg(33), m.cpu().reg(34)),
        (0xbc00_3c00_0000_3c00, 0)
    );
    m.back(2);
    assert_eq!(m.cpu().reg(98), 0);
}

#[test]
fn half_fma_signs_single_rounding_and_sticky_bit() {
    for (word, a, b, c, result, flags) in [
        (0x1fc20c20, 0x4000, 0x4200, 0x3c00, 0x4700, 0),
        (0x1fc28c20, 0x4000, 0x4200, 0x3c00, 0xc500, 0),
        (0x1fe20c20, 0x4000, 0x4200, 0x3c00, 0xc700, 0),
        (0x1fe28c20, 0x4000, 0x4200, 0x3c00, 0x4500, 0),
        // (1 + 2^-10)(1 - 2^-10) - 1 = -2^-20.
        (0x1fc20c20, 0x3c01, 0x3bfe, 0xbc00, 0x8010, 0),
        (0x1fc20c20, 1, 1, 0x7800, 0x7800, 16),
        (0x1fc20c20, 0, 0x7c00, 0, 0x7e00, 1),
    ] {
        let mut m = machine(&[word]);
        for (reg, v) in [(35, a), (37, b), (39, c)] {
            m.cpu_mut().set_reg(reg, v);
        }
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(33), m.cpu().reg(98)), (result, flags));
    }
}

#[test]
fn half_neon_accumulate_sqrt_and_reverse() {
    let mut m = machine(&[0x4e420c20, 0x0ec20c20, 0x6ef9f820, 0x1ee1c020]);
    m.cpu_mut().set_reg(35, 0x8000_bc00_4400_4000);
    m.cpu_mut().set_reg(36, 0x4400);
    m.cpu_mut().set_reg(37, 0x4000);
    m.cpu_mut().set_reg(38, 0x4000);
    m.set_history(4);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (0x4400, 0x4800));
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (0, 0));
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        [33, 34, 98].map(|i| m.cpu().reg(i)),
        [0x8000_7e00_4000_3da8, 0x4000, 17]
    );
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (0x3da8, 0));
    m.back(4);
    assert_eq!(m.cpu().reg(98), 0);
}

#[test]
fn half_integer_rounding_modes_and_saturation() {
    for (word, input, expected, flags) in [
        (0x9ee00020, 0x4100, 2, 16),
        (0x9ee40020, 0x4100, 3, 16),
        (0x1ee80020, 0xc100, 0xffff_fffe, 16),
        (0x1ef00020, 0xc100, 0xffff_fffd, 16),
        (0x9ef80020, 0xc100, (-2i64) as u64, 16),
        (0x1ef90020, 0xc100, 0, 1),
        (0x9ef80020, 0x7c00, i64::MAX as u64, 1),
        (0x9ef90020, 0x7c00, u64::MAX, 1),
        (0x1ef80020, 0x7e01, 0, 1),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(35, input);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            (m.cpu().reg(0), m.cpu().reg(98)),
            (expected, flags),
            "{word:x}"
        );
    }
}

#[test]
fn half_from_signed_and_unsigned_registers() {
    for (word, input, expected) in [
        (0x9ee20020, u64::MAX, 0xbc00),
        (0x1ee30020, 0xffff_ffff_0000_0801, 0x6801),
        (0x9ee30020, u64::MAX, 0x7c00),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(1, input);
        m.cpu_mut().set_reg(97, 1 << 22);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(m.cpu().reg(33), expected);
    }
}

#[test]
fn half_simd_integer_lanes_saturate_independently() {
    let mut m = machine(&[0x4ef9b820, 0x2e79c820, 0x5ef9b820, 0x4e79d820]);
    m.cpu_mut().set_reg(35, 0x7bff_fbff_4100_c100);
    m.cpu_mut().set_reg(36, 0x7e00_7c00_0000_3c00);
    m.set_history(4);
    for (lo, hi) in [
        (0x7fff_8000_0002_fffe, 0x0000_7fff_0000_0001),
        (0xffe0_0000_0003_0000, 0),
        (0xfffe, 0),
    ] {
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (lo, hi));
    }
    assert_eq!(m.cpu().reg(98), 17);
    m.cpu_mut().set_reg(35, 0xffff);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(33), 0xbc00);
    m.back(4);
    assert_eq!(m.cpu().reg(98), 0);
}

#[test]
fn indexed_half_selects_all_eight_lanes_and_preserves_aliased_source() {
    // FMLA V2.8H,V1.8H,V2.H[index]. Lane 0 must not change later products.
    for index in 0..8 {
        let word = 0x4f021022 | (index & 3) << 20 | (index >> 2) << 11;
        let mut m = machine(&[word]);
        for r in [35, 36] {
            m.cpu_mut().set_reg(r, 0x4000_4000_4000_4000);
        }
        m.cpu_mut()
            .set_reg(37 + index as usize / 4, 0x3c00 << ((index % 4) * 16));
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        for lane in 0..8 {
            let bits = m.cpu().reg(37 + lane / 4) >> ((lane % 4) * 16) & 65535;
            assert_eq!(
                bits,
                if lane == index as usize {
                    0x4200
                } else {
                    0x4000
                }
            );
        }
        m.back(1);
        assert_eq!(
            m.cpu().reg(37 + index as usize / 4),
            0x3c00 << ((index % 4) * 16)
        );
    }
}

#[test]
fn indexed_half_scalar_and_short_vector_clear_high_bits() {
    for (word, lo) in [
        (0x5f325820, 0xbc00),                // FMLS H0,H1,V2.H[7]
        (0x5f329020, 0x4000),                // FMUL H0,H1,V2.H[3]
        (0x0f021820, 0x4200_4200_4200_4200), // FMLA V0.4H,V1.4H,V2.H[4]
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(33, 0x3c00_3c00_3c00_3c00);
        m.cpu_mut().set_reg(34, u64::MAX);
        m.cpu_mut().set_reg(35, 0x4000_4000_4000_4000);
        m.cpu_mut().set_reg(37, 0x3c00_0000_0000_0000);
        m.cpu_mut().set_reg(38, 0x3c00_0000_0000_3c00);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (lo, 0));
    }
}

#[test]
fn extended_half_multiply_zero_times_infinity_is_signed_two() {
    for (word, result) in [(0x5e421c20, 0xc000), (0x2f129820, 0xc000_4000_4000_c000)] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(35, 0x8000_0000_0000_8000);
        m.cpu_mut().set_reg(37, 0x7c00);
        m.cpu_mut().set_reg(38, 0x7c00_0000);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(33), m.cpu().reg(98)), (result, 0));
    }
}

#[test]
fn half_fixed_point_widths_and_rounding_boundaries() {
    for (word, input, expected, flags) in [
        (0x1ec2fc20, 0xffff_fffd, 0xbe00, 0),
        (0x9ec30020, 1 << 63, 0x3800, 0),
        // One unit above the midpoint between 0.5 and its successor.
        (0x9ec30020, (1 << 63) + (1 << 52) + 1, 0x3801, 16),
        (0x9ec30020, (1 << 63) + (1 << 52), 0x3800, 16),
        (0x9ec30020, 1, 0, 24),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(1, input);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(33), m.cpu().reg(98)), (expected, flags));
    }
    for (word, input, expected, flags) in [
        (0x1ed88020, 0x3c00, 0x7fff_ffff, 1),
        (0x9ed9f820, 0x3e00, 6, 0),
        (0x9ed90020, 0x3800, 1 << 63, 0),
        (0x9ed90020, 0x3c00, u64::MAX, 1),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(35, input);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(0), m.cpu().reg(98)), (expected, flags));
    }
    assert_eq!(machine(&[0x1ec30020]).run(1), Stop::Illegal);
}

#[test]
fn half_neon_fixed_point_scale_saturation_and_reverse() {
    let mut m = machine(&[0x0f1ce420, 0x6f18fc20, 0x5f1efc20]);
    m.cpu_mut().set_reg(35, 0xfff0_0010_0008_0000);
    m.cpu_mut().set_reg(36, 0x3c00);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        (m.cpu().reg(33), m.cpu().reg(34)),
        (0xbc00_3c00_3800_0000, 0)
    );
    m.cpu_mut().set_reg(35, 0xbc00_7bff_3800_3e00);
    m.set_history(2);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        [33, 34, 98].map(|i| m.cpu().reg(i)),
        [0x0000_ffff_0080_0180, 256, 1]
    );
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(33), m.cpu().reg(34)), (6, 0));
    m.back(2);
    assert_eq!(m.cpu().reg(98), 0);
}

#[test]
fn carry_and_borrow_edges_update_nzcv_and_rewind() {
    for (op, x, y, c, value, nzcv) in [
        (0x3a020020, 0x7fffffff, 0, 1, 0x80000000, 9),
        (0x3a020020, 0, u64::MAX, 1, 0, 6),
        (0xba020020, u64::MAX, 0, 1, 0, 6),
        (0xfa020020, 0, 0, 0, u64::MAX, 8),
        (0xfa020020, 42, 42, 1, 0, 6),
        (0x7a020020, 0x80000000, 0, 0, 0x7fffffff, 3),
        (0xda0203e0, 9, 2, 1, u64::MAX - 1, 2),
        (0x1a020020, u64::MAX, 0, 1, 0, 2),
    ] {
        let mut m = machine(&[op]);
        m.cpu_mut().set_reg(1, x);
        m.cpu_mut().set_reg(2, y);
        m.cpu_mut().set_reg(32, c << 29);
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            (m.cpu().reg(0), m.cpu().reg(32)),
            (value, nzcv << 28),
            "{op:x}"
        );
        m.back(1);
        assert_eq!((m.cpu().reg(0), m.cpu().reg(32)), (0, c << 29));
    }
}

#[test]
fn integer_products_and_quotients() {
    for (op, x, y, expected) in [
        (0x9b028c20, 4, 5, (-13i64) as u64),
        (0x1b028c20, 4, 5, 0xfffffff3),
        (0x9b220c20, 0xffffffff, 3, 4),
        (0x9b228c20, 0xffffffff, 3, 10),
        (0x9ba20c20, 0xffffffff, 3, 0x300000004),
        (0x9ba28c20, 2, 3, 1),
        (0x9b427c20, u64::MAX, 2, u64::MAX),
        (0x9bc27c20, u64::MAX, u64::MAX, u64::MAX - 1),
        (0x9ac20820, u64::MAX, 2, i64::MAX as u64),
        (0x1ac20820, u64::MAX, 1 << 32, 0),
        (0x1ac20c20, 0xfffffff9, 2, 0xfffffffd),
        (0x1ac20c20, 0x80000000, u64::MAX, 0x80000000),
        (0x9ac20c20, 1 << 63, u64::MAX, 1 << 63),
        (0x9ac20c20, 42, 0, 0),
    ] {
        let mut m = machine(&[op]);
        for (i, v) in [(1, x), (2, y), (3, 7), (32, 0xf0000000)] {
            m.cpu_mut().set_reg(i, v);
        }
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            (m.cpu().reg(0), m.cpu().reg(32)),
            (expected, 0xf0000000),
            "{op:x}"
        );
    }
}

#[test]
fn bit_operations_observe_register_width_and_leave_flags() {
    let x = 0x0123_4567_89ab_cdef;
    for (op, input, expected) in [
        (0x5ac00020, 0xffff_ffff_0000_0001, 1 << 31),
        (0xdac00020, 1, 1 << 63),
        (0x5ac00420, x, 0xab89_efcd),
        (0xdac00420, x, 0x2301_6745_ab89_efcd),
        (0x5ac00820, x, 0xefcd_ab89),
        (0xdac00820, x, 0x6745_2301_efcd_ab89),
        (0xdac00c20, x, 0xefcd_ab89_6745_2301),
        (0x5ac01020, 1 << 32, 32),
        (0xdac01020, 0, 64),
        (0x5ac01420, u64::MAX, 31),
        (0xdac01420, 0, 63),
        (0xdac01420, 1 << 63, 0),
        (0x5ac01420, 0xf0000000, 3),
    ] {
        let mut m = machine(&[op]);
        m.cpu_mut().set_reg(1, input);
        m.cpu_mut().set_reg(32, 0xb0000000);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            (m.cpu().reg(0), m.cpu().reg(32)),
            (expected, 0xb0000000),
            "{op:x}"
        );
    }
    for op in [0x5ac00c20, 0xdac01820] {
        assert_eq!(machine(&[op]).run(1), Stop::Illegal);
    }
}

#[test]
fn test_bit_branches_use_split_index_signed_offset_and_zr() {
    for (word, x, target) in [
        (0x36f80040, 1 << 63, 8),
        (0x36f80040, 1 << 31, 4),
        (0xb600005f, 0, 8),
        (0x37000060, 1, 12),
        (0xb7ffffe0, 1 << 63, u64::MAX - 3),
        (0xb7ffffe0, 1 << 31, 4),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(0, x);
        m.cpu_mut().set_reg(31, 1 << 32);
        m.cpu_mut().set_reg(32, 0xf0000000);
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().pc(), m.cpu().reg(32)), (target, 0xf0000000));
        m.back(1);
        assert_eq!(m.cpu().pc(), 0);
    }
}

#[test]
fn signed_loads_use_the_correct_offset_and_destination_width() {
    for (word, base, after, expected) in [
        (0x39800420, 127, 127, 0xffff_ffff_ffff_ff80),
        (0x38dff420, 128, 127, 0xffff_ff80),
        (0x78e2d820, 130, 130, 0xffff_8180),
        (0xb89fcc20, 132, 128, 0xffff_ffff_8382_8180),
        (0xb89fc020, 132, 132, 0xffff_ffff_8382_8180),
    ] {
        let mut m = machine(&[word]);
        m.mem.load(128, &[0x80, 0x81, 0x82, 0x83]).unwrap();
        m.cpu_mut().set_reg(1, base);
        m.cpu_mut().set_reg(2, 0xffff_ffff);
        m.set_history(1);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(0), m.cpu().reg(1)), (expected, after));
        m.back(1);
        assert_eq!((m.cpu().reg(0), m.cpu().reg(1)), (0, base));
    }
}

#[test]
fn single_stack_and_simd_indexing_rewind() {
    let mut m = machine(&[0xf81f8fe0, 0xf84087e2, 0x3c810421, 0x3cdf0020, 0x3ce27820]);
    m.cpu_mut().set_reg(0, u64::MAX);
    m.cpu_mut().set_reg(1, 128);
    m.cpu_mut().set_reg(35, 123);
    m.cpu_mut().set_reg(36, 456);
    m.set_history(5);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!((m.cpu().reg(2), m.cpu().reg(31)), (u64::MAX, 4096));
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!([1, 33, 34].map(|r| m.cpu().reg(r)), [144, 123, 456]);
    m.cpu_mut().set_reg(33, 0);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(33), 123);
    m.back(5);
    assert_eq!(m.mem.peek(128, 16), [0; 16]);
    assert_eq!(m.mem.peek(4088, 8), [0; 8]);
    assert_eq!(m.cpu().reg(1), 128);
}

#[test]
fn single_transfer_faults_do_not_commit_writeback() {
    for word in [0x38dff420, 0x3c810421, 0xb89fcc20, 0xb81ff020] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(1, 4097);
        assert_eq!(m.run(1), Stop::Fault, "{word:x}");
        assert_eq!((m.cpu().reg(1), m.cpu().pc()), (4097, 0));
    }
    for word in [0xf8408421, 0xb8800020 | 0x400000, 0x38200820, 0xf8800020] {
        assert_eq!(machine(&[word]).run(1), Stop::Illegal, "{word:x}");
    }
}

#[test]
fn literal_loads_are_pc_relative_and_clear_unused_bits() {
    for (word, reg, lo, hi) in [
        (0x18000040, 0, 1, 0),
        (0x58000040, 0, 0x200000001, 0),
        (0x1c000040, 33, 1, 0),
        (0x5c000040, 33, 0x200000001, 0),
        (0x9c000040, 33, 0x200000001, 0x400000003),
    ] {
        let mut m = machine(&[word, 0, 1, 2, 3, 4]);
        m.cpu_mut().set_reg(reg, u64::MAX);
        if reg == 33 {
            m.cpu_mut().set_reg(34, u64::MAX);
        }
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(reg), m.cpu().reg(reg + 1)), (lo, hi));
    }
    let mut m = machine(&[0x80000001, 0x98ffffe0]);
    m.reset(4, 4096);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(0), 0xffffffff80000001);
}

#[test]
fn integer_and_simd_pairs_scale_by_element_size() {
    let mut m = machine(&[0x283f0440, 0x69408440, 0x28c107e0, 0x2d410440]);
    m.cpu_mut().set_reg(0, u64::MAX);
    m.cpu_mut().set_reg(1, 0x80000000);
    m.cpu_mut().set_reg(2, 136);
    m.cpu_mut().set_reg(31, 128);
    assert_eq!(m.run(1), Stop::Limit);
    m.cpu_mut().set_reg(2, 124);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        [0, 1, 2].map(|i| m.cpu().reg(i)),
        [u64::MAX, 0xffffffff80000000, 124]
    );
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(
        [0, 1, 31].map(|i| m.cpu().reg(i)),
        [0xffffffff, 0x80000000, 136]
    );
    m.cpu_mut().set_reg(2, 120);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!([33, 35].map(|i| m.cpu().reg(i)), [0xffffffff, 0x80000000]);
}

#[test]
fn simd_pair_rewinds_all_32_bytes_and_faults_atomically() {
    let mut m = machine(&[0xadbf07e0, 0xacc10fe2]);
    for i in 0..4 {
        m.cpu_mut().set_reg(33 + i, i as u64 + 1);
    }
    m.set_history(2);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(
        [31, 37, 38, 39, 40].map(|i| m.cpu().reg(i)),
        [4096, 1, 2, 3, 4]
    );
    m.back(2);
    assert_eq!(m.mem.peek(4064, 32), [0; 32]);
    for (word, sp) in [(0xadbf07e0, 4112), (0xacc10fe2, 4080)] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(31, sp);
        m.cpu_mut().set_reg(33, 123);
        m.cpu_mut().set_reg(37, 456);
        assert_eq!(m.run(1), Stop::Fault);
        assert_eq!(m.mem.peek(4080, 16), [0; 16]);
        assert_eq!([31, 37].map(|i| m.cpu().reg(i)), [sp, 456]);
    }
}

#[test]
fn scalar_unary_signs_special_values_and_immediates() {
    for (word, input, expected, status) in [
        (0x1eee1000, 0, 0x3c00, 0),
        (0x1e301000, 0, 0xc0000000, 0),
        (0x1e6c1000, 0, 0.5f64.to_bits(), 0),
        (0x1e204020, u64::MAX, 0xffffffff, 0),
        (0x1e60c020, 0xfff0000000000001, 0x7ff0000000000001, 0),
        (0x1ee14020, 0, 0x8000, 0),
        (0x1e61c020, 9f64.to_bits(), 3f64.to_bits(), 0),
        (0x1e21c020, 0x80000000, 0x80000000, 0),
        (0x1e21c020, 0xbf800000, 0x7fc00000, 1),
        (0x1e21c020, 0x7f800005, 0x7fc00005, 1),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(34, 123);
        m.cpu_mut().set_reg(35, input);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(
            (m.cpu().reg(33), m.cpu().reg(34), m.cpu().reg(98)),
            (expected, 0, status),
            "{word:x}"
        );
    }
}
#[test]
fn frint_modes_and_inexact_rewind() {
    for (word, result) in [
        (0x1e244020, -2f32),
        (0x1e24c020, -2.),
        (0x1e254020, -3.),
        (0x1e25c020, -2.),
        (0x1e264020, -3.),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(35, (-2.5f32).to_bits().into());
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(m.cpu().reg(33), u64::from(result.to_bits()));
    }
    let mut m = machine(&[0x1ee7c020, 0x1e674020]);
    m.set_history(2);
    m.cpu_mut().set_reg(97, 2 << 22);
    m.cpu_mut().set_reg(35, 0xbe00);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(33), m.cpu().reg(98)), (0xc000, 0));
    m.cpu_mut().set_reg(35, 1.9f64.to_bits());
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!((m.cpu().reg(33), m.cpu().reg(98)), (1f64.to_bits(), 16));
    m.back(1);
    assert_eq!((m.cpu().reg(33), m.cpu().reg(98)), (0xc000, 0));
}

#[test]
fn scalar_minmax_nan_order_and_signed_zero() {
    for (word, a, b, result, status) in [
        (0x1ee24820, 0x8000, 0, 0, 0),
        (0x1e225820, 0, 0x80000000, 0x80000000, 0),
        (
            0x1e626820,
            0x7ff8000000000001,
            3f64.to_bits(),
            3f64.to_bits(),
            0,
        ),
        (0x1e227820, 0x7fc01234, 0x7f800005, 0x7fc00005, 1),
        (0x1e224820, 0x7fc01234, 0, 0x7fc01234, 0),
        (0x1ee27820, 0xbc00, 0x4000, 0xbc00, 0),
    ] {
        let mut m = machine(&[word]);
        m.cpu_mut().set_reg(35, a);
        m.cpu_mut().set_reg(37, b);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(33), m.cpu().reg(98)), (result, status));
    }
}
#[test]
fn fcsel_uses_nzcv_without_quieting_nan() {
    for (flags, result) in [(1 << 30, 0x7ff0000000000001), (0, 42)] {
        let mut m = machine(&[0x1e620c20]);
        m.cpu_mut().set_reg(32, flags);
        m.cpu_mut().set_reg(35, 0x7ff0000000000001);
        m.cpu_mut().set_reg(37, 42);
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!((m.cpu().reg(33), m.cpu().reg(98)), (result, 0));
    }
}
#[test]
fn fused_sign_variants_and_cancellation() {
    for (word, result) in [
        (0x1f020c20, 10f32),
        (0x1f028c20, -2.),
        (0x1f220c20, -10.),
        (0x1f228c20, 2.),
    ] {
        let mut m = machine(&[word]);
        for (i, x) in [(35, 2f32), (37, 3.), (39, 4.)] {
            m.cpu_mut().set_reg(i, x.to_bits().into());
        }
        assert_eq!(m.run(1), Stop::Limit);
        assert_eq!(m.cpu().reg(33), u64::from(result.to_bits()));
    }
    let mut m = machine(&[0x1f420c20]);
    let eps = f64::EPSILON;
    for (i, x) in [(35, 1. + eps), (37, 1. - eps), (39, -1.)] {
        m.cpu_mut().set_reg(i, x.to_bits());
    }
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.cpu().reg(33), (-eps * eps).to_bits());
}
