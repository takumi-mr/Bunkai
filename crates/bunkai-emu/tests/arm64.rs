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
