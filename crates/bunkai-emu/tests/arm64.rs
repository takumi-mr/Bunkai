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
