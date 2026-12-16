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
