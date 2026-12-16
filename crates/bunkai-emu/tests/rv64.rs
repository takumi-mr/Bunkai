use bunkai_emu::{Machine, Stop};

fn run(code: &[u32]) -> Machine {
    let mut m = Machine::new("riscv64").unwrap();
    m.mem
        .load(
            0,
            &code
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<_>>(),
        )
        .unwrap();
    m.mem.load(128, b"ok").unwrap();
    m.reset(0, 0);
    m
}

#[test]
fn write_and_exit() {
    let mut m = run(&[
        0x00100513, 0x08000593, 0x00200613, 0x04000893, 0x73, 0x05d00893, 0x73,
    ]);
    assert_eq!(m.run(10), Stop::Exited);
    assert_eq!(m.info(), 2);
    assert_eq!(m.take_output(), b"ok");
}

#[test]
fn wide_shifts_and_word_results() {
    let mut m = run(&[0x00100093, 0x03f09093, 0x0200d193, 0x0001821b, 0x0200c2b3]);
    assert_eq!(m.run(5), Stop::Limit);
    assert_eq!(m.cpu().reg(1), 1 << 63);
    assert_eq!(m.cpu().reg(3), 1 << 31);
    assert_eq!(m.cpu().reg(4), 0xffff_ffff_8000_0000);
    assert_eq!(m.cpu().reg(5), u64::MAX);
}

#[test]
fn doubleword_reservation_and_signed_word_amo() {
    let mut m = run(&[0x1000b22f, 0x1830b2af, 0x0030a32f]);
    m.cpu_mut().set_reg(1, 128);
    m.cpu_mut().set_reg(3, 0x1234_ffff_ffff);
    assert_eq!(m.run(3), Stop::Limit);
    assert_eq!(m.cpu().reg(4), 0x6b6f);
    assert_eq!(m.cpu().reg(5), 0);
    assert_eq!(m.cpu().reg(6), u64::MAX);
    assert_eq!(m.mem.peek(128, 8), 0x1234_ffff_fffeu64.to_le_bytes());
}
