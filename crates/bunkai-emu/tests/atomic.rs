use bunkai_emu::{Machine, Stop, Watch};

fn amo(op: u32) -> u32 {
    (op << 27)
        | (3 << 25)
        | (if op == 2 { 0 } else { 2 << 20 })
        | (1 << 15)
        | (2 << 12)
        | (3 << 7)
        | 0x2f
}
fn machine(code: &[u32]) -> Machine {
    let mut m = Machine::new("riscv32").unwrap();
    m.mem
        .load(
            0,
            &code
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<_>>(),
        )
        .unwrap();
    m.reset(0, 3);
    m.cpu_mut().set_reg(1, 128);
    m.mem.poke(128, &(-2i32).to_le_bytes()).unwrap();
    m
}
#[test]
fn word_operations() {
    for (op, result) in [
        (0, 1i32),
        (1, 3),
        (4, -3),
        (8, -1),
        (12, 2),
        (16, -2),
        (20, 3),
        (24, 3),
        (28, -2),
    ] {
        let mut m = machine(&[amo(op)]);
        m.add_watch(Watch {
            addr: 128,
            len: 4,
            read: false,
            write: true,
        });
        assert_eq!(m.run(1), Stop::Watch);
        assert_eq!(m.cpu().reg(3), 0xffff_fffe);
        assert_eq!(m.mem.peek(128, 4), result.to_le_bytes());
    }
}
#[test]
fn reservation_is_consumed_and_reversible() {
    let mut m = machine(&[amo(2), amo(3), amo(3)]);
    m.set_history(4);
    assert_eq!(m.run(2), Stop::Limit);
    assert_eq!(m.cpu().reg(3), 0);
    assert_eq!(m.mem.read_u32(128).unwrap(), 3);
    m.back(1);
    assert_eq!(m.mem.read_u32(128).unwrap(), 0xffff_fffe);
    m.run(1);
    assert_eq!(m.cpu().reg(3), 0);
    m.run(1);
    assert_eq!(m.cpu().reg(3), 1);
    m.back(2);
    m.mem.poke(131, &[0]).unwrap();
    m.run(1);
    assert_eq!(m.cpu().reg(3), 1);
    assert_eq!(m.mem.read_u32(128).unwrap(), 0x00ff_fffe);
}
#[test]
fn invalid_access_does_not_commit() {
    for (ins, addr, stop) in [
        (amo(2) | (1 << 20), 128, Stop::Illegal),
        (amo(5), 128, Stop::Illegal),
        (amo(1), 129, Stop::Misaligned),
        (amo(3), 4096, Stop::Fault),
    ] {
        let mut m = machine(&[ins]);
        m.cpu_mut().set_reg(1, addr);
        assert_eq!(m.run(1), stop);
        assert_eq!(m.cpu().pc(), 0);
        assert_eq!(m.cpu().reg(3), 0);
    }
}
