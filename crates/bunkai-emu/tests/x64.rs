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
