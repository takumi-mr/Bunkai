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
