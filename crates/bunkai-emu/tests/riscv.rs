//! RV32IM programs, assembled by hand.

use bunkai_emu::{Goal, Machine, Stop, Watch, ffi};

// --- a minimal assembler: the instruction formats ---

fn r(op: u32, f3: u32, f7: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
    f7 << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | rd << 7 | op
}
fn i(op: u32, f3: u32, rd: u32, rs1: u32, imm: i32) -> u32 {
    (imm as u32 & 0xfff) << 20 | rs1 << 15 | f3 << 12 | rd << 7 | op
}
fn s(f3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let imm = imm as u32 & 0xfff;
    (imm >> 5) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | (imm & 0x1f) << 7 | 0x23
}
fn b(f3: u32, rs1: u32, rs2: u32, off: i32) -> u32 {
    let o = off as u32;
    (o >> 12 & 1) << 31
        | (o >> 5 & 0x3f) << 25
        | rs2 << 20
        | rs1 << 15
        | f3 << 12
        | (o >> 1 & 0xf) << 8
        | (o >> 11 & 1) << 7
        | 0x63
}
fn jal(rd: u32, off: i32) -> u32 {
    let o = off as u32;
    (o >> 20 & 1) << 31
        | (o >> 1 & 0x3ff) << 21
        | (o >> 11 & 1) << 20
        | (o >> 12 & 0xff) << 12
        | rd << 7
        | 0x6f
}
fn lui(rd: u32, imm: u32) -> u32 {
    imm << 12 | rd << 7 | 0x37
}
fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    i(0x13, 0, rd, rs1, imm)
}
fn add(rd: u32, rs1: u32, rs2: u32) -> u32 {
    r(0x33, 0, 0, rd, rs1, rs2)
}
const ECALL: u32 = 0x73;
const EBREAK: u32 = 0x0010_0073;
const A0: u32 = 10;
const A1: u32 = 11;
const A2: u32 = 12;
const A7: u32 = 17;
const T0: u32 = 5;
const T1: u32 = 6;

const BASE: u64 = 0x1_0000;

fn machine(code: &[u32]) -> Machine {
    let bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    machine_bytes(&bytes)
}

fn machine_bytes(bytes: &[u8]) -> Machine {
    let mut m = Machine::new("riscv32").unwrap();
    m.mem.load(BASE, bytes).unwrap();
    m.mem.map(0x8000_0000 - 0x1000, 0x1000).unwrap();
    m.reset(BASE, 0x8000_0000);
    m
}

fn reg(m: &Machine, name: &str) -> u64 {
    let i = m.cpu().reg_names().iter().position(|n| *n == name).unwrap();
    m.cpu().reg(i)
}

fn exit(code: i32) -> [u32; 3] {
    [addi(A0, 0, code), addi(A7, 0, 93), ECALL]
}

#[test]
fn sums_a_loop_and_exits() {
    // t0 = 0; a0 = 10; do { t0 += a0; a0 -= 1 } while (a0 != 0); exit(t0)
    let code = [
        addi(T0, 0, 0),
        addi(A0, 0, 10),
        add(T0, T0, A0),
        addi(A0, A0, -1),
        b(1, A0, 0, -8),
        addi(A0, T0, 0),
        addi(A7, 0, 93),
        ECALL,
    ];
    let mut m = machine(&code);
    assert_eq!(m.run(1000), Stop::Exited);
    assert_eq!(m.info(), 55);
    // exited stays exited
    assert_eq!(m.run(10), Stop::Exited);
}

#[test]
fn negative_immediates_and_shifts() {
    let mut m = machine(&[
        addi(T0, 0, -1),               // t0 = 0xffffffff
        i(0x13, 5, T1, T0, 4),         // srli t1, t0, 4
        i(0x13, 5, A0, T0, 0x400 | 4), // srai a0, t0, 4
        i(0x13, 1, A1, T0, 31),        // slli a1, t0, 31
        addi(A2, 0, 100),              // an immediate whose upper bits are not zero
        i(0x13, 3, 13, T0, 1),         // sltiu a3, t0, 1
        EBREAK,
    ]);
    assert_eq!(m.run(100), Stop::Trap);
    assert_eq!(reg(&m, "t1"), 0x0fff_ffff);
    assert_eq!(reg(&m, "a0"), 0xffff_ffff);
    assert_eq!(reg(&m, "a1"), 0x8000_0000);
    assert_eq!(reg(&m, "a2"), 100);
    assert_eq!(reg(&m, "a3"), 0);
}

#[test]
fn multiply_and_divide_edge_cases() {
    let m_op = |f3, rd, a, b2| r(0x33, f3, 1, rd, a, b2);
    let mut m = machine(&[
        lui(T0, 0x80000),    // t0 = i32::MIN
        addi(T1, 0, -1),     // t1 = -1
        m_op(4, A0, T0, T1), // div: overflow -> MIN
        m_op(6, A1, T0, T1), // rem: overflow -> 0
        m_op(4, A2, T0, 0),  // div by zero -> -1
        m_op(7, 13, T0, 0),  // remu by zero -> dividend
        m_op(1, 14, T0, T0), // mulh MIN*MIN = 2^62 -> high word 0x40000000
        m_op(3, 15, T1, T1), // mulhu -1*-1 -> 0xfffffffe
        EBREAK,
    ]);
    assert_eq!(m.run(100), Stop::Trap);
    assert_eq!(reg(&m, "a0"), 0x8000_0000);
    assert_eq!(reg(&m, "a1"), 0);
    assert_eq!(reg(&m, "a2"), 0xffff_ffff);
    assert_eq!(reg(&m, "a3"), 0x8000_0000);
    assert_eq!(reg(&m, "a4"), 0x4000_0000);
    assert_eq!(reg(&m, "a5"), 0xffff_fffe);
}

#[test]
fn loads_and_stores_with_sign_extension() {
    let mut m = machine(&[
        addi(T0, 2, -16), // t0 = sp - 16
        addi(T1, 0, -2),
        s(0, T0, T1, 0),       // sb t1, 0(t0)  (0xfe)
        i(0x03, 0, A0, T0, 0), // lb  a0
        i(0x03, 4, A1, T0, 0), // lbu a1
        s(2, T0, T1, 4),       // sw t1, 4(t0)
        i(0x03, 1, A2, T0, 4), // lh  a2
        i(0x03, 2, 13, T0, 4), // lw  a3
        EBREAK,
    ]);
    assert_eq!(m.run(100), Stop::Trap);
    assert_eq!(reg(&m, "a0"), 0xffff_fffe);
    assert_eq!(reg(&m, "a1"), 0xfe);
    assert_eq!(reg(&m, "a2"), 0xffff_fffe);
    assert_eq!(reg(&m, "a3"), 0xffff_fffe);
}

#[test]
fn calls_and_returns() {
    // jal ra, f ; ebreak ; f: addi a0, zero, 7 ; jalr zero, ra, 0
    let mut m = machine(&[jal(1, 8), EBREAK, addi(A0, 0, 7), i(0x67, 0, 0, 1, 0)]);
    assert_eq!(m.run(100), Stop::Trap);
    assert_eq!(reg(&m, "a0"), 7);
    assert_eq!(reg(&m, "ra"), BASE + 4);
    assert_eq!(
        m.cpu().pc(),
        BASE + 8 - 4 + 4 - 4 + 4 - 4 + 4 - 4 + 4 - 4 + 4 - 4 + 4 - 4 + 4 - 4 + 4
    );
}

#[test]
fn writes_to_stdout_and_exits() {
    // "hi" at sp-16
    let mut m = machine(&[
        addi(T0, 2, -16),
        addi(T1, 0, 0x68),
        s(0, T0, T1, 0),
        addi(T1, 0, 0x69),
        s(0, T0, T1, 1),
        addi(A0, 0, 1),
        addi(A1, T0, 0),
        addi(A2, 0, 2),
        addi(A7, 0, 64),
        ECALL,
        exit(3)[0],
        exit(3)[1],
        exit(3)[2],
    ]);
    assert_eq!(m.run(100), Stop::Exited);
    assert_eq!(m.info(), 3);
    assert_eq!(m.take_output(), b"hi");
    assert_eq!(m.take_output(), b"");
}

#[test]
fn breakpoints_stop_before_the_instruction_and_resume() {
    let mut m = machine(&[addi(A0, 0, 1), addi(A0, A0, 1), addi(A0, A0, 1), EBREAK]);
    m.set_breakpoint(BASE + 8, true);
    assert_eq!(m.run(100), Stop::Breakpoint);
    assert_eq!(m.cpu().pc(), BASE + 8);
    assert_eq!(reg(&m, "a0"), 2);
    // running from the breakpoint moves on
    assert_eq!(m.run(100), Stop::Trap);
    assert_eq!(reg(&m, "a0"), 3);
    // single steps
    m.reset(BASE, 0x8000_0000);
    assert_eq!(m.run(1), Stop::Limit);
    assert_eq!(m.steps(), 1);
    assert_eq!(m.cpu().pc(), BASE + 4);
    m.set_breakpoint(BASE + 8, false);
    assert_eq!(m.run(100), Stop::Trap);
}

#[test]
fn a_watchpoint_stops_after_the_write() {
    let mut m = machine(&[
        addi(T0, 2, -16),
        addi(T1, 0, 5),
        s(2, T0, T1, 0),
        addi(A0, 0, 1),
        EBREAK,
    ]);
    m.add_watch(Watch {
        addr: 0x8000_0000 - 16,
        len: 4,
        read: false,
        write: true,
    });
    assert_eq!(m.run(100), Stop::Watch);
    assert_eq!(m.info(), 0x8000_0000 - 16);
    assert_eq!(m.cpu().pc(), BASE + 12);
    assert_eq!(m.run(100), Stop::Trap);
}

#[test]
fn bad_programs_stop_instead_of_running_away() {
    // an unmapped load
    let mut m = machine(&[lui(T0, 0x40000), i(0x03, 2, A0, T0, 0)]);
    assert_eq!(m.run(10), Stop::Fault);
    assert_eq!(m.info(), 0x4000_0000);
    // the all-zero halfword is not an instruction: the pc stays at it
    let mut m = machine(&[0x0000]);
    assert_eq!(m.run(10), Stop::Illegal);
    assert_eq!(m.cpu().pc(), BASE);
    assert_eq!(m.info(), 0);
    // running off the end of the code reaches zeroed memory, which is not an instruction
    let mut m = machine(&[addi(A0, 0, 1)]);
    assert_eq!(m.run(10), Stop::Illegal);
    assert_eq!(m.info(), 0);
    // and past the mapped page there is nothing to fetch
    let mut m = machine(&[]);
    m.cpu_mut().set_pc(0x20_0000);
    assert_eq!(m.run(10), Stop::Fault);
    // a loop is cut off by the limit
    let mut m = machine(&[jal(0, 0)]);
    assert_eq!(m.run(1000), Stop::Limit);
    assert_eq!(m.steps(), 1000);
    // a pc that is odd cannot be fetched from
    let mut m = machine(&[addi(A0, 0, 1)]);
    m.cpu_mut().set_pc(BASE + 1);
    assert_eq!(m.run(10), Stop::Misaligned);
    assert_eq!(m.info(), BASE + 1);
    // an unknown system call is -ENOSYS, not a stop
    let mut m = machine(&[addi(A7, 0, 1234), ECALL, EBREAK]);
    assert_eq!(m.run(10), Stop::Trap);
    assert_eq!(reg(&m, "a0"), (-38i32) as u32 as u64);
}

#[test]
fn writes_to_zero_are_dropped() {
    let mut m = machine(&[addi(0, 0, 5), EBREAK]);
    m.run(10);
    assert_eq!(reg(&m, "zero"), 0);
}

#[test]
fn unknown_architectures_are_refused() {
    assert!(Machine::new("z80").is_none());
}

/// The interface the GUI uses, driven the way the GUI drives it.
// the GUI reads and writes the scratch buffer through raw memory; so does this test
#[allow(unsafe_code)]
#[test]
fn the_wasm_interface_round_trips() {
    // SAFETY: the scratch buffer is plain memory of the emulator, valid for the lengths used here
    let put = |bytes: &[u8]| unsafe {
        // the scratch buffer is plain memory that the caller writes to
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            ffi::emu_scratch(bytes.len() as u32),
            bytes.len(),
        );
    };
    put(b"riscv32");
    let h = ffi::emu_new(7);
    assert_ne!(h, 0);
    put(b"z80");
    assert_eq!(ffi::emu_new(3), 0);

    let code: Vec<u8> = [addi(A0, 0, 41), addi(A0, A0, 1), EBREAK]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    put(&code);
    assert_eq!(ffi::emu_load(h, BASE, code.len() as u32), 1);
    ffi::emu_reset(h, BASE, 0x8000_0000);
    ffi::emu_breakpoint(h, BASE + 4, 1);
    assert_eq!(ffi::emu_run(h, 100), Stop::Breakpoint.code());
    assert_eq!(ffi::emu_pc(h), BASE + 4);
    assert_eq!(ffi::emu_reg(h, 10), 41);
    assert_eq!(ffi::emu_run(h, 100), Stop::Trap.code());
    assert_eq!(ffi::emu_reg(h, 10), 42);

    let n = ffi::emu_reg_names(h) as usize;
    // SAFETY: mu_reg_names returned the number of bytes it wrote to the scratch buffer
    let names = unsafe { std::slice::from_raw_parts(ffi::emu_scratch(0), n) };
    assert!(names.starts_with(b"zero\nra\nsp"));
    assert_eq!(ffi::emu_reg_count(h), 32);

    let n = ffi::emu_read(h, BASE, 8);
    assert_eq!(n, 8);
    ffi::emu_free(h);
    assert_eq!(ffi::emu_run(h, 1), u32::MAX);
}

fn halves(h: &[u16]) -> Vec<u8> {
    h.iter().flat_map(|x| x.to_le_bytes()).collect()
}

#[test]
fn compressed_instructions_mix_with_32_bit_ones() {
    let mut code = halves(&[
        0x4515, // c.li a0, 5
        0x050d, // c.addi a0, 3
        0x85aa, // c.mv a1, a0
        0x952e, // c.add a0, a1
        0x0030, // c.addi4spn a2, sp, 8
        0xc208, // c.sw a0, 0(a2)
        0x4214, // c.lw a3, 0(a2)
    ]);
    // a 32-bit instruction at an address that is not a multiple of 4
    code.extend(addi(14, 13, 1).to_le_bytes());
    code.extend(halves(&[0x9002])); // c.ebreak
    let mut m = machine_bytes(&code);
    // the stack is mapped below its top only
    m.cpu_mut().set_reg(2, 0x8000_0000 - 0x100);
    assert_eq!(m.run(100), Stop::Trap);
    assert_eq!(reg(&m, "a0"), 16);
    assert_eq!(reg(&m, "a1"), 8);
    assert_eq!(reg(&m, "a3"), 16);
    assert_eq!(reg(&m, "a4"), 17);
    assert_eq!(m.cpu().pc(), BASE + 20);
}

#[test]
fn compressed_jumps_link_to_the_next_halfword() {
    // c.j over a c.ebreak
    let mut m = machine_bytes(&halves(&[0xa011, 0x9002, 0x4505, 0x9002]));
    assert_eq!(m.run(10), Stop::Trap);
    assert_eq!(reg(&m, "a0"), 1);
    assert_eq!(m.cpu().pc(), BASE + 8);
    // c.jalr a0 (ra = the address after it), then c.jr ra comes back
    let mut m = machine_bytes(&halves(&[0x4529, 0x9502, 0x9002, 0x8082]));
    // a0 = 10 is the c.li: not the target, so aim the call at BASE + 6 instead
    m.cpu_mut().set_reg(10, BASE + 6);
    m.cpu_mut().set_pc(BASE + 2);
    assert_eq!(m.run(10), Stop::Trap);
    assert_eq!(reg(&m, "ra"), BASE + 4);
    assert_eq!(m.cpu().pc(), BASE + 6);
}

#[test]
fn compressed_stack_frame() {
    let mut m = machine_bytes(&halves(&[
        0x1141, // c.addi sp, -16
        0xc606, // c.swsp ra, 12(sp)
        0x4505, // c.li a0, 1
        0x40b2, // c.lwsp ra, 12(sp)
        0x0141, // c.addi sp, 16
        0x9002,
    ]));
    m.cpu_mut().set_reg(1, 0x1234);
    assert_eq!(m.run(10), Stop::Trap);
    assert_eq!(reg(&m, "ra"), 0x1234);
    assert_eq!(reg(&m, "sp"), 0x8000_0000);
    assert_eq!(reg(&m, "a0"), 1);
}

#[test]
fn compressed_branches_and_logic() {
    let mut m = machine_bytes(&halves(&[
        0x4501, // c.li a0, 0
        0xc111, // c.beqz a0, +4
        0x9002, // c.ebreak (skipped)
        0x4589, // c.li a1, 2
        0x818d, // c.srli a1, 3  -> 0
        0xe599, // c.bnez a1, +10 (not taken)
        0x4605, // c.li a2, 1
        0x9002,
    ]));
    assert_eq!(m.run(20), Stop::Trap);
    assert_eq!(reg(&m, "a1"), 0);
    assert_eq!(reg(&m, "a2"), 1);
}

const RA: u32 = 1;
const RET: u32 = 0x0000_8067;

/// 0x00 a0 = 0; 0x04 call f; 0x08 call f; 0x0c ebreak
/// f (0x18): a0 += 1; call g; ret    g (0x2c): a0 += 10; ret
fn calls() -> Machine {
    machine(&[
        addi(A0, 0, 0),
        jal(RA, 0x14),
        jal(RA, 0x10),
        EBREAK,
        addi(0, 0, 0),
        addi(0, 0, 0),
        addi(A0, A0, 1),
        addi(T1, RA, 0),
        jal(RA, 12),
        addi(RA, T1, 0),
        RET,
        addi(A0, A0, 10),
        RET,
    ])
}

#[test]
fn step_over_runs_a_call_to_its_end() {
    let mut m = calls();
    m.set_goal(Goal::Over);
    assert_eq!(m.run(100), Stop::Reached);
    assert_eq!(m.cpu().pc(), BASE + 4);
    // over a call: f and g both run
    m.set_goal(Goal::Over);
    assert_eq!(m.run(100), Stop::Reached);
    assert_eq!(m.cpu().pc(), BASE + 8);
    assert_eq!(reg(&m, "a0"), 11);
    assert_eq!(m.steps(), 1 + 8);
    // the goal is spent: a plain run goes on to the end
    assert_eq!(m.run(100), Stop::Trap);
    assert_eq!(reg(&m, "a0"), 22);
}

#[test]
fn step_over_stops_at_a_breakpoint_inside_the_call() {
    let mut m = calls();
    m.run(1);
    m.set_breakpoint(BASE + 0x2c, true);
    m.set_goal(Goal::Over);
    assert_eq!(m.run(100), Stop::Breakpoint);
    assert_eq!(m.cpu().pc(), BASE + 0x2c);
}

#[test]
fn step_out_runs_until_the_function_returns() {
    let mut m = calls();
    m.cpu_mut().set_pc(BASE + 0x2c);
    m.cpu_mut().set_reg(RA as usize, BASE + 0x24);
    m.set_goal(Goal::Out);
    assert_eq!(m.run(100), Stop::Reached);
    assert_eq!(m.cpu().pc(), BASE + 0x24);
    // out of f, which calls g on the way
    let mut m = calls();
    m.cpu_mut().set_pc(BASE + 0x18);
    m.cpu_mut().set_reg(RA as usize, BASE + 8);
    m.set_goal(Goal::Out);
    assert_eq!(m.run(100), Stop::Reached);
    assert_eq!(m.cpu().pc(), BASE + 8);
    assert_eq!(reg(&m, "a0"), 11);
}

#[test]
fn run_to_an_address_and_a_goal_that_survives_the_limit() {
    let mut m = calls();
    m.set_goal(Goal::To(BASE + 0x2c));
    assert_eq!(m.run(2), Stop::Limit);
    // still on its way after the limit
    assert_eq!(m.run(100), Stop::Reached);
    assert_eq!(m.cpu().pc(), BASE + 0x2c);
    // running from the address itself moves on
    m.set_goal(Goal::To(BASE + 0x2c));
    assert_eq!(m.run(100), Stop::Reached);
    assert_eq!(m.steps(), 5 + 8);
}

/// t0 = 0; a0 = 3; do { t0 += a0; a0 -= 1 } while (a0 != 0); [sp - 16] = t0; ebreak
fn sum_and_store() -> Machine {
    machine(&[
        addi(T0, 0, 0),
        addi(A0, 0, 3),
        add(T0, T0, A0),
        addi(A0, A0, -1),
        b(1, A0, 0, -8),
        s(2, 2, T0, -16),
        EBREAK,
    ])
}

fn word_at_stack(m: &Machine) -> u32 {
    let b = m.mem.peek(0x8000_0000 - 16, 4);
    u32::from_le_bytes(b.try_into().unwrap())
}

#[test]
fn going_back_restores_registers_memory_and_the_pc() {
    let mut m = sum_and_store();
    m.set_history(1000);
    assert_eq!(m.run(100), Stop::Trap);
    assert_eq!((reg(&m, "t0"), word_at_stack(&m)), (6, 6));
    let steps = m.steps();
    // the ebreak, then the store
    assert_eq!(m.back(1), Stop::Limit);
    assert_eq!(m.cpu().pc(), BASE + 24);
    assert_eq!(word_at_stack(&m), 6, "only the ebreak is undone");
    assert_eq!(m.back(1), Stop::Limit);
    assert_eq!(m.cpu().pc(), BASE + 20);
    assert_eq!(word_at_stack(&m), 0);
    assert_eq!(m.steps(), steps - 2);
    // forward again from there gives the same result
    assert_eq!(m.run(100), Stop::Trap);
    assert_eq!((reg(&m, "t0"), word_at_stack(&m)), (6, 6));
    // all the way back
    assert_eq!(m.back(1000), Stop::History);
    assert_eq!(m.cpu().pc(), BASE);
    assert_eq!(
        (reg(&m, "t0"), reg(&m, "a0"), reg(&m, "sp")),
        (0, 0, 0x8000_0000)
    );
    assert_eq!(m.steps(), 0);
    assert_eq!(m.history_len(), 0);
}

#[test]
fn going_back_stops_at_a_breakpoint() {
    let mut m = sum_and_store();
    m.set_history(1000);
    m.run(100);
    m.set_breakpoint(BASE + 8, true);
    assert_eq!(m.back(1000), Stop::Breakpoint);
    assert_eq!(m.cpu().pc(), BASE + 8);
    assert_eq!(reg(&m, "a0"), 1);
    // one more back from the breakpoint moves on
    assert_eq!(m.back(1000), Stop::Breakpoint);
    assert_eq!(reg(&m, "a0"), 2);
}

#[test]
fn the_history_is_limited_and_outside_changes_clear_it() {
    let mut m = sum_and_store();
    m.set_history(3);
    m.run(100);
    assert_eq!(m.history_len(), 3);
    assert_eq!(m.back(100), Stop::History);
    // no history is kept unless asked for
    let mut m = sum_and_store();
    m.run(100);
    assert_eq!(m.back(1), Stop::History);
    // an edit from outside cannot be accounted for
    let mut m = sum_and_store();
    m.set_history(100);
    m.run(2);
    assert_eq!(m.history_len(), 2);
    m.reset(BASE, 0x8000_0000);
    assert_eq!(m.history_len(), 0);
}

#[test]
fn going_back_over_the_exit_makes_the_program_run_again() {
    let mut m = machine(&exit(7));
    m.set_history(10);
    assert_eq!(m.run(10), Stop::Exited);
    assert_eq!(m.back(1), Stop::Limit);
    assert_eq!(m.run(10), Stop::Exited);
    assert_eq!(m.info(), 7);
}
