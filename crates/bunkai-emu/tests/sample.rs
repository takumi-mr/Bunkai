//! Runs a real ELF file: the freestanding RV32IM sample, loaded the way the GUI loads it.

use bunkai_core::{Binary, LoadOptions};
use bunkai_emu::{Machine, Stop, Watch};

const STACK: u64 = 0x8000_0000;

fn load() -> (Binary, Machine) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/emu_rv32.elf");
    let bin = Binary::load(path, std::fs::read(path).unwrap(), &LoadOptions::default()).unwrap();
    let mut m = Machine::new("riscv32").unwrap();
    for s in bin.sections.iter().filter(|s| s.addr != 0 && s.size > 0) {
        m.mem.map(s.addr, s.size).unwrap();
        if let Some(b) = bin.read(s.addr, s.file_size as usize) {
            m.mem.poke(s.addr, b).unwrap();
        }
    }
    m.mem.map(STACK - 0x10000, 0x10000).unwrap();
    m.reset(bin.info.entry, STACK);
    (bin, m)
}

#[test]
fn the_sample_prints_and_exits() {
    let (_, mut m) = load();
    assert_eq!(m.run(100_000), Stop::Exited);
    assert_eq!(m.info(), 0, "exit code");
    assert_eq!(String::from_utf8(m.take_output()).unwrap(), "fib(10)=55\n");
}

#[test]
fn the_sample_can_be_stopped_at_a_function_and_a_variable() {
    let (bin, mut m) = load();
    let addr = |name: &str| bin.symbols.iter().find(|s| s.name == name).unwrap().addr;

    // the first call of fib: the argument is in a0
    m.set_breakpoint(addr("fib"), true);
    assert_eq!(m.run(100_000), Stop::Breakpoint);
    assert_eq!(m.cpu().pc(), addr("fib"));
    assert_eq!(m.cpu().reg(10), 3);
    m.clear_breakpoints();

    // the first element of the table is written once
    let table = addr("table");
    m.add_watch(Watch {
        addr: table,
        len: 4,
        read: false,
        write: true,
    });
    assert_eq!(m.run(100_000), Stop::Watch);
    assert_eq!(m.info(), table);
    assert_eq!(m.mem.peek(table, 4), 2u32.to_le_bytes(), "fib(3)");
}
