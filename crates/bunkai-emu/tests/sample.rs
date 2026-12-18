//! Runs a real ELF file: the freestanding RV32IM sample, loaded the way the GUI loads it.

use bunkai_core::{Binary, LoadOptions};
use bunkai_emu::{Machine, Stop, Watch};

const STACK: u64 = 0x8000_0000;

fn load() -> (Binary, Machine) {
    image("emu_rv32", "riscv32")
}
fn image(name: &str, arch: &str) -> (Binary, Machine) {
    let path = &format!("{}/../../samples/{name}.elf", env!("CARGO_MANIFEST_DIR"));
    let bin = Binary::load(path, std::fs::read(path).unwrap(), &LoadOptions::default()).unwrap();
    let mut m = Machine::new(arch).unwrap();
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

fn check_fib(name: &str, arch: &str, arg: usize, link: usize) {
    let (bin, mut m) = image(name, arch);
    let fib = bin.symbols.iter().find(|s| s.name == "fib").unwrap().addr;
    let sp = 0x1_0001_0000;
    m.mem.map(sp - 65536, 65536).unwrap();
    m.reset(fib, sp);
    m.cpu_mut().set_reg(arg, 10);
    m.cpu_mut().set_reg(link, 0x8000);
    m.set_goal(bunkai_emu::Goal::Out);
    assert_eq!(
        m.run(10000),
        Stop::Reached,
        "pc={:x} info={:x}",
        m.cpu().pc(),
        m.info()
    );
    assert_eq!(m.cpu().reg(arg), 55);
    assert_eq!(m.cpu().pc(), 0x8000);
}
#[test]
fn rv64_fib() {
    check_fib("hello_rv64", "riscv64", 10, 1);
}

fn check_usage(name: &str, arch: &str, arg: usize) {
    let (_, mut m) = image(name, arch);
    for _ in 0..32 {
        if m.cpu().flow(&m.mem) == bunkai_emu::Flow::Call {
            assert_eq!(m.mem.peek(m.cpu().reg(arg), 6), b"usage:");
            return;
        }
        assert_eq!(m.run(1), Stop::Limit);
    }
    panic!("did not reach the external call");
}

#[test]
fn rv64_main() {
    check_usage("hello_rv64", "riscv64", 10);
}

#[test]
fn arm64_fib() {
    check_fib("hello_arm64", "arm64", 0, 30);
}
#[test]
fn arm64_main() {
    check_usage("hello_arm64", "arm64", 0);
}

#[test]
fn x64_fib() {
    let (bin, mut m) = image("hello_x64", "x86_64");
    let fib = bin.symbols.iter().find(|s| s.name == "fib").unwrap().addr;
    m.reset(fib, STACK - 8);
    m.mem.poke(STACK - 8, &0x8000u64.to_le_bytes()).unwrap();
    m.cpu_mut().set_reg(7, 10);
    m.set_goal(bunkai_emu::Goal::Out);
    assert_eq!(
        m.run(10000),
        Stop::Reached,
        "pc={:x} info={:x}",
        m.cpu().pc(),
        m.info()
    );
    assert_eq!(m.cpu().reg(0), 55);
    assert_eq!(m.cpu().reg(4), STACK);
    assert_eq!(m.cpu().pc(), 0x8000);
}

#[test]
fn arm64_switch_tables() {
    let (bin, mut m) = image("switch_arm64", "arm64");
    for (name, base) in [("dispatch", 0), ("dispatch_at", 20)] {
        let pc = bin.symbols.iter().find(|s| s.name == name).unwrap().addr;
        for k in 0..=12 {
            m.reset(pc, STACK);
            m.cpu_mut().set_reg(0, k + base);
            m.cpu_mut().set_reg(1, 7);
            m.cpu_mut().set_reg(30, 0x8000);
            m.set_goal(bunkai_emu::Goal::Out);
            assert_eq!(
                m.run(100),
                Stop::Reached,
                "{name} {k}: {:x} at {:x}",
                m.info(),
                m.cpu().pc()
            );
            assert_eq!(
                m.cpu().reg(0),
                if k == 12 {
                    u32::MAX as u64
                } else {
                    7 * (k + 2) + k + base
                }
            );
        }
    }
}

#[test]
fn x64_main_byte_loop() {
    let (bin, mut m) = image("hello_x64", "x86_64");
    let pc = bin.symbols.iter().find(|s| s.name == "main").unwrap().addr;
    m.reset(pc, STACK - 8);
    m.mem.load(0x8008, &0x8100u64.to_le_bytes()).unwrap();
    m.mem.load(0x8100, b"AB\0").unwrap();
    m.cpu_mut().set_reg(7, 2);
    m.cpu_mut().set_reg(6, 0x8000);
    for _ in 0..80 {
        if m.cpu().flow(&m.mem) == bunkai_emu::Flow::Call {
            assert_eq!(m.cpu().reg(1), 65 + 2 * 66);
            return;
        }
        assert_eq!(m.run(1), Stop::Limit, "{:x}", m.cpu().pc());
    }
    panic!("external call not reached");
}
