//! Calling one function of a real binary.

use bunkai_core::{Binary, LoadOptions};
use bunkai_emu::{Machine, Stop};

fn image(name: &str, arch: &str) -> (Binary, Machine) {
    let path = &format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"));
    let bin = Binary::load(path, std::fs::read(path).unwrap(), &LoadOptions::default()).unwrap();
    let mut m = Machine::new(arch).unwrap();
    for s in bin.sections.iter().filter(|s| s.addr != 0 && s.size > 0) {
        m.mem.map(s.addr, s.size).unwrap();
        if let Some(b) = bin.read(s.addr, s.file_size as usize) {
            m.mem.poke(s.addr, b).unwrap();
        }
    }
    (bin, m)
}

fn symbol(bin: &Binary, name: &str) -> u64 {
    bin.symbols.iter().find(|s| s.name == name).unwrap().addr
}

#[test]
fn a_function_returns_its_result() {
    for (file, arch) in [
        ("hello_x64.elf", "x86_64"),
        ("hello_arm64.elf", "arm64"),
        ("hello_rv64.elf", "riscv64"),
    ] {
        let (bin, mut m) = image(file, arch);
        let call = m.call(symbol(&bin, "fib"), &[10], false, 100_000).unwrap();
        assert_eq!((call.stop, call.value), (Stop::Reached, 55), "{file}");
        assert!(call.trace.executed.contains(&symbol(&bin, "fib")));
        assert!(call.trace.indirect.is_empty());
    }
}

#[test]
fn the_targets_of_an_indirect_jump_are_recorded() {
    let (bin, mut m) = image("switch_arm64.elf", "arm64");
    let mut targets = std::collections::BTreeSet::new();
    for k in 0..12 {
        let call = m
            .call(symbol(&bin, "dispatch"), &[k, 7], false, 1000)
            .unwrap();
        assert_eq!(call.stop, Stop::Reached, "case {k}");
        targets.extend(call.trace.indirect.into_values().flatten());
    }
    assert!(targets.len() > 4, "{targets:x?}");
}

#[test]
fn the_instruction_limit_ends_a_call() {
    let (bin, mut m) = image("hello_x64.elf", "x86_64");
    let call = m.call(symbol(&bin, "fib"), &[30], false, 10).unwrap();
    assert_eq!(call.stop, Stop::Limit);
}

#[test]
fn arguments_past_the_registers_go_on_the_stack() {
    // mov rax,[rsp+8] (System V: the seventh) / mov rax,[rsp+0x28] (Microsoft: the fifth)
    for (code, windows, args) in [
        (&[0x48, 0x8b, 0x44, 0x24, 8, 0xc3][..], false, 7),
        (&[0x48, 0x8b, 0x44, 0x24, 0x28, 0xc3][..], true, 5),
    ] {
        let mut m = Machine::new("x86_64").unwrap();
        m.mem.load(0x1000, code).unwrap();
        let args: Vec<u64> = (1..=args).collect();
        let call = m.call(0x1000, &args, windows, 10).unwrap();
        assert_eq!(call.stop, Stop::Reached);
        assert_eq!(Some(&call.value), args.last());
    }
}
