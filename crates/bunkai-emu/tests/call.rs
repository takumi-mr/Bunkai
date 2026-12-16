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

fn with_imports(name: &str, arch: &str) -> (Binary, Machine) {
    let (bin, mut m) = image(name, arch);
    for i in &bin.imports {
        m.bind_import(&i.name, Some(i.slot), i.stub);
    }
    (bin, m)
}

const FILES: [(&str, &str); 3] = [
    ("hello_x64.elf", "x86_64"),
    ("hello_arm64.elf", "arm64"),
    ("hello_rv64.elf", "riscv64"),
];

#[test]
fn calls_to_the_library_run_models() {
    for (file, arch) in FILES {
        let (bin, mut m) = with_imports(file, arch);
        let main = symbol(&bin, "main");

        // no argument: puts
        let call = m.call(main, &[1, 0], false, 100_000).unwrap();
        assert_eq!((call.stop, call.value), (Stop::Reached, 1), "{file}");
        assert_eq!(m.take_output(), b"usage: hello <password>\n", "{file}");
        assert_eq!(call.trace.imports[0].name, "puts");

        // one argument: strlen, then printf with a string and a number
        m.mem.load(0x9000, b"hunter2\0").unwrap();
        let argv = 0x9100u64;
        m.mem
            .load(argv, &[[0; 8], 0x9000u64.to_le_bytes()].concat())
            .unwrap();
        m.mem.load(argv + 16, &[0; 16]).unwrap();
        let call = m.call(main, &[2, argv], false, 1_000_000).unwrap();
        assert_eq!((call.stop, call.value), (Stop::Reached, 0), "{file}");
        assert_eq!(m.take_output(), b"Wrong: hunter2 (fib=13)\n", "{file}");
        let names: Vec<_> = call.trace.imports.iter().map(|c| c.name.as_str()).collect();
        assert!(names.contains(&"strlen"), "{file}: {names:?}");
        assert_eq!(
            call.trace
                .imports
                .iter()
                .find(|c| c.name == "strlen")
                .unwrap()
                .result,
            7
        );
    }
}

#[test]
fn a_call_to_an_import_without_a_model_stops_the_run() {
    let mut m = Machine::new("x86_64").unwrap();
    // call [rip+0xffa] -> the slot at 0x2000; ret
    m.mem
        .load(0x1000, &[0xff, 0x15, 0xfa, 0x0f, 0, 0, 0xc3])
        .unwrap();
    m.mem.load(0x2000, &[0; 8]).unwrap();
    assert!(m.bind_import("mystery", Some(0x2000), None));
    let call = m.call(0x1000, &[], false, 100).unwrap();
    assert_eq!(call.stop, Stop::Import);
    assert!(m.import_note().contains("mystery"), "{}", m.import_note());
}

#[test]
fn the_models_find_errors_in_the_program() {
    let mut m = Machine::new("x86_64").unwrap();
    // mov rdi, 16; call [slot0] (malloc); mov rdi, rax; call [slot1] (free); same again (double free); ret
    let code = [
        0x48, 0xc7, 0xc7, 16, 0, 0, 0, 0xff, 0x15, 0xf3, 0x0f, 0, 0, 0x48, 0x89, 0xc3, 0x48, 0x89,
        0xdf, 0xff, 0x15, 0xef, 0x0f, 0, 0, 0x48, 0x89, 0xdf, 0xff, 0x15, 0xe6, 0x0f, 0, 0, 0xc3,
    ];
    m.mem.load(0x1000, &code).unwrap();
    m.mem.load(0x2000, &[0; 16]).unwrap();
    m.bind_import("malloc", Some(0x2000), None);
    m.bind_import("free", Some(0x2008), None);
    let call = m.call(0x1000, &[], false, 100).unwrap();
    assert_eq!(call.stop, Stop::Import);
    assert!(
        m.import_note().contains("freed twice"),
        "{}",
        m.import_note()
    );
}

/// Calls the model of `name` through a stub that jumps to it, with the text arguments
/// placed in memory.
fn model(name: &str, args: &[&str]) -> (Vec<u8>, u64) {
    let mut m = Machine::new("x86_64").unwrap();
    // jmp [rip+0xffa] -> the slot at 0x2000
    m.mem.load(0x1000, &[0xff, 0x25, 0xfa, 0x0f, 0, 0]).unwrap();
    m.mem.load(0x2000, &[0; 8]).unwrap();
    m.bind_import(name, Some(0x2000), None);
    let mut values = vec![];
    for (i, a) in args.iter().enumerate() {
        match a.strip_prefix("s:") {
            Some(text) => {
                let at = 0x8000 + i as u64 * 0x100;
                m.mem.load(at, &[text.as_bytes(), &[0]].concat()).unwrap();
                values.push(at);
            }
            None => values.push(a.parse::<i64>().unwrap() as u64),
        }
    }
    let call = m.call(0x1000, &values, false, 100).unwrap();
    assert_eq!(call.stop, Stop::Reached, "{name}: {}", m.import_note());
    (m.take_output(), call.value)
}

#[test]
fn printf_formats_like_the_c_library() {
    let cases: [(&[&str], &str); 5] = [
        (
            &["s:%5d|%-5d|%05d|%+d", "42", "42", "42", "42"],
            "   42|42   |00042|+42",
        ),
        (
            &["s:%x %X %#x %o %u", "255", "255", "255", "8", "-1"],
            "ff FF 0xff 10 4294967295",
        ),
        (
            &["s:%s|%10s|%-6s|%.2s", "s:ab", "s:ab", "s:ab", "s:abcd"],
            "ab|        ab|ab    |ab",
        ),
        (
            &["s:%c%%%ld|%d", "65", "-5", "-2147483648"],
            "A%-5|-2147483648",
        ),
        (&["s:%s %p", "s:", "4096"], " 0x1000"),
    ];
    for (args, want) in cases {
        let (out, n) = model("printf", args);
        assert_eq!(String::from_utf8(out).unwrap(), want);
        assert_eq!(n, want.len() as u64);
    }
    // an unsupported conversion stops instead of guessing
    let mut m = Machine::new("x86_64").unwrap();
    m.mem.load(0x1000, &[0xff, 0x25, 0xfa, 0x0f, 0, 0]).unwrap();
    m.mem.load(0x2000, &[0; 8]).unwrap();
    m.mem.load(0x8000, b"%f\0").unwrap();
    m.bind_import("printf", Some(0x2000), None);
    assert_eq!(
        m.call(0x1000, &[0x8000], false, 100).unwrap().stop,
        Stop::Import
    );
    assert!(m.import_note().contains("%f"));
}

#[test]
fn string_functions_follow_the_c_library() {
    assert_eq!(model("strlen", &["s:hello"]).1, 5);
    assert_eq!(model("strcmp", &["s:abc", "s:abd"]).1 as i64, -1);
    assert_eq!(model("strncmp", &["s:abc", "s:abd", "2"]).1, 0);
    assert_eq!(model("strchr", &["s:abc", "99"]).1, 0x8000 + 2);
    assert_eq!(model("strstr", &["s:hello", "s:llo"]).1, 0x8000 + 2);
    assert_eq!(model("atoi", &["s:  -42xyz"]).1 as i64, -42);
    assert_eq!(model("__strlen_chk", &["s:abc", "8"]).1, 3);
    assert_eq!(model("_puts", &["s:hi"]), (b"hi\n".to_vec(), 1));
    assert_eq!(model("strlen@GLIBC_2.2.5", &["s:xy"]).1, 2);
}

#[test]
fn the_c_library_data_is_there_to_read() {
    // errno is a cell in memory, and the character table answers like glibc's
    let (_, errno) = model("__errno_location", &[]);
    assert_ne!(errno, 0);
    let mut m = Machine::new("x86_64").unwrap();
    m.mem.load(0x1000, &[0xff, 0x25, 0xfa, 0x0f, 0, 0]).unwrap();
    m.mem.load(0x2000, &[0; 8]).unwrap();
    m.bind_import("__ctype_b_loc", Some(0x2000), None);
    let cell = m.call(0x1000, &[], false, 100).unwrap().value;
    let table = u64::from_le_bytes(m.mem.peek(cell, 8).try_into().unwrap());
    let flags = |c: u64| u16::from_le_bytes(m.mem.peek(table + 2 * c, 2).try_into().unwrap());
    assert_eq!(
        flags(b'A'.into()) & (1 << 8 | 1 << 10 | 1 << 3),
        1 << 8 | 1 << 10 | 1 << 3
    );
    assert_eq!(flags(b'5'.into()) & (1 << 11), 1 << 11);
    assert_eq!(flags(b' '.into()) & (1 << 13), 1 << 13);
    assert_eq!(flags(b'a'.into()) & (1 << 8), 0);
    assert_eq!(model("dcgettext", &["0", "s:hello", "5"]).1, 0x8000 + 0x100);
}
