//! The tools an agent uses to test hypotheses: the sandboxed emulator, the policy that
//! refuses operations, and watchpoints / threads of the GDB debugger.

use bunkai_mcp::{Options, Policy, Server};
use bunkai_service::{RawOptions, Service};
use serde_json::{Value, json};
use std::process::Command;

fn sample(name: &str) -> String {
    format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn server(file: &str, opts: Options) -> Server {
    let svc = Service::new();
    // from bytes, so no sidecar file is written next to the sample
    svc.open_bytes(
        file,
        std::fs::read(sample(file)).unwrap(),
        &RawOptions::default(),
    )
    .unwrap();
    Server::new(svc, opts)
}

fn call(s: &mut Server, name: &str, args: Value) -> (String, bool) {
    let r = s.call(name, args);
    (
        r["content"][0]["text"].as_str().unwrap().to_string(),
        r["isError"].as_bool().unwrap(),
    )
}

fn ok(s: &mut Server, name: &str, args: Value) -> String {
    let (t, err) = call(s, name, args);
    assert!(!err, "{name}: {t}");
    t
}

fn tool_names(s: &mut Server) -> Vec<String> {
    let r = s
        .handle(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .unwrap();
    r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn the_emulator_runs_the_program_without_allow_hw() {
    let mut s = server("emu_rv32.elf", Options::default());
    assert!(tool_names(&mut s).contains(&"emu_start".to_string()));

    let t = ok(&mut s, "emu_start", json!({}));
    assert!(
        t.contains("emulator `emu1`: riscv32") && t.contains("ready at the entry point"),
        "{t}"
    );
    assert!(t.contains("_start"), "{t}");

    // stop at the first call of fib: its argument is 3
    let t = ok(
        &mut s,
        "emu_breakpoint",
        json!({ "id": "emu1", "location": "fib" }),
    );
    assert!(t.contains("breakpoint set"), "{t}");
    let t = ok(&mut s, "emu_run", json!({ "id": "emu1" }));
    assert!(
        t.contains("stopped: breakpoint") && t.contains("= fib"),
        "{t}"
    );
    assert!(t.contains("a0=0x3"), "{t}");

    // stepping out stops at the breakpoint of the recursive call first
    let t = ok(&mut s, "emu_step", json!({ "id": "emu1", "mode": "out" }));
    assert!(
        t.contains("stopped: breakpoint") && t.contains("a0=0x2"),
        "{t}"
    );
    let t = ok(
        &mut s,
        "emu_breakpoint",
        json!({ "id": "emu1", "location": "fib", "remove": true }),
    );
    assert!(t.contains("removed"), "{t}");

    // out of fib(2), back in fib(3); then out of that too, back to _start with
    // the result in a0 (fib(3) = 2)
    let t = ok(
        &mut s,
        "emu_step",
        json!({ "id": "emu1", "mode": "out", "count": 2 }),
    );
    assert!(
        t.contains("stopped where asked") && t.contains("_start"),
        "{t}"
    );
    assert!(t.contains("a0=0x2"), "{t}");
    // and back into it again
    let t = ok(&mut s, "emu_back", json!({ "id": "emu1", "count": 1 }));
    assert!(t.contains("= fib+"), "{t}");
    let t = ok(&mut s, "emu_step", json!({ "id": "emu1" }));
    assert!(t.contains("_start"), "{t}");

    // a single step that lands on a breakpoint says so
    ok(
        &mut s,
        "emu_breakpoint",
        json!({ "id": "emu1", "location": "fib" }),
    );
    let t = ok(&mut s, "emu_step", json!({ "id": "emu1", "count": 50 }));
    assert!(
        t.contains("stopped: breakpoint") && t.contains("pc 0x1015c = fib"),
        "{t}"
    );
    ok(
        &mut s,
        "emu_breakpoint",
        json!({ "id": "emu1", "location": "fib", "remove": true }),
    );

    let t = ok(&mut s, "emu_run", json!({ "id": "emu1" }));
    assert!(t.contains("program exited with code 0"), "{t}");
    assert!(t.contains("fib(10)=55"), "{t}");
    ok(&mut s, "emu_close", json!({ "id": "emu1" }));
    let (t, err) = call(&mut s, "emu_status", json!({ "id": "emu1" }));
    assert!(err && t.contains("no emulator"), "{t}");
}

#[test]
fn the_emulator_watches_memory_and_takes_edits() {
    let mut s = server("emu_rv32.elf", Options::default());
    // the first element of the table (a global variable) is written with fib(3)
    ok(&mut s, "emu_start", json!({}));
    ok(
        &mut s,
        "emu_write",
        json!({ "id": "emu1", "addr": "table", "hex": "ff ff ff ff" }),
    );
    ok(
        &mut s,
        "emu_watchpoint",
        json!({ "id": "emu1", "addr": "table", "len": 4 }),
    );
    let t = ok(&mut s, "emu_breakpoint", json!({ "id": "emu1" }));
    assert!(
        t.contains("watchpoint") && t.contains("4 bytes on write"),
        "{t}"
    );
    let t = ok(&mut s, "emu_run", json!({ "id": "emu1" }));
    assert!(t.contains("watchpoint hit"), "{t}");
    let t = ok(
        &mut s,
        "emu_read_memory",
        json!({ "id": "emu1", "addr": "table", "len": 4 }),
    );
    assert!(t.contains("02 00 00 00"), "{t}");
    ok(
        &mut s,
        "emu_watchpoint",
        json!({ "id": "emu1", "addr": "table", "len": 4, "remove": true }),
    );
    let t = ok(&mut s, "emu_run", json!({ "id": "emu1" }));
    assert!(t.contains("program exited with code 0"), "{t}");

    // a register change: start at fib with a0 = 10; ra = 0, so the return faults
    ok(&mut s, "emu_start", json!({ "entry": "fib" }));
    ok(
        &mut s,
        "emu_write",
        json!({ "id": "emu2", "register": "a0", "value": "0xa" }),
    );
    let t = ok(&mut s, "emu_run", json!({ "id": "emu2", "until": "0" }));
    assert!(t.contains("a0=0x37"), "fib(10) = 55: {t}");
    let (t, err) = call(
        &mut s,
        "emu_write",
        json!({ "id": "emu2", "register": "q9", "value": "1" }),
    );
    assert!(err && t.contains("no register"), "{t}");
}

#[test]
fn the_emulator_runs_64_bit_elf_functions() {
    for (file, arg) in [("hello_arm64.elf", "x0"), ("hello_rv64.elf", "a0")] {
        let mut s = server(file, Options::default());
        ok(&mut s, "emu_start", json!({"entry":"fib"}));
        ok(
            &mut s,
            "emu_write",
            json!({"id":"emu1","register":arg,"value":"0xa"}),
        );
        let t = ok(&mut s, "emu_run", json!({"id":"emu1","until":"0"}));
        assert!(t.contains(&format!("{arg}=0x37")), "{file}: {t}");
    }
}

#[test]
fn the_emulator_refuses_other_architectures() {
    let mut s = server("hello_mips.elf", Options::default());
    let (t, err) = call(&mut s, "emu_start", json!({}));
    assert!(err && t.contains("does not run mips"), "{t}");
}

#[test]
fn the_policy_hides_and_refuses_operations() {
    let opts = Options {
        allow_hw: true,
        policy: Policy::deny(&["@destructive", "rename", "debug_monitor:reset*"]).unwrap(),
        ..Options::default()
    };
    let mut s = server("emu_rv32.elf", opts);
    let names = tool_names(&mut s);
    // whole tools are hidden; a tool refused only for some commands stays listed
    assert!(!names.contains(&"debug_write_memory".to_string()));
    assert!(!names.contains(&"uart_write".to_string()));
    assert!(!names.contains(&"rename".to_string()));
    assert!(names.contains(&"comment".to_string()));
    assert!(names.contains(&"debug_breakpoint".to_string()));

    let (t, err) = call(&mut s, "rename", json!({ "target": "fib", "name": "x" }));
    assert!(err && t.contains("policy rule `rename`"), "{t}");

    let opts = Options {
        allow_hw: true,
        policy: Policy::deny(&["debug_monitor:reset*,uart_write:*erase*"]).unwrap(),
        ..Options::default()
    };
    let mut s = server("emu_rv32.elf", opts);
    assert!(tool_names(&mut s).contains(&"debug_monitor".to_string()));
    let (t, err) = call(
        &mut s,
        "debug_monitor",
        json!({ "id": "dbg1", "command": "Reset halt" }),
    );
    assert!(err && t.contains("debug_monitor:reset*"), "{t}");
    // allowed by the policy: fails later, for want of a session
    let (t, err) = call(
        &mut s,
        "debug_monitor",
        json!({ "id": "dbg1", "command": "halt" }),
    );
    assert!(err && t.contains("no debug session"), "{t}");
    let (t, err) = call(
        &mut s,
        "uart_write",
        json!({ "id": "c1", "data": "mtd erase all" }),
    );
    assert!(err && t.contains("policy"), "{t}");
    // the journal keeps the refusals
    let (t, _) = call(&mut s, "journal", json!({}));
    assert!(t.contains("debug_monitor"), "{t}");
}

#[test]
fn debugger_watchpoints_and_threads() {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
        || Command::new("gdbserver").arg("--version").output().is_err()
    {
        eprintln!("skipping: gdbserver / x86-64 linux not available");
        return;
    }
    let svc = Service::new();
    svc.open_path(&sample("hello_x64.elf"), &RawOptions::default())
        .unwrap();
    let mut s = Server::new(
        svc,
        Options {
            allow_hw: true,
            ..Options::default()
        },
    );
    let t = ok(&mut s, "debug_launch", json!({}));
    assert!(t.contains("debug session `dbg1`"), "{t}");
    let t = ok(
        &mut s,
        "debug_breakpoint",
        json!({ "id": "dbg1", "location": "main", "hardware": true }),
    );
    assert!(
        t.contains("hardware breakpoint set") && t.contains("(main)"),
        "{t}"
    );
    let t = ok(&mut s, "debug_breakpoint", json!({ "id": "dbg1" }));
    assert!(
        t.contains("hardware breakpoint") && t.contains("(main)"),
        "{t}"
    );
    let t = ok(&mut s, "debug_continue", json!({ "id": "dbg1" }));
    assert!(t.contains("= main"), "{t}");
    ok(
        &mut s,
        "debug_breakpoint",
        json!({ "id": "dbg1", "location": "main", "remove": true }),
    );

    let t = ok(&mut s, "debug_threads", json!({ "id": "dbg1" }));
    assert!(t.starts_with("* thread ") && t.contains("= main"), "{t}");

    // `push rbx` at the start of main writes the slot below rsp
    let rsp = ok(&mut s, "debug_registers", json!({ "id": "dbg1" }));
    let rsp = rsp
        .lines()
        .find_map(|l| l.strip_prefix("rsp"))
        .map(|v| u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap())
        .unwrap();
    let slot = format!("0x{:x}", rsp - 8);
    let t = ok(
        &mut s,
        "debug_watchpoint",
        json!({ "id": "dbg1", "addr": slot, "len": 8 }),
    );
    assert!(t.contains("watchpoint set"), "{t}");
    let t = ok(&mut s, "debug_continue", json!({ "id": "dbg1" }));
    assert!(
        t.contains(&format!("watch {slot}")) && t.contains("watchpoint"),
        "{t}"
    );
    ok(
        &mut s,
        "debug_watchpoint",
        json!({ "id": "dbg1", "addr": slot, "len": 8, "remove": true }),
    );
    let t = ok(&mut s, "debug_continue", json!({ "id": "dbg1" }));
    assert!(t.contains("exited with code 1"), "{t}");
    ok(&mut s, "debug_disconnect", json!({ "id": "dbg1" }));
}

#[test]
fn a_function_can_be_called_on_given_arguments() {
    for file in ["hello_x64.elf", "hello_arm64.elf", "hello_rv64.elf"] {
        let mut s = server(file, Options::default());
        let t = ok(&mut s, "emu_call", json!({"function":"fib","args":["10"]}));
        assert!(t.contains("returned 0x37 (55)"), "{file}: {t}");
    }
    let mut s = server("switch_arm64.elf", Options::default());
    let t = ok(
        &mut s,
        "emu_call",
        json!({"function":"dispatch","args":["3","7"]}),
    );
    assert!(t.contains("indirect jumps and calls seen"), "{t}");
    let (t, err) = call(
        &mut s,
        "emu_call",
        json!({"function":"dispatch","args":["nonsense"]}),
    );
    assert!(err && t.contains("bad argument"), "{t}");
}

#[test]
fn library_calls_are_run_as_models_and_listed() {
    for file in ["hello_x64.elf", "hello_arm64.elf", "hello_rv64.elf"] {
        let mut s = server(file, Options::default());
        let t = ok(
            &mut s,
            "emu_call",
            json!({"function":"main","args":["1","0"]}),
        );
        assert!(t.contains("returned 0x1 (1)"), "{file}: {t}");
        assert!(
            t.contains("puts(\"usage: hello <password>\""),
            "{file}: {t}"
        );
        assert!(t.contains("usage: hello <password>"), "{file}: {t}");
    }
    // one argument is a pointer to a string that the program reads with strlen and prints
    let mut s = server("hello_x64.elf", Options::default());
    let t = ok(&mut s, "emu_call", json!({"function":"fib","args":["6"]}));
    assert!(!t.contains("library functions"), "{t}");
}

#[test]
fn observed_targets_are_kept_only_when_asked_and_can_be_forgotten() {
    let mut s = server("switch_arm64.elf", Options::default());
    let t = ok(
        &mut s,
        "emu_call",
        json!({"function":"dispatch","args":["3","7"]}),
    );
    assert!(!t.contains("recorded"), "{t}");
    assert_eq!(
        ok(&mut s, "observed_targets", json!({})),
        "no observed targets"
    );

    // a switch through a table that the analysis resolved: the targets are known, and are
    // kept as observed all the same
    let t = ok(
        &mut s,
        "emu_call",
        json!({"function":"dispatch","args":["3","7"],"record":true}),
    );
    assert!(t.contains("recorded 1 observed targets"), "{t}");
    let t = ok(&mut s, "observed_targets", json!({"function":"dispatch"}));
    assert!(
        t.contains("hints, not proof") && t.contains("dispatch+"),
        "{t}"
    );
    let t = ok(&mut s, "observed_targets", json!({"clear":true}));
    assert!(
        t.contains("forgot the observed targets of 1 instructions"),
        "{t}"
    );
    assert_eq!(
        ok(&mut s, "observed_targets", json!({})),
        "no observed targets"
    );
}

#[test]
fn a_source_tree_is_scanned_and_read() {
    let svc = Service::new();
    let text = format!("import os\nos.system(input())\n# {}\n", "é".repeat(600));
    svc.open_bytes("app.py", text.into(), &RawOptions::default())
        .unwrap();
    let mut s = Server::new(svc, Options::default());
    let t = ok(&mut s, "info", json!({}));
    assert!(
        t.contains("source tree, 1 files") && t.contains("app.py"),
        "{t}"
    );
    let t = ok(&mut s, "vulns", json!({}));
    assert!(t.contains("1 findings in source files"), "{t}");
    assert!(
        t.contains("CWE-78") && t.contains("at app.py:2:1 in"),
        "{t}"
    );
    let t = ok(
        &mut s,
        "source",
        json!({ "path": "app.py", "start": 2, "count": 1 }),
    );
    assert_eq!(t, "app.py  lines 2-2 of 3\n     2  os.system(input())\n");
    let t = ok(&mut s, "source", json!({ "path": "app.py", "start": 3 }));
    assert!(t.ends_with(" ...\n"), "{t}");
    for args in [
        json!({ "path": "app.py", "start": 9 }),
        json!({ "path": "../Cargo.toml" }),
        json!({}),
    ] {
        assert!(call(&mut s, "source", args).1);
    }
    // what needs a program says so
    let (t, err) = call(&mut s, "functions", json!({}));
    assert!(err && t.contains("source tree"), "{t}");
    let (_, err) = call(&mut s, "emu_start", json!({}));
    assert!(err);
}
