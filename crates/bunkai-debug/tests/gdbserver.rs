//! End-to-end test against a real gdbserver (skipped when it is not installed
//! or the host cannot run the x86-64 sample).

use bunkai_core::{Binary, LoadOptions, Program};
use bunkai_debug::{DebugTarget, GdbRemote, StopReason};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start() -> Option<(Server, u16)> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
        || Command::new("gdbserver").arg("--version").output().is_err()
    {
        eprintln!("skipping: gdbserver / x86-64 linux not available");
        return None;
    }
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new("gdbserver")
        .arg(format!("127.0.0.1:{port}"))
        .arg(SAMPLE)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    Some((Server(child), port))
}

/// gdbserver accepts exactly one connection, so retry the real one until it listens.
fn connect(port: u16) -> GdbRemote {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match GdbRemote::connect(&format!("127.0.0.1:{port}")) {
            Ok(g) => return g,
            Err(e) if Instant::now() < deadline && e.contains("refused") => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => panic!("connect: {e}"),
        }
    }
}

#[test]
fn break_on_main_read_state_and_run_to_exit() {
    let Some((_srv, port)) = start() else { return };
    let mut g = connect(port);
    assert_eq!(g.architecture().as_deref(), Some("i386:x86-64"));
    assert!(matches!(
        g.stop_reason().unwrap(),
        StopReason::Signal { signal: 5, .. }
    ));

    let prog = Program::analyze(
        Binary::load(
            SAMPLE,
            std::fs::read(SAMPLE).unwrap(),
            &LoadOptions::default(),
        )
        .unwrap(),
    )
    .unwrap();
    let main = prog
        .functions
        .values()
        .find(|f| f.name == "main")
        .unwrap()
        .addr;
    let bias = g.load_bias(prog.bin.info.entry).expect("auxv");
    let main_rt = (main as i64 + bias) as u64;

    g.set_breakpoint(main_rt).unwrap();
    let stop = g.cont(Duration::from_secs(10)).unwrap();
    assert!(
        matches!(stop, StopReason::Signal { signal: 5, .. }),
        "{stop:?}"
    );
    assert_eq!(g.pc().unwrap(), main_rt);

    let regs = g.registers().unwrap();
    assert!(
        regs.iter()
            .any(|r| r.name == "rsp" && r.value.unwrap_or(0) != 0)
    );
    assert!(g.core_register_names().contains(&"rax".to_string()));

    // memory at pc matches the file bytes
    let mem = g.read_memory(main_rt, 8).unwrap();
    assert_eq!(mem, prog.bin.read(main, 8).unwrap());

    g.remove_breakpoint(main_rt).unwrap();
    g.step().unwrap();
    assert_ne!(g.pc().unwrap(), main_rt);

    let end = g.cont(Duration::from_secs(10)).unwrap();
    // no argument given: the sample prints its usage and returns 1
    assert_eq!(end, StopReason::Exited { code: 1 });
}
