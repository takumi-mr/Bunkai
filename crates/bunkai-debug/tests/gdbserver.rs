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
                std::thread::sleep(Duration::from_millis(50));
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

#[test]
fn hardware_breakpoint_watchpoint_and_threads() {
    use bunkai_debug::{Point, WatchKind};
    let Some((_srv, port)) = start() else { return };
    let mut g = connect(port);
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
    let main_rt = (main as i64 + g.load_bias(prog.bin.info.entry).unwrap()) as u64;

    // a single-threaded process: one thread, the current one
    let threads = g.threads().unwrap();
    assert_eq!(threads.len(), 1, "{threads:?}");
    assert!(threads[0].current);
    g.select_thread(&threads[0].id).unwrap();

    g.set_hw_breakpoint(main_rt).unwrap();
    assert_eq!(
        g.points(),
        vec![Point::Breakpoint {
            addr: main_rt,
            hardware: true
        }]
    );
    let stop = g.cont(Duration::from_secs(10)).unwrap();
    assert!(
        matches!(stop, StopReason::Signal { signal: 5, .. }),
        "{stop:?}"
    );
    assert_eq!(g.pc().unwrap(), main_rt);
    g.remove_breakpoint(main_rt).unwrap();

    // main starts with `endbr64; push rbx`: the push writes the slot below rsp
    let rsp = g
        .registers()
        .unwrap()
        .iter()
        .find(|r| r.name == "rsp")
        .and_then(|r| r.value)
        .unwrap();
    g.set_watchpoint(rsp - 8, 8, WatchKind::Write).unwrap();
    let stop = g.cont(Duration::from_secs(10)).unwrap();
    let StopReason::Signal {
        signal: 5, info, ..
    } = &stop
    else {
        panic!("{stop:?}")
    };
    let hit = info
        .iter()
        .find(|(k, _)| k == "watch")
        .expect("watch reason");
    assert_eq!(u64::from_str_radix(&hit.1, 16).unwrap(), rsp - 8);
    g.remove_watchpoint(rsp - 8, 8, WatchKind::Write).unwrap();
    assert!(g.points().is_empty());

    let end = g.cont(Duration::from_secs(10)).unwrap();
    assert_eq!(end, StopReason::Exited { code: 1 });
}

/// Two threads: list them, switch to the worker, and read its own registers.
#[test]
fn threads_can_be_listed_and_selected() {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
        || Command::new("gdbserver").arg("--version").output().is_err()
    {
        eprintln!("skipping: gdbserver / x86-64 linux not available");
        return;
    }
    let dir = std::env::temp_dir().join(format!("bunkai-threads-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("t.c");
    let exe = dir.join("t");
    // the worker parks in a known function with a marker in a callee-saved register
    std::fs::write(
        &src,
        r#"#include <pthread.h>
#include <unistd.h>
volatile int ready;
__attribute__((noinline)) void parked(void) { for (;;) pause(); }
void *worker(void *a) { (void)a; ready = 1; parked(); return 0; }
__attribute__((noinline)) void checkpoint(void) { __asm__ volatile("" ::: "memory"); }
int main(void) { pthread_t t; pthread_create(&t, 0, worker, 0); while (!ready) usleep(1000); checkpoint(); return 0; }
"#,
    )
    .unwrap();
    let ok = Command::new("cc")
        .args(["-O1", "-g0", "-pthread", "-o"])
        .arg(&exe)
        .arg(&src)
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("skipping: no C compiler");
        return;
    }
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let _srv = Server(
        Command::new("gdbserver")
            .arg(format!("127.0.0.1:{port}"))
            .arg(&exe)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut g = connect(port);
    let bin = std::fs::read(&exe).unwrap();
    let prog = Program::analyze(
        Binary::load(exe.to_str().unwrap(), bin, &LoadOptions::default()).unwrap(),
    )
    .unwrap();
    let addr = |name: &str| {
        prog.functions
            .values()
            .find(|f| f.name == name)
            .unwrap()
            .addr
    };
    let bias = g.load_bias(prog.bin.info.entry).unwrap();
    let checkpoint = (addr("checkpoint") as i64 + bias) as u64;
    g.set_breakpoint(checkpoint).unwrap();
    let stop = g.cont(Duration::from_secs(10)).unwrap();
    let StopReason::Signal {
        signal: 5,
        thread: Some(main_thread),
        ..
    } = stop
    else {
        panic!("{stop:?}")
    };
    assert_eq!(g.pc().unwrap(), checkpoint);

    let threads = g.threads().unwrap();
    assert_eq!(threads.len(), 2, "{threads:?}");
    let current: Vec<_> = threads.iter().filter(|t| t.current).collect();
    assert_eq!(current.len(), 1, "{threads:?}");
    let worker = threads.iter().find(|t| !t.current).unwrap();
    assert_ne!(worker.id, main_thread);

    // the worker's pc is not the breakpoint: it is blocked in the kernel
    g.select_thread(&worker.id).unwrap();
    assert_ne!(g.pc().unwrap(), checkpoint);
    assert!(
        g.threads()
            .unwrap()
            .iter()
            .any(|t| t.current && t.id == worker.id)
    );

    // back to main; continuing resumes both threads, and the process ends
    g.select_thread(&main_thread).unwrap();
    assert_eq!(g.pc().unwrap(), checkpoint);
    g.remove_breakpoint(checkpoint).unwrap();
    let end = g.cont(Duration::from_secs(10)).unwrap();
    assert_eq!(end, StopReason::Exited { code: 0 });
    let _ = std::fs::remove_dir_all(&dir);
}
