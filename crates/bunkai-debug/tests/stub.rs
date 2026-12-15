//! A scripted GDB stub: checks the packets for stubs that differ from gdbserver
//! (no `vCont`, threads only through `qfThreadInfo`, no hardware watchpoints).

use bunkai_debug::{DebugTarget, GdbRemote, Point, WatchKind};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

fn read_packet(s: &mut (impl Read + Write)) -> Option<String> {
    let mut b = [0u8; 1];
    loop {
        s.read_exact(&mut b).ok()?;
        if b[0] == b'$' {
            break;
        }
    }
    let mut body = vec![];
    loop {
        s.read_exact(&mut b).ok()?;
        if b[0] == b'#' {
            break;
        }
        body.push(b[0]);
    }
    let mut sum = [0u8; 2];
    s.read_exact(&mut sum).ok()?;
    s.write_all(b"+").ok()?;
    Some(String::from_utf8_lossy(&body).into_owned())
}

fn send(s: &mut (impl Read + Write), data: &str) {
    let sum = data.bytes().fold(0u8, |a, b| a.wrapping_add(b));
    s.write_all(format!("${data}#{sum:02x}").as_bytes())
        .unwrap();
    let mut ack = [0u8; 1];
    s.read_exact(&mut ack).unwrap();
}

/// A stub with two threads (`1` and `2`) that knows no `vCont` and no `Z2`.
fn stub(log: Arc<Mutex<Vec<String>>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut b = [0u8; 1];
        s.read_exact(&mut b).unwrap(); // the initial `+`
        let mut sent_first = false;
        while let Some(p) = read_packet(&mut s) {
            log.lock().unwrap().push(p.clone());
            let reply = match p.as_str() {
                _ if p.starts_with("qSupported") => "PacketSize=400".to_string(),
                "?" => "T05thread:1;".into(),
                "vCont?" => String::new(),
                "qfThreadInfo" if !sent_first => {
                    sent_first = true;
                    "m1,2".into()
                }
                "qsThreadInfo" => "l".into(),
                "Hg2" | "Hc2" | "Hc0" | "Hc1" => "OK".into(),
                _ if p.starts_with("Z1,") || p.starts_with("z1,") => "OK".into(),
                _ if p.starts_with("Z2,") => String::new(),
                // registers: pc of the selected thread is not needed for this script
                "g" => "E01".into(),
                "s" | "c" => "T05thread:2;".into(),
                _ => String::new(),
            };
            send(&mut s, &reply);
        }
    });
    port
}

#[test]
fn threads_and_points_on_a_stub_without_vcont() {
    let log = Arc::new(Mutex::new(vec![]));
    let port = stub(log.clone());
    let mut g = GdbRemote::connect(&format!("127.0.0.1:{port}")).unwrap();

    let threads = g.threads().unwrap();
    assert_eq!(
        threads
            .iter()
            .map(|t| (t.id.as_str(), t.current))
            .collect::<Vec<_>>(),
        vec![("1", true), ("2", false)]
    );

    // a step of the selected thread names it with `Hc`
    g.select_thread("2").unwrap();
    g.step().unwrap();
    let packets = log.lock().unwrap().clone();
    let tail: Vec<&str> = packets.iter().rev().take(3).map(String::as_str).collect();
    assert_eq!(tail, vec!["s", "Hc2", "g"], "{packets:?}");

    // a continue lets every thread run
    g.cont(std::time::Duration::from_secs(5)).unwrap();
    let packets = log.lock().unwrap().clone();
    assert_eq!(packets[packets.len() - 2..], ["Hc0", "c"], "{packets:?}");

    // hardware breakpoints are `Z1`; a stub without `Z2` says so
    g.set_hw_breakpoint(0x800_0100).unwrap();
    assert!(log.lock().unwrap().contains(&"Z1,8000100,4".to_string()));
    assert_eq!(
        g.points(),
        vec![Point::Breakpoint {
            addr: 0x800_0100,
            hardware: true
        }]
    );
    let e = g
        .set_watchpoint(0x2000_0000, 4, WatchKind::Write)
        .unwrap_err();
    assert!(
        e.contains("write watchpoint") && e.contains("not supported"),
        "{e}"
    );
    assert_eq!(g.points().len(), 1);
}

/// Exercise serial RSP and monitor output without assuming a particular probe firmware.
#[cfg(target_os = "linux")]
#[test]
fn serial_monitor_over_pty() {
    use serialport::{SerialPort, TTYPort};
    let (mut device, slave) = TTYPort::pair().unwrap();
    device
        .set_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let path = slave.name().unwrap();
    let server = std::thread::spawn(move || {
        while let Some(packet) = read_packet(&mut device) {
            match packet.as_str() {
                p if p.starts_with("qSupported") => send(&mut device, "PacketSize=400"),
                "?" => send(&mut device, "S05"),
                "qRcmd,76657273696f6e" => {
                    send(&mut device, "O70726f62650a");
                    send(&mut device, "OK");
                }
                "D" => {
                    send(&mut device, "OK");
                    // Keep the PTY master alive until join, after detach has
                    // flushed the final ACK on the slave.
                    return device;
                }
                _ => send(&mut device, ""),
            }
        }
        panic!("serial connection closed before detach");
    });
    let mut target = GdbRemote::connect(&format!("serial:{path}@115200")).unwrap();
    assert_eq!(target.monitor("version").unwrap(), "probe\n");
    target.detach().unwrap();
    server.join().unwrap();
}

#[test]
fn watchpoint_resume_respects_access_timing() {
    for (arch, step_over) in [
        ("aarch64", true),
        ("riscv:rv64", true),
        ("i386:x86-64", false),
        ("arm", false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_nodelay(true).unwrap();
            let mut first = true;
            let mut events = vec![];
            while let Some(p) = read_packet(&mut s) {
                let reply = match p.as_str() {
                    _ if p.starts_with("qSupported") => "qXfer:features:read+".to_string(),
                    _ if p.starts_with("qXfer:features:read:") => {
                        format!("l<target><architecture>{arch}</architecture></target>")
                    }
                    "?" => "S05".into(),
                    "c" if first => {
                        first = false;
                        "T05watch:1002;".into()
                    }
                    "s" | "c" => {
                        events.push(p);
                        "S05".into()
                    }
                    _ if p.starts_with('Z') || p.starts_with('z') => {
                        if !first {
                            events.push(p);
                        }
                        "OK".into()
                    }
                    "D" => {
                        send(&mut s, "OK");
                        break;
                    }
                    _ => String::new(),
                };
                send(&mut s, &reply);
            }
            events
        });
        let mut target = GdbRemote::connect(&endpoint).unwrap();
        for addr in [0x1000, 0x2000] {
            target.set_watchpoint(addr, 4, WatchKind::Write).unwrap();
        }
        for _ in 0..2 {
            target.cont(std::time::Duration::from_secs(3)).unwrap();
        }
        target.detach().unwrap();
        let expected = if step_over {
            vec!["z2,1000,4", "s", "Z2,1000,4", "c"]
        } else {
            vec!["c"]
        };
        assert_eq!(server.join().unwrap(), expected, "{arch}");
    }
}
