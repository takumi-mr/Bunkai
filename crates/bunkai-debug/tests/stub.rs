//! A scripted GDB stub: checks the packets for stubs that differ from gdbserver
//! (no `vCont`, threads only through `qfThreadInfo`, no hardware watchpoints).

use bunkai_debug::{DebugTarget, GdbRemote, Point, WatchKind};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

fn read_packet(s: &mut TcpStream) -> Option<String> {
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

fn send(s: &mut TcpStream, data: &str) {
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
