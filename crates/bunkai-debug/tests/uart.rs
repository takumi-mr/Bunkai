//! Serial console against a fake device on a pseudo terminal.
// macOS ptys reject the serial ioctls (IOSSIOSPEED: "Not a typewriter"), so the
// fake device only works on Linux; real serial ports are not affected.
#![cfg(target_os = "linux")]

use bunkai_debug::{Console, Endpoint};
use rustix::fs::{Mode, OFlags, open};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{OptionalActions, tcgetattr, tcsetattr};
use std::fs::File;
use std::io::{Read, Write};
use std::time::Duration;

/// Open a pty pair; returns (master, slave path).
fn pty() -> (File, String) {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new())
        .unwrap()
        .to_string_lossy()
        .into_owned();
    // raw mode on the device side so bytes pass unchanged
    let slave = open(&name, OFlags::RDWR | OFlags::NOCTTY, Mode::empty()).unwrap();
    let mut t = tcgetattr(&slave).unwrap();
    t.make_raw();
    tcsetattr(&slave, OptionalActions::Now, &t).unwrap();
    drop(slave);
    (File::from(master), name)
}

#[test]
fn shell_like_device() {
    let (mut dev, path) = pty();
    // the "device": prints a banner, then answers commands
    let mut dev_w = dev.try_clone().unwrap();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        dev_w
            .write_all(b"U-Boot 2024.01\r\nHit any key to stop autoboot\r\n=> ")
            .unwrap();
        let mut buf = [0u8; 256];
        let mut line = Vec::new();
        loop {
            let Ok(n) = dev.read(&mut buf) else { return };
            if n == 0 {
                return;
            }
            for &b in &buf[..n] {
                if b == b'\r' || b == b'\n' {
                    if line == b"version" {
                        dev_w
                            .write_all(b"\r\nU-Boot 2024.01 (test)\r\n=> ")
                            .unwrap();
                    }
                    line.clear();
                } else {
                    line.push(b);
                }
            }
        }
    });

    let t = Endpoint::parse(&format!("{path}@115200"))
        .unwrap()
        .open()
        .expect("open pty");
    let mut c = Console::open(t).unwrap();
    let banner = c.expect(r"=> $", Duration::from_secs(5)).unwrap();
    assert_eq!(banner.matched, Some(true));
    assert!(banner.text.contains("U-Boot 2024.01"));

    c.write(b"version\r").unwrap();
    let out = c.expect(r"\(test\)", Duration::from_secs(5)).unwrap();
    assert_eq!(out.matched, Some(true));
    let rest = c
        .read(Duration::from_secs(2), Duration::from_millis(100))
        .unwrap();
    assert!(rest.text.contains("=>"));

    let none = c.expect("never", Duration::from_millis(200)).unwrap();
    assert_eq!(none.matched, Some(false));
}
