//! Serial console against a fake device on a pseudo terminal.
// macOS ptys reject the serial ioctls (IOSSIOSPEED: "Not a typewriter"), so the
// fake device only works on Linux; real serial ports are not affected.
#![cfg(target_os = "linux")]

use bunkai_debug::{Console, Endpoint};
use std::ffi::CStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::time::Duration;

/// Open a pty pair; returns (master, slave path).
fn pty() -> (File, String) {
    unsafe {
        let (mut m, mut s) = (0, 0);
        assert_eq!(
            libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            0
        );
        let name = CStr::from_ptr(libc::ttyname(s))
            .to_string_lossy()
            .into_owned();
        // raw mode on the device side so bytes pass unchanged
        let mut t: libc::termios = std::mem::zeroed();
        libc::tcgetattr(s, &mut t);
        libc::cfmakeraw(&mut t);
        libc::tcsetattr(s, libc::TCSANOW, &t);
        libc::close(s);
        (File::from_raw_fd(m), name)
    }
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
