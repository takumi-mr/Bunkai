//! Run explicitly against the local containers described in docker/debug/README.md.
use bunkai_debug::{DebugTarget, GdbRemote, StopReason, WatchKind};
use std::time::Duration;

fn check(port: u16, image: u64, addr: u64) -> Result<(), String> {
    let mut target = GdbRemote::connect(&format!("127.0.0.1:{port}"))?;
    // Reject unrelated GDB servers before stepping or writing memory.
    let marker = b"BunkaiDebug";
    assert_eq!(target.read_memory(image + 0x40, marker.len())?, marker);
    // QEMU virt starts in its reset ROM. Step into the sample before testing it.
    let mut before = target.pc()?;
    for _ in 0..16 {
        if before >= image {
            break;
        }
        target.step()?;
        before = target.pc()?;
    }
    assert!(
        (image..image + 64).contains(&before),
        "unexpected PC {before:#x}"
    );
    target.step()?;
    let after = target.pc()?;
    eprintln!(
        "{port}: {:?} {before:#x} -> {after:#x}",
        target.architecture()
    );
    assert_ne!(before, after);
    if port == 3334 {
        assert!(target.monitor("version")?.contains("Open On-Chip Debugger"));
    }
    // Only touch the counter in the bundled sample, and restore it before resuming.
    let saved = target.read_memory(addr, 4)?;
    target.write_memory(addr, &[1, 2, 3, 4])?;
    let observed = target.read_memory(addr, 4);
    target.write_memory(addr, &saved)?;
    assert_eq!(observed?, [1, 2, 3, 4]);

    target.set_watchpoint(addr, 4, WatchKind::Write)?;
    let mut previous: Option<u32> = None;
    for _ in 0..3 {
        let reason = target.cont(Duration::from_secs(3))?;
        assert!(
            matches!(&reason, StopReason::Signal { signal: 5, info, .. }
            if info.iter().any(|(key, val)| key == "watch" && u64::from_str_radix(val,16)==Ok(addr))),
            "{reason:?}"
        );
        let value = u32::from_le_bytes(target.read_memory(addr, 4)?.try_into().unwrap());
        if let Some(last) = previous {
            assert_eq!(value, last.wrapping_add(1));
        }
        previous = Some(value);
    }
    // An explicit step must execute just the store, leaving the point armed.
    let store = target.pc()?;
    target.step()?;
    assert_eq!(target.pc()?, store + if image == 0 { 2 } else { 4 });
    assert_eq!(
        target.read_memory(addr, 4)?,
        previous.unwrap().wrapping_add(1).to_le_bytes()
    );
    target.remove_watchpoint(addr, 4, WatchKind::Write)?;
    target.set_hw_breakpoint(store)?;
    assert!(matches!(
        target.cont(Duration::from_secs(3))?,
        StopReason::Signal { signal: 5, .. }
    ));
    assert_eq!(target.pc()?, store);
    target.remove_breakpoint(store)?;
    target.detach()?;
    Ok(())
}

#[test]
#[ignore = "requires docker/debug arm"]
fn arm() -> Result<(), String> {
    check(3331, 0, 0x2000_0000)
}

#[test]
#[ignore = "requires docker/debug rv32"]
fn rv32() -> Result<(), String> {
    check(3332, 0x8000_0000, 0x8000_0018)
}

#[test]
#[ignore = "requires docker/debug rv64"]
fn rv64() -> Result<(), String> {
    check(3333, 0x8000_0000, 0x8000_0018)
}

#[test]
#[ignore = "requires docker/debug spike"]
fn spike() -> Result<(), String> {
    check(3334, 0x8000_0000, 0x8000_0018)
}

#[test]
#[ignore = "requires docker/debug aarch64"]
fn aarch64() -> Result<(), String> {
    check(3335, 0x4008_0000, 0x4008_0018)
}
