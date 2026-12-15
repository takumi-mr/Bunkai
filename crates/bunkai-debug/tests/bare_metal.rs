//! Run explicitly against the local containers described in docker/debug/README.md.
use bunkai_debug::{DebugTarget, GdbRemote};

fn check(port: u16, image: u64) -> Result<(), String> {
    let mut target = GdbRemote::connect(&format!("127.0.0.1:{port}"))?;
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
    assert_eq!(target.read_memory(image, 4)?.len(), 4);
    target.step()?;
    let after = target.pc()?;
    eprintln!(
        "{port}: {:?} {before:#x} -> {after:#x}",
        target.architecture()
    );
    target.detach()?;
    assert_ne!(before, after);
    Ok(())
}

#[test]
#[ignore = "requires docker/debug arm"]
fn arm() -> Result<(), String> {
    check(3331, 0)
}

#[test]
#[ignore = "requires docker/debug rv32"]
fn rv32() -> Result<(), String> {
    check(3332, 0x8000_0000)
}

#[test]
#[ignore = "requires docker/debug rv64"]
fn rv64() -> Result<(), String> {
    check(3333, 0x8000_0000)
}

#[test]
#[ignore = "requires docker/debug spike"]
fn spike() -> Result<(), String> {
    check(3334, 0x8000_0000)
}
