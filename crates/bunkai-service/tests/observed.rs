//! Where indirect jumps went in runs of the emulator, kept as hints on the CFG.

use bunkai_service::{RawOptions, Service};

fn open() -> Service {
    let svc = Service::new();
    let path = format!(
        "{}/../../samples/switch_arm64.elf",
        env!("CARGO_MANIFEST_DIR")
    );
    svc.open_path(&path, &RawOptions::default()).unwrap();
    svc
}

fn dispatch(svc: &Service) -> String {
    svc.resolve("dispatch").unwrap().addr
}

fn parse(a: &str) -> u64 {
    u64::from_str_radix(a.trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn an_observed_target_shows_as_a_hint_and_not_as_a_successor() {
    let svc = open();
    let f = svc.function(&dispatch(&svc)).unwrap();
    let (jump_block, jump) = f
        .blocks
        .iter()
        .find_map(|b| {
            let i = b
                .insns
                .iter()
                .find(|i| format!("{:?}", i.f) == "IndirectJump")?;
            Some((b, i))
        })
        .expect("dispatch ends in an indirect jump");
    let site = parse(&jump.a);
    // a block of the function that the jump does not lead to (as far as the analysis knows)
    let other = f
        .blocks
        .iter()
        .map(|b| &b.start)
        .find(|s| !jump_block.succs.contains(s))
        .expect("another block");

    let r = svc.record_observed(&[(site, parse(other))]).unwrap();
    assert_eq!((r.added, r.ignored), (1, 0));
    let f = svc.function(&dispatch(&svc)).unwrap();
    let block = f
        .blocks
        .iter()
        .find(|b| b.start == jump_block.start)
        .unwrap();
    assert_eq!(&block.observed, std::slice::from_ref(other));
    assert!(
        !block.succs.contains(other),
        "the analysis result is not changed"
    );
    let insn = block.insns.iter().find(|i| i.a == jump.a).unwrap();
    assert_eq!(insn.ob.iter().map(|n| &n.addr).collect::<Vec<_>>(), [other]);

    // the same hint again adds nothing
    assert_eq!(
        svc.record_observed(&[(site, parse(other))]).unwrap().added,
        0
    );
    assert_eq!(svc.observed(Some(&dispatch(&svc))).unwrap().len(), 1);
    assert_eq!(svc.clear_observed(Some(&dispatch(&svc))).unwrap(), 1);
    assert!(svc.observed(None).unwrap().is_empty());
    let f = svc.function(&dispatch(&svc)).unwrap();
    assert!(f.blocks.iter().all(|b| b.observed.is_empty()));
}

#[test]
fn what_is_no_use_as_a_hint_is_ignored() {
    let svc = open();
    let f = svc.function(&dispatch(&svc)).unwrap();
    let plain = parse(&f.blocks[0].insns[0].a);
    let code = parse(&f.blocks[0].start);
    // an instruction that is not an indirect jump, and a target that is not code
    let r = svc
        .record_observed(&[(plain, code), (parse("0x1"), code)])
        .unwrap();
    assert_eq!((r.added, r.ignored), (0, 2));
    assert!(svc.observed(None).unwrap().is_empty());
}
