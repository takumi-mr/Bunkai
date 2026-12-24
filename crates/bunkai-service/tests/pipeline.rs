//! The pipeline that opening a file runs, as the service reports it.

use bunkai_service::types::PipelineStatus;
use bunkai_service::{RawOptions, Service};

fn sample(name: &str) -> String {
    format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn opening_a_file_leaves_the_time_of_each_step() {
    let svc = Service::new();
    assert!(svc.pipeline().nodes.is_empty());
    svc.open_path(&sample("hello_x64.elf"), &RawOptions::default())
        .unwrap();
    let s = svc.pipeline();
    assert!(!s.busy && !s.cancelling);
    assert!(s.label.ends_with("hello_x64.elf"), "{}", s.label);
    assert_eq!(s.nodes[0].id, "load");
    assert!(
        s.nodes.iter().all(|n| n.status == PipelineStatus::Done),
        "{:?}",
        s.nodes
            .iter()
            .map(|n| (&n.id, n.status))
            .collect::<Vec<_>>()
    );
    assert!(s.nodes.iter().all(|n| n.elapsed_ms.is_some()));
    assert!(s.nodes.iter().any(|n| n.id == "functions"));
}

#[test]
fn a_new_file_starts_a_new_pipeline() {
    let svc = Service::new();
    svc.open_path(&sample("hello_x64.elf"), &RawOptions::default())
        .unwrap();
    svc.open_path(&sample("hello_arm64.elf"), &RawOptions::default())
        .unwrap();
    assert!(svc.pipeline().label.ends_with("hello_arm64.elf"));
}

#[test]
fn a_file_that_cannot_be_read_fails_at_the_load_step() {
    let svc = Service::new();
    let e = svc
        .open_bytes("junk.bin", vec![0; 3], &RawOptions::default())
        .err();
    assert!(
        e.is_some()
            || svc
                .pipeline()
                .nodes
                .iter()
                .any(|n| n.status != PipelineStatus::Done)
    );
    let s = svc.pipeline();
    assert!(!s.busy, "a failed job ends");
}

#[test]
fn stopping_with_no_job_changes_nothing() {
    let svc = Service::new();
    let s = svc.cancel();
    assert!(!s.busy && !s.cancelling);
}

fn wait_for(svc: &Service, id: &str, status: PipelineStatus) -> bool {
    for _ in 0..600 {
        if svc
            .pipeline()
            .nodes
            .iter()
            .any(|n| n.id == id && n.status == status)
        {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

#[test]
fn the_decompiler_is_prepared_after_the_file_is_open() {
    if bunkai_llvm::opt::backend().is_none() {
        eprintln!("skipped: LLVM opt not found");
        return;
    }
    let svc = Service::with_background_decompile();
    svc.open_path(&sample("hello_x64.elf"), &RawOptions::default())
        .unwrap();
    // the node is there at once, and the open call did not wait for it
    let node = svc
        .pipeline()
        .nodes
        .into_iter()
        .find(|n| n.id == "decompile");
    assert!(node.is_some());
    // a function can be shown while it is prepared, and after
    let main = svc
        .functions()
        .unwrap()
        .into_iter()
        .find(|f| f.name.as_deref() == Some("main"))
        .unwrap();
    let before = svc.decompile(&main.addr).unwrap();
    assert!(before.c.contains("main"));
    assert!(wait_for(&svc, "decompile", PipelineStatus::Done));
    let after = svc.decompile(&main.addr).unwrap();
    assert!(after.c.contains("main"));
}

#[test]
fn the_preparation_can_be_stopped() {
    if bunkai_llvm::opt::backend().is_none() {
        eprintln!("skipped: LLVM opt not found");
        return;
    }
    let svc = Service::with_background_decompile();
    svc.open_path(&sample("hello_x64.elf"), &RawOptions::default())
        .unwrap();
    let s = svc.cancel();
    // either it was stopped, or it had finished already
    let node = s.nodes.iter().find(|n| n.id == "decompile").unwrap();
    assert!(matches!(
        node.status,
        PipelineStatus::Cancelled | PipelineStatus::Done
    ));
    // the functions can still be decompiled one by one
    let main = svc
        .functions()
        .unwrap()
        .into_iter()
        .find(|f| f.name.as_deref() == Some("main"))
        .unwrap();
    assert!(svc.decompile(&main.addr).is_ok());
}

#[test]
fn a_scan_is_a_step_of_the_pipeline() {
    let svc = Service::new();
    svc.open_path(&sample("hello_x64.elf"), &RawOptions::default())
        .unwrap();
    // without LLVM the lifted IR is not there, and the scan reports nothing: the step still ran
    let report = svc.vulns(None, None, None).unwrap();
    assert!(!report.stopped);
    let p = svc.pipeline();
    assert_eq!(p.nodes.len(), 1);
    assert_eq!(p.nodes[0].id, "scan");
    assert_eq!(p.nodes[0].status, PipelineStatus::Done);
    assert!(
        p.nodes[0]
            .progress
            .as_ref()
            .is_some_and(|x| x.done == x.total)
    );
}
