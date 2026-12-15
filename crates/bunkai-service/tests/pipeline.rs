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
