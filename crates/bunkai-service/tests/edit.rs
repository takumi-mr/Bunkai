//! The user's edits of the functions.

use bunkai_service::types::PipelineStatus;
use bunkai_service::{RawOptions, Service};

fn sample() -> String {
    format!("{}/../../samples/hello_x64.elf", env!("CARGO_MANIFEST_DIR"))
}

fn main_addr(svc: &Service) -> String {
    svc.functions()
        .unwrap()
        .into_iter()
        .find(|f| f.name.as_deref() == Some("main"))
        .unwrap()
        .addr
}

#[test]
fn an_edit_runs_only_the_passes_that_depend_on_the_functions() {
    let svc = Service::new();
    svc.open_bytes(
        "hello",
        std::fs::read(sample()).unwrap(),
        &RawOptions::default(),
    )
    .unwrap();
    let main = main_addr(&svc);
    let before = svc.functions().unwrap().len();

    let r = svc.undefine_function(&main).unwrap();
    assert_eq!(r.functions, before - 1);
    assert!(r.reran.contains(&"xrefs".to_string()), "{:?}", r.reran);
    assert!(!r.reran.contains(&"labels".to_string()));
    // the pipeline shows the edit and what ran after it; the pass that did not is shown so
    let p = svc.pipeline();
    assert_eq!(p.nodes[0].id, "edit");
    assert_eq!(p.nodes[0].status, PipelineStatus::Done);
    assert!(
        p.nodes
            .iter()
            .any(|n| n.id == "xrefs" && n.status == PipelineStatus::Done)
    );
    assert!(svc.functions().unwrap().iter().all(|f| f.addr != main));

    let r = svc.define_function(&main).unwrap();
    assert_eq!(r.functions, before);
    assert!(svc.functions().unwrap().iter().any(|f| f.addr == main));
}

#[test]
fn an_edit_that_cannot_be_made_says_why() {
    let svc = Service::new();
    svc.open_bytes(
        "hello",
        std::fs::read(sample()).unwrap(),
        &RawOptions::default(),
    )
    .unwrap();
    let e = svc.define_function("0x0").unwrap_err();
    assert!(e.to_string().contains("executable"), "{e}");
    assert!(svc.undefine_function("0x1").is_err());
    let p = svc.pipeline();
    assert!(!p.busy);
    assert_eq!(p.nodes[0].status, PipelineStatus::Failed);
}

#[test]
fn the_edits_are_made_again_when_the_file_is_opened_again() {
    let dir = std::env::temp_dir().join(format!("bunkai-edit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("hello");
    std::fs::copy(sample(), &file).unwrap();
    let path = file.to_str().unwrap().to_string();

    let svc = Service::new();
    svc.open_path(&path, &RawOptions::default()).unwrap();
    let main = main_addr(&svc);
    svc.undefine_function(&main).unwrap();
    let count = svc.functions().unwrap().len();

    let again = Service::new();
    again.open_path(&path, &RawOptions::default()).unwrap();
    assert_eq!(again.functions().unwrap().len(), count);
    assert!(again.functions().unwrap().iter().all(|f| f.addr != main));
    let _ = std::fs::remove_dir_all(&dir);
}
