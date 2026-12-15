//! The pipeline that the settings choose. The choice is the process's, so the cases are one test.

use bunkai_service::config::{Config, set};
use bunkai_service::types::PipelineStatus;
use bunkai_service::{RawOptions, Service};

fn open(svc: &Service) {
    // from memory: an edit is kept next to a file that is opened by its path
    let path = format!("{}/../../samples/hello_x64.elf", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(path).unwrap();
    svc.open_bytes("hello_x64.elf", data, &RawOptions::default())
        .unwrap();
}

fn choose(text: &str) {
    set(Config::parse(text).unwrap().pipeline().unwrap());
}

fn status(svc: &Service, id: &str) -> Option<PipelineStatus> {
    svc.pipeline()
        .nodes
        .iter()
        .find(|n| n.id == id)
        .map(|n| n.status)
}

#[test]
fn the_settings_choose_what_runs_when_a_file_is_opened() {
    // fast: the passes, no naming of library functions, no decompiler
    choose("[pipeline]\nprofile = \"fast\"");
    let svc = Service::new();
    open(&svc);
    assert_eq!(status(&svc, "functions"), Some(PipelineStatus::Done));
    assert_eq!(status(&svc, "signatures"), None);
    assert_eq!(status(&svc, "decompile"), None);

    // only some passes: what they need runs, the others are not even in the graph
    choose("[pipeline]\npasses = [\"xrefs\"]\nsignatures = false");
    let svc = Service::new();
    open(&svc);
    let ids: Vec<String> = svc.pipeline().nodes.into_iter().map(|n| n.id).collect();
    assert!(ids.contains(&"xrefs".to_string()) && ids.contains(&"functions".to_string()));
    assert!(!ids.contains(&"thunks".to_string()), "{ids:?}");
    assert!(svc.functions().unwrap().len() > 1);

    // an edit makes again what was made, and not the pass that was left out
    let main = svc
        .functions()
        .unwrap()
        .into_iter()
        .find(|f| f.name.as_deref() == Some("main"))
        .unwrap()
        .addr;
    let r = svc.undefine_function(&main).unwrap();
    assert!(r.reran.contains(&"xrefs".to_string()), "{:?}", r.reran);
    assert!(!r.reran.contains(&"thunks".to_string()), "{:?}", r.reran);

    // eager: the decompiler's preparation is a step of opening
    choose("[pipeline]\nprofile = \"full\"");
    let svc = Service::new();
    open(&svc);
    assert_eq!(status(&svc, "decompile"), Some(PipelineStatus::Done));

    // back to the default for whatever runs after this in the process
    set(Default::default());
    let svc = Service::new();
    open(&svc);
    assert_eq!(status(&svc, "signatures"), Some(PipelineStatus::Done));
    assert_eq!(status(&svc, "decompile"), None);
}
