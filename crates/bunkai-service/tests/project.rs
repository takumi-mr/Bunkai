use bunkai_service::project::{MANIFEST, Project, Role};
use bunkai_service::{RawOptions, Service};
use std::path::{Path, PathBuf};

const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");

/// An empty directory holding a copy of the sample binary.
fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bunkai-project-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(SAMPLE, dir.join("app.elf")).unwrap();
    dir
}

fn add(p: &mut Project, file: &Path, role: Role, of: Option<&str>) -> Result<String, String> {
    p.add(file, role, of, RawOptions::default())
        .map(|e| e.id.clone())
        .map_err(|e| e.message)
}

/// Responses are compared in the JSON form the UI receives.
fn json<T: serde::Serialize>(r: bunkai_service::Result<T>) -> serde_json::Value {
    serde_json::to_value(r.unwrap()).unwrap()
}

#[test]
fn files_are_registered_and_reloaded() {
    let work = workdir("register");
    let dir = work.join("proj");
    let mut p = Project::create(&dir).unwrap();
    assert!(Project::create(&dir).is_err());

    let app = work.join("app.elf");
    assert_eq!(add(&mut p, &app, Role::Binary, None).unwrap(), "app.elf");
    assert!(add(&mut p, &app, Role::Binary, None).is_err());
    // same file name elsewhere
    std::fs::create_dir(work.join("lib")).unwrap();
    std::fs::copy(SAMPLE, work.join("lib/app.elf")).unwrap();
    let lib = add(&mut p, &work.join("lib/app.elf"), Role::Library, None).unwrap();
    assert_eq!(lib, "app.elf-2");

    std::fs::write(work.join("app.dbg"), b"debug").unwrap();
    let dbg = work.join("app.dbg");
    assert!(add(&mut p, &dbg, Role::Debug, None).is_err());
    assert!(add(&mut p, &dbg, Role::Debug, Some("nothing")).is_err());
    add(&mut p, &dbg, Role::Debug, Some("app.elf")).unwrap();

    let p = Project::open(&dir.join(MANIFEST)).unwrap();
    let paths: Vec<&str> = p.files().iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["../app.elf", "../lib/app.elf", "../app.dbg"]);
    assert_eq!(p.main_entry().unwrap().id, "app.elf");
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn analysis_is_cached_until_the_file_changes() {
    let work = workdir("cache");
    let mut p = Project::create(&work.join("proj")).unwrap();
    let id = add(&mut p, &work.join("app.elf"), Role::Binary, None).unwrap();
    assert!(p.cached(p.entry(&id).unwrap()).is_none());

    let first = p.analyze(&id).unwrap();
    assert!(first.functions > 0);
    assert_eq!(p.cached(p.entry(&id).unwrap()), Some(first));

    let mut data = std::fs::read(work.join("app.elf")).unwrap();
    data.push(0);
    std::fs::write(work.join("app.elf"), data).unwrap();
    assert!(p.cached(p.entry(&id).unwrap()).is_none());
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn opening_a_project_keeps_annotations_inside_it() {
    let work = workdir("open");
    let app = work.join("app.elf");
    // annotations made before the project existed come along
    let sidecar = work.join("app.elf.bunkai.json");
    std::fs::write(&sidecar, r#"{"comments": {"4489": "old"}}"#).unwrap();
    let dir = work.join("proj");
    let mut p = Project::create(&dir).unwrap();
    add(&mut p, &app, Role::Binary, None).unwrap();

    let svc = Service::new();
    svc.open_path(dir.to_str().unwrap(), &RawOptions::default())
        .unwrap();
    assert_eq!(json(svc.function("0x1189"))["comment"], "old");
    svc.rename("0x1189", "renamed").unwrap();

    let saved = std::fs::read_to_string(dir.join("files/app.elf/annotations.json")).unwrap();
    assert!(saved.contains("renamed"));
    assert!(
        !std::fs::read_to_string(sidecar)
            .unwrap()
            .contains("renamed")
    );
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn ids_cannot_leave_the_project() {
    let work = workdir("ids");
    std::fs::write(
        work.join(MANIFEST),
        r#"{"version":1,"files":[{"id":"../x","path":"app.elf","role":"binary"}]}"#,
    )
    .unwrap();
    assert!(Project::open(&work).is_err());
    std::fs::remove_dir_all(work).unwrap();
}
