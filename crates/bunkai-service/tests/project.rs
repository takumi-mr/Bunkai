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
    assert_eq!(p.cached(p.entry(&id).unwrap()), Some(first.clone()));
    let snapshot = work.join("proj/cache/app.elf.analysis.msgpack");
    // A project created by an older release only has the summary.
    std::fs::remove_file(&snapshot).unwrap();
    assert_eq!(p.analyze(&id).unwrap(), first);
    assert!(snapshot.is_file());

    let mut data = std::fs::read(work.join("app.elf")).unwrap();
    *data.last_mut().unwrap() ^= 1;
    std::fs::write(work.join("app.elf"), data).unwrap();
    assert!(p.cached(p.entry(&id).unwrap()).is_none());
    assert_ne!(p.analyze(&id).unwrap().sha256, first.sha256);
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn reopening_uses_the_snapshot_and_rebuilds_it_when_corrupt() {
    let work = workdir("snapshot");
    let dir = work.join("proj");
    let mut project = Project::create(&dir).unwrap();
    add(&mut project, &work.join("app.elf"), Role::Binary, None).unwrap();
    let open = || {
        let svc = Service::new();
        svc.open_path(dir.to_str().unwrap(), &RawOptions::default())
            .unwrap();
        svc
    };
    let cold = open();
    let snapshot = dir.join("cache/app.elf.analysis.msgpack");
    let marked = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&snapshot)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(marked))
        .unwrap();

    let warm = open();
    assert_eq!(
        std::fs::metadata(&snapshot).unwrap().modified().unwrap(),
        marked
    );
    assert_eq!(json(cold.functions()), json(warm.functions()));
    // symbols added by signature identification are restored with the snapshot
    assert_eq!(json(cold.symbols()), json(warm.symbols()));
    assert_eq!(json(cold.info()), json(warm.info()));
    // An address inside the function also exercises the restored instruction index.
    assert_eq!(json(cold.function("0x118a")), json(warm.function("0x118a")));
    assert_eq!(json(cold.xrefs("0x1189")), json(warm.xrefs("0x1189")));

    let mut data = std::fs::read(&snapshot).unwrap();
    *data.last_mut().unwrap() ^= 1;
    std::fs::write(&snapshot, &data).unwrap();
    let repaired = open();
    assert_eq!(
        json(cold.function("0x118a")),
        json(repaired.function("0x118a"))
    );
    assert_ne!(std::fs::read(&snapshot).unwrap(), data);
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn raw_load_options_invalidate_the_snapshot() {
    let work = workdir("raw-options");
    let dir = work.join("proj");
    let binary = work.join("sample.bin");
    std::fs::write(&binary, [0x90, 0xc3]).unwrap();
    let mut project = Project::create(&dir).unwrap();
    let raw = RawOptions {
        arch: Some("x86_64".into()),
        base: Some("0x1000".into()),
        big_endian: false,
    };
    let mut entry = project
        .add(&binary, Role::Binary, None, raw)
        .unwrap()
        .clone();
    let svc = Service::new();
    svc.open_entry(&project, &entry).unwrap();
    assert_eq!(json(svc.function("0x1000"))["addr"], "0x1000");

    entry.raw.base = Some("0x2000".into());
    svc.open_entry(&project, &entry).unwrap();
    assert_eq!(json(svc.function("0x2000"))["addr"], "0x2000");
    assert!(svc.function("0x1000").is_err());
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn a_project_can_open_with_an_unavailable_cache_directory() {
    let work = workdir("no-cache");
    let dir = work.join("proj");
    let mut project = Project::create(&dir).unwrap();
    add(&mut project, &work.join("app.elf"), Role::Binary, None).unwrap();
    std::fs::write(dir.join("cache"), b"not a directory").unwrap();
    let svc = Service::new();
    svc.open_path(dir.to_str().unwrap(), &RawOptions::default())
        .unwrap();
    assert!(svc.function("0x1189").is_ok());
    assert_eq!(
        std::fs::read(dir.join("cache")).unwrap(),
        b"not a directory"
    );
    assert!(project.analyze("app.elf").is_err());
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

#[test]
fn removing_a_file_takes_its_debug_files_and_state_with_it() {
    let work = workdir("remove");
    let mut p = Project::create(&work.join("proj")).unwrap();
    let dir = p.dir();
    // a copy the project holds, and a file it only refers to
    let held = p
        .import(&work.join("app.elf"), None, RawOptions::default())
        .unwrap()
        .id
        .clone();
    std::fs::create_dir(work.join("lib")).unwrap();
    std::fs::copy(SAMPLE, work.join("lib/ref.elf")).unwrap();
    let referred = add(&mut p, &work.join("lib/ref.elf"), Role::Library, None).unwrap();
    p.analyze(&held).unwrap();
    std::fs::write(work.join("app.dbg"), b"debug").unwrap();
    add(&mut p, &work.join("app.dbg"), Role::Debug, Some(&held)).unwrap();
    assert!(dir.join("cache").read_dir().unwrap().count() > 0);
    assert!(dir.join(&held).is_file());

    assert!(p.remove("nothing").is_err());
    let gone = p.remove(&held).unwrap();
    assert_eq!(gone, [held.clone(), "app.dbg".to_string()]);
    assert!(!dir.join(&held).exists());
    assert_eq!(dir.join("cache").read_dir().unwrap().count(), 0);
    assert_eq!(Project::open(&dir).unwrap().files().len(), 1);
    // the debug file was outside the project, so it stays where it was
    assert!(work.join("app.dbg").is_file());

    p.remove(&referred).unwrap();
    assert!(work.join("lib/ref.elf").is_file());
    assert!(p.files().is_empty());
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn a_replaced_file_is_analysed_again() {
    let work = workdir("replace");
    let mut p = Project::create(&work.join("proj")).unwrap();
    let id = p
        .import(&work.join("app.elf"), None, RawOptions::default())
        .unwrap()
        .id
        .clone();
    let before = p.analyze(&id).unwrap();
    let other = Path::new(SAMPLE).with_file_name("app_dyn.elf");
    p.replace(&id, &other).unwrap();
    assert_eq!(
        std::fs::read(p.dir().join(&id)).unwrap(),
        std::fs::read(&other).unwrap()
    );
    // the cache described the old bytes
    assert!(p.cached(p.entry(&id).unwrap()).is_none());
    assert_ne!(p.analyze(&id).unwrap().sha256, before.sha256);

    // a file the project does not hold is not overwritten
    let outside = add(&mut p, &other, Role::Library, None).unwrap();
    assert!(p.replace(&outside, &work.join("app.elf")).is_err());
    assert_eq!(
        std::fs::read(&other).unwrap(),
        std::fs::read(Path::new(SAMPLE).with_file_name("app_dyn.elf")).unwrap()
    );
    std::fs::remove_dir_all(work).unwrap();
}
