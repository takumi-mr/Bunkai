use bunkai_service::project::{Project, Role};
use bunkai_service::{RawOptions, Service};
use std::path::PathBuf;

const APK: &[u8] = include_bytes!("../../../samples/android/sample.apk");
const SO: &str = "lib/x86_64/libgreet.so";

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bunkai-projapk-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("app.apk"), APK).unwrap();
    dir
}

fn arch(svc: &Service) -> String {
    serde_json::to_value(svc.info().unwrap().arch)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn the_native_libraries_of_an_apk_are_files_of_the_project() {
    let work = workdir("members");
    let dir = work.join("proj");
    let mut p = Project::create(&dir).unwrap();
    p.add(
        &work.join("app.apk"),
        Role::Binary,
        None,
        RawOptions::default(),
    )
    .unwrap();
    assert!(
        p.add(
            &work.join("app.apk"),
            Role::Binary,
            None,
            RawOptions::default()
        )
        .is_err()
    );

    let p = Project::open(&dir).unwrap();
    let files: Vec<_> = p
        .files()
        .iter()
        .map(|e| (e.id.as_str(), e.member.as_deref()))
        .collect();
    assert_eq!(
        files,
        [
            ("app.apk", None),
            ("app.apk!lib_x86_64_libgreet.so", Some(SO))
        ]
    );
    let lib = p.entry("app.apk!lib_x86_64_libgreet.so").unwrap();
    assert_eq!(lib.role, Role::Binary);
    assert!(
        p.display_path(lib)
            .ends_with("app.apk!/lib/x86_64/libgreet.so")
    );
    assert!(p.replace(&lib.id, &work.join("app.apk")).is_err());

    // analysing the library, and keeping what is learnt about it in the project
    let c = p.analyze(&lib.id).unwrap();
    assert_eq!(c.arch.to_lowercase(), "x86_64");
    assert!(p.cached(lib).is_some());
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn switching_inside_the_package_stays_in_the_project() {
    let work = workdir("switch");
    let dir = work.join("proj");
    let mut p = Project::create(&dir).unwrap();
    p.add(
        &work.join("app.apk"),
        Role::Binary,
        None,
        RawOptions::default(),
    )
    .unwrap();

    let svc = Service::new();
    svc.open_path(&dir.to_string_lossy(), &RawOptions::default())
        .unwrap();
    assert_eq!(arch(&svc), "dalvik");
    assert_eq!(svc.package().unwrap().current, None);

    svc.package_select(Some(SO)).unwrap();
    assert_eq!(arch(&svc), "x86_64");
    assert_eq!(svc.package().unwrap().current.as_deref(), Some(SO));
    assert!(svc.info().unwrap().persistent);
    let ws = svc.workspace().unwrap();
    assert_eq!(
        ws.current.as_deref(),
        Some("app.apk!lib_x86_64_libgreet.so")
    );
    assert_eq!(ws.files[1].member.as_deref(), Some(SO));

    svc.package_select(None).unwrap();
    assert_eq!(arch(&svc), "dalvik");
    assert_eq!(svc.workspace().unwrap().current.as_deref(), Some("app.apk"));
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn removing_the_apk_removes_its_libraries_and_keeps_a_file_in_use() {
    let work = workdir("remove");
    let mut p = Project::create(&work.join("proj")).unwrap();
    p.add(
        &work.join("app.apk"),
        Role::Binary,
        None,
        RawOptions::default(),
    )
    .unwrap();
    // one library alone can go; the archive stays for the rest
    let lib = "app.apk!lib_x86_64_libgreet.so";
    assert_eq!(p.remove(lib).unwrap(), [lib]);
    assert_eq!(p.files().len(), 1);
    assert_eq!(p.remove("app.apk").unwrap(), ["app.apk"]);
    assert!(p.files().is_empty());

    let mut p = Project::create(&work.join("proj2")).unwrap();
    p.add(
        &work.join("app.apk"),
        Role::Binary,
        None,
        RawOptions::default(),
    )
    .unwrap();
    assert_eq!(p.remove("app.apk").unwrap().len(), 2);
    assert!(p.files().is_empty());
    std::fs::remove_dir_all(work).unwrap();
}
