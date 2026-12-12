use bunkai_service::link::{Libraries, link};
use bunkai_service::{RawOptions, Service};
use std::path::{Path, PathBuf};

const SAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples");

/// An empty directory holding copies of the named samples.
fn workdir(name: &str, files: &[&str]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bunkai-link-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for f in files {
        std::fs::copy(Path::new(SAMPLES).join(f), dir.join(f)).unwrap();
    }
    dir
}

fn imports(svc: &Service) -> serde_json::Value {
    serde_json::to_value(svc.symbols().unwrap().imports).unwrap()
}

fn linked<'a>(imports: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    imports
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == name)
        .unwrap_or_else(|| panic!("no import {name}"))
}

#[test]
fn imports_resolve_to_the_library_next_to_the_binary() {
    let dir = workdir("beside", &["app_dyn.elf", "libgreet.so"]);
    let svc = Service::new();
    svc.open_path(
        &dir.join("app_dyn.elf").to_string_lossy(),
        &RawOptions::default(),
    )
    .unwrap();
    let imps = imports(&svc);

    let lib = bunkai_core::Binary::load(
        "libgreet.so",
        std::fs::read(dir.join("libgreet.so")).unwrap(),
        &Default::default(),
    )
    .unwrap();
    for name in ["greet_add", "greet_twice"] {
        let want = lib.exports.iter().find(|e| e.name == name).unwrap().addr;
        let l = &linked(&imps, name)["linked"];
        assert!(l["file"].as_str().unwrap().ends_with("libgreet.so"), "{l}");
        assert_eq!(l["addr"], format!("0x{want:x}"));
    }
    // libc is not in the directory: nothing to connect to
    assert!(linked(&imps, "__libc_start_main")["linked"].is_null());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn without_the_library_nothing_is_linked() {
    let dir = workdir("alone", &["app_dyn.elf"]);
    let svc = Service::new();
    svc.open_path(
        &dir.join("app_dyn.elf").to_string_lossy(),
        &RawOptions::default(),
    )
    .unwrap();
    assert!(linked(&imports(&svc), "greet_add")["linked"].is_null());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_list_of_files_finds_libraries_without_case() {
    let dir = workdir("files", &["app_dyn.elf", "libgreet.so"]);
    let libs = Libraries::Files(vec![dir.join("libgreet.so")]);
    assert!(libs.find("/usr/lib/LIBGREET.SO").is_some());
    assert!(libs.find("libother.so").is_none());

    let bin = bunkai_core::Binary::load(
        "app_dyn.elf",
        std::fs::read(dir.join("app_dyn.elf")).unwrap(),
        &Default::default(),
    )
    .unwrap();
    let links = link(&bin, &libs);
    assert_eq!(links.len(), 2);
    std::fs::remove_dir_all(dir).unwrap();
}
