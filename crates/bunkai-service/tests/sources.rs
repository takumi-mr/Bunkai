//! A source tree as the open target (ADR-0068).

use bunkai_service::types::{SourceKind, TargetKind};
use bunkai_service::{ErrorKind, RawOptions, Service};
use std::path::{Path, PathBuf};

const APP: &str = "import os\nos.system(input())\n";
const ELF: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");

/// A directory of its own, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("bunkai-sources-{name}-{}", std::process::id()));
        std::fs::create_dir_all(d.join("pkg")).unwrap();
        Dir(d)
    }
    fn write(&self, file: &str, text: &str) {
        std::fs::create_dir_all(self.0.join(file).parent().unwrap()).unwrap();
        std::fs::write(self.0.join(file), text).unwrap();
    }
    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(svc: &Service, path: &str) {
    svc.open_path(path, &RawOptions::default()).unwrap();
}

/// `rule file:line` of each finding
fn found(svc: &Service) -> Vec<String> {
    svc.vulns(None, None, None)
        .unwrap()
        .findings
        .iter()
        .map(|f| {
            let s = f.location.span.as_ref().unwrap();
            format!("{} {}:{}", f.rule, s.file, s.line)
        })
        .collect()
}

#[test]
fn a_directory_opens_as_a_tree_of_scripts_and_manifests() {
    let d = Dir::new("tree");
    d.write("app.py", APP);
    d.write("pkg/util.py", "x = 1\n");
    d.write("requirements.txt", "flask\n");
    d.write("notes.md", "secret notes\n");
    let svc = Service::new();
    assert_eq!(svc.target().kind, TargetKind::None);
    open(&svc, d.path());
    assert_eq!(svc.target().kind, TargetKind::Sources);
    assert_eq!(svc.target().path.as_deref(), Some(d.path()));
    let t = svc.sources().unwrap();
    let files: Vec<_> = t
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.kind, f.lines))
        .collect();
    assert_eq!(
        files,
        [
            ("app.py", SourceKind::Script, 2),
            ("pkg/util.py", SourceKind::Script, 1),
            ("requirements.txt", SourceKind::Manifest, 1),
        ]
    );
    assert_eq!(svc.source_text("app.py").unwrap().text, APP);
    assert_eq!(found(&svc), ["command-injection app.py:2"]);
    let sarif = svc.vulns_sarif(None, None, None).unwrap();
    assert!(sarif.to_string().contains("app.py"));
}

#[test]
fn only_files_of_the_tree_can_be_read() {
    let d = Dir::new("confined");
    d.write("pkg/app.py", APP);
    d.write("other.py", "x = 1\n");
    d.write("pkg/notes.md", "secret\n");
    let svc = Service::new();
    open(&svc, d.0.join("pkg").to_str().unwrap());
    let outside = d.0.join("other.py");
    for path in [
        "../other.py",
        "notes.md",
        "./app.py",
        "",
        outside.to_str().unwrap(),
    ] {
        let e = svc.source_text(path).unwrap_err();
        assert_eq!(e.kind, ErrorKind::NotFound, "{path}");
    }
}

#[test]
fn a_file_opens_with_the_manifests_next_to_it() {
    let d = Dir::new("file");
    d.write("app.py", "import yaml\nyaml.load(input())\n");
    d.write("other.py", APP);
    d.write("requirements.txt", "pyyaml==6.0\n");
    let svc = Service::new();
    open(&svc, d.0.join("app.py").to_str().unwrap());
    let t = svc.sources().unwrap();
    let files: Vec<_> = t.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(files, ["app.py", "requirements.txt"]);
    assert!(found(&svc).is_empty());
}

#[test]
fn a_scan_reads_the_files_again_and_the_text_follows() {
    let d = Dir::new("again");
    d.write("app.py", APP);
    let svc = Service::new();
    open(&svc, d.path());
    let first = svc.sources().unwrap().revision;
    // nothing changed: the text that a client has is still the one
    assert_eq!(svc.vulns(None, None, None).unwrap().revision, Some(first));
    d.write("app.py", &format!("# a new line\n{APP}"));
    // the snapshot stays until the next scan
    assert_eq!(svc.source_text("app.py").unwrap().text, APP);
    assert_eq!(found(&svc), ["command-injection app.py:3"]);
    let text = svc.source_text("app.py").unwrap();
    assert!(text.revision > first && text.text.starts_with("# a new line"));
    // a tree that went away is an error, and what was read stays
    std::fs::remove_file(d.0.join("app.py")).unwrap();
    assert!(svc.vulns(None, None, None).is_err());
    assert!(svc.source_text("app.py").is_ok());
}

#[test]
fn a_program_and_a_tree_replace_each_other() {
    let d = Dir::new("replace");
    d.write("app.py", APP);
    let elf = std::fs::read(ELF).unwrap();
    let svc = Service::with_background_decompile();
    svc.open_bytes("a.elf", elf.clone(), &RawOptions::default())
        .unwrap();
    assert_eq!(svc.target().kind, TargetKind::Program);
    assert_eq!(svc.sources().unwrap_err().kind, ErrorKind::NotFound);
    open(&svc, d.path());
    let e = svc.functions().err().unwrap();
    assert_eq!(e.kind, ErrorKind::BadRequest);
    assert!(e.message.contains("source tree"), "{}", e.message);
    assert!(svc.rename("0x1000", "x").is_err());
    // naming a function makes no sense here
    assert!(svc.vulns(Some("main"), None, None).is_err());
    svc.open_bytes("a.elf", elf, &RawOptions::default())
        .unwrap();
    assert!(svc.functions().is_ok());
    assert_eq!(svc.vulns(None, None, None).unwrap().revision, None);
    // a target that cannot be opened leaves the open one
    assert!(
        svc.open_path(d.0.join("pkg").to_str().unwrap(), &RawOptions::default())
            .is_err()
    );
    assert_eq!(svc.target().kind, TargetKind::Program);
}

#[test]
fn an_uploaded_script_is_a_tree_of_one_file() {
    let svc = Service::new();
    let raw = RawOptions::default();
    svc.open_bytes("dir\\app.py", APP.into(), &raw).unwrap();
    assert_eq!(found(&svc), ["command-injection app.py:2"]);
    assert!(svc.open_bytes("a.py", vec![0xff, 0xfe], &raw).is_err());
    let large = vec![b'#'; (4 << 20) + 1];
    assert!(svc.open_bytes("a.py", large, &raw).is_err());
    assert!(svc.source_text("app.py").is_ok());
    // with an architecture, the bytes are code
    let code = RawOptions {
        arch: Some("x86_64".into()),
        ..RawOptions::default()
    };
    svc.open_bytes("a.py", vec![0xc3; 16], &code).unwrap();
    assert_eq!(svc.target().kind, TargetKind::Program);
}

/// What the form of the GUI sends when no architecture is chosen.
#[test]
fn an_empty_architecture_is_none() {
    let d = Dir::new("form");
    d.write("app.py", APP);
    let form = RawOptions {
        arch: Some(String::new()),
        base: Some("0x0".into()),
        big_endian: false,
    };
    let app = d.0.join("app.py");
    let svc = Service::new();
    svc.open_path(app.to_str().unwrap(), &form).unwrap();
    assert_eq!(svc.target().kind, TargetKind::Sources);
    svc.open_bytes("app.py", APP.into(), &form).unwrap();
    assert_eq!(svc.target().kind, TargetKind::Sources);
    svc.workspace_create(d.0.join("work").to_str().unwrap())
        .unwrap();
    let w = svc.workspace_add(app.to_str().unwrap(), &form).unwrap();
    assert_eq!(w.files[0].role, "source");
}

#[test]
fn a_directory_of_a_project_is_the_project() {
    let d = Dir::new("project");
    d.write("app.py", APP);
    let svc = Service::new();
    svc.workspace_create(d.path()).unwrap();
    // it has no files: this is the error of the project, not a source tree
    assert!(svc.open_path(d.path(), &RawOptions::default()).is_err());
    assert!(Path::new(d.path()).join("app.py").exists());
}

#[test]
fn a_workspace_refers_to_sources_where_they_are() {
    let d = Dir::new("role");
    d.write("app/main.py", APP);
    d.write("app/lib/util.py", "x = 1\n");
    d.write("empty/readme.txt", "no scripts");
    std::fs::copy(ELF, d.0.join("hello.elf")).unwrap();
    let raw = RawOptions::default();
    let at = |name: &str| d.0.join(name).to_str().unwrap().to_string();
    let svc = Service::new();
    svc.workspace_create(&at("work")).unwrap();

    let w = svc.workspace_add(&at("app"), &raw).unwrap();
    assert_eq!(w.current.as_deref(), Some("app"));
    assert_eq!((w.files.len(), w.files[0].role.as_str()), (1, "source"));
    assert_eq!(svc.target().kind, TargetKind::Sources);
    assert_eq!(found(&svc), ["command-injection main.py:2"]);
    // nothing was copied
    assert!(!d.0.join("work/app").exists());
    assert!(svc.workspace_add(&at("app"), &raw).is_err());
    assert!(svc.workspace_add(&at("empty"), &raw).is_err());
    assert_eq!(svc.workspace().unwrap().files.len(), 1);

    // one script is a tree as well; a binary goes next to them, and is what opens first
    svc.workspace_add(&at("app/lib/util.py"), &raw).unwrap();
    svc.workspace_add(&at("hello.elf"), &raw).unwrap();
    assert_eq!(svc.target().kind, TargetKind::Program);
    svc.workspace_select("app").unwrap();
    assert_eq!(found(&svc), ["command-injection main.py:2"]);
    svc.open_path(&at("work"), &raw).unwrap();
    assert_eq!(svc.target().kind, TargetKind::Program);
    assert_eq!(
        svc.workspace().unwrap().current.as_deref(),
        Some("hello.elf")
    );

    let e = svc.workspace_replace("app", &at("app")).err().unwrap();
    assert!(e.message.contains("source tree"), "{}", e.message);
    svc.workspace_select("app").unwrap();
    let w = svc.workspace_remove("app").unwrap();
    assert_eq!((w.files.len(), w.current), (2, None));
    assert_eq!(svc.target().kind, TargetKind::None);
    assert!(d.0.join("app/main.py").exists());
}

#[test]
fn sources_inside_the_workspace_are_never_deleted() {
    let d = Dir::new("inside");
    d.write("app/main.py", APP);
    d.write("one.py", APP);
    let raw = RawOptions::default();
    let svc = Service::new();
    svc.workspace_create(d.path()).unwrap();
    svc.workspace_add(d.0.join("app").to_str().unwrap(), &raw)
        .unwrap();
    svc.workspace_add(d.0.join("one.py").to_str().unwrap(), &raw)
        .unwrap();
    // the directory of the workspace itself
    let w = svc.workspace_add(d.path(), &raw).unwrap();
    let whole = w.current.unwrap();
    assert_eq!(svc.sources().unwrap().files.len(), 2);
    for id in ["app", "one.py", whole.as_str()] {
        svc.workspace_remove(id).unwrap();
    }
    assert!(d.0.join("app/main.py").exists() && d.0.join("one.py").exists());
    assert!(svc.workspace().unwrap().files.is_empty());
}

#[test]
fn a_workspace_opens_when_its_sources_were_moved_away() {
    let d = Dir::new("moved");
    d.write("app/main.py", APP);
    let work = d.0.join("work");
    let work = work.to_str().unwrap();
    let svc = Service::new();
    svc.workspace_create(work).unwrap();
    svc.workspace_add(d.0.join("app").to_str().unwrap(), &RawOptions::default())
        .unwrap();
    std::fs::rename(d.0.join("app"), d.0.join("elsewhere")).unwrap();

    let svc = Service::new();
    let w = svc.workspace_open(work).unwrap();
    assert_eq!((w.files.len(), w.current), (1, None));
    assert_eq!(svc.target().kind, TargetKind::None);
    assert!(svc.workspace_select("app").is_err());
    assert!(svc.workspace_remove("app").unwrap().files.is_empty());
}

#[test]
fn a_source_that_nests_without_end_does_not_end_the_process() {
    let svc = Service::new();
    let raw = RawOptions::default();
    let deep = format!("x = {}1{}\n", "(".repeat(100_000), ")".repeat(100_000));
    svc.open_bytes("a.py", deep.into(), &raw).unwrap();
    assert!(found(&svc).is_empty());
    // as deep as it is still read
    let near = format!(
        "import os\nos.system(input())\nx = {}1{}\n",
        "[".repeat(1900),
        "]".repeat(1900)
    );
    svc.open_bytes("a.py", near.into(), &raw).unwrap();
    assert_eq!(found(&svc), ["command-injection a.py:2"]);
}
