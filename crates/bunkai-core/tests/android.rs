use bunkai_core::android::{self, ComponentKind, EntryKind};
use std::io::Write;

// ---- a minimal binary XML writer (UTF-8 string pool, no namespaces)

fn chunk(kind: u16, header: u16, body: &[u8]) -> Vec<u8> {
    let mut v = kind.to_le_bytes().to_vec();
    v.extend(header.to_le_bytes());
    v.extend(((body.len() + 8) as u32).to_le_bytes());
    v.extend(body);
    v
}

enum V<'a> {
    Str(&'a str),
    Bool(bool),
    Int(u32),
}

struct Xml {
    strings: Vec<String>,
    nodes: Vec<u8>,
}

impl Xml {
    fn id(&mut self, s: &str) -> u32 {
        let i = self.strings.iter().position(|x| x == s).unwrap_or_else(|| {
            self.strings.push(s.into());
            self.strings.len() - 1
        });
        i as u32
    }
    fn open(&mut self, name: &str, attrs: &[(&str, V)]) {
        let name = self.id(name);
        let mut b = vec![];
        b.extend(0u32.to_le_bytes()); // line
        b.extend(u32::MAX.to_le_bytes()); // comment
        b.extend(u32::MAX.to_le_bytes()); // namespace
        b.extend(name.to_le_bytes());
        b.extend(20u16.to_le_bytes()); // attribute start
        b.extend(20u16.to_le_bytes()); // attribute size
        b.extend((attrs.len() as u16).to_le_bytes());
        b.extend([0u8; 6]);
        for (n, v) in attrs {
            let n = self.id(n);
            b.extend(u32::MAX.to_le_bytes());
            b.extend(n.to_le_bytes());
            let (raw, ty, data) = match v {
                V::Str(s) => {
                    let i = self.id(s);
                    (i, 0x03u8, i)
                }
                V::Bool(x) => (u32::MAX, 0x12, if *x { u32::MAX } else { 0 }),
                V::Int(x) => (u32::MAX, 0x10, *x),
            };
            b.extend(raw.to_le_bytes());
            b.extend(8u16.to_le_bytes());
            b.extend([0, ty]);
            b.extend(data.to_le_bytes());
        }
        self.nodes.extend(chunk(0x0102, 16, &b));
    }
    fn close(&mut self) {
        let mut b = vec![0u8; 8];
        b.extend(u32::MAX.to_le_bytes());
        b.extend(0u32.to_le_bytes());
        self.nodes.extend(chunk(0x0103, 16, &b));
    }
    fn finish(self) -> Vec<u8> {
        let mut data = vec![];
        let mut offsets = vec![];
        for s in &self.strings {
            offsets.push(data.len() as u32);
            data.push(s.chars().count() as u8);
            data.push(s.len() as u8);
            data.extend(s.as_bytes());
            data.push(0);
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let start = 28 + 4 * offsets.len();
        let mut pool = (offsets.len() as u32).to_le_bytes().to_vec();
        pool.extend(0u32.to_le_bytes());
        pool.extend((1u32 << 8).to_le_bytes());
        pool.extend((start as u32).to_le_bytes());
        pool.extend(0u32.to_le_bytes());
        for o in offsets {
            pool.extend(o.to_le_bytes());
        }
        pool.extend(data);
        let mut body = chunk(0x0001, 28, &pool);
        body.extend(self.nodes);
        chunk(0x0003, 8, &body)
    }
}

fn manifest() -> Vec<u8> {
    let mut x = Xml {
        strings: vec![],
        nodes: vec![],
    };
    x.open(
        "manifest",
        &[
            ("package", V::Str("com.example.app")),
            ("versionCode", V::Int(7)),
            ("versionName", V::Str("1.2")),
        ],
    );
    x.open(
        "uses-sdk",
        &[
            ("minSdkVersion", V::Int(21)),
            ("targetSdkVersion", V::Int(34)),
        ],
    );
    x.close();
    x.open(
        "uses-permission",
        &[("name", V::Str("android.permission.INTERNET"))],
    );
    x.close();
    x.open(
        "application",
        &[("name", V::Str(".App")), ("debuggable", V::Bool(true))],
    );
    x.open("activity", &[("name", V::Str(".Main"))]);
    x.open("intent-filter", &[]);
    x.open("action", &[("name", V::Str("android.intent.action.MAIN"))]);
    x.close();
    x.open(
        "category",
        &[("name", V::Str("android.intent.category.LAUNCHER"))],
    );
    x.close();
    x.close();
    x.close();
    x.open(
        "service",
        &[
            ("name", V::Str("com.example.Sync")),
            ("exported", V::Bool(false)),
        ],
    );
    x.close();
    x.open("receiver", &[("name", V::Str("Boot"))]);
    x.open("intent-filter", &[]);
    x.open(
        "action",
        &[("name", V::Str("android.intent.action.BOOT_COMPLETED"))],
    );
    x.close();
    x.close();
    x.close();
    x.close();
    x.close();
    x.finish()
}

fn apk() -> Vec<u8> {
    let mut out = std::io::Cursor::new(vec![]);
    let mut z = zip::ZipWriter::new(&mut out);
    let o = zip::write::SimpleFileOptions::default();
    for (name, body) in [
        ("AndroidManifest.xml", manifest()),
        ("classes.dex", vec![0; 8]),
        ("classes2.dex", vec![0; 8]),
        ("lib/arm64-v8a/libnative.so", vec![0; 4]),
        ("res/layout/a.xml", vec![]),
    ] {
        z.start_file(name, o).unwrap();
        z.write_all(&body).unwrap();
    }
    z.finish().unwrap();
    out.into_inner()
}

#[test]
fn decodes_the_manifest() {
    let m = android::parse_manifest(&manifest()).unwrap();
    assert_eq!(m.package, "com.example.app");
    assert_eq!(
        (m.version_code, m.version_name.as_deref()),
        (Some(7), Some("1.2"))
    );
    assert_eq!((m.min_sdk, m.target_sdk), (Some(21), Some(34)));
    assert_eq!(m.permissions, ["android.permission.INTERNET"]);
    assert_eq!(m.application.as_deref(), Some("com.example.app.App"));
    assert!(m.debuggable);
    let names: Vec<_> = m.components.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "com.example.app.Main",
            "com.example.Sync",
            "com.example.app.Boot"
        ]
    );
    let main = &m.components[0];
    assert!(main.launcher && main.is_exposed());
    assert_eq!(main.kind, ComponentKind::Activity);
    assert!(!m.components[1].is_exposed());
    assert!(m.components[2].is_exposed());
}

#[test]
fn lists_the_entries_of_an_apk() {
    let data = apk();
    assert!(android::is_apk(&data));
    let r = android::inspect(&data).unwrap();
    let count = |k: EntryKind| r.entries.iter().filter(|e| e.kind == k).count();
    assert_eq!(count(EntryKind::Dex), 2);
    assert_eq!(count(EntryKind::NativeLib), 1);
    let so = r
        .entries
        .iter()
        .find(|e| e.kind == EntryKind::NativeLib)
        .unwrap();
    assert_eq!(so.abi.as_deref(), Some("arm64-v8a"));
    assert_eq!(r.manifest.unwrap().package, "com.example.app");
}

#[test]
fn rejects_truncated_xml() {
    let m = manifest();
    for n in [0, 4, 30, m.len() / 2] {
        assert!(android::parse_manifest(&m[..n]).is_err());
    }
}

#[test]
fn extracts_an_entry_and_splits_entry_paths() {
    let data = apk();
    assert_eq!(
        android::extract(&data, "lib/arm64-v8a/libnative.so").unwrap(),
        [0; 4]
    );
    assert!(android::extract(&data, "nope").is_err());
    assert_eq!(
        android::split_entry("a.apk!/lib/x.so"),
        Some(("a.apk", "lib/x.so"))
    );
    assert_eq!(android::split_entry("a.apk"), None);
}
