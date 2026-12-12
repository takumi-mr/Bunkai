use bunkai_core::android::{self, ComponentKind, EntryKind};
use bunkai_core::dex::{self, Dex};

const DEX: &[u8] = include_bytes!("../../../samples/android/classes.dex");
const APK: &[u8] = include_bytes!("../../../samples/android/sample.apk");

fn texts(d: &Dex, name: &str) -> Vec<String> {
    let m = d.classes[0]
        .methods
        .iter()
        .find(|m| m.name == name)
        .unwrap();
    d.disassemble(m).into_iter().map(|i| i.text).collect()
}

#[test]
fn lists_classes_fields_and_methods() {
    assert!(dex::is_dex(DEX));
    let d = Dex::parse(DEX).unwrap();
    let c = &d.classes[0];
    assert_eq!(c.java_name(), "com.example.Demo");
    assert_eq!(c.interfaces, ["Ljava/lang/Runnable;"]);
    let fields: Vec<_> = c.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(fields, ["TAG", "big", "count"]);
    let names: Vec<_> = c.methods.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["<init>", "nat", "run"]);
    let nat = &c.methods[1];
    assert_eq!(nat.proto, "(Ljava/lang/String;)I");
    assert!(nat.code_off.is_none());
    assert_eq!(dex::access_string(nat.access, true), "public static native");
}

#[test]
fn disassembles_with_resolved_references() {
    let d = Dex::parse(DEX).unwrap();
    let init = texts(&d, "<init>");
    assert_eq!(init[0], "invoke-direct {v2}, Ljava/lang/Object;-><init>()V");
    assert_eq!(init[1], "const-wide v0, 0x123456789abcdef");
    assert_eq!(init[2], "iput-wide v0, v2, Lcom/example/Demo;->big:J");
    let run = texts(&d, "run").join("\n");
    assert!(run.contains("const-string v2, \"demo\\n\\\"x\\\"\""));
    assert!(run.contains("invoke-static {v0, v1}, Ljava/lang/Thread;->sleep(J)V"));
    assert!(run.contains("if-ge v0, v1, :000f"));
    // the switch payloads list their cases, relative to the switch
    assert!(run.contains("packed-switch-payload (3 cases)\n          0x1: :001b"));
    assert!(run.contains("0x1388: :0026"));
}

#[test]
fn reports_calls_and_strings() {
    let d = Dex::parse(DEX).unwrap();
    let run = d.classes[0]
        .methods
        .iter()
        .find(|m| m.name == "run")
        .unwrap();
    let code = d.disassemble(run);
    assert!(
        code.iter()
            .any(|i| i.call.as_deref() == Some("Ljava/lang/Thread;->sleep(J)V"))
    );
    assert!(
        code.iter()
            .any(|i| i.string.as_deref() == Some("demo\n\"x\""))
    );
}

#[test]
fn rejects_damaged_files() {
    for n in [0, 8, 0x70, 0x100, DEX.len() / 2] {
        assert!(Dex::parse(&DEX[..n]).is_err(), "{n}");
    }
    let mut bad = DEX.to_vec();
    bad[0x38..0x3c].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(Dex::parse(&bad).is_err());
}

#[test]
fn reads_a_manifest_made_by_aapt2() {
    let r = android::inspect(APK).unwrap();
    assert!(r.entries.iter().any(|e| e.kind == EntryKind::Dex));
    let m = r.manifest.unwrap();
    assert_eq!(m.package, "com.example");
    assert_eq!(
        (m.version_code, m.version_name.as_deref()),
        (Some(7), Some("1.2"))
    );
    assert_eq!((m.min_sdk, m.target_sdk), (Some(21), Some(34)));
    assert_eq!(m.application.as_deref(), Some("com.example.App"));
    assert!(m.debuggable);
    assert_eq!(m.allow_backup, Some(false));
    assert_eq!(m.permissions, ["android.permission.INTERNET"]);
    let c: Vec<_> = m
        .components
        .iter()
        .map(|c| (c.name.as_str(), c.is_exposed(), c.launcher))
        .collect();
    assert_eq!(
        c,
        [
            ("com.example.Demo", true, true),
            ("com.other.Svc", false, false),
            ("com.example.Boot", true, false)
        ]
    );
    assert_eq!(m.components[0].kind, ComponentKind::Activity);
}
