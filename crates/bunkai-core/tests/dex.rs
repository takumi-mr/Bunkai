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

mod program {
    use bunkai_core::{Arch, Binary, Flow, Format, Function, LoadOptions, Program, XrefKind};

    const DEX_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../samples/android/classes.dex"
    );
    const APK_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../samples/android/sample.apk"
    );

    fn load(path: &str) -> Program {
        let data = std::fs::read(path).unwrap();
        Program::analyze(Binary::load(path, data, &LoadOptions::default()).unwrap()).unwrap()
    }

    fn function<'a>(p: &'a Program, name: &str) -> &'a Function {
        p.functions
            .values()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("no {name}"))
    }

    #[test]
    fn the_listing_shows_source_lines_and_field_values() {
        let p = load(DEX_PATH);
        let run = function(&p, "com.example.Demo.run");
        let comments: Vec<String> = run.insns().filter_map(|i| p.auto_comment(i)).collect();
        // the first statement is on line 7 of Demo.java, the `try` on line 12
        assert!(
            comments.iter().any(|c| c.contains("Demo.java:7")),
            "{comments:?}"
        );
        assert!(comments.iter().any(|c| c.contains("Demo.java:12")));
        let first = p.auto_comment(run.insns().next().unwrap()).unwrap();
        assert!(first.starts_with("Demo.java:7"), "{first}");
        // the field initialiser in the constructor is on line 5
        let init = function(&p, "com.example.Demo.<init>");
        assert!(
            init.insns()
                .any(|i| p.auto_comment(i).is_some_and(|c| c.contains("Demo.java:5")))
        );
    }

    #[test]
    fn dex_and_apk_have_the_same_functions() {
        let (dex, apk) = (load(DEX_PATH), load(APK_PATH));
        assert_eq!(dex.bin.info.format, Format::Dex);
        assert_eq!(apk.bin.info.format, Format::Apk);
        assert_eq!(apk.bin.info.arch, Arch::Dalvik);
        let names = |p: &Program| {
            p.functions
                .values()
                .map(|f| f.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(&dex),
            ["com.example.Demo.<init>", "com.example.Demo.run"]
        );
        assert_eq!(names(&dex), names(&apk));
    }

    #[test]
    fn the_graph_follows_branches_switches_and_handlers() {
        let p = load(DEX_PATH);
        let run = function(&p, "com.example.Demo.run");
        // a loop and two switches: every case starts a block
        assert!(run.blocks.len() >= 15, "{}", run.blocks.len());
        let switch = run.insns().find(|i| i.mnemonic == "packed-switch").unwrap();
        assert_eq!(switch.flow, Flow::IndirectJump);
        // three cases and the fall through
        assert_eq!(switch.targets.len(), 4);
        // the try block of `Thread.sleep`
        assert!(run.blocks.iter().any(|b| !b.handlers.is_empty()));
    }

    #[test]
    fn calls_fields_and_strings_are_cross_referenced() {
        let p = load(DEX_PATH);
        let run = function(&p, "com.example.Demo.run");
        let name = |a: u64| p.labels[&a].clone();
        let calls: Vec<_> = run
            .insns()
            .filter(|i| i.flow == Flow::Call)
            .filter_map(|i| i.target)
            .map(name)
            .collect();
        assert!(
            calls.contains(&"java.lang.Thread.sleep".to_string()),
            "{calls:?}"
        );
        let refs: Vec<_> = run.insns().filter_map(|i| i.mem_ref).map(name).collect();
        assert!(refs.contains(&"com.example.Demo.count".to_string()));
        let strings = bunkai_core::strings::extract(&p.bin, 4);
        assert!(strings.iter().any(|s| s.value == "demo\n\"x\""));
        let sleep = p
            .bin
            .imports
            .iter()
            .find(|i| i.name == "java.lang.Thread.sleep")
            .unwrap();
        assert_eq!(sleep.library, "java.lang.Thread");
        let call = p
            .bin
            .symbols
            .iter()
            .find(|s| s.name == "java.lang.Thread.sleep")
            .unwrap();
        let from = p.xrefs_to.get(&call.addr).expect("xrefs to sleep");
        assert!(from.iter().any(|x| x.kind == XrefKind::Call));
    }

    #[test]
    fn damaged_files_do_not_panic() {
        for path in [DEX_PATH, APK_PATH] {
            let data = std::fs::read(path).unwrap();
            for n in (0..data.len()).step_by(37) {
                let mut cut = data.clone();
                cut.truncate(n);
                if let Ok(bin) = Binary::load(path, cut, &LoadOptions::default()) {
                    let _ = Program::analyze(bin);
                }
            }
            for at in (0..data.len()).step_by(53) {
                let mut bad = data.clone();
                bad[at] ^= 0xff;
                if let Ok(bin) = Binary::load(path, bad, &LoadOptions::default()) {
                    let _ = Program::analyze(bin);
                }
            }
        }
    }
}

#[test]
fn reads_line_numbers_and_static_values_of_the_sample() {
    let d = Dex::parse(DEX).unwrap();
    let c = &d.classes[0];
    assert_eq!(c.fields[0].value.as_deref(), Some("\"demo\\n\\\"x\\\"\""));
    assert_eq!(c.fields[1].value, None);
    let run = c.methods.iter().find(|m| m.name == "run").unwrap();
    let info = d
        .debug_info(dex::MethodShape {
            class: &c.name,
            proto: &run.proto,
            is_static: false,
            code_off: run.code_off.unwrap(),
            registers: run.registers,
            ins: run.ins,
            size: run.size,
        })
        .unwrap();
    // the first statement of `run` is on line 7 of Demo.java, the `try` on line 12
    assert_eq!(info.lines[0], (0, 7));
    assert!(info.lines.iter().any(|&(_, l)| l == 12));
    assert_eq!(info.locals[0].name, "this");
}
