use bunkai_core::{
    AnalysisPass, Arch, ArchPlugin, Binary, CodeDecoder, Flow, Insn, LoadOptions, PluginInfo,
    PluginKind, PluginRegistry, Program,
};

/// x86-64: call f; ret; f: ret
const CODE: &[u8] = &[0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3];

fn raw() -> Binary {
    let opts = LoadOptions {
        raw_arch: Some(Arch::X86_64),
        raw_base: 0x1000,
        raw_big_endian: false,
    };
    Binary::load("test", CODE.to_vec(), &opts).unwrap()
}

struct CountFunctions;

impl AnalysisPass for CountFunctions {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            name: "count".into(),
            kind: PluginKind::Pass,
            description: "test".into(),
            builtin: false,
        }
    }
    fn requires(&self) -> &[&str] {
        &["cfg"]
    }
    fn provides(&self) -> &[&str] {
        &["count"]
    }
    fn run(&self, p: &mut Program) -> Result<(), String> {
        let n = p.functions.len();
        p.artifacts.insert("count", n);
        Ok(())
    }
}

/// Stand-in for a lifter: consumes the CFG, produces an IR artifact.
struct FakeLift;

impl AnalysisPass for FakeLift {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            name: "lift".into(),
            kind: PluginKind::Pass,
            description: "test".into(),
            builtin: false,
        }
    }
    fn requires(&self) -> &[&str] {
        &["cfg", "xrefs"]
    }
    fn provides(&self) -> &[&str] {
        &["ir"]
    }
    fn run(&self, p: &mut Program) -> Result<(), String> {
        assert!(p.artifacts.has("xrefs"), "ran before xrefs");
        let ir: Vec<String> = p
            .functions
            .values()
            .map(|f| format!("define @{}", f.name))
            .collect();
        p.artifacts.insert("ir", ir);
        Ok(())
    }
}

struct NeedsMissing;

impl AnalysisPass for NeedsMissing {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            name: "broken".into(),
            kind: PluginKind::Pass,
            description: "test".into(),
            builtin: false,
        }
    }
    fn requires(&self) -> &[&str] {
        &["nothing-provides-this"]
    }
    fn run(&self, _p: &mut Program) -> Result<(), String> {
        Ok(())
    }
}

fn names(r: &PluginRegistry, goals: Option<&[&str]>) -> Vec<String> {
    r.pipeline(goals)
        .unwrap()
        .iter()
        .map(|p| p.info().name)
        .collect()
}

#[test]
fn builtin_registry_lists_everything() {
    let r = PluginRegistry::builtin();
    let names: Vec<String> = r.plugins().into_iter().map(|p| p.name).collect();
    for n in [
        "elf",
        "pe",
        "macho",
        "x86",
        "arm",
        "arm64",
        "mips",
        "ppc",
        "riscv",
        "labels",
        "functions",
        "thunks",
        "xrefs",
    ] {
        assert!(names.iter().any(|x| x == n), "missing plugin {n}");
    }
}

#[test]
fn builtin_pipeline_order() {
    let r = PluginRegistry::builtin();
    assert_eq!(names(&r, None), ["labels", "functions", "thunks", "xrefs"]);
}

#[test]
fn custom_pass_is_ordered_by_requirements() {
    // registered first, but must run after the passes providing what it needs
    let mut r = PluginRegistry::empty();
    r.add_pass(FakeLift).add_pass(CountFunctions);
    for p in PluginRegistry::builtin().passes() {
        r.passes_mut().push(p.clone());
    }
    for a in PluginRegistry::builtin().arches() {
        r.arches_mut().push(a.clone());
    }
    assert_eq!(
        names(&r, None),
        ["labels", "functions", "count", "thunks", "xrefs", "lift"]
    );
    let p = Program::analyze_with(raw(), &r).unwrap();
    assert_eq!(p.artifacts.get::<usize>("count"), Some(&2));
    assert_eq!(p.artifacts.get::<Vec<String>>("ir").map(Vec::len), Some(2));
}

#[test]
fn goals_select_only_needed_passes() {
    let mut r = PluginRegistry::builtin();
    r.add_pass(FakeLift).add_pass(CountFunctions);
    assert_eq!(
        names(&r, Some(&["count"])),
        ["labels", "functions", "count"]
    );
    assert_eq!(
        names(&r, Some(&["ir"])),
        ["labels", "functions", "xrefs", "lift"]
    );
}

#[test]
fn incremental_run_skips_existing_artifacts() {
    let mut r = PluginRegistry::builtin();
    let mut p = Program::analyze_with(raw(), &r).unwrap();
    r.add_pass(FakeLift);
    p.run_passes(&r, Some(&["ir"])).unwrap();
    assert_eq!(p.functions.len(), 2);
    assert!(p.artifacts.has("ir"));
}

#[test]
fn unsatisfied_requirement_is_an_error() {
    let mut r = PluginRegistry::builtin();
    r.add_pass(NeedsMissing);
    let err = r.pipeline(None).err().expect("should fail");
    assert!(err.contains("nothing-provides-this"));
}

#[test]
fn missing_arch_plugin_is_an_error() {
    let r = PluginRegistry::empty();
    assert!(Program::analyze_with(raw(), &r).is_err());
}

struct ToyArch(Arch);

impl ArchPlugin for ToyArch {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            name: self.0.to_string(),
            kind: PluginKind::Arch,
            description: "Toy bytecode".into(),
            builtin: false,
        }
    }

    fn supports(&self, arch: Arch) -> bool {
        arch == self.0
    }

    fn raw_address_bits(&self, _arch: Arch) -> Option<u32> {
        Some(24)
    }

    fn decoder(&self, _bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        Ok(Box::new(ToyDecoder))
    }
}

struct ToyDecoder;

impl CodeDecoder for ToyDecoder {
    fn decode(&self, _bin: &Binary, code: &[u8], addr: u64) -> Option<Insn> {
        let (mnemonic, flow, target) = match *code.first()? {
            0 => ("ret", Flow::Ret, None),
            1 => ("branch-if", Flow::CondJump, Some(addr + 2)),
            _ => return None,
        };
        Some(Insn {
            addr,
            size: 1,
            bytes: vec![code[0]],
            mnemonic: mnemonic.into(),
            op_str: String::new(),
            flow,
            target,
            mem_ref: None,
            targets: vec![],
        })
    }

    fn align(&self, _bin: &Binary, _addr: u64) -> u64 {
        1
    }
}

#[test]
fn registered_external_architecture_analyzes_raw_bytecode() {
    let arch = Arch::parse("acme:toy24").unwrap();
    let opts = LoadOptions {
        raw_arch: Some(arch),
        raw_base: 0x1000,
        raw_big_endian: false,
    };
    let mut registry = PluginRegistry::builtin();
    let bytes = vec![1, 0, 0];
    let error = registry.load("toy", bytes.clone(), &opts).unwrap_err();
    assert_eq!(error.to_string(), "no architecture plugin for acme:toy24");

    registry.add_arch(ToyArch(arch));
    let bin = registry.load("toy", bytes, &opts).unwrap();
    assert_eq!(bin.info.arch, arch);
    assert_eq!(bin.info.bits, 24);
    let program = Program::analyze_with(bin, &registry).unwrap();
    let entry = &program.functions[&0x1000].blocks[0];
    assert_eq!(entry.insns[0].mnemonic, "branch-if");
    assert_eq!(entry.succs.len(), 2);
    assert!(entry.succs.contains(&0x1001));
    assert!(entry.succs.contains(&0x1002));
}

#[test]
fn architecture_ids_round_trip_as_strings() {
    for (arch, id) in [
        (Arch::X86_64, "x86_64"),
        (Arch::Unknown, "unknown"),
        (Arch::parse("acme:toy24").unwrap(), "acme:toy24"),
    ] {
        let json = format!("\"{id}\"");
        assert_eq!(arch.to_string(), id);
        assert_eq!(serde_json::to_string(&arch).unwrap(), json);
        assert_eq!(serde_json::from_str::<Arch>(&json).unwrap(), arch);
    }
    assert_eq!(Arch::parse("AMD64"), Some(Arch::X86_64));
    for invalid in [
        "typo",
        "Acme:toy24",
        "acme:",
        "acme:toy:24",
        "acme:abcdefghijklmnopqrstuvwxyz12",
    ] {
        assert_eq!(Arch::parse(invalid), None);
        assert!(serde_json::from_str::<Arch>(&format!("\"{invalid}\"")).is_err());
    }
}

mod observed {
    use bunkai_core::{Binary, CANCELLED, LoadOptions, PassObserver, PluginRegistry, Program};
    use std::cell::RefCell;
    use std::time::Duration;

    #[derive(Default)]
    struct Log {
        events: RefCell<Vec<String>>,
        stop_after: Option<usize>,
    }

    impl PassObserver for Log {
        fn started(&self, pass: &str) {
            self.events.borrow_mut().push(format!("start {pass}"));
        }
        fn finished(&self, pass: &str, _: Duration) {
            self.events.borrow_mut().push(format!("end {pass}"));
        }
        fn skipped(&self, pass: &str) {
            self.events.borrow_mut().push(format!("skip {pass}"));
        }
        fn cancelled(&self) -> bool {
            self.stop_after.is_some_and(|n| {
                self.events
                    .borrow()
                    .iter()
                    .filter(|e| e.starts_with("end"))
                    .count()
                    >= n
            })
        }
    }

    fn binary() -> Binary {
        let path = format!("{}/../../samples/hello_x64.elf", env!("CARGO_MANIFEST_DIR"));
        Binary::load(
            &path,
            std::fs::read(&path).unwrap(),
            &LoadOptions::default(),
        )
        .unwrap()
    }

    #[test]
    fn every_pass_is_announced_and_timed() {
        let log = Log::default();
        let p = Program::analyze_observed(binary(), PluginRegistry::global(), &log).unwrap();
        let names: Vec<&str> = p.pass_times.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"functions"), "{names:?}");
        let events = log.events.borrow();
        assert_eq!(
            events.iter().filter(|e| e.starts_with("start")).count(),
            names.len()
        );
        // each pass starts before it ends
        for n in &names {
            let s = events
                .iter()
                .position(|e| *e == format!("start {n}"))
                .unwrap();
            let e = events
                .iter()
                .position(|e| *e == format!("end {n}"))
                .unwrap();
            assert!(s < e);
        }
    }

    #[test]
    fn a_run_that_is_stopped_ends_between_passes() {
        let log = Log {
            stop_after: Some(1),
            ..Log::default()
        };
        let e = Program::analyze_observed(binary(), PluginRegistry::global(), &log)
            .err()
            .unwrap();
        assert_eq!(e, CANCELLED);
        let ends = log
            .events
            .borrow()
            .iter()
            .filter(|e| e.starts_with("end"))
            .count();
        assert_eq!(ends, 1, "{:?}", log.events.borrow());
    }
}
