use bunkai_core::{
    AnalysisPass, Arch, Binary, LoadOptions, PluginInfo, PluginKind, PluginRegistry, Program,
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
    fn run(&self, p: &mut Program) -> Result<(), String> {
        let n = p.functions.len();
        p.labels.insert(0, format!("functions={n}"));
        Ok(())
    }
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
fn custom_pass_runs_after_functions() {
    let mut r = PluginRegistry::builtin();
    r.insert_pass_after("functions", CountFunctions);
    let p = Program::analyze_with(raw(), &r).unwrap();
    assert_eq!(p.labels.get(&0).map(String::as_str), Some("functions=2"));
}

#[test]
fn missing_arch_plugin_is_an_error() {
    let r = PluginRegistry::empty();
    assert!(Program::analyze_with(raw(), &r).is_err());
}
