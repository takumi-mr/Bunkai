use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use wit_component::{ComponentEncoder, StringEncoding};

const TOY: &str = include_str!("fixtures/toy-decoder.wat");

fn component(wat: &str) -> Vec<u8> {
    let wit_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wit");
    let mut resolve = wit_parser::Resolve::default();
    let (package, _) = resolve.push_path(wit_dir).unwrap();
    let world = resolve
        .select_world(&[package], Some("architecture-plugin"))
        .unwrap();
    let mut wasm = wat::parse_str(wat).unwrap();
    wit_component::embed_component_metadata(
        &mut wasm,
        &resolve,
        world,
        StringEncoding::UTF8,
        false,
    )
    .unwrap();
    ComponentEncoder::default()
        .module(&wasm)
        .unwrap()
        .validate(true)
        .encode()
        .unwrap()
}

struct Fixture {
    dir: tempfile::TempDir,
    raw: PathBuf,
}

impl Fixture {
    fn new(wat: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("toy.bin");
        std::fs::write(&raw, [1, 0, 0]).unwrap();
        std::fs::write(dir.path().join("toy.wasm"), component(wat)).unwrap();
        Self { dir, raw }
    }

    fn cli(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bunkai"));
        cmd.env("BUNKAI_PLUGIN_DIR", self.dir.path());
        cmd
    }

    fn export(&self) -> Output {
        self.cli()
            .args(["--raw", "demo:toy24", "export"])
            .arg(&self.raw)
            .output()
            .unwrap()
    }
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn lists_component_and_uses_its_batch_to_build_a_cfg() {
    let fixture = Fixture::new(TOY);
    let plugins = success(fixture.cli().arg("plugins").output().unwrap());
    assert!(plugins.contains("demo:toy24"));
    let disassembly = success(
        fixture
            .cli()
            .args(["--raw", "demo:toy24", "disasm"])
            .arg(&fixture.raw)
            .output()
            .unwrap(),
    );
    assert!(disassembly.contains("beq"));
    assert_eq!(disassembly.matches("ret").count(), 2);

    let report: serde_json::Value = serde_json::from_str(&success(fixture.export())).unwrap();
    let blocks = report["functions"][0]["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 3);
    let successors = blocks[0]["succs"].as_array().unwrap();
    assert_eq!(successors.len(), 2);
    assert!(successors.contains(&1.into()));
    assert!(successors.contains(&2.into()));
}

#[test]
fn rejects_invalid_instruction_sizes_and_reports_fuel_exhaustion() {
    let invalid = TOY.replace("(i32.store16 (i32.const 96) (i32.const 1))", "");
    let stalled = TOY.replace("(call $ret (i32.const 208))", "(loop $spin (br $spin))");
    for (guest, error) in [(invalid, "invalid instruction size"), (stalled, "fuel")] {
        let output = Fixture::new(&guest).export();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("demo:toy24 decoder at 0x0"), "{stderr}");
        assert!(stderr.contains(error), "{stderr}");
    }
}
