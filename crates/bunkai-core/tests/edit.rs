//! The user's edits of the functions: only the passes that depend on them run again.

use bunkai_core::{Binary, LoadOptions, PassObserver, PluginRegistry, Program};
use std::cell::RefCell;

fn program() -> Program {
    let path = format!("{}/../../samples/hello_x64.elf", env!("CARGO_MANIFEST_DIR"));
    let bin = Binary::load(
        &path,
        std::fs::read(&path).unwrap(),
        &LoadOptions::default(),
    )
    .unwrap();
    Program::analyze(bin).unwrap()
}

struct Quiet;
impl PassObserver for Quiet {}

#[derive(Default)]
struct Skips(RefCell<Vec<String>>);
impl PassObserver for Skips {
    fn skipped(&self, pass: &str) {
        self.0.borrow_mut().push(pass.to_string());
    }
}

fn main_addr(p: &Program) -> u64 {
    p.functions
        .values()
        .find(|f| f.name == "main")
        .unwrap()
        .addr
}

#[test]
fn what_depends_on_the_functions_is_found_from_the_declared_artifacts() {
    let d = Program::dependents(PluginRegistry::global(), "functions");
    assert!(d.contains(&"xrefs".to_string()) && d.contains(&"thunks".to_string()));
    assert!(!d.contains(&"labels".to_string()) && !d.contains(&"functions".to_string()));
    assert!(Program::dependents(PluginRegistry::global(), "xrefs").is_empty());
}

#[test]
fn undefining_a_function_runs_only_what_depends_on_it() {
    let reg = PluginRegistry::global();
    let mut p = program();
    let main = main_addr(&p);
    let xrefs = p.xrefs_from.len();
    let skips = Skips::default();
    let ran = p.undefine_function(reg, main, &skips).unwrap();
    assert!(ran.contains(&"xrefs".to_string()) && !ran.contains(&"functions".to_string()));
    assert!(skips.0.borrow().contains(&"functions".to_string()));
    assert!(!p.functions.contains_key(&main));
    assert!(p.function_containing(main).is_none());
    assert!(p.xrefs_from.len() < xrefs, "the xrefs of main are gone");
}

#[test]
fn a_function_defined_again_is_as_it_was() {
    let reg = PluginRegistry::global();
    let mut p = program();
    let main = main_addr(&p);
    let (blocks, xrefs, count) = (
        p.functions[&main].blocks.len(),
        p.xrefs_from.len(),
        p.functions.len(),
    );
    p.undefine_function(reg, main, &Quiet).unwrap();
    p.define_function(reg, main, &Quiet).unwrap();
    assert_eq!(p.functions[&main].blocks.len(), blocks);
    assert_eq!(p.xrefs_from.len(), xrefs);
    assert_eq!(p.functions.len(), count);
    assert_eq!(p.function_containing(main).unwrap().addr, main);
}

#[test]
fn a_definition_that_cannot_be_made_leaves_the_program_as_it_was() {
    let reg = PluginRegistry::global();
    let mut p = program();
    let main = main_addr(&p);
    let count = p.functions.len();
    // not code
    assert!(p.define_function(reg, 0, &Quiet).is_err());
    // inside another function
    let inside = p.functions[&main].blocks[0].insns[1].addr;
    let e = p.define_function(reg, inside, &Quiet).unwrap_err();
    assert!(e.contains("inside"), "{e}");
    assert_eq!(p.functions.len(), count);
    assert!(p.undefine_function(reg, 1, &Quiet).is_err());
}
