//! Calls of a shared library to the functions it exports itself, which go through its PLT.

use bunkai_core::{Binary, LoadOptions, Program};

fn load() -> Binary {
    let path = format!("{}/../../samples/libgreet.so", env!("CARGO_MANIFEST_DIR"));
    Binary::load(
        &path,
        std::fs::read(&path).unwrap(),
        &LoadOptions::default(),
    )
    .unwrap()
}

/// The names of what `greet_twice` calls, and the addresses.
fn callees(p: &Program) -> Vec<(u64, String)> {
    let f = p.functions.values().find(|f| f.name == "greet_twice");
    let calls = f.unwrap().calls.iter();
    calls.map(|a| (*a, p.functions[a].name.clone())).collect()
}

#[test]
fn a_call_of_an_own_export_reaches_the_function() {
    let bin = load();
    let add = bin.exports.iter().find(|e| e.name == "greet_add").unwrap();
    let add = add.addr;
    let p = Program::analyze(bin).unwrap();
    assert_eq!(callees(&p), [(add, "greet_add".to_string())]);
}

#[test]
fn a_resolver_is_not_the_function_it_chooses() {
    let mut bin = load();
    let add = bin.exports.iter().find(|e| e.name == "greet_add").unwrap();
    let add = add.addr;
    bin.resolvers.insert(add);
    let p = Program::analyze(bin).unwrap();
    assert!(callees(&p).iter().all(|(a, _)| *a != add));
}
