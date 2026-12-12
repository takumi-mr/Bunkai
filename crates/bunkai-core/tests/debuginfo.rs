use bunkai_core::debuginfo::ParamClass;
use bunkai_core::{Binary, LoadOptions, Program};

fn load(name: &str) -> Program {
    let path = format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(&path).unwrap();
    Program::analyze(Binary::load(&path, data, &LoadOptions::default()).unwrap()).unwrap()
}

fn debug_function<'a>(p: &'a Program, name: &str) -> &'a bunkai_core::debuginfo::DebugFunction {
    p.bin
        .debug
        .functions
        .values()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("no debug information for {name}"))
}

#[test]
fn functions_and_parameters_are_read_from_dwarf() {
    let p = load("dbg_nosym.elf");
    let sum = debug_function(&p, "scale_sum");
    let names: Vec<&str> = sum.params.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["base", "scale", "label"]);
    assert!(sum.params.iter().all(|p| p.class == ParamClass::Int));

    // the double has its own registers: the integers keep theirs
    let mix = debug_function(&p, "mix");
    assert_eq!(mix.params[1].class, ParamClass::Float);
    assert_eq!(mix.integer_names(), ["total", "count"]);

    let main = debug_function(&p, "main");
    assert_eq!(main.integer_names(), ["argc", "argv"]);
}

#[test]
fn functions_without_a_symbol_are_named_from_dwarf() {
    let p = load("dbg_nosym.elf");
    let at = p
        .bin
        .debug
        .functions
        .iter()
        .find(|(_, f)| f.name == "scale_sum")
        .map(|(a, _)| *a)
        .unwrap();
    assert_eq!(p.labels.get(&at).map(String::as_str), Some("scale_sum"));
    assert!(p.functions.contains_key(&at));
    // a file without debug information has none
    assert!(load("hello_x64.elf").bin.debug.functions.is_empty());
}
