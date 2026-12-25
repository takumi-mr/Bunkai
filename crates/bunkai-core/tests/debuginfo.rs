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

/// The custom sections of a module but the one called `name`.
fn without_custom_section(wasm: &[u8], name: &str) -> Vec<u8> {
    let mut out = wasm[..8].to_vec();
    let mut at = 8;
    while at < wasm.len() {
        let (mut size, mut end, mut shift) = (0, at + 1, 0);
        loop {
            let byte = wasm[end];
            size |= usize::from(byte & 0x7f) << shift;
            (end, shift) = (end + 1, shift + 7);
            if byte < 0x80 {
                break;
            }
        }
        let payload = &wasm[end..end + size];
        // the names of these sections are shorter than 128 bytes
        let custom = wasm[at] == 0 && &payload[1..1 + usize::from(payload[0])] == name.as_bytes();
        if !custom {
            out.extend_from_slice(&wasm[at..end + size]);
        }
        at = end + size;
    }
    out
}

fn wasm(bytes: Vec<u8>) -> Program {
    Program::analyze(Binary::load("test.wasm", bytes, &LoadOptions::default()).unwrap()).unwrap()
}

#[test]
fn dwarf_of_webassembly_is_placed_at_the_instructions_of_the_file() {
    let p = load("wasm_dwarf.wasm");
    // every function that is in the module, and not the one the linker removed
    let mut names: Vec<&str> = p
        .bin
        .debug
        .functions
        .values()
        .map(|f| f.name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["dot", "run", "twice"]);
    // the name section, where `wasm-ld` writes the readable names, comes first
    let mut linked: Vec<&str> = p
        .bin
        .debug
        .functions
        .keys()
        .map(|a| p.functions[a].name.as_str())
        .collect();
    linked.sort_unstable();
    assert_eq!(linked, ["dot", "run", "twice(int)"]);
    let params = &debug_function(&p, "dot").params;
    assert_eq!(params[0].name, "a");
    assert_eq!(params[1].name, "b");
    assert!(!p.bin.debug.lines.is_empty());
    assert!(p.bin.debug.lines.iter().all(|l| {
        l.file.ends_with("wasm_dwarf.c") && p.bin.sections.iter().any(|s| s.exec && s.addr < l.end)
    }));
}

#[test]
fn webassembly_functions_without_a_name_are_named_from_dwarf() {
    let bytes = std::fs::read(format!(
        "{}/../../samples/wasm_dwarf.wasm",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let stripped = without_custom_section(&bytes, "name");
    let p = wasm(stripped.clone());
    let mut names: Vec<&str> = p.functions.values().map(|f| f.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["_Z5twicei", "dot", "run"]);

    // the addresses of an object file are unknown until it is linked
    let mut object = stripped;
    object.extend_from_slice(b"\x00\x09\x07linking\x02");
    let p = wasm(object);
    assert!(p.bin.debug.functions.is_empty());
    assert!(p.functions.values().any(|f| f.name.starts_with("func_")));
}
