use bunkai_core::{Arch, Binary, Flow, Format, Function, LoadOptions, Program, XrefKind};

const CLASS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../samples/java/Hello.class"
);
const JAR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/java/hello.jar");

fn load(path: &str) -> Program {
    let data = std::fs::read(path).unwrap();
    Program::analyze(Binary::load(path, data, &LoadOptions::default()).unwrap()).unwrap()
}

fn function<'a>(p: &'a Program, name: &str) -> &'a Function {
    p.functions
        .values()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("no function {name}"))
}

/// What the instructions of `f` refer to, by name.
fn referenced(p: &Program, f: &Function) -> Vec<String> {
    f.insns()
        .filter_map(|i| i.target.filter(|_| i.flow == Flow::Call).or(i.mem_ref))
        .map(|a| p.labels[&a].clone())
        .collect()
}

#[test]
fn class_and_jar_have_the_same_methods() {
    let (class, jar) = (load(CLASS), load(JAR));
    assert_eq!(class.bin.info.format, Format::Class);
    assert_eq!(jar.bin.info.format, Format::Jar);
    assert_eq!(jar.bin.info.arch, Arch::Jvm);
    assert_eq!(jar.bin.info.entry, function(&jar, "Hello.main").addr);
    let names = |p: &Program| {
        p.functions
            .values()
            .map(|f| f.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&class), names(&jar));
    // overloads are told apart by their parameters, others are not
    for name in [
        "Hello.<init>",
        "Hello.fib",
        "Hello.print(int)",
        "Hello.print(String)",
    ] {
        function(&jar, name);
    }
}

#[test]
fn references_are_named() {
    let p = load(JAR);
    let main = referenced(&p, function(&p, "Hello.main"));
    for name in [
        "Hello.<init>",
        "Hello.run",
        "Hello.parse",
        "java.lang.Runnable.run",
    ] {
        assert!(main.contains(&name.to_string()), "{name} not in {main:?}");
    }
    let parse = referenced(&p, function(&p, "Hello.parse"));
    assert!(parse.contains(&"java.lang.Integer.parseInt".to_string()));
    assert!(parse.contains(&"Hello.calls".to_string()));
    assert!(
        p.bin
            .imports
            .iter()
            .any(|i| i.name == "java.io.PrintStream.println(int)")
    );

    // callers are found through the usual cross references
    let fib = function(&p, "Hello.fib").addr;
    assert!(
        p.xrefs_to[&fib]
            .iter()
            .any(|x| x.kind == XrefKind::Call && x.func != Some(fib))
    );
    // string constants, also non-ASCII ones
    assert!(p.strings.iter().any(|s| s.value == "one"));
    assert!(p.strings.iter().any(|s| s.value.starts_with("こんにちは")));
}

#[test]
fn switches_branch_to_every_case() {
    let p = load(CLASS);
    for name in ["Hello.dense", "Hello.sparse"] {
        let f = function(&p, name);
        assert_eq!(f.blocks[0].succs.len(), 4, "{name}");
        assert_eq!(f.blocks.len(), 5, "{name}");
    }
}

#[test]
fn exception_handlers_are_part_of_the_graph() {
    let p = load(CLASS);
    let f = function(&p, "Hello.parse");
    // the `catch` block and the `finally` copy for other exceptions
    let protected = &f.blocks[0].handlers;
    assert_eq!(protected.len(), 2);
    assert!(
        protected
            .iter()
            .all(|h| f.blocks.iter().any(|b| b.start == *h))
    );
    let comments: Vec<String> = f.insns().filter_map(|i| p.auto_comment(i)).collect();
    assert!(
        comments
            .iter()
            .any(|c| c.contains("catch java.lang.NumberFormatException")),
        "{comments:?}"
    );
}

#[test]
fn damaged_files_do_not_panic() {
    for path in [CLASS, JAR] {
        let data = std::fs::read(path).unwrap();
        let try_load = |data: Vec<u8>| {
            if let Ok(bin) = Binary::load(path, data, &LoadOptions::default()) {
                let _ = Program::analyze(bin);
            }
        };
        for len in 0..data.len() {
            try_load(data[..len].to_vec());
        }
        for at in 0..data.len() {
            for value in [0x00, 0x7f, 0xff] {
                let mut damaged = data.clone();
                damaged[at] = value;
                try_load(damaged);
            }
        }
    }
}

#[test]
fn universal_binaries_are_not_taken_for_classes() {
    let registry = bunkai_core::PluginRegistry::global();
    let probe = |data: &[u8]| -> Vec<String> {
        registry
            .loaders()
            .iter()
            .filter(|l| l.probe(data))
            .map(|l| l.info().name)
            .collect()
    };
    // both start with CAFEBABE: two slices, and version 61.0
    assert_eq!(probe(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]), ["macho"]);
    assert_eq!(probe(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61]), ["class"]);
}

#[test]
fn a_lambda_is_a_reference_to_its_body() {
    let p = load(JAR);
    let main = function(&p, "Hello.main");
    let body = function(&p, "Hello.lambda$main$0");
    // the instruction that creates the lambda refers to its body ...
    let create = main
        .insns()
        .find(|i| i.mnemonic == "invokedynamic" && i.mem_ref == Some(body.addr))
        .expect("invokedynamic refers to the lambda body");
    // ... without becoming a call, and its text still says what is made
    assert_eq!(create.flow, Flow::IndirectCall);
    assert!(create.op_str.contains('('), "{}", create.op_str);
    // the body has a cross reference from there, and counts main among its callers
    assert!(
        p.xrefs_to[&body.addr]
            .iter()
            .any(|x| x.from == create.addr && x.kind == XrefKind::Data)
    );
    assert!(main.calls.contains(&body.addr));
    assert!(p.callers_of(body.addr).contains(&main.addr));
}

fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for &(name, data) in entries {
        z.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

#[test]
fn jmod_loads_only_the_classes_section() {
    let hello = std::fs::read(CLASS).unwrap();
    let flow = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../samples/java/Flow.class"
    ))
    .unwrap();
    let mut data = b"JM\x01\x00".to_vec();
    data.extend(archive(&[
        ("classes/Hello.class", &hello),
        ("lib/Flow.class", &flow),
    ]));
    let bin = Binary::load("demo.jmod", data, &LoadOptions::default()).unwrap();
    assert_eq!(bin.info.format, Format::Jar);
    let p = Program::analyze(bin).unwrap();
    assert!(p.functions.values().any(|f| f.name == "Hello.main"));
    assert!(!p.functions.values().any(|f| f.name.starts_with("Flow.")));
}

#[test]
fn bundled_jars_share_classes_and_limit_depth() {
    let hello = std::fs::read(CLASS).unwrap();
    let flow = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../samples/java/Flow.class"
    ))
    .unwrap();
    let inner = archive(&[("Hello.class", &hello), ("Flow.class", &flow)]);
    let app = archive(&[
        ("BOOT-INF/classes/Hello.class", &hello),
        ("BOOT-INF/lib/inner.jar", &inner),
        ("bad.jar", b"PK\x03\x04"),
    ]);
    let p =
        Program::analyze(Binary::load("app.jar", app, &LoadOptions::default()).unwrap()).unwrap();
    assert_eq!(
        p.functions
            .values()
            .filter(|f| f.name == "Hello.main")
            .count(),
        1
    );
    assert!(p.functions.values().any(|f| f.name == "Flow.sum"));

    let mut nested = inner;
    for _ in 0..4 {
        nested = archive(&[("inner.jar", &nested)]);
    }
    assert!(Binary::load("4.jar", nested.clone(), &LoadOptions::default()).is_ok());
    let deep = archive(&[("inner.jar", &nested)]);
    assert!(Binary::load("5.jar", deep, &LoadOptions::default()).is_err());
}
