use bunkai_core::{Binary, LoadOptions, Program};

const SAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/java");

fn load(name: &str, data: Vec<u8>) -> Option<Program> {
    let bin = Binary::load(name, data, &LoadOptions::default()).ok()?;
    Program::analyze(bin).ok()
}

fn sample(name: &str) -> Program {
    let data = std::fs::read(format!("{SAMPLES}/{name}")).unwrap();
    load(name, data).unwrap()
}

fn java(p: &Program, name: &str) -> String {
    let f = p.functions.values().find(|f| f.name == name).unwrap();
    let method = bunkai_java::decompile(p, f, &|_| None).unwrap();
    bunkai_java::print(&method).0
}

/// The body without declarations, indentation and blank lines.
fn statements(p: &Program, name: &str) -> String {
    let text = java(p, name);
    let body = text
        .split_once("\n\n")
        .map_or_else(|| text.split_once('\n').unwrap().1, |(_, body)| body);
    let lines: Vec<&str> = body.lines().map(str::trim).filter(|l| *l != "}").collect();
    lines.join(" ")
}

#[test]
fn loops_and_conditions() {
    let p = sample("Flow.class");
    assert_eq!(
        statements(&p, "Flow.sum"),
        "v1 = 0; v2 = 0; while (v2 < arg0.length) { v1 += arg0[v2]; v2++; return v1;"
    );
    assert_eq!(statements(&p, "Flow.both"), "return arg0 > 0 && arg1 > 0;");
    // `continue` and `break` of the inner loop need no `goto`
    let nested = java(&p, "Flow.nested");
    assert!(!nested.contains("goto"), "{nested}");
    assert!(nested.contains("break;"), "{nested}");
    // the assignment inside the loop condition stays inside the loop
    let lines = statements(&p, "Flow.lines");
    assert!(
        lines.contains("while (true) { v1 = arg0.readLine(); if (v1 == null) { break;"),
        "{lines}"
    );
}

#[test]
fn evaluation_order_is_kept() {
    let p = sample("Flow.class");
    // data[i++] = i++ + 10
    assert!(
        statements(&p, "Flow.order").contains("t1 = v1; v1++; t2 = v1; v1++; t0[t1] = t2 + 10;")
    );
}

#[test]
fn comparisons_keep_their_meaning_for_nan() {
    let p = sample("Flow.class");
    let text = java(&p, "Flow.nan");
    assert!(text.contains("if (arg0 >= 2.0f)"), "{text}");
    assert!(text.contains("if (!(arg0 <= 2.0f))"), "{text}");
}

#[test]
fn objects_strings_and_lambdas() {
    let p = sample("Hello.class");
    assert!(java(&p, "Hello.main").contains("new Hello(\"Bunkai\").run();"));
    assert!(java(&p, "Hello.main").contains("v1 = Hello::lambda$main$0;"));
    assert!(java(&p, "Hello.run").contains("print(\"こんにちは、\" + this.name);"));
    assert!(java(&p, "Hello.<init>").starts_with("Hello(String arg0) {"));
    assert!(
        java(&p, "Hello.fib").contains("return arg0 < 2 ? arg0 : fib(arg0 - 1) + fib(arg0 - 2);")
    );
    let dense = java(&p, "Hello.dense");
    assert!(
        dense.contains("case 2:") && dense.contains("default:"),
        "{dense}"
    );
    let flow = sample("Flow.class");
    assert!(java(&flow, "Flow.capture").contains("bind(Flow::lambda$capture$0, arg1, arg0)"));
}

#[test]
fn handlers_are_not_lost() {
    let p = sample("Hello.class");
    let text = java(&p, "Hello.parse");
    assert!(
        text.contains("// catch NumberFormatException from loc_"),
        "{text}"
    );
    assert!(
        text.contains("System.out.println(\"not a number: \" + arg0);"),
        "{text}"
    );
    assert!(text.contains("throw "), "{text}");
}

#[test]
fn renamed_members_are_used() {
    let p = sample("Hello.class");
    let fib = p
        .functions
        .values()
        .find(|f| f.name == "Hello.fib")
        .unwrap();
    let renamed = |a: u64| (a == fib.addr).then(|| "fibonacci".to_string());
    let method = bunkai_java::decompile(&p, fib, &renamed).unwrap();
    let text = bunkai_java::print(&method).0;
    assert!(text.starts_with("static int fibonacci(int arg0)"), "{text}");
    assert!(text.contains("fibonacci(arg0 - 1)"), "{text}");
}

#[test]
fn every_method_defines_what_it_reads() {
    for name in ["Hello.class", "Flow.class"] {
        let p = sample(name);
        for f in p.functions.values() {
            let method = bunkai_java::decompile(&p, f, &|_| None).unwrap();
            let undefined = bunkai_decomp::undefined_vars(&method.function);
            assert!(undefined.is_empty(), "{}: {undefined:?}", f.name);
        }
    }
}

#[test]
fn damaged_files_do_not_panic() {
    for name in ["Hello.class", "Flow.class"] {
        let data = std::fs::read(format!("{SAMPLES}/{name}")).unwrap();
        for at in (8..data.len()).step_by(3) {
            for value in [0x00, 0x10, 0x59, 0xa7, 0xff] {
                let mut damaged = data.clone();
                damaged[at] = value;
                if let Some(p) = load(name, damaged) {
                    for f in p.functions.values() {
                        let _ = bunkai_java::decompile(&p, f, &|_| None)
                            .map(|m| bunkai_java::print(&m));
                    }
                }
            }
        }
    }
}
