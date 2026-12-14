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
fn catch_clauses() {
    let p = sample("Throws.class");
    assert_eq!(
        statements(&p, "Throws.parse"),
        "try { return Integer.parseInt(arg0); \
         } catch (NumberFormatException v1) { return -1;"
    );
    // several clauses, one of them for two classes, and code after the statement
    let report = statements(&p, "Throws.report");
    assert!(
        report.contains("} catch (NullPointerException | IllegalStateException v1) {"),
        "{report}"
    );
    assert!(
        report.ends_with("Throws.count++; Throws.count++;"),
        "{report}"
    );
    // a handler that goes round the loop again
    let retry = statements(&p, "Throws.retry");
    assert!(
        retry.contains("while (true) { try { return Integer.parseInt(arg0);"),
        "{retry}"
    );
}

#[test]
fn finally_is_written_once() {
    let p = sample("Throws.class");
    assert_eq!(
        statements(&p, "Throws.always"),
        "try { return arg0[arg1]; } finally { Throws.count++;"
    );
    let both = statements(&p, "Throws.both");
    assert!(
        both.contains("} catch (NumberFormatException v1) { System.out.println(v1); } finally {"),
        "{both}"
    );
    assert_eq!(both.matches("Throws.count++;").count(), 1, "{both}");
    // `continue` and `break` run it too
    let looped = statements(&p, "Throws.loop");
    assert!(looped.contains("break;"), "{looped}");
    assert_eq!(looped.matches("Throws.count++;").count(), 1, "{looped}");
    let nested = statements(&p, "Throws.nested");
    assert!(
        nested.starts_with("try { try { Integer.parseInt(arg0); } finally {"),
        "{nested}"
    );
}

#[test]
fn synchronized_blocks() {
    let p = sample("Throws.class");
    assert_eq!(
        statements(&p, "Throws.locked"),
        "synchronized (arg1) { arg0.append('x');"
    );
    let early = statements(&p, "Throws.lockedReturn");
    assert!(
        early.starts_with("synchronized (arg0) { if (arg0.length() == 0) { return 0;"),
        "{early}"
    );
}

#[test]
fn no_statement_needs_a_comment_or_a_goto() {
    let p = sample("Throws.class");
    for f in p.functions.values() {
        let text = java(&p, &f.name);
        assert!(!text.contains("goto"), "{text}");
        assert!(!text.contains("// catch"), "{text}");
        assert!(!text.contains("monitor"), "{text}");
    }
}

#[test]
fn branches_that_go_one_way_are_removed() {
    let p = sample("Opaque.class");
    for name in [
        "constant",
        "parity",
        "nested",
        "counted",
        "selected",
        "compared",
        "nullChecked",
    ] {
        let text = java(&p, &format!("Opaque.{name}"));
        assert!(text.contains("always"), "{text}");
        // the code that cannot run is gone
        assert!(!text.contains("1000") && !text.contains("2000"), "{text}");
    }
    assert!(statements(&p, "Opaque.selected").ends_with("return arg0 + 1;"));
}

/// Overflow, NaN, calls, exceptions and truncation each keep a branch open.
#[test]
fn branches_that_can_go_both_ways_stay() {
    let p = sample("Opaque.class");
    for name in [
        "overflow",
        "nan",
        "effect",
        "caught",
        "finished",
        "wrapped",
        "reassigned",
        "maybeNull",
    ] {
        let text = java(&p, &format!("Opaque.{name}"));
        assert!(!text.contains("always"), "{text}");
    }
}

#[test]
fn values_are_written_as_valid_java() {
    let p = sample("Flow.class");
    let text = java(&p, "Flow.written");
    // not the decrement `--arg0`
    assert!(text.contains("-(-arg0)"), "{text}");
    assert!(text.contains("? 1 : 0"), "{text}");
    assert!(!text.contains("\\u7fff"), "{text}");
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
    for name in ["Hello.class", "Flow.class", "Throws.class", "Opaque.class"] {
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
    for name in ["Hello.class", "Flow.class", "Throws.class", "Opaque.class"] {
        let data = std::fs::read(format!("{SAMPLES}/{name}")).unwrap();
        for at in (8..data.len()).step_by(5) {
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

#[test]
fn method_parameters_use_argument_positions_and_preserve_unnamed_entries() {
    // A non-static method without a LocalVariableTable. The two wide arguments
    // occupy slots 1..=4, so iload 5 must use the third parameter name.
    let mut bytes = b"\xca\xfe\xba\xbe\0\0\0\x34\0\x10".to_vec();
    for text in [
        "Params",
        "java/lang/Object",
        "pick",
        "(JDI)I",
        "Code",
        "MethodParameters",
        "first",
        "last",
        "Exceptions",
        "java/io/IOException",
        "java/lang/ReflectiveOperationException",
    ] {
        bytes.push(1);
        bytes.extend((text.len() as u16).to_be_bytes());
        bytes.extend(text.as_bytes());
    }
    for name in [1, 2, 10, 11] {
        bytes.extend([7, 0, name]);
    }
    bytes.extend([
        0, 33, 0, 12, 0, 13, 0, 0, 0, 0, 0, 1, // class, no fields, one method
        0, 1, 0, 3, 0, 4, 0, 3, // public pick, three attributes
        0, 5, 0, 0, 0, 15, 0, 1, 0, 6, 0, 0, 0, 3, 0x15, 5, 0xac, 0, 0, 0, 0, // Code
        0, 6, 0, 0, 0, 13, 3, 0, 7, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, // MethodParameters
        0, 9, 0, 0, 0, 6, 0, 2, 0, 14, 0, 15, // Exceptions
        0, 0, // class attributes
    ]);
    let p = load("Params.class", bytes).unwrap();
    let text = java(&p, "Params.pick");
    assert!(text.contains("int pick(long first, double arg1, int last) throws IOException, ReflectiveOperationException {"),"{text}");
    assert!(text.contains("return last;"), "{text}");
    assert!(java(&sample("Flow.class"), "Flow.lines").contains("throws IOException {"));
}
