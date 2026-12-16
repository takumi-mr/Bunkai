use bunkai_core::{Binary, LoadOptions, Program};

/// `samples/android/Dec.java` compiled with `d8 --debug`.
const DEC: &[u8] = include_bytes!("../../../samples/android/dec.dex");

/// The same with the lambdas kept as `invoke-custom` (`d8 --no-desugaring`).
const INDY: &[u8] = include_bytes!("../../../samples/android/dec_indy.dex");

fn load(data: &[u8]) -> Program {
    let bin = Binary::load("dec.dex", data.to_vec(), &LoadOptions::default()).unwrap();
    Program::analyze(bin).unwrap()
}

fn program() -> Program {
    load(DEC)
}

fn java(p: &Program, name: &str) -> String {
    let f = p
        .functions
        .values()
        .find(|f| f.name == format!("com.example.Dec.{name}"))
        .unwrap();
    let method = bunkai_java::decompile(p, f, &|_| None).unwrap();
    bunkai_java::print(&method).0
}

/// The body on one line, without declarations.
fn body(p: &Program, name: &str) -> String {
    let text = java(p, name);
    let rest = text.split_once("{\n").unwrap().1;
    let rest = rest.split_once("\n\n").map_or(rest, |(_, b)| b);
    rest.lines().map(str::trim).collect::<Vec<_>>().join(" ")
}

#[test]
fn every_method_is_decompiled_without_goto() {
    let p = program();
    for f in p.functions.values() {
        let m =
            bunkai_java::decompile(&p, f, &|_| None).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        let text = bunkai_java::print(&m).0;
        assert!(!text.contains("goto"), "{}: {text}", f.name);
    }
}

#[test]
fn loops_and_conditions() {
    let p = program();
    assert_eq!(
        body(&p, "sum"),
        "s = 0; i = 0; while (i < a.length) { s += a[i]; i++; } return s; }"
    );
    assert_eq!(body(&p, "max"), "if (a > b) { return a; } return b; }");
    // the `boolean` of a field and a comparison of `long`s
    assert!(java(&p, "isBig").contains("return v > 1000L && this.flag;"));
    assert!(java(&p, "grade").contains("return score >= 90 ? 'A' : score >= 60 ? 'B' : 'C';"));
    let text = java(&p, "loop");
    assert!(text.contains("i--;"), "{text}");
    assert!(text.contains("} while (i > 10);"), "{text}");
}

#[test]
fn switch_and_calls() {
    let p = program();
    let text = java(&p, "describe");
    assert!(text.contains("switch (n) {"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(
        text.contains("new StringBuilder().append(\"many:\").append(n).toString()"),
        "{text}"
    );
    let text = java(&p, "fill");
    assert!(text.contains("out = new ArrayList();"), "{text}");
    assert!(text.contains("out.add(new StringBuilder()"), "{text}");
}

#[test]
fn try_catch_and_finally_are_restored() {
    let p = program();
    let text = java(&p, "parse");
    assert!(text.contains("try {"), "{text}");
    assert!(text.contains("i = Integer.parseInt(s);"), "{text}");
    assert!(text.contains("catch (NumberFormatException e) {"), "{text}");
    // the code of the `finally` is written once, not at each way out
    assert!(text.contains("} finally {"), "{text}");
    assert_eq!(text.matches("this.count++;").count(), 1, "{text}");
    // a way out in the middle of a loop
    let text = java(&p, "tidy");
    assert!(text.contains("return -1;"), "{text}");
    assert_eq!(text.matches("this.count++;").count(), 1, "{text}");
    let text = java(&p, "plain");
    assert!(text.contains("} finally {"), "{text}");
}

#[test]
fn synchronized_blocks() {
    let p = program();
    let text = java(&p, "guarded");
    assert!(text.contains("synchronized (lock) {"), "{text}");
    assert!(!text.contains("monitor"), "{text}");
    let text = java(&p, "locked");
    assert!(text.contains("synchronized (lock) {"), "{text}");
    assert!(!text.contains("monitor"), "{text}");
    // a `finally` in a `synchronized`
    let text = java(&p, "both");
    assert!(text.contains("synchronized (lock) {"), "{text}");
    assert!(text.contains("} finally {"), "{text}");
    assert_eq!(text.matches("this.total").count(), 1, "{text}");
}

#[test]
fn types_are_recovered_from_use() {
    let p = program();
    let text = java(&p, "mix");
    assert!(text.contains("double r;"), "{text}");
    assert!(text.contains("(double) f * d"), "{text}");
    let text = java(&p, "cast");
    assert!(text.contains("o instanceof String"), "{text}");
    assert!(text.contains("((String) o).length()"), "{text}");
}

#[test]
fn lambdas_are_written_as_lambdas() {
    // made by a synthetic class, and by `invoke-custom`
    for p in [program(), load(INDY)] {
        let text = java(&p, "task");
        assert!(
            text.contains("return () -> System.out.println(new StringBuilder().append(msg).append(this.count).toString());"),
            "{text}"
        );
        let text = java(&p, "adder");
        assert!(
            text.contains("return (x, y) -> { int s = x + y + base; return s * 2; };"),
            "{text}"
        );
        assert!(java(&p, "hello").contains("return () -> System.out.println(\"hi\");"));
    }
    // a method reference stays one
    assert!(java(&load(INDY), "len").contains("return String::length;"));
}
