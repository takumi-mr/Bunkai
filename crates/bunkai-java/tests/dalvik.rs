use bunkai_core::{Binary, LoadOptions, Program};

/// `samples/android/Dec.java` compiled with `d8 --debug`.
const DEC: &[u8] = include_bytes!("../../../samples/android/dec.dex");

fn program() -> Program {
    let bin = Binary::load("dec.dex", DEC.to_vec(), &LoadOptions::default()).unwrap();
    Program::analyze(bin).unwrap()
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
        "i = 0; i2 = i; while (i < arg0.length) { i2 += arg0[i]; i++; } return i2; }"
    );
    assert_eq!(
        body(&p, "max"),
        "if (arg0 > arg1) { return arg0; } return arg1; }"
    );
    // the `boolean` of a field and a comparison of `long`s
    assert!(java(&p, "isBig").contains("return arg0 > 1000L && this.flag;"));
    assert!(java(&p, "grade").contains("return arg0 >= 90 ? 'A' : arg0 >= 60 ? 'B' : 'C';"));
    let text = java(&p, "loop");
    assert!(text.contains("i--;"), "{text}");
    assert!(text.contains("} while (i > 10);"), "{text}");
}

#[test]
fn switch_and_calls() {
    let p = program();
    let text = java(&p, "describe");
    assert!(text.contains("switch (arg0) {"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(
        text.contains("new StringBuilder().append(\"many:\").append(arg0).toString()"),
        "{text}"
    );
    let text = java(&p, "fill");
    assert!(text.contains("arrayList = new ArrayList();"), "{text}");
    assert!(text.contains("arrayList.add(new StringBuilder()"), "{text}");
}

#[test]
fn try_catch_and_finally_are_restored() {
    let p = program();
    let text = java(&p, "parse");
    assert!(text.contains("try {"), "{text}");
    assert!(text.contains("i = Integer.parseInt(arg0);"), "{text}");
    assert!(
        text.contains("catch (NumberFormatException numberFormatException) {"),
        "{text}"
    );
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
    assert!(text.contains("synchronized (arg0) {"), "{text}");
    assert!(!text.contains("monitor"), "{text}");
    let text = java(&p, "locked");
    assert!(text.contains("synchronized (arg0) {"), "{text}");
    assert!(!text.contains("monitor"), "{text}");
    // a `finally` in a `synchronized`
    let text = java(&p, "both");
    assert!(text.contains("synchronized (arg0) {"), "{text}");
    assert!(text.contains("} finally {"), "{text}");
    assert_eq!(text.matches("this.total").count(), 1, "{text}");
}

#[test]
fn types_are_recovered_from_use() {
    let p = program();
    let text = java(&p, "mix");
    assert!(text.contains("double d;"), "{text}");
    assert!(text.contains("(double) arg0 * arg1"), "{text}");
    let text = java(&p, "cast");
    assert!(text.contains("arg0 instanceof String"), "{text}");
    assert!(text.contains("((String) arg0).length()"), "{text}");
}
