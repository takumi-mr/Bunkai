//! Memory that is moved in large pieces.

use bunkai_decomp::{Options, decompile};

fn c(ir: &str) -> String {
    let functions = decompile(ir, &Options::default()).unwrap();
    functions.iter().map(|f| f.to_c()).collect()
}

fn has(out: &str, what: &str) {
    assert!(out.contains(what), "no `{what}` in:\n{out}");
}

#[test]
fn moves_that_go_on_are_one_copy() {
    let out = c(r#"
define void @f(i64 %to, i64 %from) {
  %p0 = inttoptr i64 %from to ptr
  %v0 = load i128, ptr %p0
  %a1 = add i64 %from, 16
  %p1 = inttoptr i64 %a1 to ptr
  %v1 = load i128, ptr %p1
  %q0 = inttoptr i64 %to to ptr
  store i128 %v0, ptr %q0
  %a2 = add i64 %from, 32
  %p2 = inttoptr i64 %a2 to ptr
  %v2 = load i64, ptr %p2
  %b2 = add i64 %to, 32
  %q2 = inttoptr i64 %b2 to ptr
  store i64 %v2, ptr %q2
  %b1 = add i64 %to, 16
  %q1 = inttoptr i64 %b1 to ptr
  store i128 %v1, ptr %q1
  ret void
}
"#);
    has(&out, "memcpy(to, from, 0x28);");
    assert!(!out.contains("__int128"), "{out}");
}

#[test]
fn zeros_that_go_on_are_one_fill() {
    let out = c(r#"
define void @f(i64 %to) {
  %q0 = inttoptr i64 %to to ptr
  store i128 0, ptr %q0
  %b1 = add i64 %to, 16
  %q1 = inttoptr i64 %b1 to ptr
  store i32 0, ptr %q1
  %b2 = add i64 %to, 20
  %q2 = inttoptr i64 %b2 to ptr
  store i128 0, ptr %q2
  ret void
}
"#);
    has(&out, "memset(to, 0, 0x24);");
}

/// `g` may read what the copy writes.
#[test]
fn a_call_between_the_moves_ends_the_copy() {
    let out = c(r#"
declare void @g()
define void @f(i64 %to, i64 %from) {
  %p0 = inttoptr i64 %from to ptr
  %v0 = load i128, ptr %p0
  %q0 = inttoptr i64 %to to ptr
  store i128 %v0, ptr %q0
  call void @g()
  %a1 = add i64 %from, 16
  %p1 = inttoptr i64 %a1 to ptr
  %v1 = load i128, ptr %p1
  %b1 = add i64 %to, 16
  %q1 = inttoptr i64 %b1 to ptr
  store i128 %v1, ptr %q1
  ret void
}
"#);
    assert_eq!(out.matches("memcpy").count(), 2, "{out}");
    has(&out, "0x10);\n    g();\n");
}

/// The list moves down by one: the copy would overlap itself.
#[test]
fn a_copy_onto_itself_stays() {
    let out = c(r#"
define void @f(i64 %p) {
  %a = add i64 %p, 8
  %from = inttoptr i64 %a to ptr
  %v = load i128, ptr %from
  %to = inttoptr i64 %p to ptr
  store i128 %v, ptr %to
  ret void
}
"#);
    assert!(!out.contains("memcpy"), "{out}");
}

#[test]
fn values_written_at_once_are_written_on_their_own() {
    let out = c(r#"
define void @f(i64 %p, i64 %a, i32 %b, i32 %c) {
  %l = zext i32 %b to i64
  %h = zext i32 %c to i64
  %hh = shl nuw i64 %h, 32
  %bc = or disjoint i64 %hh, %l
  %low = zext i64 %bc to i128
  %up = zext i64 %a to i128
  %high = shl nuw i128 %up, 64
  %all = or disjoint i128 %high, %low
  %q = inttoptr i64 %p to ptr
  store i128 %all, ptr %q
  ret void
}
"#);
    for part in ["= b;", "= c;", "= a;"] {
        has(&out, part);
    }
    assert!(!out.contains("<<"), "{out}");
}

#[test]
fn values_read_at_once_are_read_on_their_own() {
    let out = c(r#"
define i64 @f(i64 %p) {
  %q = inttoptr i64 %p to ptr
  %v = load i128, ptr %q
  %a = trunc i128 %v to i64
  %s = lshr i128 %v, 64
  %b = trunc i128 %s to i64
  %r = mul i64 %a, %b
  ret i64 %r
}
"#);
    assert!(!out.contains("128"), "{out}");
}
