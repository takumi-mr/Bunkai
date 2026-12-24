//! Parameters, results and variables of 32 bits in 64-bit registers.

use bunkai_decomp::narrow::{World, solve};
use bunkai_decomp::{DataModel, Options, decompile_func, ir};
use std::sync::Arc;

/// The functions of `text` in C, decided together.
fn c_of(text: &str, sign_extends: bool) -> String {
    let functions = ir::parse_module(text).unwrap();
    let all: Vec<&ir::Func> = functions.iter().collect();
    let own = |name: &str| functions.iter().any(|f| f.name == name);
    let world = World {
        model: &DataModel::LP64,
        sign_extends,
        floats_in_ints: false,
        text: &|v| matches!(v, ir::Value::Global(g) if g == "fmt").then(|| "%d %ld\n".to_string()),
    };
    let o = Options {
        narrow: Some(Arc::new(solve(&all, &own, &world))),
        strings: Arc::new([("fmt".to_string(), "%d %ld\n".to_string())].into()),
        ..Options::default()
    };
    let texts = all.iter().map(|f| decompile_func(f, &o).to_c());
    texts.collect::<Vec<_>>().join("\n")
}

#[test]
fn what_only_the_low_half_is_used_of_is_an_int() {
    let c = c_of(
        "define i64 @half(i64 %arg_rdi) {
entry:
  %n = trunc i64 %arg_rdi to i32
  %h = sdiv i32 %n, 2
  %r = zext i32 %h to i64
  ret i64 %r
}
define i64 @twice(i64 %arg_rdi) {
entry:
  %a = call i64 @half(i64 %arg_rdi)
  %m = and i64 %a, 4294967295
  %b = call i64 @half(i64 %m)
  %t = trunc i64 %b to i32
  %s = add i32 %t, 1
  %r = zext i32 %s to i64
  ret i64 %r
}
",
        false,
    );
    assert!(c.contains("int32_t half(int32_t rdi) {"), "{c}");
    assert!(c.contains("return rdi / 2;"), "{c}");
    assert!(c.contains("int32_t twice(int32_t rdi) {"), "{c}");
    assert!(c.contains("return half(half(rdi)) + 1;"), "{c}");
}

#[test]
fn one_caller_that_needs_all_of_a_result_keeps_it_wide() {
    let c = c_of(
        "define i64 @low(i64 %arg_rdi) {
entry:
  %n = trunc i64 %arg_rdi to i32
  %r = zext i32 %n to i64
  ret i64 %r
}
define i64 @pick(i64 %arg_rdi, i64 %arg_rsi) {
entry:
  %a = call i64 @low(i64 %arg_rsi)
  %at = add i64 %arg_rdi, %a
  %p = inttoptr i64 %at to ptr
  %r = load i64, ptr %p, align 1
  ret i64 %r
}
",
        false,
    );
    assert!(c.contains("int64_t low(uint32_t rdi) {"), "{c}");
    // an index of 64 bits, but handed on to a function that takes 32
    assert!(c.contains("pick(int64_t rdi, int32_t rsi) {"), "{c}");
}

#[test]
fn a_result_extended_the_other_way_is_a_long() {
    let widened = "define i64 @f(i64 %arg_a) {
entry:
  %n = trunc i64 %arg_a to i32
  %r = sext i32 %n to i64
  ret i64 %r
}
";
    // an `int` is returned in `eax`, and the upper half left alone
    let c = c_of(widened, false);
    assert!(c.contains("int64_t f(int32_t a) {"), "{c}");
    // the way RISC-V keeps every `int`
    let c = c_of(widened, true);
    assert!(c.contains("int32_t f(int32_t a) {"), "{c}");
}

#[test]
fn a_comparison_of_two_cleared_values_stays_unsigned() {
    let c = c_of(
        "define i64 @f(i64 %arg_a, i64 %arg_b) {
entry:
  %x = and i64 %arg_a, 4294967295
  %y = and i64 %arg_b, 4294967295
  %c = icmp slt i64 %x, %y
  %r = select i1 %c, i64 7, i64 3
  ret i64 %r
}
",
        false,
    );
    assert!(c.contains("f(uint32_t a, uint32_t b) {"), "{c}");
    assert!(c.contains("a < b ? 7 : 3"), "{c}");
}

#[test]
fn a_format_says_how_wide_its_arguments_are() {
    let c = c_of(
        "@fmt = external global i8
define i64 @f(i64 %arg_rdi, i64 %arg_rsi) {
entry:
  %n = call i64 @printf(i64 ptrtoint (ptr @fmt to i64), i64 %arg_rdi, i64 %arg_rsi, i64 undef, i64 undef, i64 undef)
  ret i64 0
}
",
        false,
    );
    assert!(c.contains("f(int32_t rdi, int64_t rsi) {"), "{c}");
    assert!(c.contains("printf(\"%d %ld\\n\", rdi, rsi)"), "{c}");
}
