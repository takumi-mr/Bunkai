//! The types `globals` gives to variables from how the whole program uses them.

use bunkai_decomp::legalize::{Env, legalize};
use bunkai_decomp::{DataModel, Options, decompile, globals, proto};

/// The functions of `ir` as C, when each global variable may reach over `size` bytes.
fn c(ir: &str, size: u64) -> String {
    let model = DataModel::LP64;
    let mut functions = decompile(ir, &Options::default()).unwrap();
    let table = globals::solve(functions.iter().map(globals::facts), &|_| {
        Some((size, None))
    });
    let env = Env {
        signature: &|name| proto::lookup(name, &model),
        is_function: &|name| proto::lookup(name, &model).is_some(),
        global: &|name| table.type_of(name),
        model,
    };
    let mut out = String::new();
    for f in &mut functions {
        table.apply(f, &|_, _| None);
        legalize(f, &env);
        out += &f.to_c();
    }
    out
}

#[test]
fn fields_of_all_functions_make_a_structure() {
    let out = c(
        r#"
@cache = external global i8
define i64 @f(i64 %rdi) {
  %n = trunc i64 %rdi to i32
  store i32 %n, ptr getelementptr inbounds (i8, ptr @cache, i64 12)
  ret i64 0
}
define i64 @g() {
  %v = load i64, ptr @cache
  ret i64 %v
}
"#,
        32,
    );
    assert!(out.contains("cache.field_c = "), "{out}");
    assert!(out.contains("return cache.field_0;"), "{out}");
}

#[test]
fn an_indexed_variable_is_an_array() {
    let out = c(
        r#"
@table = external global i8
define i64 @f(i64 %rdi) {
  %p = getelementptr i64, ptr @table, i64 %rdi
  %v = load i64, ptr %p
  ret i64 %v
}
"#,
        256,
    );
    assert!(out.contains("return table[rdi];"), "{out}");
}

#[test]
fn an_access_of_another_type_stays_a_cast() {
    // half of the variable, and a write that would run past the next one
    let out = c(
        r#"
@g = external global i8
define i64 @f() {
  %v = load i64, ptr @g
  ret i64 %v
}
define i64 @h() {
  %v = load i32, ptr getelementptr inbounds (i8, ptr @g, i64 6)
  %w = zext i32 %v to i64
  ret i64 %w
}
"#,
        8,
    );
    assert!(out.contains("return g;"), "{out}");
    assert!(out.contains("(char *)&g + 6"), "{out}");
}

#[test]
fn an_index_over_more_than_is_read_goes_over_structures() {
    let ir = r#"
@table = external global i8
define i64 @f(i64 %rdi) {
  %i = mul i64 %rdi, 24
  %p = getelementptr i8, ptr getelementptr inbounds (i8, ptr @table, i64 8), i64 %i
  %v = load i64, ptr %p
  %r = getelementptr i8, ptr getelementptr inbounds (i8, ptr @table, i64 24), i64 %i
  %w = load i32, ptr %r
  %z = zext i32 %w to i64
  %s = add i64 %v, %z
  ret i64 %s
}
"#;
    let out = c(ir, 240);
    assert!(out.contains("table[v1].field_8"), "{out}");
    assert!(out.contains("(uint32_t)table[v1 + 1].field_0"), "{out}");
    assert!(out.contains("uint8_t gap_10[0x8];"), "{out}");
    // one of them is no array
    assert!(!c(ir, 24).contains("table["));
}

#[test]
fn the_low_part_of_an_element_is_read_from_it() {
    let out = c(
        r#"
@flags = external global i8
define i64 @f(i64 %rdi) {
  %m = lshr i64 %rdi, 3
  %i = and i64 %m, 28
  %p = getelementptr i8, ptr @flags, i64 %i
  %v = load i32, ptr %p
  %w = zext i32 %v to i64
  ret i64 %w
}
define i64 @g(i64 %rdi) {
  %p = getelementptr i32, ptr @flags, i64 %rdi
  %v = load i8, ptr %p
  %w = zext i8 %v to i64
  ret i64 %w
}
"#,
        32,
    );
    assert!(out.contains("flags[rdi >> 5 & 7]"), "{out}");
    assert!(out.contains("(uint8_t)flags[rdi]"), "{out}");
}
