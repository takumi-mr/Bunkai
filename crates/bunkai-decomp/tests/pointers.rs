//! The types `pointers` gives to variables that hold addresses.

use bunkai_decomp::legalize::{Env, legalize};
use bunkai_decomp::{DataModel, Options, decompile, pointers, proto};

fn c(ir: &str) -> String {
    let model = DataModel::LP64;
    let env = Env {
        signature: &|name| proto::lookup(name, &model),
        is_function: &|name| proto::lookup(name, &model).is_some(),
        global: &|_| None,
        model,
    };
    let mut out = String::new();
    for mut f in decompile(ir, &Options::default()).unwrap() {
        let own = pointers::signature(&f, &env);
        pointers::declare(&mut f, &own, &env);
        legalize(&mut f, &env);
        out += &f.to_c();
    }
    out
}

#[test]
fn a_parameter_read_at_scaled_indexes_is_an_array() {
    let out = c(r#"
define i64 @f(i64 %rdi, i64 %rsi) {
  %o = shl i64 %rsi, 2
  %a = add i64 %o, %rdi
  %p = inttoptr i64 %a to ptr
  %v = load i32, ptr %p
  %b = add i64 %a, 8
  %q = inttoptr i64 %b to ptr
  store i32 %v, ptr %q
  %s = sext i32 %v to i64
  ret i64 %s
}
"#);
    assert!(out.contains("f(int32_t *rdi, int64_t rsi)"), "{out}");
    assert!(out.contains("v1 = rdi + rsi;"), "{out}");
    assert!(out.contains("v1[2] = "), "{out}");
}

#[test]
fn the_type_goes_on_through_copies_and_calls() {
    let out = c(r#"
declare i64 @strdup(i64)
declare i64 @strlen(i64)
define i64 @f(i64 %rdi) {
  %p = inttoptr i64 %rdi to ptr
  %s = load i64, ptr %p
  %d = call i64 @strdup(i64 %s)
  %n = call i64 @strlen(i64 %d)
  %e = add i64 %d, %n
  %q = inttoptr i64 %e to ptr
  store i8 0, ptr %q
  ret i64 %d
}
"#);
    assert!(out.contains("char *f(char **rdi)"), "{out}");
    assert!(out.contains("strdup(*rdi)"), "{out}");
    assert!(!out.contains("(char *)"), "{out}");
}

#[test]
fn a_counter_is_no_pointer() {
    // only the index is added to in the loop; `rdi` is what it is added to
    let out = c(r#"
define i64 @f(i64 %rdi, i64 %rsi) {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %j, %loop ]
  %s = phi i64 [ 0, %entry ], [ %t, %loop ]
  %a = add i64 %i, %rdi
  %p = inttoptr i64 %a to ptr
  %v = load i8, ptr %p
  %w = zext i8 %v to i64
  %t = add i64 %s, %w
  %j = add i64 %i, 1
  %c = icmp slt i64 %j, %rsi
  br i1 %c, label %loop, label %done
done:
  ret i64 %t
}
"#);
    assert!(out.contains("f(uint8_t *rdi, int64_t rsi)"), "{out}");
    assert!(out.contains("rdi["), "{out}");
}

#[test]
fn what_does_not_fit_the_type_is_counted_in_bytes() {
    let out = c(r#"
define i64 @f(i64 %rdi) {
  %p = inttoptr i64 %rdi to ptr
  %a = load i64, ptr %p
  %b1 = add i64 %rdi, 8
  %p1 = inttoptr i64 %b1 to ptr
  %b = load i64, ptr %p1
  %c1 = add i64 %rdi, 19
  %p2 = inttoptr i64 %c1 to ptr
  %c = load i8, ptr %p2
  %d = zext i8 %c to i64
  %s = add i64 %a, %b
  %t = add i64 %s, %d
  ret i64 %t
}
"#);
    assert!(out.contains("f(int64_t *rdi)"), "{out}");
    assert!(out.contains("rdi[1]"), "{out}");
    assert!(out.contains("*(uint8_t *)((char *)rdi + 0x13)"), "{out}");
}

#[test]
fn what_a_function_returns_is_read_as_what_it_points_to() {
    let out = c(r#"
declare i64 @__errno_location()
declare i64 @use(i64)
define i64 @f(i64 %n) {
  %a = call i64 @__errno_location()
  %p = inttoptr i64 %a to ptr
  store i32 22, ptr %p
  %r = call i64 @use(i64 %n)
  %b = call i64 @__errno_location()
  %q = inttoptr i64 %b to ptr
  %x = load i32, ptr %q
  %e = sext i32 %x to i64
  ret i64 %e
}
"#);
    assert!(out.contains("*__errno_location() = "), "{out}");
    assert!(!out.contains("(int32_t *)"), "{out}");
}

#[test]
fn an_int_that_is_shifted_up_and_down_is_an_index() {
    let out = c(r#"
define i64 @f(i64 %p, i64 %i) {
  %up = shl i64 %i, 32
  %down = ashr exact i64 %up, 29
  %at = add i64 %p, %down
  %q = inttoptr i64 %at to ptr
  %x = load i64, ptr %q
  ret i64 %x
}
"#);
    assert!(out.contains("return p[i];"), "{out}");
}
