//! Integers of widths C has no type for.

use bunkai_decomp::{Options, decompile_func, ir};

fn c_of(text: &str) -> String {
    let f = ir::parse_module(text).unwrap().remove(0);
    decompile_func(&f, &Options::default()).to_c()
}

#[test]
fn ten_bytes_are_written_in_pieces() {
    let c = c_of(
        "define void @f(ptr %p) {
entry:
  store i80 0, ptr %p, align 1
  %q = getelementptr inbounds i8, ptr %p, i64 16
  store i24 -70000, ptr %q, align 1
  ret void
}
",
    );
    assert!(!c.contains("int80_t") && !c.contains("int24_t"), "{c}");
    assert!(c.contains("*(int64_t *)p = 0;"), "{c}");
    assert!(c.contains("+ 8) = 0;"), "{c}");
    // 0xfeee90
    assert!(c.contains("+ 0x10) = -0x1170;"), "{c}");
    assert!(c.contains("+ 0x12) = -2;"), "{c}");
}

#[test]
fn the_bits_above_the_value_stay_clear() {
    let c = c_of(
        "define i64 @f(i64 %arg_a, i64 %arg_b) {
entry:
  %x = trunc i64 %arg_a to i56
  %y = trunc i64 %arg_b to i56
  %s = add i56 %x, %y
  %z = zext i56 %s to i64
  %n = sext i56 %s to i64
  %r = xor i64 %z, %n
  ret i64 %r
}
",
    );
    assert!(!c.contains("int56_t"), "{c}");
    assert!(c.contains("& 0xffffffffffffff;"), "{c}");
    assert!(c.contains("<< 8 >> 8"), "{c}");
}

#[test]
fn a_long_double_that_is_also_copied_is_read_as_one() {
    let c = c_of(
        "define double @f(ptr %p, ptr %q) {
entry:
  %n = load i80, ptr %p, align 1
  %v = bitcast i80 %n to x86_fp80
  store i80 %n, ptr %q, align 1
  %d = fptrunc x86_fp80 %v to double
  ret double %d
}
",
    );
    assert!(!c.contains("int80_t"), "{c}");
    assert!(c.contains("*(long double *)p"), "{c}");
}

#[test]
fn a_pair_of_shifts_is_a_cast_where_c_has_the_type() {
    let c = c_of(
        "define i32 @f(i32 %arg_a) {
entry:
  %l = shl i32 %arg_a, 24
  %r = ashr i32 %l, 24
  ret i32 %r
}
",
    );
    assert!(c.contains("return (int8_t)a;"), "{c}");
}

#[test]
fn the_bits_of_a_long_double_are_no_conversion() {
    let c = c_of(
        "define i64 @f(ptr %arg_p, ptr %arg_q) {
entry:
  %x = load x86_fp80, ptr %arg_p, align 16
  %y = fadd x86_fp80 %x, %x
  %b = bitcast x86_fp80 %y to i80
  %m = load i80, ptr %arg_p, align 16
  store i80 %m, ptr %arg_q, align 16
  %r = trunc i80 %b to i64
  ret i64 %r
}
",
    );
    assert!(!c.contains("int80_t"), "{c}");
    assert!(c.contains("= __x87_bits(v1 + v1);"), "{c}");
    // only moved
    assert!(c.contains("*(long double *)q = "), "{c}");
}
