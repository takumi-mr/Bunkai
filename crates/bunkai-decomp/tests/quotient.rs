//! Divisions by constants, recovered from the multiplications that compilers make of them.

use bunkai_decomp::{Options, decompile};

fn c(ir: &str) -> String {
    let functions = decompile(ir, &Options::default()).unwrap();
    functions.iter().map(|f| f.to_c()).collect()
}

fn has(out: &str, what: &str) {
    assert!(out.contains(what), "no `{what}` in:\n{out}");
}

#[test]
fn a_shifted_product_is_a_quotient() {
    let out = c(r#"
define i64 @f(i64 %x) {
  %w = zext i64 %x to i128
  %p = mul nuw i128 %w, 14757395258967641293
  %h = lshr i128 %p, 67
  %q = trunc i128 %h to i64
  ret i64 %q
}
"#);
    has(&out, "x / 0xa;");
}

/// 7 needs a constant of 65 bits, whose highest one is added afterwards.
#[test]
fn a_constant_with_one_bit_more() {
    let out = c(r#"
define i64 @f(i64 %x) {
  %w = zext i64 %x to i128
  %p = mul nuw nsw i128 %w, 2635249153387078803
  %h = lshr i128 %p, 64
  %t = trunc i128 %h to i64
  %d = sub i64 %x, %t
  %half = lshr i64 %d, 1
  %s = add i64 %half, %t
  %q = lshr i64 %s, 2
  ret i64 %q
}
"#);
    has(&out, "x / 7;");
}

#[test]
fn signed_quotients_and_remainders() {
    let out = c(r#"
define i32 @f(i64 %a) {
  %x = trunc i64 %a to i32
  %up = shl i64 %a, 32
  %w = ashr exact i64 %up, 32
  %p = mul nsw i64 %w, 1717986919
  %h = ashr i64 %p, 34
  %t = trunc i64 %h to i32
  %s = ashr i32 %x, 31
  %q = sub nsw i32 %t, %s
  %m = mul i32 %q, -10
  %r = add i32 %m, %x
  ret i32 %r
}
"#);
    has(&out, "% 0xa;");
}

#[test]
fn powers_of_two_of_signed_numbers() {
    let out = c(r#"
define i64 @f(i64 %x) {
  %s = ashr i64 %x, 63
  %bias = and i64 %s, 7
  %b = add i64 %bias, %x
  %q = ashr i64 %b, 3
  %neg = sub i64 0, %x
  %below = icmp slt i64 %neg, 0
  %up = and i64 %x, 63
  %m = and i64 %neg, 63
  %down = sub i64 0, %m
  %r = select i1 %below, i64 %up, i64 %down
  %z = xor i64 %q, %r
  ret i64 %z
}
"#);
    has(&out, "x / 8 ^ x % 0x40;");
}

/// `x / 10 * 16`, where the shifts were made into one with a mask.
#[test]
fn a_multiple_of_a_quotient() {
    let out = c(r#"
define i64 @f(i64 %x) {
  %w = zext i64 %x to i128
  %p = mul nuw i128 %w, 14757395258967641293
  %h = lshr i128 %p, 64
  %t = trunc i128 %h to i64
  %up = shl i64 %t, 1
  %q = and i64 %up, -16
  ret i64 %q
}
"#);
    has(&out, "x / 0xa << 4;");
}

/// The constant is close to one of a division, but not close enough for every `x`.
#[test]
fn a_product_that_is_no_quotient_stays() {
    let out = c(r#"
define i64 @f(i64 %x) {
  %w = zext i64 %x to i128
  %p = mul nuw i128 %w, 14757395258967641200
  %h = lshr i128 %p, 67
  %q = trunc i128 %h to i64
  ret i64 %q
}
"#);
    assert!(!out.contains('/'), "{out}");
}

/// A signed product that goes past its type is undefined in C.
#[test]
fn products_of_hashes_are_unsigned() {
    let out = c(r#"
define i64 @f(i64 %x) {
  %h = xor i64 %x, 85
  %p = mul i64 %h, 1099511628211
  %neg = icmp slt i64 %x, 0
  %r = select i1 %neg, i64 %p, i64 %x
  ret i64 %r
}
"#);
    has(&out, "(uint64_t)(x ^ 0x55) * 0x100000001b3");
}

/// A number that is never negative is divided as the signed one that it is.
#[test]
fn a_positive_number() {
    let out = c(r#"
define i64 @f(i64 %x) {
  %w = zext nneg i64 %x to i128
  %p = mul nuw nsw i128 %w, 14757395258967641293
  %h = lshr i128 %p, 67
  %q = trunc i128 %h to i64
  ret i64 %q
}
"#);
    has(&out, "return x / 0xa;");
}
