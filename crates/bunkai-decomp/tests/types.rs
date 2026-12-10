use bunkai_decomp::{Options, decompile, structs};

/// The decompiled functions of an IR module, structures recovered.
fn c(ir: &str) -> String {
    let mut fs = decompile(ir, &Options::default()).unwrap();
    fs.iter_mut()
        .map(|f| {
            structs::recover(f, 64);
            f.to_c()
        })
        .collect()
}

#[test]
fn offsets_of_one_pointer_become_fields() {
    let out = c(r#"
define i64 @sum(i64 %rdi) {
entry:
  br label %loop
loop:
  %p = phi i64 [ %rdi, %entry ], [ %next, %loop ]
  %s = phi i64 [ 0, %entry ], [ %t, %loop ]
  %a = inttoptr i64 %p to ptr
  %id = load i32, ptr %a
  %w = sext i32 %id to i64
  %t = add i64 %s, %w
  %b = add i64 %p, 16
  %q = inttoptr i64 %b to ptr
  %next = load i64, ptr %q
  %done = icmp eq i64 %next, 0
  br i1 %done, label %out, label %loop
out:
  ret i64 %t
}
"#);
    assert!(out.contains("struct s1 {"), "{out}");
    assert!(out.contains("int32_t field_0;"), "{out}");
    assert!(
        out.contains("char gap_4[0xc]") || out.contains("int8_t gap_4[0xc]"),
        "{out}"
    );
    assert!(out.contains("struct s1 *field_10;"), "{out}");
    assert!(out.contains("sum(struct s1 *rdi)"), "{out}");
    assert!(out.contains("->field_10"), "{out}");
    assert!(!out.contains("*)(rdi"), "{out}");
}

#[test]
fn stores_are_fields_too() {
    let out = c(r#"
define void @set(i64 %rdi, i64 %rsi) {
  %a = inttoptr i64 %rdi to ptr
  store i64 %rsi, ptr %a
  %b = add i64 %rdi, 8
  %p = inttoptr i64 %b to ptr
  store i32 7, ptr %p
  ret void
}
"#);
    assert!(out.contains("rdi->field_0 = rsi;"), "{out}");
    assert!(out.contains("rdi->field_8 = 7;"), "{out}");
}

#[test]
fn arrays_and_contradictions_are_left_alone() {
    // a variable index
    let indexed = c(r#"
define i64 @f(i64 %rdi, i64 %rsi) {
  %a = inttoptr i64 %rdi to ptr
  %x = load i64, ptr %a
  %b = add i64 %rdi, 8
  %p = inttoptr i64 %b to ptr
  %y = load i64, ptr %p
  %i = add i64 %rdi, %rsi
  %q = inttoptr i64 %i to ptr
  %z = load i64, ptr %q
  %s = add i64 %x, %y
  %t = add i64 %s, %z
  ret i64 %t
}
"#);
    // two widths at one offset
    let widths = c(r#"
define i64 @g(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  %x = load i64, ptr %a
  %y = load i32, ptr %a
  %b = add i64 %rdi, 8
  %p = inttoptr i64 %b to ptr
  %z = load i64, ptr %p
  %w = zext i32 %y to i64
  %s = add i64 %x, %w
  %t = add i64 %s, %z
  ret i64 %t
}
"#);
    // characters of a string
    let text = c(r#"
define i64 @h(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  %x = load i8, ptr %a
  %b = add i64 %rdi, 1
  %p = inttoptr i64 %b to ptr
  %y = load i8, ptr %p
  %s = add i8 %x, %y
  %t = zext i8 %s to i64
  ret i64 %t
}
"#);
    for out in [indexed, widths, text] {
        assert!(!out.contains("struct"), "{out}");
    }
}

#[test]
fn signs_come_from_the_instructions() {
    let out = c(r#"
define i64 @f(i64 %rdi, i64 %rsi, i64 %rdx) {
  %u = icmp ult i64 %rdi, %rsi
  %p = inttoptr i64 %rdx to ptr
  %b = load i8, ptr %p
  %w = sext i8 %b to i64
  %r = select i1 %u, i64 %w, i64 0
  ret i64 %r
}
"#);
    assert!(out.contains("uint64_t rdi, uint64_t rsi"), "{out}");
    assert!(out.contains("*(int8_t *)"), "{out}");
}

#[test]
fn offsets_of_typed_pointers_count_elements() {
    let out = c(r#"
declare i64 @wcslen(i64)
define i64 @f(i64 %rdi) {
  %n = call i64 @wcslen(i64 %rdi)
  %a = add i64 %rdi, 8
  %m = call i64 @wcslen(i64 %a)
  %b = add i64 %rdi, 3
  %k = call i64 @wcslen(i64 %b)
  %s = add i64 %n, %m
  %t = add i64 %s, %k
  ret i64 %t
}
"#);
    // `wchar_t` is 32 bits here (no data model given)
    assert!(out.contains("wcslen(rdi + 2)"), "{out}");
    assert!(out.contains("wcslen((char *)rdi + 3)"), "{out}");
}
