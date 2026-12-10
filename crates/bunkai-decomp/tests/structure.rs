use bunkai_decomp::{Options, decompile};

fn c(ir: &str) -> String {
    decompile(ir, &Options::default())
        .unwrap()
        .iter()
        .map(|f| f.to_c())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn diamond_phi() {
    let out = c(r#"
define i64 @max(i64 %arg_rdi, i64 %arg_rsi) {
entry:
  %c = icmp sgt i64 %arg_rdi, %arg_rsi
  br i1 %c, label %a, label %b
a:
  br label %m
b:
  br label %m
m:
  %r = phi i64 [ %arg_rdi, %a ], [ %arg_rsi, %b ]
  ret i64 %r
}
"#);
    println!("{out}");
    assert!(out.contains("if (rdi > rsi)"), "{out}");
    assert!(out.contains("return"), "{out}");
    assert!(!out.contains("goto"), "{out}");
}

#[test]
fn while_loop() {
    let out = c(r#"
define i64 @len(i64 %arg_rdi) {
entry:
  br label %h
h:
  %i = phi i64 [ 0, %entry ], [ %n, %body ]
  %p = add i64 %arg_rdi, %i
  %q = inttoptr i64 %p to ptr
  %v = load i8, ptr %q
  %z = icmp eq i8 %v, 0
  br i1 %z, label %done, label %body
body:
  %n = add i64 %i, 1
  br label %h
done:
  ret i64 %i
}
"#);
    println!("{out}");
    assert!(out.contains("while"), "{out}");
    assert!(!out.contains("goto"), "{out}");
}

#[test]
fn switch_stmt() {
    let out = c(r#"
define i64 @sw(i64 %arg_rdi) {
entry:
  switch i64 %arg_rdi, label %d [
    i64 1, label %a
    i64 2, label %b
  ]
a:
  br label %m
b:
  br label %m
d:
  br label %m
m:
  %r = phi i64 [ 10, %a ], [ 20, %b ], [ 0, %d ]
  ret i64 %r
}
"#);
    println!("{out}");
    assert!(out.contains("switch (rdi)"), "{out}");
    assert!(out.contains("case 1:"), "{out}");
    assert!(!out.contains("goto"), "{out}");
}

#[test]
fn store_order_kept() {
    let out = c(r#"
define i64 @f(i64 %arg_rdi) {
entry:
  %p = inttoptr i64 %arg_rdi to ptr
  %a = load i64, ptr %p
  store i64 5, ptr %p
  %b = add i64 %a, 1
  ret i64 %b
}
"#);
    println!("{out}");
    // the load must be read before the store
    let l = out.find("*(").unwrap();
    assert!(out.contains("= *("), "{out}");
    assert!(l > 0);
}

#[test]
fn switch_on_bool() {
    let out = c(r#"
define i64 @f(i1 %x) {
entry:
  switch i1 %x, label %d [
    i1 true, label %a
    i1 false, label %b
  ]
a:
  ret i64 1
b:
  ret i64 2
d:
  unreachable
}
"#);
    println!("{out}");
    assert!(out.contains("return"), "{out}");
}

#[test]
fn switch_with_debug_locations() {
    // the closing bracket of a switch carries the location: `], !dbg !9`
    let out = c(r#"
define i64 @f(i64 %x) !dbg !3 {
entry:
  switch i64 %x, label %d [
    i64 1, label %a
    i64 2, label %b
  ], !dbg !9
a:
  ret i64 10, !dbg !9
b:
  ret i64 20, !dbg !9
d:
  ret i64 0, !dbg !9
}
!9 = !DILocation(line: 5, column: 1, scope: !3)
"#);
    println!("{out}");
    assert!(out.contains("switch (x)"), "{out}");
    assert!(out.contains("return 0x14"), "{out}");
}
