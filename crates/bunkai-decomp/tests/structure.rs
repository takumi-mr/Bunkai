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
fn fprintf_types_its_stream_and_keeps_a_format_argument() {
    let ir = r#"
@fmt = external global i8
define i64 @report(i64 %stream, i64 %value) {
entry:
  %r = call i64 @fprintf(i64 %stream, ptr @fmt, i64 %value, i64 99)
  ret i64 %r
}
"#;
    let options = Options {
        strings: std::collections::HashMap::from([("fmt".into(), "%d".into())]).into(),
        ..Default::default()
    };
    let out = decompile(ir, &options).unwrap()[0].to_c();
    assert!(out.contains("FILE *stream"), "{out}");
    assert!(out.contains("fprintf(stream, \"%d\", value)"), "{out}");
    assert!(!out.contains("99"), "{out}");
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
fn phi_copies_map_to_their_edge_or_inlined_value() {
    let ir = r#"
define i64 @choose(i1 %flag, i64 %x) {
entry:
  br i1 %flag, label %join, label %other, !dbg !1
other:
  %next = add i64 %x, 7, !dbg !2
  br label %join, !dbg !3
join:
  %r = phi i64 [ %x, %entry ], [ %next, %other ], !dbg !4
  ret i64 %r, !dbg !5
}
!1 = !DILocation(line: 10, scope: !0)
!2 = !DILocation(line: 20, scope: !0)
!3 = !DILocation(line: 30, scope: !0)
!4 = !DILocation(line: 40, scope: !0)
!5 = !DILocation(line: 50, scope: !0)
"#;
    for (input, copy_loc) in [(ir.to_owned(), 10), (ir.replace(", !dbg !1", ""), 40)] {
        let functions = decompile(&input, &Options::default()).unwrap();
        let (text, locations) = functions[0].to_c_mapped();
        let loc = |needle: &str| {
            text.lines()
                .zip(&locations)
                .find(|(line, _)| line.contains(needle))
                .unwrap_or_else(|| panic!("missing `{needle}` in:\n{text}"))
                .1
        };
        assert_eq!(*loc("= x;"), Some(copy_loc), "{text}");
        assert_eq!(*loc("= x + 7;"), Some(20), "{text}");
        assert_eq!(*loc("return"), Some(50), "{text}");
    }
}

#[test]
fn while_loop_with_an_induction_variable_prints_as_for() {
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
    assert!(
        out.contains("for (v1 = 0; *(uint8_t *)(rdi + v1) != 0; v1 = v1 + 1)"),
        "{out}"
    );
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
    let load = out.find("v2 = *v1;").expect(&out);
    let store = out.find("*v1 = 5;").expect(&out);
    assert!(load < store, "{out}");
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

#[test]
fn stack_slot_variables() {
    use bunkai_decomp::decompile;
    let fs = decompile(
        r#"
define i64 @f(i64 %arg_rdi) !dbg !3 {
entry:
  %t = trunc i64 %arg_rdi to i32
  call void @llvm.dbg.value(metadata i32 %t, metadata !2000000000, metadata !DIExpression()), !dbg !9
  br label %h
h:
  %i = phi i32 [ 0, %entry ], [ %n, %body ]
  call void @llvm.dbg.value(metadata i32 %i, metadata !2000000002, metadata !DIExpression()), !dbg !9
  %c = icmp slt i32 %i, %t
  br i1 %c, label %body, label %done
body:
  %n = add i32 %i, 1
  call void @llvm.dbg.value(metadata i32 %n, metadata !2000000002, metadata !DIExpression()), !dbg !9
  br label %h
done:
  %r = zext i32 %i to i64
  ret i64 %r
}
!2000000000 = !DILocalVariable(name: "rbp-0x14", scope: !3, type: !2000000001)
!2000000002 = !DILocalVariable(name: "rbp-0x4", scope: !3, type: !2000000003)
"#,
        &Options::default(),
    )
    .unwrap();
    let f = &fs[0];
    let name = |slot: &str| f.slots.iter().find(|s| s.1 == slot).map(|s| s.0.clone());
    // the parameter was stored to rbp-0x14; the loop counter (phi + its update) is rbp-0x4
    assert_eq!(
        name("rbp-0x14").as_deref(),
        Some("rdi"),
        "{:?}\n{}",
        f.slots,
        f.to_c()
    );
    let i = name("rbp-0x4").expect("loop counter has a slot");
    assert!(f.to_c().contains(&format!("{i} = {i} + 1")), "{}", f.to_c());
    // debug values print nothing
    assert!(!f.to_c().contains("dbg"), "{}", f.to_c());
}

#[test]
fn spelling_follows_the_data_model() {
    use bunkai_decomp::{DataModel, TypeStyle};
    let fs = decompile(
        r#"
define i64 @f(i64 %arg_rdi) {
entry:
  %t = trunc i64 %arg_rdi to i32
  %u = add i32 %t, 1
  %z = zext i32 %u to i64
  %w = xor i64 %z, %arg_rdi
  ret i64 %w
}
"#,
        &Options::default(),
    )
    .unwrap();
    let f = &fs[0];
    assert!(f.to_c().contains("int64_t f(int64_t rdi)"), "{}", f.to_c());
    let lp64 = f.to_c_styled(TypeStyle::Native(DataModel::LP64));
    assert!(
        lp64.contains("long f(long rdi)") && lp64.contains("(int)"),
        "{lp64}"
    );
    // on Windows x64 a 64-bit integer is `long long`, `long` is only 32 bits
    let llp64 = f.to_c_styled(TypeStyle::Native(DataModel::LLP64));
    assert!(llp64.contains("long long f(long long rdi)"), "{llp64}");
    // the style does not leak out of the call
    assert!(f.to_c().contains("int64_t"));
}

#[test]
fn main_signature_and_argv_indexing() {
    let out = c(r#"
define i64 @main(i64 %arg_rdi, i64 %arg_rsi) {
entry:
  %n = trunc i64 %arg_rdi to i32
  %i = sext i32 %n to i64
  %o = shl i64 %i, 3
  %a = add i64 %arg_rsi, %o
  %p = inttoptr i64 %a to ptr
  %v = load i64, ptr %p
  ret i64 %v
}
"#);
    println!("{out}");
    assert!(
        out.contains("int32_t main(int32_t argc, char **argv)"),
        "{out}"
    );
    assert!(out.contains("argv["), "{out}");
    assert!(!out.contains("<< 3"), "{out}");
}

#[test]
fn library_prototypes_type_and_trim_calls() {
    let out = c(r#"
declare i64 @strlen(i64, i64, i64, i64, i64, i64)
declare i64 @malloc(i64, i64, i64, i64, i64, i64)
define i64 @f(i64 %arg_rdi, i64 %arg_rsi) {
entry:
  %n = call i64 @strlen(i64 %arg_rdi, i64 %arg_rsi, i64 undef, i64 undef, i64 undef, i64 undef)
  %p = call i64 @malloc(i64 %n, i64 undef, i64 undef, i64 undef, i64 undef, i64 undef)
  ret i64 %p
}
"#);
    println!("{out}");
    assert!(out.contains("strlen(rdi)"), "{out}");
    assert!(out.contains("malloc("), "{out}");
    assert!(out.contains("char *rdi"), "{out}");
    // a pointer local is declared with the star on the name
    assert!(!out.contains("**v"), "{out}");
}

#[test]
fn quoted_callee_names_may_hold_parentheses() {
    // Go symbols look like `fmt.(*pp).doPrintln`
    let out = c(r#"
declare i64 @"fmt.(*pp).doPrintln"(i64, i64)
define i64 @f(i64 %arg_rdi, i64 %arg_rsi) {
entry:
  %r = call i64 @"fmt.(*pp).doPrintln"(i64 %arg_rdi, i64 %arg_rsi)
  ret i64 %r
}
"#);
    assert!(out.contains("fmt___pp__doPrintln(rdi, rsi)"), "{out}");
}

#[test]
fn parameters_only_handed_to_a_narrower_callee_are_unused() {
    use bunkai_decomp::ArityEnv;
    let ms = bunkai_decomp::ir::parse_module(
        r#"
define i64 @f(i64 %arg_rdi, i64 %arg_rsi, i64 %arg_rdx) {
entry:
  %r = call i64 @g(i64 %arg_rdi, i64 %arg_rsi, i64 %arg_rdx)
  ret i64 %r
}
"#,
    )
    .unwrap();
    let env = |n: Option<usize>, ignore: bool| {
        bunkai_decomp::arity_in(
            &ms[0],
            &ArityEnv {
                known: &move |_| n,
                passed_along: ignore.then_some(0),
            },
        )
    };
    assert_eq!(env(None, false), 3); // nothing known: all are uses
    assert_eq!(env(Some(1), false), 1); // g takes one argument
    assert_eq!(env(None, true), 0); // passed on in their own registers to an unknown callee
}

#[test]
fn parameters_moved_on_to_an_indirect_call_are_used() {
    use bunkai_decomp::ArityEnv;
    // `func w(f func(int), x int) { f(x) }` with Go's registers: x moves from the second
    // register to the first, f is called
    let ms = bunkai_decomp::ir::parse_module(
        r#"
define i64 @w(i64 %arg_rax, i64 %arg_rbx, i64 %arg_rcx) {
entry:
  %p = inttoptr i64 %arg_rax to ptr
  %r = call i64 %p(i64 %arg_rbx, i64 %arg_rbx, i64 %arg_rcx)
  ret i64 %r
}
"#,
    )
    .unwrap();
    let n = bunkai_decomp::arity_in(
        &ms[0],
        &ArityEnv {
            known: &|_| None,
            passed_along: Some(0),
        },
    );
    // rcx is only passed along in its own register
    assert_eq!(n, 2);
}

#[test]
fn a_register_a_caller_leaves_unset_is_no_parameter() {
    use bunkai_decomp::ArityEnv;
    // rdx only goes on to a handler, at each turn of a loop
    let ms = bunkai_decomp::ir::parse_module(
        r#"
define i64 @each(i64 %arg_rdi, i64 %arg_rsi, i64 %arg_rdx) {
entry:
  %p = inttoptr i64 %arg_rdi to ptr
  br label %loop
loop:
  %n = phi i64 [ 0, %entry ], [ %m, %loop ]
  %x = phi i64 [ %arg_rdx, %entry ], [ %n, %loop ]
  %r = call i64 %p(i64 %n, i64 %arg_rsi, i64 %x)
  %m = add i64 %n, 1
  %c = icmp ult i64 %m, 10
  br i1 %c, label %loop, label %done
done:
  ret i64 %r
}
define i64 @caller(i64 %arg_rdi) {
entry:
  %r = call i64 @each(i64 %arg_rdi, i64 1, i64 undef)
  ret i64 %r
}
"#,
    )
    .unwrap();
    assert_eq!(bunkai_decomp::unset_arguments(&ms[1]), [("each", 2)]);
    let taken = |passed_along| {
        let env = ArityEnv {
            known: &|_| None,
            passed_along,
        };
        bunkai_decomp::arity_in(&ms[0], &env)
    };
    assert_eq!(taken(None), 3);
    assert_eq!(taken(Some(2)), 2);
    let o = Options {
        passed_along: Some(2),
        ..Options::default()
    };
    let out = bunkai_decomp::decompile_func(&ms[0], &o).to_c();
    assert!(out.contains("each(int64_t rdi, int64_t rsi)"), "{out}");
    assert!(out.contains(", rsi)"), "{out}");
}

#[test]
fn overflow_intrinsics_become_an_operation_and_a_flag() {
    let out = c(r#"
declare { i64, i1 } @llvm.umul.with.overflow.i64(i64, i64)
define i64 @f(i64 %arg_rdi, i64 %arg_rsi) {
entry:
  %m = call { i64, i1 } @llvm.umul.with.overflow.i64(i64 %arg_rdi, i64 %arg_rsi)
  %v = extractvalue { i64, i1 } %m, 0
  %o = extractvalue { i64, i1 } %m, 1
  br i1 %o, label %bad, label %ok
bad:
  ret i64 0
ok:
  ret i64 %v
}
"#);
    println!("{out}");
    assert!(out.contains("__overflow_umul_i64(rdi, rsi)"), "{out}");
    assert!(out.contains("rdi * rsi"), "{out}");
    assert!(!out.contains("extractvalue"), "{out}");
}

#[test]
fn further_result_registers_join_their_call() {
    let out = c(r#"
define i64 @use(i64 %arg_rax) {
entry:
  %q = call i64 @divmod(i64 %arg_rax)
  %r = call i64 @__bunkai_ret1(i64 %q)
  %s = add i64 %q, %r
  %t = call i64 @three(i64 %s)
  %u = call i64 @__bunkai_ret2(i64 %t)
  ret i64 %u
}
"#);
    println!("{out}");
    assert!(out.contains("v1, v2 := divmod(rax);"), "{out}");
    // results nobody reads are `_`
    assert!(out.contains("_, _, v3 := three(v1 + v2);"), "{out}");
    assert!(!out.contains("__ret"), "{out}");
}

#[test]
fn results_only_passed_along_are_left_out() {
    // Go keeps result registers alive around a loop to hand them to the next call, which does
    // not take them
    let out = decompile(
        r#"
define i64 @loop(i64 %arg_rax) {
entry:
  br label %h
h:
  %keep = phi i64 [ 0, %entry ], [ %c, %h ]
  %a = call i64 @f(i64 %arg_rax, i64 %keep)
  %b = call i64 @__bunkai_ret1(i64 %a)
  %c = call i64 @__bunkai_ret2(i64 %a)
  %z = icmp eq i64 %b, 0
  br i1 %z, label %h, label %done
done:
  ret i64 %a
}
"#,
        &Options {
            arity: [("f".to_string(), 1)].into(),
            ..Options::default()
        },
    )
    .unwrap()[0]
        .to_c();
    println!("{out}");
    assert!(out.contains("v1, v2 := f(rax);"), "{out}");
}

#[test]
fn result_of_merged_calls_stays_a_read() {
    // the argument of `__bunkai_ret1` is not one call's result: nothing to attach it to
    let out = c(r#"
define i64 @either(i64 %arg_rax) {
entry:
  %c = icmp eq i64 %arg_rax, 0
  br i1 %c, label %a, label %b
a:
  %x = call i64 @f()
  br label %m
b:
  %y = call i64 @g()
  br label %m
m:
  %p = phi i64 [ %x, %a ], [ %y, %b ]
  %r = call i64 @__bunkai_ret1(i64 %p)
  ret i64 %r
}
"#);
    println!("{out}");
    assert!(out.contains("__ret1("), "{out}");
    assert!(!out.contains(":="), "{out}");
}

#[test]
fn defer_stmt_prints_and_tracks_reads_and_live_in_reg_renders() {
    use bunkai_decomp::ast::{Expr, Function, Stmt, Ty};
    let f = Function {
        name: "f".into(),
        ret: Ty::Void,
        params: vec![("x".into(), Ty::Int(64))],
        variadic: false,
        locals: vec![],
        slots: vec![],
        body: vec![
            Stmt::Defer(Expr::Call {
                callee: Box::new(Expr::Global("cleanup".into())),
                args: vec![Expr::Var("x".into()), Expr::Var("missing".into())],
            }),
            Stmt::Return(None),
        ],
        structs: vec![],
        reaches: Default::default(),
    };
    let text = f.to_c();
    assert!(text.contains("defer cleanup(x, missing);"), "{text}");
    assert_eq!(bunkai_decomp::undefined_vars(&f), vec!["missing"]);

    let out = c(r#"
declare i64 @__bunkai_reg_rdx()
define i64 @clos() {
entry:
  %d = call i64 @__bunkai_reg_rdx()
  %p = add i64 %d, 8
  %q = inttoptr i64 %p to ptr
  %v = load i64, ptr %q
  ret i64 %v
}
"#);
    assert!(out.contains("__rdx()"), "{out}");
    assert!(!out.contains("__bunkai_reg_rdx"), "{out}");
}

#[test]
fn an_address_plus_a_constant_is_kept() {
    let out = c(r#"
define i8 @f() {
  %v = load i8, ptr inttoptr (i64 add (i64 ptrtoint (ptr @table to i64), i64 6) to ptr)
  ret i8 %v
}
"#);
    assert!(out.contains("&table + 6"), "{out}");
}

#[test]
fn names_are_identifiers_and_flags_are_no_arguments() {
    let out = c(r#"
define i64 @f(i64 %a) {
  %n = call i64 @llvm.ctlz.i64(i64 %a, i1 false)
  %v = load i64, ptr @completed.0
  %s = add i64 %n, %v
  ret i64 %s
}
"#);
    assert!(out.contains("&completed_0"), "{out}");
    assert!(out.contains("ctlz_i64(a)"), "{out}");
}

#[test]
fn a_zero_extension_of_a_signed_value_says_that_it_is_unsigned() {
    let out = c(r#"
define i32 @f(ptr %p) {
  %b = load i8, ptr %p
  %w = zext i8 %b to i32
  %neg = icmp slt i8 %b, 0
  %r = select i1 %neg, i32 %w, i32 0
  ret i32 %r
}
"#);
    // the byte is compared as signed, so the variable is; extending it is not
    assert!(out.contains("(uint32_t)(uint8_t)"), "{out}");
}

#[test]
fn an_extension_of_a_value_that_has_the_type_needs_one_cast() {
    let out = c(r#"
define i64 @f(ptr %p) {
  %b = load i8, ptr %p
  %w = zext i8 %b to i64
  ret i64 %w
}
"#);
    assert!(out.contains("(uint64_t)*(uint8_t *)p"), "{out}");
}

#[test]
fn memory_that_is_zero_extended_is_read_as_unsigned() {
    let out = c(r#"
define i64 @f(ptr %p) {
  %v = load i32, ptr %p
  %neg = icmp slt i32 %v, 0
  %w = zext i32 %v to i64
  %r = select i1 %neg, i64 %w, i64 0
  ret i64 %r
}
"#);
    assert!(!out.contains("(uint32_t)*(int32_t *)"), "{out}");
}

#[test]
fn a_sign_extended_condition_is_all_ones() {
    let out = c(r#"
define i32 @f(i32 %a) {
  %t = icmp eq i32 %a, 0
  %m = sext i1 %t to i32
  ret i32 %m
}
"#);
    assert!(out.contains("-(int32_t)(a == 0)"), "{out}");
}

/// Two arms of an `if` lead to the same small block: a copy of it for each, not a `goto`.
const SHARED_BLOCK: &str = r#"
define i64 @f(i64 %arg_rdi, i64 %arg_rsi) {
entry:
  %c1 = icmp eq i64 %arg_rdi, 0
  br i1 %c1, label %t, label %b
b:
  store i64 1, ptr @g_a
  %c2 = icmp eq i64 %arg_rsi, 0
  br i1 %c2, label %t, label %c
c:
  store i64 2, ptr @g_b
  br label %d
t:
  %tv = add i64 %arg_rdi, 1
  store i64 3, ptr @g_k
  br label %d
d:
  %r = phi i64 [ 7, %c ], [ %tv, %t ]
  ret i64 %r
}
"#;

#[test]
fn a_small_block_that_two_arms_share_is_repeated() {
    let out = c(SHARED_BLOCK);
    println!("{out}");
    println!("{out}");
    assert!(!out.contains("goto"), "{out}");
    assert_eq!(out.matches("= 3;").count(), 2, "{out}");
    for f in decompile(SHARED_BLOCK, &Options::default()).unwrap() {
        assert_eq!(bunkai_decomp::undefined_vars(&f), Vec::<String>::new());
    }
}

#[test]
fn a_shared_conditional_block_follows_the_branch() {
    let ir = SHARED_BLOCK
        .replace(
            "  store i64 3, ptr @g_k\n  br label %d",
            "  store i64 3, ptr @g_k\n  %test = icmp eq i64 %tv, 0\n  br i1 %test, label %d, label %e",
        )
        .replace("  ret i64 %r\n}", "  ret i64 %r\ne:\n  ret i64 42\n}");
    let out = c(&ir);
    println!("{out}");
    assert!(!out.contains("goto"), "{out}");
    // the arm that does not reach it returns, so it is written once after the `if`
    assert_eq!(out.matches("= 3;").count(), 1, "{out}");
    for f in decompile(&ir, &Options::default()).unwrap() {
        assert!(bunkai_decomp::undefined_vars(&f).is_empty(), "{out}");
    }
}

#[test]
fn a_big_block_that_two_arms_share_is_not_repeated() {
    let big = SHARED_BLOCK.replace(
        "  store i64 3, ptr @g_k\n",
        &(0..10)
            .map(|k| format!("  store i64 {}, ptr @g_k{k}\n", 4 + k))
            .collect::<String>(),
    );
    let out = c(&big);
    assert_eq!(out.matches("= 4;").count(), 1, "{out}");
}

#[test]
fn arms_that_return_early_get_their_own_return() {
    // `_rl_unget_char` of bash: both arms either return 0 or go on to `put`, and all
    // come to the one `ret`; `put` is too big to repeat in each arm
    let out = c(r#"
@a = global i32 0
@b = global i32 0
@g = global i32 0

define i64 @f(i64 %x) {
entry:
  %t1 = load i32, ptr @a
  %t3 = load i32, ptr @b
  %d = sub i32 %t1, %t3
  %gt = icmp sgt i32 %t1, %t3
  br i1 %gt, label %one, label %two
one:
  %e1 = icmp eq i32 %d, 1
  br i1 %e1, label %ret, label %put
ret:
  %r = phi i64 [ 1, %put ], [ 0, %two ], [ 0, %one ]
  ret i64 %r
two:
  %e2 = icmp eq i32 %d, -511
  br i1 %e2, label %ret, label %put
put:
  %n = add i32 %t1, -1
  store i32 %n, ptr @a
  %v = trunc i64 %x to i32
  store i32 %v, ptr @g
  store i32 10, ptr @g
  store i32 11, ptr @g
  store i32 12, ptr @g
  store i32 13, ptr @g
  store i32 14, ptr @g
  store i32 15, ptr @g
  store i32 16, ptr @g
  store i32 17, ptr @g
  store i32 18, ptr @g
  store i32 19, ptr @g
  br label %ret
}
"#);
    assert!(!out.contains("goto"), "{out}");
    // too big to repeat
    assert_eq!(out.matches("= 0x13;").count(), 1, "{out}");
}

#[test]
fn a_zero_extension_of_a_value_that_is_not_negative_needs_no_unsigned_cast() {
    let ir = |flag: &str| {
        c(&format!(
            r#"
define i64 @f(i32 %a) {{
  %w = zext {flag}i32 %a to i64
  %r = add i64 %w, 1
  ret i64 %r
}}
"#
        ))
    };
    assert!(!ir("nneg ").contains("uint32_t"), "{}", ir("nneg "));
    assert!(ir("").contains("uint32_t"), "{}", ir(""));
}

#[test]
fn a_zero_extended_32_bit_value_is_unsigned_and_assigned_without_a_cast() {
    let out = c(r#"
define i64 @f(ptr %p, ptr %q) {
  %v = load i32, ptr %p
  %w = zext i32 %v to i64
  store i64 %w, ptr %q
  ret i64 %w
}
"#);
    assert!(!out.contains("(uint32_t)"), "{out}");
    assert!(!out.contains("(uint64_t)"), "{out}");
}

#[test]
fn a_signed_use_keeps_the_extension_cast() {
    let out = c(r#"
define i64 @f(ptr %p, ptr %q) {
  %v = load i32, ptr %p
  %n = icmp slt i32 %v, 0
  %w = zext i32 %v to i64
  %r = select i1 %n, i64 0, i64 %w
  store i64 %r, ptr %q
  ret i64 %r
}
"#);
    assert!(out.contains("(uint32_t)"), "{out}");
}

#[test]
fn the_distance_between_two_globals_is_an_expression() {
    let out = c(r#"
@table = external global i8
@base = external global i8
define i64 @f(i64 %arg_rdi) {
entry:
  %p = add i64 %arg_rdi, sub (i64 ptrtoint (ptr @table to i64), i64 ptrtoint (ptr @base to i64))
  ret i64 %p
}
"#);
    assert!(!out.contains("/*"), "{out}");
    assert!(
        out.contains("&table") && out.contains("&base") && out.contains(" - "),
        "{out}"
    );
}

#[test]
fn bits_read_as_a_float_are_not_converted() {
    // the low half of an xmm register compared as `double`s: a C cast would convert the
    // integer's value instead of reading its bits
    let out = c(r#"
define i64 @above(i64 %arg_rdi, i64 %arg_rsi) {
entry:
  %b = bitcast i64 %arg_rdi to double
  %c = bitcast i64 %arg_rsi to double
  %r = fcmp ogt double %b, %c
  %z = zext i1 %r to i64
  ret i64 %z
}
"#);
    // the same bits have no effect: they are read where they are used
    assert!(
        out.contains("bits_to_f64_i64(rdi) > bits_to_f64_i64(rsi)"),
        "{out}"
    );
    assert!(!out.contains("(double)"), "{out}");
}

#[test]
fn floating_point_parameters_come_after_the_integer_ones() {
    let out = c(r#"
define double @scale(i64 %arg_rdi, i64 %arg_rsi, i64 %arg_rdx, i64 %arg_rcx, i64 %arg_r8, i64 %arg_r9, double %arg_xmm0, double %arg_xmm1) {
entry:
  %m = fmul double %arg_xmm0, %arg_xmm1
  %a = fadd double %m, 1.000000e+00
  ret double %a
}
"#);
    assert!(
        out.contains("double scale(double xmm0, double xmm1)"),
        "{out}"
    );

    let out = c(r#"
declare float @mixf(i64, i64, i64, i64, i64, i64, float, float)

define i64 @use(i64 %arg_rdi, i64 %arg_rsi, i64 %arg_rdx, i64 %arg_rcx, i64 %arg_r8, i64 %arg_r9, float %arg_xmm0) {
entry:
  %r = call float @mixf(i64 2, i64 3, i64 undef, i64 undef, i64 undef, i64 undef, float %arg_xmm0, float 5.000000e-01)
  %i = fptosi float %r to i64
  ret i64 %i
}
"#);
    assert!(out.contains("use(float xmm0)"), "{out}");
    assert!(out.contains("mixf(2, 3, xmm0, 0.5"), "{out}");
}

#[test]
fn a_single_value_alloca_is_a_local_array() {
    let out = c(r#"
define double @f(i64 %arg_rdi, float %arg_xmm0) {
entry:
  %a = alloca double, align 16
  store float %arg_xmm0, ptr %a, align 16
  %v = load double, ptr %a, align 16
  ret double %v
}
"#);
    assert!(out.contains("uint8_t a[8];"), "{out}");
    assert!(!out.contains("alloca"), "{out}");
}

#[test]
fn library_calls_take_floating_point_arguments_where_their_prototypes_put_them() {
    let ir = r#"
@fmt = external global i8
declare double @ldexp(i64, i64, i64, i64, i64, i64, double)
declare i64 @printf(i64, i64, i64, i64, i64, i64, ...)
define double @f(i64 %arg_rdi, i64 %arg_rsi, double %arg_xmm0, double %arg_xmm1) {
entry:
  %s = call double @ldexp(i64 %arg_rdi, i64 undef, i64 undef, i64 undef, i64 undef, i64 undef, double %arg_xmm0)
  %p = call i64 (i64, i64, i64, i64, i64, i64, ...) @printf(i64 ptrtoint (ptr @fmt to i64), i64 %arg_rsi, i64 undef, i64 undef, i64 undef, i64 undef, double %s, double %arg_xmm1)
  ret double %s
}
"#;
    let options = Options {
        strings: std::collections::HashMap::from([("fmt".into(), "%.2f %ld %g\n".into())]).into(),
        ..Default::default()
    };
    let out = decompile(ir, &options).unwrap()[0].to_c();
    assert!(out.contains("ldexp(xmm0, rdi)"), "{out}");
    assert!(out.contains("%g\\n\", v1, rsi, xmm1)"), "{out}");
}

#[test]
fn variadic_doubles_in_integer_registers_are_read_back_from_their_bits() {
    // RISC-V: `snprintf(out, 64, "%.3f|%ld|%g", x, n, x * 0.5)` passes the doubles in a3 and a5
    let ir = r#"
@fmt = external global i8
declare i64 @snprintf(i64, i64, i64, i64, i64, i64, i64, i64, ...)
define i64 @f(i64 %arg_a0, i64 %arg_a1, double %arg_v1) {
entry:
  %h = fmul double %arg_v1, 5.000000e-01
  %x = bitcast double %arg_v1 to i64
  %y = bitcast double %h to i64
  %r = call i64 (i64, i64, i64, i64, i64, i64, i64, i64, ...) @snprintf(i64 %arg_a0, i64 64, i64 ptrtoint (ptr @fmt to i64), i64 %x, i64 %arg_a1, i64 %y, i64 undef, i64 undef)
  ret i64 %r
}
"#;
    let options = Options {
        strings: std::collections::HashMap::from([("fmt".into(), "%.3f|%ld|%g".into())]).into(),
        float_varargs_in_ints: true,
        ..Default::default()
    };
    let out = decompile(ir, &options).unwrap()[0].to_c();
    assert!(out.contains("%g\", v1, a1, v1 * 0.5)"), "{out}");
}

#[test]
fn variables_are_not_named_like_parameters() {
    // AArch64 names its floating-point parameters after v0, v1, ...
    let ir = r#"
declare double @g(i64, double)
define double @f(double %arg_v0, double %arg_v1) {
entry:
  %m = fmul double %arg_v0, %arg_v1
  %c = call double @g(i64 undef, double %m)
  %s = fadd double %c, %m
  ret double %s
}
"#;
    let out = decompile(ir, &Options::default()).unwrap()[0].to_c();
    assert!(out.contains("double v2;"), "{out}");
    assert!(out.contains("v2 = v0 * v1;"), "{out}");
}

#[test]
fn a_pointer_that_takes_or_returns_floating_point_numbers_has_a_type() {
    let ir = r#"
define double @f(i64 %arg_rdi, i64 %arg_rsi, double %arg_xmm0, float %arg_xmm1) {
entry:
  %p = inttoptr i64 %arg_rdi to ptr
  %a = call double %p(i64 5, i64 undef, double %arg_xmm0)
  %q = inttoptr i64 %arg_rsi to ptr
  %b = call i64 %q(i64 7, i64 undef, float %arg_xmm1)
  ret double %a
}
"#;
    let out = decompile(ir, &Options::default()).unwrap()[0].to_c();
    assert!(out.contains("((double (*)())"), "{out}");
    // without a list, C would pass a `double`
    assert!(out.contains("(*)(int64_t, float))"), "{out}");
}

#[test]
fn microsoft_x64_floating_point_arguments_keep_their_positions() {
    // each argument has the register of its position: `ldexp(x, 3)` passes x in xmm0 and 3 in
    // edx, `g(2, 1.5f)` 2 in ecx and 1.5f in xmm1
    let ir = r#"
declare double @ldexp(double, i64, i64, i64)
declare float @g(i64, float, i64, i64)
define double @f(double %arg_xmm0, i64 %arg_rdx, i64 %arg_r8, i64 %arg_r9) {
entry:
  %a = call double @ldexp(double %arg_xmm0, i64 3, i64 %arg_r8, i64 %arg_r9)
  %b = call float @g(i64 2, float 1.5, i64 undef, i64 undef)
  %c = fpext float %b to double
  %s = fadd double %a, %c
  ret double %s
}
"#;
    let options = Options {
        positional_floats: true,
        float_varargs_in_ints: true,
        ..Default::default()
    };
    let out = decompile(ir, &options).unwrap()[0].to_c();
    // the unused integer parameters after the last used one go
    assert!(out.contains("double f(double xmm0)"), "{out}");
    assert!(out.contains("ldexp(xmm0, 3)"), "{out}");
    assert!(out.contains("g(2, 1.5)"), "{out}");
}

#[test]
fn and_of_two_tests_needs_no_goto() {
    // if (a != 4) goto L; if (b == x) r = 1; else { L: r = c == 0 ? ... }
    let out = c(r#"
define i64 @f(i64 %a, i64 %b, i64 %x, i64 %c) {
entry:
  %t1 = icmp ne i64 %a, 4
  br i1 %t1, label %l, label %second
second:
  %t2 = icmp eq i64 %b, %x
  br i1 %t2, label %done, label %l
l:
  %t3 = icmp eq i64 %c, 0
  br i1 %t3, label %z, label %nz
z:
  br label %done
nz:
  br label %done
done:
  %r = phi i64 [ 1, %second ], [ 2, %z ], [ 0, %nz ]
  ret i64 %r
}
"#);
    println!("{out}");
    println!("{out}");
    assert!(!out.contains("goto"), "{out}");
    assert!(out.contains("if (a == 4 && b == x) {"), "{out}");
}

#[test]
fn a_small_shared_region_is_repeated() {
    // zreadc in bash: two places reach the same `if`, each with its own value of %i
    let out = c(r#"
@pos = external global i64
define i64 @f(i64 %a, i64 %b, ptr %out) {
entry:
  %t1 = icmp eq i64 %a, 0
  br i1 %t1, label %fill, label %shared
fill:
  %n = call i64 @next_byte()
  %t2 = icmp slt i64 %n, 1
  br i1 %t2, label %done, label %shared
shared:
  %i = phi i64 [ %b, %entry ], [ 0, %fill ]
  %t3 = icmp eq ptr %out, null
  br i1 %t3, label %done, label %store
store:
  %j = add i64 %i, 1
  store i64 %j, ptr @pos
  br label %done
done:
  %r = phi i64 [ %n, %fill ], [ 1, %shared ], [ 1, %store ]
  ret i64 %r
}
declare i64 @next_byte()
"#);
    println!("{out}");
    println!("{out}");
    assert!(!out.contains("goto"), "{out}");
    assert_eq!(out.matches("+ 1;").count(), 2, "{out}");
}

#[test]
fn a_loop_variable_is_one_variable() {
    // `p` and `p2` are never live together: `p = p + 1`, not `v2 = v1 + 1; v1 = v2;`
    let out = c(r#"
define i64 @f(ptr %s) {
entry:
  br label %loop
loop:
  %p = phi ptr [ %s, %entry ], [ %p2, %loop ]
  %n = phi i64 [ 0, %entry ], [ %n2, %loop ]
  %p2 = getelementptr i8, ptr %p, i64 1
  %n2 = add i64 %n, 1
  %c = load i8, ptr %p2
  %z = icmp eq i8 %c, 0
  br i1 %z, label %done, label %loop
done:
  ret i64 %n2
}
"#);
    let copies = out
        .lines()
        .filter(|l| {
            let l = l.trim();
            l.strip_suffix(';')
                .and_then(|l| l.split_once(" = "))
                .is_some_and(|(a, b)| a.starts_with('v') && b.starts_with('v') && !b.contains(' '))
        })
        .count();
    assert_eq!(copies, 0, "{out}");
}

#[test]
fn a_value_read_after_the_next_one_is_made_keeps_its_variable() {
    // `n` is read after `n2` is made: they cannot be one variable
    let out = c(r#"
declare void @use(i64)

define void @f(i64 %k) {
entry:
  br label %loop
loop:
  %n = phi i64 [ 0, %entry ], [ %n2, %loop ]
  %n2 = add i64 %n, 1
  call void @use(i64 %n2)
  call void @use(i64 %n)
  %z = icmp eq i64 %n2, %k
  br i1 %z, label %done, label %loop
done:
  ret void
}
"#);
    assert!(out.contains("use(v"), "{out}");
    let uses: Vec<&str> = out.lines().filter(|l| l.contains("use(")).collect();
    assert_eq!(uses.len(), 2, "{out}");
    assert_ne!(uses[0].trim(), uses[1].trim(), "{out}");
}

#[test]
fn a_select_of_a_boolean_constant_is_and_or_or() {
    let out = c(r#"
define i64 @f(i64 %a, i64 %b) {
entry:
  %x = icmp eq i64 %a, 0
  %y = icmp eq i64 %b, 0
  %or = select i1 %x, i1 true, i1 %y
  %and = select i1 %x, i1 %y, i1 false
  %both = and i1 %or, %and
  br i1 %both, label %yes, label %no
yes:
  ret i64 1
no:
  ret i64 0
}
"#);
    assert!(!out.contains('?'), "{out}");
    assert!(out.contains("||") && out.contains("&&"), "{out}");
}

#[test]
fn a_select_that_would_skip_a_call_stays() {
    let out = c(r#"
declare i1 @g()

define i64 @f(i64 %a) {
entry:
  %x = icmp eq i64 %a, 0
  %y = call i1 @g()
  %or = select i1 %x, i1 true, i1 %y
  br i1 %or, label %yes, label %no
yes:
  ret i64 1
no:
  ret i64 0
}
"#);
    assert!(out.contains("g()"), "{out}");
    assert!(!out.contains("|| g()"), "{out}");
}

#[test]
fn a_piece_of_the_frame_read_as_one_type_is_a_variable() {
    // `+8` is read and written as `i64`; `+16` goes to a callee, which may write
    // anything after it, so `+24` stays in the frame
    let out = c(r#"
declare void @fill(ptr)

define i64 @f(i64 %a) {
entry:
  %frame = alloca [32 x i8]
  %p8 = getelementptr i8, ptr %frame, i64 8
  store i64 %a, ptr %p8
  %p16 = getelementptr i8, ptr %frame, i64 16
  call void @fill(ptr %p16)
  %p24 = getelementptr i8, ptr %frame, i64 24
  %x = load i64, ptr %p24
  %y = load i64, ptr %p8
  %r = add i64 %x, %y
  ret i64 %r
}
"#);
    assert!(out.contains("frame_8 = a;"), "{out}");
    assert!(!out.contains("+ 8"), "{out}");
    assert!(
        out.contains("fill(&frame.field_10)") || out.contains("fill(frame.field_10)"),
        "{out}"
    );
    assert!(out.contains("frame.field_18"), "{out}");
}

#[test]
fn a_piece_that_is_reached_from_the_end_of_the_frame_stays_in_it() {
    // the copy goes to `+16`, below the address that `%top` holds, and `%i` counts from `+32`
    let out = c(r#"
declare void @copy(ptr, i64)

define i64 @f(i64 %a, i64 %i) {
entry:
  %frame = alloca [64 x i8]
  %end = getelementptr i8, ptr %frame, i64 64
  %top = ptrtoint ptr %end to i64
  %p8 = getelementptr i8, ptr %frame, i64 8
  store i64 %a, ptr %p8
  %to = add i64 %top, -48
  %q = inttoptr i64 %to to ptr
  call void @copy(ptr %q, i64 %top)
  %p19 = getelementptr i8, ptr %frame, i64 19
  %b = load i8, ptr %p19
  %x = zext i8 %b to i64
  %y = load i64, ptr %p8
  %r = add i64 %x, %y
  ret i64 %r
}
"#);
    assert!(out.contains("frame_8 = a;"), "{out}");
    assert!(!out.contains("frame_13"), "{out}");
}

#[test]
fn a_type_narrower_than_the_variable_is_not_its_type() {
    let out = c(r#"
declare i64 @vmovn_u16(i128)

define i128 @f(i128 %a, i128 %b) {
entry:
  %n = call i64 @vmovn_u16(i128 %a)
  %w = zext i64 %n to i128
  %m = call i64 @vmovn_u16(i128 %b)
  %h = zext i64 %m to i128
  %s = shl i128 %h, 64
  %r = or i128 %s, %w
  ret i128 %r
}
"#);
    assert!(!out.contains("    long v"), "{out}");
}

#[test]
fn a_variable_only_read_through_as_one_type_points_to_it() {
    // `%q` is only read and written through as `i8`; `%s` is also given to a call, so
    // it stays an integer
    let out = c(r#"
@g = global i64 0
@h = global i64 0
declare void @take(ptr)

define i64 @f() {
entry:
  %p = load i64, ptr @g
  %q = inttoptr i64 %p to ptr
  %c = load i8, ptr %q
  %z = icmp eq i8 %c, 0
  br i1 %z, label %done, label %set
set:
  store i8 0, ptr %q
  %t = load i64, ptr @h
  %s = inttoptr i64 %t to ptr
  %d = load i32, ptr %s
  %e = add i32 %d, 1
  store i32 %e, ptr %s
  call void @take(ptr %s)
  br label %done
done:
  %r = zext i8 %c to i64
  ret i64 %r
}
"#);
    assert!(out.contains("uint8_t *v1;"), "{out}");
    assert!(out.contains("v1 = (uint8_t *)*(int64_t *)&g;"), "{out}");
    assert!(out.contains("v2 = *v1;"), "{out}");
    assert!(out.contains("*v1 = 0;"), "{out}");
    assert!(out.contains("*(int32_t *)"), "{out}");
}

#[test]
fn what_stays_in_the_frame_is_a_structure() {
    let out = &decompile(
        r#"
declare i64 @fill(i64, i64)
define i64 @f(i64 %a) {
  %frame = alloca [64 x i8]
  %p0 = getelementptr i8, ptr %frame, i64 0
  %buf = ptrtoint ptr %p0 to i64
  %p48 = getelementptr i8, ptr %frame, i64 48
  store i64 %a, ptr %p48
  %p56 = getelementptr i8, ptr %frame, i64 56
  store i32 7, ptr %p56
  %r = call i64 @fill(i64 %buf, i64 48)
  %v = load i64, ptr %p48
  %w = load i16, ptr %p56
  %s = sext i16 %w to i64
  %q = add i64 %buf, %a
  %e = inttoptr i64 %q to ptr
  %c = load i8, ptr %e
  %z = zext i8 %c to i64
  %t = add i64 %v, %s
  %u = add i64 %t, %z
  ret i64 %u
}
"#,
        &Options::default(),
    )
    .unwrap()[0]
        .to_c();
    // the callee may write past the 48 bytes, so the layout stays
    assert!(out.contains("uint8_t field_0[0x30];"), "{out}");
    assert!(out.contains("int64_t field_30;"), "{out}");
    assert!(out.contains("int32_t field_38;"), "{out}");
    assert!(out.contains("} frame;"), "{out}");
    assert!(out.contains("frame.field_30 = a;"), "{out}");
    assert!(out.contains("frame.field_38 = 7;"), "{out}");
    assert!(out.contains("frame.field_0[a]"), "{out}");
    // half of a field
    assert!(out.contains("(int16_t)frame.field_38"), "{out}");
}

#[test]
fn a_place_of_the_frame_that_holds_two_widths_is_a_union() {
    let out = &decompile(
        r#"
declare i64 @fill(i64, i64)
define i64 @f(i64 %a, i64 %b) {
entry:
  %frame = alloca [64 x i8]
  %p0 = getelementptr i8, ptr %frame, i64 0
  %buf = ptrtoint ptr %p0 to i64
  %p48 = getelementptr i8, ptr %frame, i64 48
  %p56 = getelementptr i8, ptr %frame, i64 56
  store i32 3, ptr %p56
  %r = call i64 @fill(i64 %buf, i64 48)
  %z = icmp eq i64 %a, 0
  br i1 %z, label %one, label %two
one:
  store i64 %b, ptr %p48
  %r1 = call i64 @fill(i64 %buf, i64 48)
  %v = load i64, ptr %p48
  %w = load i32, ptr %p56
  %e = sext i32 %w to i64
  %s = add i64 %v, %e
  ret i64 %s
two:
  store i32 7, ptr %p48
  %r2 = call i64 @fill(i64 %buf, i64 48)
  %x = load i32, ptr %p48
  %y = zext i32 %x to i64
  ret i64 %y
}
"#,
        &Options::default(),
    )
    .unwrap()[0]
        .to_c();
    in_order(
        out,
        &[
            "        union {\n",
            "            int64_t field_30;\n",
            "            int32_t field_30_int;\n",
            "        };\n",
            "        int32_t field_38;\n",
            "} frame;",
        ],
    );
    assert!(out.contains("frame.field_30 = b;"), "{out}");
    assert!(out.contains("frame.field_30_int = 7;"), "{out}");
    assert!(out.contains("(uint32_t)frame.field_30_int"), "{out}");
}

/// The place of each of `parts` in `out`, which must be in this order.
fn in_order(out: &str, parts: &[&str]) {
    let at: Vec<Option<usize>> = parts.iter().map(|p| out.find(p)).collect();
    assert!(at.iter().all(Option::is_some), "{at:?}\n{out}");
    assert!(at.is_sorted(), "{at:?}\n{out}");
}

#[test]
fn a_read_after_a_call_stays_after_it() {
    // the call is used through a comparison that comes after the read
    let out = c(r#"
declare i64 @fill(ptr)

define i64 @f(ptr %p) {
entry:
  %r = call i64 @fill(ptr %p)
  %x = load i64, ptr %p
  %low = and i64 %r, 255
  %c = icmp eq i64 %low, 0
  %y = select i1 %c, i64 7, i64 %x
  ret i64 %y
}
"#);
    in_order(&out, &["fill(", "*(int64_t *)p"]);
    // the read is needed twice
    let out = c(r#"
declare i64 @fill(ptr)

define i64 @f(ptr %p) {
entry:
  %r = call i64 @fill(ptr %p)
  %x = load i64, ptr %p
  %y = mul i64 %x, %x
  %z = sub i64 %y, %r
  ret i64 %z
}
"#);
    in_order(&out, &["fill(", "*(int64_t *)p"]);
    // the result is stored, and the read used after that
    let out = c(r#"
declare i64 @fill(ptr)

define i64 @f(ptr %p, ptr %q) {
entry:
  %r = call i64 @fill(ptr %p)
  %x = load i64, ptr %p
  store i64 %r, ptr %q
  ret i64 %x
}
"#);
    in_order(&out, &["fill(", "= *"]);
}

#[test]
fn a_call_that_one_way_uses_is_made_on_both() {
    let out = c(r#"
declare i64 @fill(ptr)

define i64 @f(ptr %p, i1 %c) {
entry:
  %r = call i64 @fill(ptr %p)
  br i1 %c, label %a, label %b
a:
  call void @fill(ptr null)
  br label %b
b:
  %x = phi i64 [ %r, %entry ], [ 0, %a ]
  ret i64 %x
}
"#);
    in_order(&out, &["fill(p)", "if ("]);
}

#[test]
fn what_a_callee_reaches_is_a_variable_of_its_own() {
    let ir = r#"
declare void @fill(ptr)

define i64 @f(i64 %a) {
entry:
  %frame = alloca [32 x i8]
  %p8 = getelementptr i8, ptr %frame, i64 8
  store i64 %a, ptr %p8
  call void @fill(ptr %p8)
  %p24 = getelementptr i8, ptr %frame, i64 24
  store i64 %a, ptr %p24
  %x = load i64, ptr %p24
  %y = load i64, ptr %p8
  %r = add i64 %x, %y
  ret i64 %r
}
"#;
    let mut f = decompile(ir, &Options::default()).unwrap().remove(0);
    assert!(f.to_c().contains("struct {"), "{}", f.to_c());
    f.reaches.insert("fill".into(), vec![Some(8)]);
    let out = f.to_c();
    assert!(!out.contains("struct {"), "{out}");
    assert!(out.contains("&frame_8)"), "{out}");
    // it goes over the next one
    f.reaches.insert("fill".into(), vec![Some(17)]);
    assert!(f.to_c().contains("struct {"), "{}", f.to_c());
}

#[test]
fn an_address_that_a_callee_may_replace_is_read_back() {
    let ir = r#"
declare void @next(ptr)

define i64 @f(i64 %a) {
entry:
  %frame = alloca [64 x i8]
  %p8 = getelementptr i8, ptr %frame, i64 8
  %p32 = getelementptr i8, ptr %frame, i64 32
  %n = ptrtoint ptr %p32 to i64
  store i64 %n, ptr %p8
  call void @next(ptr %p8)
  %y = load i64, ptr %p8
  ret i64 %y
}
"#;
    let mut f = decompile(ir, &Options::default()).unwrap().remove(0);
    f.reaches.insert("next".into(), vec![Some(8)]);
    let out = f.to_c();
    in_order(&out, &["frame_8 = ", "next(", "&frame_8)", "return"]);
    assert!(
        out[out.find("return").unwrap()..].contains("frame_8"),
        "{out}"
    );
}
