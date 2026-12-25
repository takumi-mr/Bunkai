use bunkai_decomp::legalize::{Env, legalize};
use bunkai_decomp::{DataModel, Options, TypeStyle, decompile, proto, unit};

/// The C file of an IR module, as `--standalone` writes it.
fn standalone(ir: &str) -> String {
    of_modules(&[ir])
}

/// The C file of the functions of several modules.
fn of_modules(modules: &[&str]) -> String {
    let model = DataModel::LP64;
    let mut fs: Vec<_> = modules
        .iter()
        .flat_map(|ir| decompile(ir, &Options::default()).unwrap())
        .collect();
    let signature = |name: &str| proto::lookup(name, &model);
    let is_function = |name: &str| proto::lookup(name, &model).is_some();
    let env = Env {
        signature: &signature,
        is_function: &is_function,
        global: &|_| None,
        model,
    };
    for f in &mut fs {
        legalize(f, &env);
    }
    unit::emit(
        fs,
        &signature,
        &is_function,
        &|_| None,
        &|_| false,
        &model,
        TypeStyle::Fixed,
    )
}

#[test]
fn numbers_used_as_pointers_are_cast() {
    let out = standalone(
        r#"
define i64 @f(i64 %rdi) {
  %k = mul i64 %rdi, 3
  %n = call i64 @strlen(i64 %k)
  %p = call i64 @malloc(i64 %n)
  %masked = and i64 %p, -16
  ret i64 %masked
}
"#,
    );
    // the declaration of `strlen` takes a string
    assert!(out.contains("strlen((const char *)(rdi * 3))"), "{out}");
    // a pointer is no operand of `&`
    assert!(out.contains("(int64_t)malloc("), "{out}");
}

#[test]
fn an_address_plus_a_constant_is_not_zero() {
    let out = standalone(
        r#"
define i8 @f() {
  %v = load i8, ptr inttoptr (i64 add (i64 ptrtoint (ptr @table to i64), i64 6) to ptr)
  ret i8 %v
}
"#,
    );
    assert!(out.contains("&table + 6"), "{out}");
}

#[test]
fn what_is_named_is_declared() {
    let out = standalone(
        r#"
define i64 @f(i64 %a, i64 %b) {
  %m = call i64 @llvm.smin.i64(i64 %a, i64 %b)
  call void @helper(i64 %m)
  %v = load i64, ptr @completed.0
  ret i64 %v
}
"#,
    );
    assert!(out.contains("#include <stdint.h>"), "{out}");
    assert!(out.contains("static inline int64_t smin_i64("), "{out}");
    assert!(out.contains("int64_t helper();"), "{out}");
    assert!(out.contains("extern char completed_0;"), "{out}");
    assert!(out.contains("&completed_0"), "{out}");
    assert!(out.contains("int64_t f(int64_t, int64_t);"), "{out}");
}

#[test]
fn globals_of_known_width_are_variables_of_that_type() {
    let out = standalone(
        r#"
@count = external global i32, align 4
@flag = external global i8, align 1
@bytes = external global i8
define void @tick() {
  %c = load i32, ptr @count
  %n = add i32 %c, 1
  store i32 %n, ptr @count
  store i8 1, ptr @flag
  ret void
}
define i64 @widen() {
  %c = load i32, ptr @count
  %u = zext i32 %c to i64
  ret i64 %u
}
define i64 @raw() {
  %b = load i32, ptr @bytes
  %w = sext i32 %b to i64
  ret i64 %w
}
"#,
    );
    // read and written as its declaration says
    assert!(out.contains("extern int32_t count;"), "{out}");
    assert!(out.contains("count = count + 1;"), "{out}");
    assert!(out.contains("extern uint8_t flag;"), "{out}");
    assert!(out.contains("flag = 1;"), "{out}");
    // read as unsigned where the declaration is signed: through a cast, as before
    assert!(out.contains("(uint32_t)count"), "{out}");
    // a global of unknown type stays a byte read through a cast
    assert!(out.contains("extern char bytes;"), "{out}");
    assert!(out.contains("*(int32_t *)&bytes"), "{out}");
}

#[test]
fn a_float_extended_for_a_library_function_stays_a_float() {
    let out = standalone(
        r#"
declare double @fabs(double)
define float @g(float %arg_xmm0) {
entry:
  %t8 = fpext float %arg_xmm0 to double
  %t20 = call double @fabs(double %t8)
  %t27 = fptrunc double %t20 to float
  ret float %t27
}
"#,
    );
    // `fabs` takes a `double`, but the parameter is the `float` it is made from
    assert!(out.contains("float g(float xmm0)"), "{out}");
    assert!(out.contains("fabs((double)xmm0)"), "{out}");
}

#[test]
fn a_structure_two_functions_use_is_defined_once_with_the_fields_of_both() {
    use bunkai_decomp::ast::{Field, Struct, Ty};
    let model = DataModel::LP64;
    let mut fs = decompile(
        r#"
define i64 @f() {
  ret i64 0
}

define i64 @g() {
  ret i64 1
}
"#,
        &Options::default(),
    )
    .unwrap();
    let with = |offset: u64| Struct {
        id: 3,
        name: "s4".into(),
        packed: false,
        size: None,
        fields: vec![Field {
            offset,
            bits: 64,
            name: format!("field_{offset:x}"),
            ty: Ty::Int(64),
        }],
    };
    fs[0].structs = vec![with(8)];
    fs[1].structs = vec![with(0)];
    let signature = |name: &str| proto::lookup(name, &model);
    let is_function = |name: &str| proto::lookup(name, &model).is_some();
    let out = unit::emit(
        fs,
        &signature,
        &is_function,
        &|_| None,
        &|_| false,
        &model,
        TypeStyle::Fixed,
    );
    assert_eq!(out.matches("struct s4 {").count(), 1, "{out}");
    let first = out.find("int64_t field_0;").expect(&out);
    let second = out.find("int64_t field_8;").expect(&out);
    assert!(first < second, "{out}");
}

#[test]
fn wint_t_is_defined() {
    let out = standalone(
        r#"
define i64 @f(i64 %rdi) {
  %c = call i64 @fgetwc(i64 %rdi)
  ret i64 %c
}
"#,
    );
    assert!(out.contains("typedef uint32_t wint_t;"), "{out}");
}

#[test]
fn operations_keep_the_width_they_have_in_the_code() {
    let out = standalone(
        r#"
define i64 @f(i64 %a, i64 %n, x86_fp80 %x) {
  %bit = shl i64 1, %n
  %mask = lshr i64 74, %n
  %count = call i64 @llvm.ctpop.i64(i64 %a)
  %t = call x86_fp80 @llvm.trunc.f80(x86_fp80 %x)
  %i = fptosi x86_fp80 %t to i64
  %s1 = add i64 %bit, %mask
  %s2 = add i64 %s1, %count
  %s3 = add i64 %s2, %i
  ret i64 %s3
}
declare i64 @llvm.ctpop.i64(i64)
declare x86_fp80 @llvm.trunc.f80(x86_fp80)
"#,
    );
    // `1 << n` and `0x4a >> n` would shift an `int`
    assert!(out.contains("(int64_t)1 << n"), "{out}");
    assert!(out.contains("(uint64_t)0x4a >> n"), "{out}");
    // `__builtin_popcount` counts 32 bits, `trunc` rounds to a `double`
    assert!(out.contains("ctpop_i64(a)"), "{out}");
    assert!(out.contains("truncl(x)"), "{out}");
}

#[test]
fn a_thread_local_variable_is_declared_as_one() {
    let ir = r#"
@errno = external global i32, align 4
@count = external global i32, align 4
define void @f(i32 %rdi) {
  store i32 %rdi, ptr @errno, align 4
  store i32 %rdi, ptr @count, align 4
  ret void
}
"#;
    let model = DataModel::LP64;
    let out = unit::emit(
        bunkai_decomp::decompile(ir, &Options::default()).unwrap(),
        &|_| None,
        &|_| false,
        &|_| None,
        &|name| name == "errno",
        &model,
        TypeStyle::Fixed,
    );
    assert!(out.contains("extern _Thread_local int32_t errno;"), "{out}");
    assert!(out.contains("extern int32_t count;"), "{out}");
}

/// A library can define two versions of a function; the calls take the result as the catalog
/// says it.
#[test]
fn a_name_defined_twice_keeps_its_result() {
    let version = r#"
define ptr @realpath(ptr %a, ptr %b) {
  ret ptr %a
}
"#;
    let caller = r#"
define ptr @g(ptr %a) {
  %r = call ptr @realpath(ptr %a, ptr null)
  ret ptr %r
}
"#;
    let out = of_modules(&[version, version, caller]);
    assert!(out.contains("char *realpath();"), "{out}");
}

#[test]
fn a_character_has_the_sign_it_has_in_the_code() {
    use bunkai_decomp::ast::{BinOp, Expr, Stmt, Ty};
    let model = DataModel::LP64;
    let mut fs = decompile(
        "define i64 @f(i64 %s) {\n  ret i64 0\n}\n",
        &Options::default(),
    )
    .unwrap();
    fs[0].params = vec![("s".into(), Ty::Other("char *".into()))];
    let read = || Expr::Pointee(Box::new(Expr::Var("s".into())));
    fs[0].body = vec![
        Stmt::Expr(Expr::bin(BinOp::Mul, read(), Expr::Int(3))),
        Stmt::Expr(Expr::bin(BinOp::Eq, read(), Expr::Int(0x2f))),
        Stmt::If {
            cond: read(),
            then: vec![Stmt::Return(Some(read()))],
            els: vec![],
        },
    ];
    let out = unit::emit(
        fs,
        &|_| None,
        &|_| false,
        &|_| None,
        &|_| false,
        &model,
        TypeStyle::Native(model),
    );
    assert!(out.contains("(signed char)*s * 3;"), "{out}");
    assert!(out.contains("*s == '/';"), "{out}");
    assert!(out.contains("if (*s) {"), "{out}");
    assert!(out.contains("return (signed char)*s;"), "{out}");
}
