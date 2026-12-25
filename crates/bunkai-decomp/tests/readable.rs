//! Constants and tests as a person would write them.

use bunkai_decomp::ast::{BinOp, Case, Expr, Function, Stmt, Ty, UnOp};
use bunkai_decomp::texts::Given;
use bunkai_decomp::{Options, decompile_func, ir, texts};

fn c_of(text: &str) -> String {
    let f = ir::parse_module(text).unwrap().remove(0);
    decompile_func(&f, &Options::default()).to_c()
}

fn var(n: &str) -> Expr {
    Expr::Var(n.into())
}

fn bin(op: BinOp, a: Expr, b: Expr) -> Expr {
    Expr::Bin(op, Box::new(a), Box::new(b))
}

fn byte(ptr: Expr) -> Expr {
    Expr::Deref {
        ty: Ty::Int(8),
        signed: false,
        ptr: Box::new(ptr),
    }
}

fn call(name: &str) -> Stmt {
    Stmt::Expr(Expr::Call {
        callee: Box::new(Expr::Global(name.into())),
        args: vec![],
    })
}

fn when(cond: Expr, then: Vec<Stmt>) -> Stmt {
    Stmt::If {
        cond,
        then,
        els: vec![],
    }
}

fn printed(params: &[(&str, Ty)], body: Vec<Stmt>) -> String {
    Function {
        name: "f".into(),
        ret: Ty::Void,
        params: params
            .iter()
            .map(|(n, t)| (n.to_string(), t.clone()))
            .collect(),
        variadic: false,
        locals: vec![],
        slots: vec![],
        body,
        structs: vec![],
        reaches: Default::default(),
    }
    .to_c()
}

#[test]
fn a_byte_is_compared_with_a_character() {
    let text = Ty::Other("char *".into());
    let c = printed(
        &[("s", text), ("n", Ty::Int(64))],
        vec![
            when(
                bin(BinOp::Eq, byte(var("s")), Expr::Int(0x2f)),
                vec![call("a")],
            ),
            when(
                bin(BinOp::Eq, byte(var("s")), Expr::Int(0xe3)),
                vec![call("b")],
            ),
            when(bin(BinOp::Eq, var("n"), Expr::Int(0x2f)), vec![call("c")]),
        ],
    );
    assert!(c.contains("if (*s == '/')"), "{c}");
    // where `char` has a sign this is not the same
    assert!(c.contains("if ((uint8_t)*s == 0xe3)"), "{c}");
    assert!(c.contains("if (n == 0x2f)"), "{c}");
}

#[test]
fn a_byte_behind_a_text_is_converted_and_not_the_pointer() {
    let at = |k| Expr::PtrAdd(Box::new(var("s")), Box::new(k));
    let write = |ptr| Stmt::Store {
        ty: Ty::Int(8),
        ptr,
        val: Expr::Int(0),
    };
    let c = printed(
        &[
            ("s", Ty::Other("char *".into())),
            ("n", Ty::Int(64)),
            ("k", Ty::UInt(32)),
        ],
        vec![
            write(var("s")),
            write(at(var("n"))),
            Stmt::Assign("n".into(), byte(at(Expr::Int(-1)))),
            Stmt::Expr(byte(bin(BinOp::Sub, at(var("n")), Expr::Int(2)))),
            Stmt::Expr(byte(bin(BinOp::Sub, at(var("k")), Expr::Int(2)))),
            Stmt::Expr(byte(bin(BinOp::Sub, at(var("n")), var("s")))),
            // its bytes, two at once
            Stmt::Store {
                ty: Ty::Int(16),
                ptr: var("s"),
                val: var("n"),
            },
        ],
    );
    assert!(c.contains("    *s = 0;"), "{c}");
    assert!(c.contains("    s[n] = 0;"), "{c}");
    assert!(c.contains("n = (uint8_t)s[-1];"), "{c}");
    assert!(c.contains("(uint8_t)s[n - 2];"), "{c}");
    // `k - 2` has no sign
    assert!(!c.contains("s[k"), "{c}");
    // nor is a pointer taken from a number
    assert!(!c.contains("s[n - s"), "{c}");
    assert!(c.contains("*(int16_t *)s = "), "{c}");
}

#[test]
fn tests_with_nothing_between_are_one() {
    let either = bin(BinOp::LOr, bin(BinOp::Eq, var("a"), Expr::Int(0)), var("b"));
    let c = printed(
        &[("a", Ty::Int(32)), ("b", Ty::Int(32))],
        vec![
            when(
                Expr::Un(UnOp::LNot, Box::new(either)),
                vec![Stmt::Loc(4), when(var("b"), vec![call("x")]), Stmt::Loc(5)],
            ),
            when(var("a"), vec![when(var("b"), vec![call("x")]), call("y")]),
        ],
    );
    assert!(c.contains("if (a != 0 && !b && b) {"), "{c}");
    assert!(c.contains("if (a) {\n        if (b) {"), "{c}");
}

#[test]
fn a_sum_in_the_upper_half_is_one_of_ints() {
    let c = c_of(
        "define i64 @f(i64 %arg_a) {
entry:
  %h = shl i64 %arg_a, 32
  %s = add i64 %h, 8589934592
  %r = ashr exact i64 %s, 30
  ret i64 %r
}
",
    );
    assert!(!c.contains("0x20") && !c.contains("0x200000000"), "{c}");
    assert!(c.contains("+ 2"), "{c}");
}

#[test]
fn such_a_sum_is_compared_as_an_int() {
    let c = c_of(
        "define i64 @f(i64 %arg_a, i64 %arg_b) {
entry:
  %e = icmp eq i64 %arg_b, 0
  br i1 %e, label %l, label %r
l:
  %h = shl i64 %arg_a, 32
  br label %j
r:
  %g = shl i64 %arg_a, 32
  br label %j
j:
  %p = phi i64 [ %h, %l ], [ %g, %r ]
  %s = add i64 %p, 4294967296
  %t = icmp sgt i64 %s, 21474836480
  %z = zext i1 %t to i64
  ret i64 %z
}
",
    );
    assert!(!c.contains("<<") && !c.contains("0x100000000"), "{c}");
    assert!(c.contains("+ 1 > 5"), "{c}");
}

#[test]
fn labels_that_are_text_are_characters() {
    let labels = |values: &[i128]| {
        let cases = values
            .iter()
            .map(|v| Case {
                values: vec![*v],
                chars: false,
                default: false,
                body: vec![call("x")],
            })
            .collect();
        printed(
            &[("n", Ty::Int(32))],
            vec![Stmt::Switch {
                value: var("n"),
                cases,
            }],
        )
    };
    let c = labels(&[-1, 0x61, 0x5c, 0x0a]);
    for l in ["case -1:", "case 'a':", "case '\\\\':", "case '\\n':"] {
        assert!(c.contains(l), "{l}: {c}");
    }
    // sizes, and a numbering
    assert!(labels(&[0x20, 0x40]).contains("case 0x20:"));
    assert!(labels(&[0x21, 0x22, 0x23, 0x24, 0x25]).contains("case 0x21:"));
}

#[test]
fn what_callers_pass_strings_for_is_text() {
    let given = |name: &str, k: usize, g: Given| (name.to_string(), k, g);
    let facts = [
        (
            1,
            vec![
                given("find", 0, Given::Text),
                given("either", 0, Given::Text),
                given("either", 0, Given::Number),
            ],
        ),
        (2, vec![given("hash", 1, Given::Param(0))]),
    ]
    .into();
    let target = |n: &str| {
        ["", "", "find", "hash", "either"]
            .iter()
            .position(|x| *x == n)
    };
    let found = texts::solve(&facts, &|n| target(n).map(|a| a as u64));
    assert_eq!(found, [(2, 0), (3, 1)].into());
}

#[test]
fn a_look_into_the_table_of_character_classes_is_the_function() {
    let out = c_of(
        r#"
declare i64 @__ctype_b_loc()
declare i64 @__ctype_tolower_loc()
define i64 @f(i64 %c) {
  %a = call i64 @__ctype_b_loc()
  %p = inttoptr i64 %a to ptr
  %t = load i64, ptr %p
  %i = shl i64 %c, 1
  %odd = add i64 %i, 1
  %high = add i64 %t, %odd
  %h = inttoptr i64 %high to ptr
  %b = load i8, ptr %h
  %m = and i8 %b, 4
  %z = icmp eq i8 %m, 0
  br i1 %z, label %other, label %letter
letter:
  %la = call i64 @__ctype_tolower_loc()
  %lp = inttoptr i64 %la to ptr
  %lt = load i64, ptr %lp
  %li = shl i64 %c, 2
  %lat = add i64 %lt, %li
  %lq = inttoptr i64 %lat to ptr
  %l = load i32, ptr %lq
  %e = sext i32 %l to i64
  ret i64 %e
other:
  %again = shl i64 %c, 1
  %low = add i64 %t, %again
  %q = inttoptr i64 %low to ptr
  %w = load i16, ptr %q
  %s = lshr i16 %w, 13
  %o = and i16 %s, 1
  %r = zext i16 %o to i64
  ret i64 %r
}
"#,
    );
    assert!(out.contains("isalpha("), "{out}");
    assert!(out.contains("tolower("), "{out}");
    assert!(out.contains("isspace("), "{out}");
    assert!(!out.contains("__ctype_b_loc()"), "{out}");
    assert!(!out.contains('*'), "{out}");
}

#[test]
fn several_classes_at_once_stay_a_look_into_the_table() {
    let out = c_of(
        r#"
declare i64 @__ctype_b_loc()
define i1 @f(i64 %c) {
  %a = call i64 @__ctype_b_loc()
  %p = inttoptr i64 %a to ptr
  %t = load i64, ptr %p
  %i = shl i64 %c, 1
  %at = add i64 %t, %i
  %q = inttoptr i64 %at to ptr
  %w = load i16, ptr %q
  %m = and i16 %w, 3072
  %z = icmp eq i16 %m, 0
  ret i1 %z
}
"#,
    );
    assert!(out.contains("& 0xc00"), "{out}");
    assert!(out.contains("__ctype_b_loc()"), "{out}");
}

#[test]
fn a_value_computed_from_what_it_replaces_is_an_update() {
    let at = |k| bin(BinOp::Add, var("p"), Expr::Int(k));
    let word = |ptr| Expr::Deref {
        ty: Ty::Int(32),
        signed: true,
        ptr: Box::new(ptr),
    };
    let store = |val| Stmt::Store {
        ty: Ty::Int(32),
        ptr: at(4),
        val,
    };
    let set = |e| Stmt::Assign("n".into(), e);
    let minus = |a, b| bin(BinOp::Sub, a, b);
    let called = |name: &str| Expr::Call {
        callee: Box::new(Expr::Global(name.into())),
        args: vec![],
    };
    let out = printed(
        &[("p", Ty::Int(64)), ("n", Ty::Int(64)), ("k", Ty::Int(64))],
        vec![
            set(minus(var("n"), minus(var("k"), Expr::Int(1)))),
            store(bin(BinOp::Or, word(at(4)), Expr::Int(8))),
            // another place, another order, and a sum that starts with it
            store(bin(BinOp::Or, word(at(8)), Expr::Int(8))),
            set(minus(var("k"), var("n"))),
            set(minus(bin(BinOp::Add, var("n"), var("k")), Expr::Int(1))),
            // the function is called twice
            Stmt::Store {
                ty: Ty::Int(32),
                ptr: called("next"),
                val: bin(BinOp::Add, word(called("next")), Expr::Int(1)),
            },
        ],
    );
    for line in [
        "n -= k - 1;",
        "*(int32_t *)(p + 4) |= 8;",
        "*(int32_t *)(p + 4) = *(int32_t *)(p + 8) | 8;",
        "n = k - n;",
        "n = n + k - 1;",
        "*(int32_t *)next() = *(int32_t *)next() + 1;",
    ] {
        assert!(out.contains(line), "{line}\n{out}");
    }
}
