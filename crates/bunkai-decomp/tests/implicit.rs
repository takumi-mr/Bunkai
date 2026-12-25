//! The casts `implicit` leaves out, and those it must keep.

use bunkai_decomp::ast::{BinOp, Expr, Function, Stmt, Ty};
use bunkai_decomp::legalize::Env;
use bunkai_decomp::{DataModel, implicit, proto};

/// `v = e;` in a function with the variables `i` (int), `u` (unsigned int), `l` (long) and
/// `ul` (unsigned long), where `v` has the type `ty`.
fn assigned(ty: Ty, e: Expr) -> String {
    let model = DataModel::LP64;
    let typed = |n: &str, t: Ty| (n.to_string(), t);
    let mut f = Function {
        name: "f".into(),
        ret: ty.clone(),
        params: vec![
            typed("i", Ty::Int(32)),
            typed("u", Ty::UInt(32)),
            typed("l", Ty::Int(64)),
            typed("ul", Ty::UInt(64)),
        ],
        variadic: false,
        locals: vec![typed("v", ty)],
        slots: vec![],
        body: vec![Stmt::Assign("v".into(), e), Stmt::Return(Some(var("v")))],
        structs: vec![],
        reaches: Default::default(),
    };
    let env = Env {
        signature: &|name| proto::lookup(name, &model),
        is_function: &|_| true,
        global: &|_| None,
        model,
    };
    implicit::leave_out(&mut f, &env);
    let c = f.to_c();
    let line = c.lines().find(|l| l.contains("v = ")).unwrap();
    line.trim().trim_start_matches("v = ").to_string()
}

fn var(n: &str) -> Expr {
    Expr::Var(n.into())
}

fn cast(ty: Ty, e: Expr) -> Expr {
    Expr::Cast {
        signed: matches!(ty, Ty::Int(_)),
        ty,
        e: Box::new(e),
    }
}

#[test]
fn a_value_that_goes_to_a_wider_type_needs_no_cast() {
    let widened = |ty, v| assigned(Ty::Int(64), cast(ty, var(v)));
    assert_eq!(widened(Ty::Int(64), "i"), "i;");
    assert_eq!(widened(Ty::UInt(64), "u"), "u;");
    // the sign is extended all the same, and the bits are those of the wider type
    assert_eq!(widened(Ty::UInt(64), "i"), "i;");
    // zeros instead of the sign
    assert_eq!(widened(Ty::UInt(32), "i"), "(uint32_t)i;");
}

#[test]
fn a_cast_that_cuts_a_value_off_stays() {
    assert_eq!(
        assigned(Ty::Int(32), cast(Ty::Int(32), var("l"))),
        "(int32_t)l;"
    );
    // and the one around it says nothing
    let twice = cast(Ty::Int(64), cast(Ty::Int(32), var("l")));
    assert_eq!(assigned(Ty::Int(64), twice), "(int32_t)l;");
}

#[test]
fn operands_convert_to_one_type() {
    let with = |op, a, b| assigned(Ty::Int(64), Expr::bin(op, a, b));
    let long = |v| cast(Ty::Int(64), var(v));
    let unsigned = |v| cast(Ty::UInt(32), var(v));
    assert_eq!(with(BinOp::Add, long("i"), var("l")), "i + l;");
    // else the sum would be one of 32 bits
    assert_eq!(with(BinOp::Add, long("i"), var("i")), "(int64_t)i + i;");
    // equal bits are equal, whatever the sign, but not in order
    assert_eq!(with(BinOp::Eq, unsigned("i"), Expr::Int(5)), "i == 5;");
    assert_eq!(with(BinOp::ULt, unsigned("i"), var("u")), "i < u;");
    assert_eq!(
        with(BinOp::ULt, unsigned("i"), Expr::Int(5)),
        "(uint32_t)i < 5;"
    );
    // the type of a shift is that of what is shifted
    assert_eq!(
        with(BinOp::LShr, unsigned("i"), Expr::Int(3)),
        "(uint32_t)i >> 3;"
    );
    assert_eq!(with(BinOp::Shl, long("i"), long("i")), "(int64_t)i << i;");
}

#[test]
fn an_argument_converts_only_where_the_type_is_known() {
    let call = |name: &str, args: Vec<Expr>| Expr::Call {
        callee: Box::new(Expr::Global(name.into())),
        args,
    };
    let long = || cast(Ty::Int(64), var("i"));
    let known = call("malloc", vec![long()]);
    assert_eq!(assigned(Ty::Int(64), known), "malloc(i);");
    // `printf("%ld", (long)i)`
    let variadic = call("printf", vec![Expr::Str("%ld".into()), long()]);
    assert_eq!(
        assigned(Ty::Int(64), variadic),
        "printf(\"%ld\", (int64_t)i);"
    );
    let unknown = call("sub_10", vec![long()]);
    assert_eq!(assigned(Ty::Int(64), unknown), "sub_10((int64_t)i);");
}

#[test]
fn the_operands_of_a_sum_keep_it_unsigned() {
    let sum = |a, b| assigned(Ty::Int(32), Expr::bin(BinOp::Add, a, b));
    let signed = |v| cast(Ty::Int(32), var(v));
    let unsigned = |v| cast(Ty::UInt(32), var(v));
    // the low bits are the same, and an unsigned sum may wrap
    assert_eq!(sum(signed("u"), var("i")), "u + i;");
    // one cast has to stay: a signed sum may not
    assert_eq!(sum(unsigned("i"), unsigned("i")), "i + (uint32_t)i;");
}

/// The declaration and the uses of a variable `v` set to `g()` and used by `body`.
fn chosen(ty: Ty, body: Vec<Stmt>) -> String {
    let model = DataModel::LP64;
    let g = Expr::Call {
        callee: Box::new(Expr::Global("g".into())),
        args: vec![],
    };
    let mut f = Function {
        name: "f".into(),
        ret: Ty::Int(32),
        params: vec![("u".into(), Ty::UInt(32))],
        variadic: false,
        locals: vec![("v".into(), ty)],
        slots: vec![],
        body: [vec![Stmt::Assign("v".into(), g)], body].concat(),
        structs: vec![],
        reaches: Default::default(),
    };
    let env = Env {
        signature: &|name| proto::lookup(name, &model),
        is_function: &|_| true,
        global: &|_| None,
        model,
    };
    implicit::leave_out(&mut f, &env);
    f.to_c()
}

fn less(a: Expr, b: Expr) -> Stmt {
    Stmt::If {
        cond: Expr::bin(BinOp::SLt, a, b),
        then: vec![Stmt::Return(Some(Expr::Int(1)))],
        els: vec![],
    }
}

#[test]
fn a_variable_has_the_sign_most_uses_read_it_with() {
    let unsigned = || cast(Ty::UInt(32), var("v"));
    let below = || Stmt::If {
        cond: Expr::bin(BinOp::ULt, unsigned(), Expr::Int(10)),
        then: vec![Stmt::Return(Some(Expr::Int(1)))],
        els: vec![],
    };
    let c = chosen(
        Ty::Int(32),
        vec![below(), below(), less(var("v"), Expr::Int(0))],
    );
    assert!(c.contains("uint32_t v;"), "{c}");
    assert_eq!(c.matches("if (v < 0xa)").count(), 2, "{c}");
    // the one that is signed says so
    assert!(c.contains("(int32_t)v < 0"), "{c}");
    // as many casts either way: it stays what it was
    let c = chosen(Ty::Int(32), vec![below(), less(var("v"), Expr::Int(0))]);
    assert!(
        c.contains("int32_t v;") && !c.contains("uint32_t v;"),
        "{c}"
    );
}
