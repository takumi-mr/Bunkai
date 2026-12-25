//! Pieces of the stack frame that hold addresses are declared as pointers.

use bunkai_decomp::ast::{BinOp, Expr, Function, Stmt, Ty};

fn var(n: &str) -> Expr {
    Expr::Var(n.into())
}

fn cast(ty: Ty, e: Expr) -> Expr {
    Expr::Cast {
        ty,
        signed: true,
        e: Box::new(e),
    }
}

fn pointer(to: &str) -> Ty {
    Ty::Other(format!("{to} *"))
}

/// `frame + at`
fn at(at: i128) -> Expr {
    Expr::PtrAdd(Box::new(var("frame")), Box::new(Expr::Int(at)))
}

fn read(ptr: Expr) -> Expr {
    Expr::Deref {
        ty: Ty::Int(64),
        signed: true,
        ptr: Box::new(ptr),
    }
}

fn write(ptr: Expr, val: Expr) -> Stmt {
    Stmt::Store {
        ty: Ty::Int(64),
        ptr,
        val,
    }
}

fn call(f: &str, args: Vec<Expr>) -> Expr {
    Expr::Call {
        callee: Box::new(Expr::Global(f.into())),
        args,
    }
}

/// A function with the parameters `s` (`char *`) and `n` (`long`), and a frame of 32 bytes.
fn printed(body: Vec<Stmt>) -> String {
    Function {
        name: "f".into(),
        ret: Ty::Int(64),
        params: vec![("s".into(), pointer("char")), ("n".into(), Ty::Int(64))],
        variadic: false,
        locals: vec![("frame".into(), Ty::Other("uint8_t [32]".into()))],
        slots: vec![],
        body,
        structs: vec![],
        reaches: Default::default(),
    }
    .to_c()
}

/// What is kept at `frame + k`: `s` goes in, and comes out as a `char *` twice.
fn kept(k: i128) -> Vec<Stmt> {
    let s = || cast(pointer("char"), read(at(k)));
    vec![
        write(at(k), cast(Ty::Int(64), var("s"))),
        Stmt::Expr(call("puts", vec![s()])),
        Stmt::Expr(call("puts", vec![s()])),
    ]
}

#[test]
fn a_variable_that_holds_an_address_is_a_pointer() {
    let mut body = kept(8);
    body.push(Stmt::If {
        cond: Expr::bin(BinOp::Eq, read(at(8)), Expr::Int(0)),
        then: vec![Stmt::Return(Some(Expr::Int(1)))],
        els: vec![],
    });
    // one use as a number says so
    body.push(Stmt::Return(Some(read(at(8)))));
    let c = printed(body);
    assert!(c.contains("char *frame_8;"), "{c}");
    assert!(c.contains("frame_8 = s;"), "{c}");
    assert_eq!(c.matches("puts(frame_8)").count(), 2, "{c}");
    assert!(c.contains("if (frame_8 == 0)"), "{c}");
    assert!(c.contains("return (int64_t)frame_8;"), "{c}");
}

#[test]
fn a_field_of_the_frame_that_holds_an_address_is_a_pointer() {
    // `fill` may write past what it is given, so what is above stays in the frame
    let mut body = vec![Stmt::Expr(call("fill", vec![at(8)]))];
    body.extend(kept(16));
    let c = printed(body);
    assert!(c.contains("char *field_10;"), "{c}");
    assert!(c.contains("frame.field_10 = s;"), "{c}");
    assert_eq!(c.matches("puts(frame.field_10)").count(), 2, "{c}");
}

#[test]
fn a_piece_that_is_mostly_a_number_stays_one() {
    let sum = |k| Expr::bin(BinOp::Add, read(at(8)), Expr::Int(k));
    let c = printed(vec![
        write(at(8), var("n")),
        Stmt::Expr(call("g", vec![sum(1)])),
        Stmt::Expr(call("g", vec![sum(2)])),
        Stmt::Expr(call("puts", vec![cast(pointer("char"), read(at(8)))])),
    ]);
    assert!(c.contains("int64_t frame_8;"), "{c}");
    assert!(c.contains("puts((char *)frame_8)"), "{c}");
}
