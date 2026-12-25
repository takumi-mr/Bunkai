//! Pieces of the stack frame that hold addresses are declared as pointers.

use bunkai_decomp::ast::{BinOp, Expr, Field, Function, Stmt, Struct, Ty};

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
    printed_with(vec![], body)
}

fn printed_with(structs: Vec<Struct>, body: Vec<Stmt>) -> String {
    Function {
        name: "f".into(),
        ret: Ty::Int(64),
        params: vec![("s".into(), pointer("char")), ("n".into(), Ty::Int(64))],
        variadic: false,
        locals: vec![("frame".into(), Ty::Other("uint8_t [32]".into()))],
        slots: vec![],
        body,
        structs,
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

/// `struct s1 { long id; char *name; int count; }`
fn record() -> Struct {
    let field = |offset, bits, name: &str, ty| Field {
        offset,
        bits,
        name: name.into(),
        ty,
    };
    Struct {
        id: 0,
        name: "s1".into(),
        packed: false,
        size: None,
        fields: vec![
            field(0, 64, "id", Ty::Int(64)),
            field(8, 64, "name", pointer("char")),
            field(16, 32, "count", Ty::Int(32)),
        ],
    }
}

#[test]
fn a_piece_that_is_used_as_a_structure_is_one() {
    let record_at = |k| cast(pointer("struct s1"), at(k));
    let id = Expr::Field(Box::new(record_at(8)), "id".into());
    let c = printed_with(
        vec![record()],
        vec![
            Stmt::Expr(call("fill", vec![record_at(8)])),
            write(id.clone(), var("n")),
            // a pointer goes where one is
            write(at(16), var("n")),
            Stmt::Return(Some(Expr::bin(BinOp::Add, read(id), read(at(16))))),
        ],
    );
    assert!(c.contains("struct s1 field_8;"), "{c}");
    assert!(c.contains("fill(&frame.field_8);"), "{c}");
    assert!(c.contains("frame.field_8.id = n;"), "{c}");
    assert!(c.contains("frame.field_8.name = (char *)n;"), "{c}");
    assert!(
        c.contains("return frame.field_8.id + (int64_t)frame.field_8.name;"),
        "{c}"
    );
}

#[test]
fn a_structure_that_does_not_fit_the_frame_is_none() {
    // 24 bytes with the padding, of which only 16 are left
    let c = printed_with(
        vec![record()],
        vec![
            Stmt::Expr(call("fill", vec![cast(pointer("struct s1"), at(16))])),
            write(at(8), var("n")),
            Stmt::Return(Some(read(at(8)))),
        ],
    );
    assert!(!c.contains("struct s1 field"), "{c}");
}

/// `frame + 24 + (n ? -24 : -8)` reaches the pieces at 0 and 16, however its offset is chosen.
#[test]
fn a_piece_below_a_chosen_address_stays_in_the_frame() {
    let chosen = |low| {
        Expr::Cond(
            Box::new(var("n")),
            Box::new(Expr::Int(low)),
            Box::new(Expr::Int(-8)),
        )
    };
    let through = |set: Vec<Stmt>, add: Expr| {
        let mut body = vec![write(at(0), var("n")), write(at(16), Expr::Int(5))];
        body.extend(set);
        let p = Expr::PtrAdd(Box::new(at(24)), Box::new(add));
        body.push(write(p, Expr::Int(7)));
        let sum = Expr::bin(BinOp::Add, read(at(0)), read(at(16)));
        body.push(Stmt::Return(Some(sum)));
        printed(body)
    };
    let set = |k| Stmt::Assign("i".into(), Expr::Int(k));
    let either = Stmt::If {
        cond: var("n"),
        then: vec![set(-24)],
        els: vec![set(-8)],
    };
    for c in [
        through(vec![], chosen(-24)),
        through(vec![either], var("i")),
    ] {
        assert!(!c.contains("frame_0") && !c.contains("frame_10"), "{c}");
    }
    // it does not go below 16
    let c = through(vec![], chosen(-8));
    assert!(c.contains("frame_0 = n"), "{c}");
}
