use bunkai_decomp::ast::{BinOp, Expr, Function, Stmt, Ty};

fn address(n: i128) -> Expr {
    Expr::bin(BinOp::Add, Expr::Var("p".into()), Expr::Int(n))
}

fn example(ptr: Expr) -> Function {
    Function {
        name: "access".into(),
        ret: Ty::Int(32),
        params: vec![("addr".into(), Ty::Int(64))],
        variadic: false,
        locals: vec![("p".into(), Ty::Int(64))],
        slots: vec![],
        structs: vec![],
        reaches: Default::default(),
        body: vec![
            Stmt::Assign("p".into(), Expr::Var("addr".into())),
            Stmt::Store {
                ty: Ty::Int(32),
                ptr: address(8),
                val: Expr::Int(3),
            },
            Stmt::Return(Some(Expr::Deref {
                ty: Ty::Int(32),
                signed: true,
                ptr: Box::new(ptr),
            })),
        ],
    }
}

#[test]
fn prints_aligned_reads_and_writes_as_elements() {
    let f = example(address(-4));
    let c = f.to_c();
    assert!(c.contains("int32_t *p;"), "{c}");
    assert!(c.contains("p[2] = 3;"), "{c}");
    assert!(c.contains("return p[-1];"), "{c}");
    assert_eq!(f.locals[0].1, Ty::Int(64));
}

#[test]
fn keeps_misaligned_mixed_or_escaping_addresses_as_integers() {
    let mut mixed = example(address(4));
    if let Stmt::Store { ty, .. } = &mut mixed.body[1] {
        *ty = Ty::Int(16);
    }
    let mut escapes = example(address(4));
    escapes.body.insert(
        1,
        Stmt::Expr(Expr::Call {
            callee: Box::new(Expr::Name("use_ptr".into())),
            args: vec![Expr::Var("p".into())],
        }),
    );
    for f in [example(address(3)), mixed, escapes] {
        let c = f.to_c();
        assert!(c.contains("int64_t p;") && !c.contains("p["), "{c}");
    }
}

#[test]
fn only_explicit_byte_offsets_are_scaled_on_existing_pointers() {
    let mut f = example(Expr::PtrAdd(
        Box::new(Expr::Var("p".into())),
        Box::new(Expr::Int(8)),
    ));
    f.locals.clear();
    f.params = vec![("p".into(), Ty::Other("int32_t *".into()))];
    f.body.remove(0);
    let c = f.to_c();
    assert!(c.contains("return p[2];"), "{c}");
    assert!(c.contains("p + 8"), "{c}");
}
