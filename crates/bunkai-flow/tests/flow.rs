use bunkai_flow::*;

fn var(v: VarId) -> Operand {
    Operand::Var(v)
}

fn assign(dst: VarId, value: Rvalue) -> Stmt {
    Stmt::new(StmtKind::Assign { dst, value })
}

fn branch(c: VarId, t: BlockId, e: BlockId) -> Terminator {
    Terminator::Branch {
        cond: var(c),
        then: t,
        otherwise: e,
    }
}

/// Builds a function whose blocks have the given terminators.
fn shape(terms: Vec<Terminator>) -> Function {
    let mut f = Function::new("f", ScopeId(0));
    while f.blocks.len() < terms.len() {
        f.add_block();
    }
    for (i, t) in terms.into_iter().enumerate() {
        f.blocks[i].term = t;
    }
    f
}

fn b(i: u32) -> BlockId {
    BlockId(i)
}

#[test]
fn diamond_dominators_and_post_dominators() {
    // 0 -> 1, 2 -> 3
    let f = shape(vec![
        branch(VarId(0), b(1), b(2)),
        Terminator::Goto(b(3)),
        Terminator::Goto(b(3)),
        Terminator::Return(None),
    ]);
    let cfg = Cfg::new(&f);
    assert_eq!(cfg.rpo()[0], b(0));
    assert_eq!(cfg.exits(), vec![b(3)]);
    let dom = cfg.dominators();
    assert_eq!(dom.idom(b(0)), None);
    assert_eq!(dom.idom(b(3)), Some(b(0)));
    assert!(dom.dominates(b(0), b(3)));
    assert!(!dom.dominates(b(1), b(3)));
    let df = dom.frontiers(&cfg);
    assert!(df[1].contains(&b(3)) && df[2].contains(&b(3)));
    assert!(df[0].is_empty());
    let pd = cfg.post_dominators();
    assert_eq!(pd.ipdom(b(0)), Some(PostDom::Block(b(3))));
    assert_eq!(pd.ipdom(b(3)), Some(PostDom::Exit));
    assert!(pd.post_dominates(b(3), b(1)));
    assert!(!pd.post_dominates(b(1), b(0)));
    assert!(cfg.loops(&dom).loops.is_empty());
}

#[test]
fn nested_loops() {
    // 0 -> 1(outer header) -> 2(inner header) -> 3 -> 2 ; 2 -> 4 -> 1 ; 1 -> 5
    let f = shape(vec![
        Terminator::Goto(b(1)),
        branch(VarId(0), b(2), b(5)),
        branch(VarId(0), b(3), b(4)),
        Terminator::Goto(b(2)),
        Terminator::Goto(b(1)),
        Terminator::Return(None),
    ]);
    let cfg = Cfg::new(&f);
    let dom = cfg.dominators();
    let loops = cfg.loops(&dom);
    assert_eq!(loops.loops.len(), 2);
    let outer = loops.loops.iter().position(|l| l.header == b(1)).unwrap();
    let inner = loops.loops.iter().position(|l| l.header == b(2)).unwrap();
    assert_eq!(loops.loops[outer].depth, 1);
    assert_eq!(loops.loops[inner].depth, 2);
    assert_eq!(loops.loops[inner].parent, Some(outer));
    assert_eq!(
        loops.loops[inner].body.iter().copied().collect::<Vec<_>>(),
        vec![b(2), b(3)]
    );
    assert_eq!(loops.depth_of(b(3)), 2);
    assert_eq!(loops.depth_of(b(5)), 0);
}

#[test]
fn unreachable_blocks_and_infinite_loops() {
    // 0 -> 1 -> 1 (never exits); 2 is unreachable and returns
    let f = shape(vec![
        Terminator::Goto(b(1)),
        Terminator::Goto(b(1)),
        Terminator::Return(None),
    ]);
    let cfg = Cfg::new(&f);
    assert!(!cfg.is_reachable(b(2)));
    assert_eq!(cfg.rpo().len(), 2);
    let dom = cfg.dominators();
    assert_eq!(dom.idom(b(2)), None);
    assert!(!dom.dominates(b(0), b(2)));
    let pd = cfg.post_dominators();
    assert_eq!(pd.ipdom(b(1)), None);
    assert_eq!(cfg.loops(&dom).loops.len(), 1);
}

#[test]
fn irreducible_flow_has_no_back_edge() {
    // 0 -> 1, 2 ; 1 <-> 2: neither dominates the other
    let f = shape(vec![
        branch(VarId(0), b(1), b(2)),
        Terminator::Goto(b(2)),
        Terminator::Goto(b(1)),
    ]);
    let cfg = Cfg::new(&f);
    let dom = cfg.dominators();
    assert_eq!(dom.idom(b(1)), Some(b(0)));
    assert_eq!(dom.idom(b(2)), Some(b(0)));
    assert!(cfg.loops(&dom).loops.is_empty());
}

#[test]
fn liveness_across_a_loop() {
    // x = 0; loop { if c { y = x } ; x = x + 1 } ; return x
    let (c, x, y) = (VarId(0), VarId(1), VarId(2));
    let mut f = shape(vec![
        Terminator::Goto(b(1)),
        branch(c, b(2), b(3)),
        Terminator::Goto(b(1)),
        Terminator::Return(Some(var(x))),
    ]);
    f.blocks[0]
        .stmts
        .push(assign(x, Rvalue::Use(Operand::Const(Const::Int(0)))));
    f.blocks[2].stmts.push(assign(y, Rvalue::Use(var(x))));
    f.blocks[2].stmts.push(assign(
        x,
        Rvalue::Binary {
            op: "+".into(),
            a: var(x),
            b: Operand::Const(Const::Int(1)),
        },
    ));
    let cfg = Cfg::new(&f);
    let sol = solve(&Liveness, &f, &cfg);
    // x and c are live at the loop header; y is never read
    assert!(sol.before[1].contains(&x) && sol.before[1].contains(&c));
    assert!(!sol.before[1].contains(&y));
    // x is defined in block 0 before any read, so only c is live on entry
    assert!(sol.before[0].contains(&c) && !sol.before[0].contains(&x));
}

#[test]
fn call_statements_define_and_use() {
    let (a, r) = (VarId(0), VarId(1));
    let s = Stmt::new(StmtKind::Call {
        dst: Some(r),
        callee: Callee::Method {
            recv: var(a),
            name: "read".into(),
        },
        args: vec![Operand::Const(Const::Int(1)), var(a)],
    });
    assert_eq!(s.def(), Some(r));
    let mut u = Vec::new();
    s.uses(&mut u);
    assert_eq!(u, vec![a, a]);
}

#[test]
fn names_resolve_with_python_scoping() {
    let mut u = Unit::default();
    let module = u.add_scope(ScopeKind::Module, None, "m");
    let class = u.add_scope(ScopeKind::Class, Some(module), "C");
    let outer = u.add_scope(ScopeKind::Function, Some(module), "outer");
    let inner = u.add_scope(ScopeKind::Function, Some(outer), "inner");
    let method = u.add_scope(ScopeKind::Function, Some(class), "method");
    let g = u.add_symbol(module, "g", SymbolKind::Local);
    let attr = u.add_symbol(class, "attr", SymbolKind::Local);
    let o = u.add_symbol(outer, "o", SymbolKind::Local);
    let i = u.add_symbol(inner, "i", SymbolKind::Local);
    // `global g` and `nonlocal o` inside inner functions
    u.add_symbol(inner, "g", SymbolKind::Global);
    u.add_symbol(method, "o2", SymbolKind::Nonlocal);
    assert_eq!(u.resolve(inner, "i"), Some(i));
    assert_eq!(u.resolve(inner, "o"), Some(o));
    assert_eq!(u.resolve(inner, "g"), Some(g));
    // class attributes are visible in the class body, not in its methods
    assert_eq!(u.resolve(class, "attr"), Some(attr));
    assert_eq!(u.resolve(method, "attr"), None);
    assert_eq!(u.resolve(method, "g"), Some(g));
    assert_eq!(u.resolve(module, "nope"), None);
}
