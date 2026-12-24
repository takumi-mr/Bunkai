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
        kwargs: vec![("n".into(), var(r))],
        refs: vec![],
    });
    assert_eq!(s.def(), Some(r));
    let mut u = Vec::new();
    s.uses(&mut u);
    assert_eq!(u, vec![a, a, r]);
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
    assert_eq!(u.resolve(&PythonScopes, inner, "i"), Some(i));
    assert_eq!(u.resolve(&PythonScopes, inner, "o"), Some(o));
    assert_eq!(u.resolve(&PythonScopes, inner, "g"), Some(g));
    // class attributes are visible in the class body, not in its methods
    assert_eq!(u.resolve(&PythonScopes, class, "attr"), Some(attr));
    assert_eq!(u.resolve(&PythonScopes, method, "attr"), None);
    assert_eq!(u.resolve(&PythonScopes, method, "g"), Some(g));
    assert_eq!(u.resolve(&PythonScopes, module, "nope"), None);
}

fn with_handler(mut f: Function, block: u32, handler: u32) -> Function {
    f.blocks[block as usize].handler = Some(b(handler));
    f
}

#[test]
fn a_handler_is_a_successor_and_is_dominated_by_the_try_block() {
    // try { 0 } except { 2 } ; 0 -> 1 -> 3 ; 2 -> 3
    let f = with_handler(
        shape(vec![
            Terminator::Goto(b(1)),
            Terminator::Goto(b(3)),
            Terminator::Goto(b(3)),
            Terminator::Return(None),
        ]),
        0,
        2,
    );
    let cfg = Cfg::new(&f);
    assert_eq!(cfg.handler(b(0)), Some(b(2)));
    assert!(cfg.succs(b(0)).contains(&b(2)) && cfg.succs(b(0)).contains(&b(1)));
    assert_eq!(cfg.preds(b(2)), &[b(0)]);
    assert!(cfg.is_reachable(b(2)));
    let dom = cfg.dominators();
    assert_eq!(dom.idom(b(2)), Some(b(0)));
    assert_eq!(dom.idom(b(3)), Some(b(0)));
    assert_eq!(cfg.exits(), vec![b(3)]);
    let pd = cfg.post_dominators();
    assert_eq!(pd.ipdom(b(0)), Some(PostDom::Block(b(3))));
}

#[test]
fn raise_leaves_through_the_handler_or_the_function() {
    // 0 raises into 1; 2 raises with no handler
    let f = with_handler(
        shape(vec![
            Terminator::Raise(None),
            Terminator::Return(None),
            Terminator::Raise(None),
        ]),
        0,
        1,
    );
    let cfg = Cfg::new(&f);
    assert_eq!(cfg.succs(b(0)), &[b(1)]);
    assert!(!cfg.is_exit(b(0)));
    assert!(cfg.is_exit(b(1)));
    // an uncaught raise is an exit (block 2 is unreachable here, but still one)
    assert!(cfg.is_exit(b(2)));
    // a block that returns can still raise: it has both an exit and a handler
    let g = with_handler(
        shape(vec![Terminator::Return(None), Terminator::Return(None)]),
        0,
        1,
    );
    let cg = Cfg::new(&g);
    assert!(cg.is_exit(b(0)));
    assert_eq!(cg.succs(b(0)), &[b(1)]);
    assert_eq!(cg.exits(), vec![b(0), b(1)]);
}

#[test]
fn a_retry_through_a_handler_is_a_loop() {
    // 0 -> 1 (try, handler 2) -> 3 ; 2 -> 1
    let f = with_handler(
        shape(vec![
            Terminator::Goto(b(1)),
            Terminator::Goto(b(3)),
            Terminator::Goto(b(1)),
            Terminator::Return(None),
        ]),
        1,
        2,
    );
    let cfg = Cfg::new(&f);
    let loops = cfg.loops(&cfg.dominators());
    assert_eq!(loops.loops.len(), 1);
    assert_eq!(loops.loops[0].header, b(1));
    assert_eq!(
        loops.loops[0].body.iter().copied().collect::<Vec<_>>(),
        vec![b(1), b(2)]
    );
}

#[test]
fn a_variable_read_by_a_handler_is_live_in_the_try_block() {
    // x = 0 (block 0, handler 2) ; the handler returns x
    let (x, y) = (VarId(0), VarId(1));
    let mut f = with_handler(
        shape(vec![
            Terminator::Goto(b(1)),
            Terminator::Return(None),
            Terminator::Return(Some(var(x))),
        ]),
        0,
        2,
    );
    f.blocks[0]
        .stmts
        .push(assign(x, Rvalue::Use(Operand::Const(Const::Int(0)))));
    f.blocks[0]
        .stmts
        .push(assign(y, Rvalue::Use(Operand::Const(Const::Int(1)))));
    let cfg = Cfg::new(&f);
    let sol = solve(&Liveness, &f, &cfg);
    // the first statement may raise before x is assigned, so the old x is read
    assert!(sol.before[0].contains(&x));
    assert!(!sol.before[0].contains(&y));
    // without a handler it would not be live
    let mut g = f.clone();
    g.blocks[0].handler = None;
    let sg = solve(&Liveness, &g, &Cfg::new(&g));
    assert!(!sg.before[0].contains(&x));
}

/// Forward may-analysis: the variables that may have been assigned.
struct MaybeAssigned;

impl Analysis for MaybeAssigned {
    type Fact = std::collections::BTreeSet<VarId>;
    const DIRECTION: Direction = Direction::Forward;

    fn bottom(&self) -> Self::Fact {
        Default::default()
    }
    fn boundary(&self) -> Self::Fact {
        Default::default()
    }
    fn join(&self, into: &mut Self::Fact, other: &Self::Fact) {
        into.extend(other.iter().copied());
    }
    fn transfer(&self, f: &Function, block: BlockId, input: &Self::Fact) -> Self::Fact {
        let mut out = input.clone();
        out.extend(f.block(block).stmts.iter().filter_map(Stmt::def));
        out
    }
}

#[test]
fn forward_facts_reach_the_handler_through_the_exception_edge() {
    // 0 (handler 2): x = 1 -> 1 : y = 2 -> 3 ; 2: z = 3 -> 3
    let (x, y, z) = (VarId(0), VarId(1), VarId(2));
    let mut f = with_handler(
        shape(vec![
            Terminator::Goto(b(1)),
            Terminator::Goto(b(3)),
            Terminator::Goto(b(3)),
            Terminator::Return(None),
        ]),
        0,
        2,
    );
    f.blocks[0]
        .stmts
        .push(assign(x, Rvalue::Use(Operand::Const(Const::Int(1)))));
    f.blocks[1]
        .stmts
        .push(assign(y, Rvalue::Use(Operand::Const(Const::Int(2)))));
    f.blocks[2]
        .stmts
        .push(assign(z, Rvalue::Use(Operand::Const(Const::Int(3)))));
    let sol = solve(&MaybeAssigned, &f, &Cfg::new(&f));
    // the handler may run after x was assigned, never after y
    assert!(sol.before[2].contains(&x));
    assert!(!sol.before[2].contains(&y));
    // the merge sees both paths
    assert!(sol.before[3].contains(&x) && sol.before[3].contains(&y) && sol.before[3].contains(&z));
}

#[test]
fn lexical_rules_differ_from_python_rules() {
    let mut u = Unit::default();
    let module = u.add_scope(ScopeKind::Module, None, "m");
    let class = u.add_scope(ScopeKind::Class, Some(module), "C");
    let method = u.add_scope(ScopeKind::Function, Some(class), "method");
    let attr = u.add_symbol(class, "attr", SymbolKind::Local);
    let g = u.add_symbol(module, "g", SymbolKind::Local);
    // a class member is visible from a nested function in a lexical language
    assert_eq!(u.resolve(&LexicalScopes, method, "attr"), Some(attr));
    assert_eq!(u.resolve(&PythonScopes, method, "attr"), None);
    assert_eq!(u.resolve(&LexicalScopes, method, "g"), Some(g));
    assert_eq!(u.resolve(&LexicalScopes, method, "none"), None);
    // a front end can also supply its own rules
    struct Fixed(VarId);
    impl ScopeRules for Fixed {
        fn resolve(&self, _: &Unit, _: ScopeId, _: &str) -> Option<VarId> {
            Some(self.0)
        }
    }
    assert_eq!(u.resolve(&Fixed(attr), module, "anything"), Some(attr));
}
