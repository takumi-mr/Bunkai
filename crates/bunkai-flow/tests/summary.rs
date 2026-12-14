use bunkai_flow::*;
use std::collections::BTreeSet;

/// Builds a unit one function at a time.
struct U {
    unit: Unit,
    scope: ScopeId,
}

impl U {
    fn new() -> Self {
        let mut unit = Unit::default();
        let scope = unit.add_scope(ScopeKind::Module, None, "m");
        U { unit, scope }
    }

    fn var(&mut self, name: &str) -> VarId {
        self.unit.add_symbol(self.scope, name, SymbolKind::Local)
    }

    /// A function with the named parameters and a body of one block.
    fn func(&mut self, name: &str, params: &[&str], body: impl FnOnce(&mut Body)) -> FuncId {
        let ids: Vec<VarId> = params
            .iter()
            .map(|p| self.unit.add_symbol(self.scope, *p, SymbolKind::Param))
            .collect();
        let mut f = Function::new(name, self.scope);
        f.params = ids.clone();
        let mut b = Body {
            u: self,
            f,
            cur: Function::ENTRY,
            params: ids,
        };
        body(&mut b);
        let f = b.f;
        self.unit.add_function(f)
    }
}

struct Body<'a> {
    u: &'a mut U,
    f: Function,
    cur: BlockId,
    params: Vec<VarId>,
}

impl Body<'_> {
    fn p(&self, i: usize) -> Operand {
        Operand::Var(self.params[i])
    }

    fn call(
        &mut self,
        callee: Callee,
        args: Vec<Operand>,
        kwargs: Vec<(String, Operand)>,
    ) -> VarId {
        let dst = self.u.var("$t");
        self.f
            .block_mut(self.cur)
            .stmts
            .push(Stmt::new(StmtKind::Call {
                dst: Some(dst),
                callee,
                args,
                kwargs,
            }));
        dst
    }

    fn named(&mut self, name: &str, args: Vec<Operand>) -> VarId {
        self.call(Callee::Named(name.into()), args, vec![])
    }

    fn assign(&mut self, dst: VarId, v: Rvalue) {
        self.f
            .block_mut(self.cur)
            .stmts
            .push(Stmt::new(StmtKind::Assign { dst, value: v }));
    }

    fn ret(&mut self, o: Operand) {
        self.f.block_mut(self.cur).term = Terminator::Return(Some(o));
    }

    /// The index of the next statement, for naming a call site.
    fn next_site(&self) -> CallSite {
        CallSite {
            block: self.cur,
            stmt: self.f.block(self.cur).stmts.len(),
        }
    }
}

fn v(x: VarId) -> Operand {
    Operand::Var(x)
}

fn lbl(i: u32) -> Label {
    Label::Param(i)
}

fn origin(s: &str) -> Label {
    Label::Origin(s.into())
}

#[test]
fn call_graph_orders_callees_first() {
    let mut u = U::new();
    let leaf = u.func("leaf", &[], |_| {});
    let mid = u.func("mid", &[], |_| {});
    let top = u.func("top", &[], |_| {});
    let rec = u.func("rec", &[], |_| {});
    let site = CallSite {
        block: Function::ENTRY,
        stmt: 0,
    };
    let mut g = CallGraph::new(4);
    g.add(Edge::direct(top, site, Target::Func(mid)));
    g.add(Edge::direct(mid, site, Target::Func(leaf)));
    g.add(Edge::direct(rec, site, Target::Func(rec)));
    g.add(Edge::direct(
        rec,
        CallSite {
            block: Function::ENTRY,
            stmt: 1,
        },
        Target::External("os.system".into()),
    ));
    assert_eq!(g.callees(top), BTreeSet::from([mid]));
    assert_eq!(g.callers(leaf), BTreeSet::from([mid]));
    assert_eq!(g.edges_at(top, site).len(), 1);
    assert_eq!(g.edges_from(rec).count(), 2);
    let sccs = g.sccs();
    assert_eq!(sccs.len(), 4);
    let pos = |f: FuncId| sccs.iter().position(|s| s.contains(&f)).unwrap();
    assert!(pos(leaf) < pos(mid) && pos(mid) < pos(top));
}

#[test]
fn mutual_recursion_is_one_component() {
    let mut u = U::new();
    let a = u.func("a", &[], |_| {});
    let b = u.func("b", &[], |_| {});
    let site = CallSite {
        block: Function::ENTRY,
        stmt: 0,
    };
    let mut g = CallGraph::new(2);
    g.add(Edge::direct(a, site, Target::Func(b)));
    g.add(Edge::direct(b, site, Target::Func(a)));
    let sccs = g.sccs();
    assert_eq!(sccs, vec![vec![a, b]]);
}

#[test]
fn summaries_follow_parameters_through_calls() {
    let mut u = U::new();
    let id = u.func("id", &["x"], |b| b.ret(b.p(0)));
    let mut g_edges = Vec::new();
    let wrap = u.func("wrap", &["y"], |b| {
        let site = b.next_site();
        let t = b.call(
            Callee::Value(Operand::Const(Const::None)),
            vec![b.p(0)],
            vec![],
        );
        g_edges.push((site, Target::Func(FuncId(0))));
        b.ret(v(t));
    });
    let run = u.func("run", &["c"], |b| {
        b.named("os.system", vec![b.p(0)]);
    });
    let mut g = CallGraph::new(3);
    for (site, t) in g_edges {
        g.add(Edge::direct(wrap, site, t));
    }
    let r = analyze(&u.unit, &g);
    assert_eq!(r.summaries[id.index()].returns, Labels::from([lbl(0)]));
    assert_eq!(r.summaries[wrap.index()].returns, Labels::from([lbl(0)]));
    assert_eq!(
        r.summaries[run.index()].param_sinks,
        BTreeSet::from([(0, "os.system".to_string(), ArgPos::Pos(0))])
    );
}

#[test]
fn an_origin_reaches_a_sink_through_two_functions() {
    let mut u = U::new();
    let id = u.func("id", &["x"], |b| b.ret(b.p(0)));
    let run = u.func("run", &["c"], |b| {
        b.named("os.system", vec![b.p(0)]);
    });
    let mut edges = Vec::new();
    let main = u.func("main", &[], |b| {
        let s0 = b.next_site();
        let src = b.named("input", vec![]);
        let s1 = b.next_site();
        let w = b.call(
            Callee::Value(Operand::Const(Const::None)),
            vec![v(src)],
            vec![],
        );
        let s2 = b.next_site();
        b.call(
            Callee::Value(Operand::Const(Const::None)),
            vec![v(w)],
            vec![],
        );
        let _ = s0;
        edges.push((s1, Target::Func(id)));
        edges.push((s2, Target::Func(run)));
    });
    let mut g = CallGraph::new(3);
    for (site, t) in edges {
        g.add(Edge::direct(main, site, t));
    }
    let r = analyze(&u.unit, &g);
    let flows = &r.flows[main.index()];
    // the value of input() reaches os.system, through `run`
    let hit = flows
        .calls
        .iter()
        .find(|c| c.callee == "os.system")
        .expect("a flow into os.system");
    assert_eq!(hit.via, Some(run));
    assert_eq!(
        hit.args,
        vec![(ArgPos::Pos(0), Labels::from([origin("input")]))]
    );
    // `input` itself is a call with no arguments
    assert!(
        flows
            .calls
            .iter()
            .any(|c| c.callee == "input" && c.args.is_empty())
    );
}

#[test]
fn a_recursive_function_settles() {
    let mut u = U::new();
    let mut site = None;
    let rec = u.func("rec", &["a"], |b| {
        site = Some(b.next_site());
        let t = b.call(
            Callee::Value(Operand::Const(Const::None)),
            vec![b.p(0)],
            vec![],
        );
        let r = b.u.var("r");
        b.assign(
            r,
            Rvalue::Binary {
                op: "+".into(),
                a: b.p(0),
                b: v(t),
            },
        );
        b.ret(v(r));
    });
    let mut g = CallGraph::new(1);
    g.add(Edge::direct(rec, site.unwrap(), Target::Func(rec)));
    let r = analyze(&u.unit, &g);
    assert_eq!(r.summaries[0].returns, Labels::from([lbl(0)]));
}

#[test]
fn bound_methods_and_keywords_bind_parameters() {
    let mut u = U::new();
    // def m(self, q): return q
    let m = u.func("m", &["self", "q"], |b| b.ret(b.p(1)));
    let mut edges = Vec::new();
    let main = u.func("main", &["obj", "x"], |b| {
        let s0 = b.next_site();
        let a = b.call(
            Callee::Method {
                recv: b.p(0),
                name: "m".into(),
            },
            vec![b.p(1)],
            vec![],
        );
        let s1 = b.next_site();
        let c = b.call(
            Callee::Method {
                recv: b.p(0),
                name: "m".into(),
            },
            vec![],
            vec![("q".into(), b.p(1))],
        );
        edges.push((s0, true));
        edges.push((s1, true));
        let both = b.u.var("both");
        b.assign(
            both,
            Rvalue::Binary {
                op: "+".into(),
                a: v(a),
                b: v(c),
            },
        );
        b.ret(v(both));
    });
    let mut g = CallGraph::new(2);
    for (site, bound) in edges {
        let mut e = Edge::direct(main, site, Target::Func(m));
        e.bound = bound;
        g.add(e);
    }
    let r = analyze(&u.unit, &g);
    // both calls hand `x` (parameter 1 of main) back
    assert_eq!(r.summaries[main.index()].returns, Labels::from([lbl(1)]));
}

#[test]
fn a_new_value_kills_the_old_one_and_branches_merge() {
    let mut u = U::new();
    let f = u.func("f", &["c"], |b| {
        let x = b.u.var("x");
        let src = b.named("input", vec![]);
        b.assign(x, Rvalue::Use(v(src)));
        // x = "const": the input is forgotten
        b.assign(x, Rvalue::Use(Operand::Const(Const::Str("k".into()))));
        b.named("sink1", vec![v(x)]);
        // y holds the input on one path only
        let y = b.u.var("y");
        let t = b.f.add_block();
        let e = b.f.add_block();
        let j = b.f.add_block();
        b.f.block_mut(b.cur).term = Terminator::Branch {
            cond: b.p(0),
            then: t,
            otherwise: e,
        };
        b.cur = t;
        b.assign(y, Rvalue::Use(v(src)));
        b.f.block_mut(t).term = Terminator::Goto(j);
        b.cur = e;
        b.assign(y, Rvalue::Use(Operand::Const(Const::Int(0))));
        b.f.block_mut(e).term = Terminator::Goto(j);
        b.cur = j;
        b.named("sink2", vec![v(y)]);
    });
    let r = analyze(&u.unit, &CallGraph::new(1));
    let calls = &r.flows[f.index()].calls;
    let arg = |name: &str| {
        calls
            .iter()
            .find(|c| c.callee == name)
            .unwrap()
            .args
            .clone()
    };
    assert_eq!(arg("sink1"), vec![(ArgPos::Pos(0), Labels::new())]);
    assert_eq!(
        arg("sink2"),
        vec![(ArgPos::Pos(0), Labels::from([origin("input")]))]
    );
}

#[test]
fn containers_absorb_what_is_stored_in_them() {
    let mut u = U::new();
    let f = u.func("f", &["p"], |b| {
        let xs = b.named("<list>", vec![]);
        // xs.append(p)
        b.call(
            Callee::Method {
                recv: v(xs),
                name: "append".into(),
            },
            vec![b.p(0)],
            vec![],
        );
        b.named("sink", vec![v(xs)]);
    });
    let r = analyze(&u.unit, &CallGraph::new(1));
    let sink = r.flows[f.index()]
        .calls
        .iter()
        .find(|c| c.callee == "sink")
        .unwrap();
    assert!(sink.args[0].1.contains(&lbl(0)));
    assert_eq!(
        r.summaries[f.index()].param_sinks,
        BTreeSet::from([
            (0, ".append".to_string(), ArgPos::Pos(0)),
            (0, "sink".to_string(), ArgPos::Pos(0)),
        ])
    );
}
