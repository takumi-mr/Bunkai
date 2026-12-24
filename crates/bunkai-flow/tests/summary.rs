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
                refs: vec![],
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
        BTreeSet::from([(lbl(0), "os.system".to_string(), ArgPos::Pos(0))])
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
            (lbl(0), ".append".to_string(), ArgPos::Pos(0)),
            (lbl(0), "sink".to_string(), ArgPos::Pos(0)),
        ])
    );
}

/// What the functions of C do with memory, for the tests below.
const C: &str = "
flow read     to=1 from=input
flow strcpy   to=0 from=1
flow strcat   to=0 from=1 append
flow snprintf to=0 from=2+
sanitizer system
sink system arg=0 rule=command cwe=78
";

/// A call that is given the address of `mem` as argument `at`, out of `n`.
fn with_memory(b: &mut Body, name: &str, n: usize, at: &[(u32, VarId)]) -> VarId {
    let dst = b.named(name, vec![Operand::Const(Const::None); n]);
    let last = b.f.block_mut(b.cur).stmts.last_mut().unwrap();
    if let StmtKind::Call { refs, .. } = &mut last.kind {
        *refs = at
            .iter()
            .map(|&(arg, var)| MemRef {
                arg,
                var,
                from: 0,
                to: END,
                exact: true,
                only: true,
            })
            .collect();
    }
    dst
}

/// What reaches `system` in each function.
fn commands(u: &U, graph: &CallGraph) -> Vec<Labels> {
    let r = analyze_with_policy(&u.unit, graph, &Catalog::parse(C).unwrap());
    r.flows
        .iter()
        .flat_map(|f| &f.calls)
        .filter(|c| c.callee == "system")
        .map(|c| c.args[0].1.clone())
        .collect()
}

#[test]
fn a_function_writes_the_memory_it_is_given() {
    let mut u = U::new();
    u.func("f", &[], |b| {
        let (buf, cmd) = (b.u.var("buf"), b.u.var("cmd"));
        // read(0, buf, n); snprintf(cmd, n, "..", buf); system(cmd)
        with_memory(b, "read", 3, &[(1, buf)]);
        with_memory(b, "snprintf", 4, &[(0, cmd), (3, buf)]);
        with_memory(b, "system", 1, &[(0, cmd)]);
        // strcpy(cmd, "fixed"): what it held is gone
        with_memory(b, "strcpy", 2, &[(0, cmd)]);
        with_memory(b, "system", 1, &[(0, cmd)]);
        // strcat(cmd, buf); strcat(cmd, "fixed"): what it held stays
        with_memory(b, "strcat", 2, &[(0, cmd), (1, buf)]);
        with_memory(b, "strcat", 2, &[(0, cmd)]);
        with_memory(b, "system", 1, &[(0, cmd)]);
        // a function that nothing is known of may have written anything
        let other = b.u.var("other");
        with_memory(b, "mystery", 1, &[(0, other)]);
        with_memory(b, "system", 1, &[(0, other)]);
    });
    let read = Labels::from([origin("read")]);
    assert_eq!(
        commands(&u, &CallGraph::new(1)),
        [
            read.clone(),
            Labels::new(),
            read,
            Labels::from([origin("mystery")])
        ]
    );
}

#[test]
fn a_caller_sees_what_a_function_wrote_through_its_parameter() {
    let mut u = U::new();
    // fill(out) { read(0, out, n) }
    let fill = u.func("fill", &["out"], |b| {
        let mem = b.u.var("*out");
        b.f.pointees.push((mem, 0));
        with_memory(b, "read", 3, &[(1, mem)]);
    });
    // copy(out, s) { strcpy(out, s) }
    let copy = u.func("copy", &["out", "s"], |b| {
        let (out, s) = (b.u.var("*out"), b.u.var("*s"));
        b.f.pointees.extend([(out, 0), (s, 1)]);
        with_memory(b, "strcpy", 2, &[(0, out), (1, s)]);
    });
    let f = u.func("f", &[], |b| {
        let (buf, cmd) = (b.u.var("buf"), b.u.var("cmd"));
        with_memory(b, "fill", 1, &[(0, buf)]);
        with_memory(b, "copy", 2, &[(0, cmd), (1, buf)]);
        with_memory(b, "system", 1, &[(0, cmd)]);
    });
    let mut g = CallGraph::new(3);
    for (stmt, callee) in [(0, fill), (1, copy)] {
        let site = CallSite {
            block: Function::ENTRY,
            stmt,
        };
        g.add(Edge::direct(f, site, Target::Func(callee)));
    }
    assert_eq!(commands(&u, &g), [Labels::from([origin("read")])]);
    let r = analyze_with_policy(&u.unit, &g, &Catalog::parse(C).unwrap());
    assert_eq!(
        r.summaries[copy.index()].param_outs[&0].read(0, 1, true),
        Labels::from([Label::Field(1, 0)])
    );
}

/// A variable that is set once is kept outside the blocks: a loop must still bring its last
/// label back to the start.
#[test]
fn a_loop_brings_a_later_value_to_an_earlier_read() {
    let mut u = U::new();
    u.func("f", &[], |b| {
        let (x, late) = (b.u.var("x"), b.u.var("late"));
        let body = b.f.add_block();
        b.f.block_mut(b.cur).term = Terminator::Goto(body);
        b.cur = body;
        b.f.block_mut(body).stmts.push(Stmt::new(StmtKind::Assign {
            dst: x,
            value: Rvalue::Load {
                mem: late,
                from: 0,
                to: END,
                exact: true,
            },
        }));
        b.named("system", vec![v(x)]);
        with_memory(b, "read", 2, &[(1, late)]);
        b.f.block_mut(body).term = Terminator::Switch {
            value: None,
            targets: vec![body],
        };
    });
    assert_eq!(
        commands(&u, &CallGraph::new(1)),
        [Labels::from([origin("read")])]
    );
}

/// The fields behind a parameter and the variables that functions share are told apart by offset.
#[test]
fn fields_and_shared_memory_are_told_apart() {
    let mut u = U::new();
    let place = |mem, from| Place::Memory {
        mem,
        from,
        to: from + 8,
        replace: true,
    };
    let load = |mem, from| Rvalue::Load {
        mem,
        from,
        to: from + 8,
        exact: true,
    };
    // fill(s) { s->user = read(); s->cmd = 1; global = s->user }
    let fill = u.func("fill", &["s"], |b| {
        let (mem, all) = (b.u.var("*s"), b.u.var("globals"));
        b.f.pointees.push((mem, 0));
        b.f.shared = Some(all);
        let input = b.named("input", vec![]);
        for (to, value) in [
            (place(mem, 0), v(input)),
            (place(mem, 8), Operand::Const(Const::Int(1))),
            (place(all, 64), v(input)),
        ] {
            b.f.block_mut(b.cur)
                .stmts
                .push(Stmt::new(StmtKind::Store { place: to, value }));
        }
    });
    // run(s) { system(s->user); system(s->cmd); system(global) }
    let run = u.func("run", &["s"], |b| {
        let (mem, all) = (b.u.var("*s"), b.u.var("globals"));
        b.f.pointees.push((mem, 0));
        b.f.shared = Some(all);
        for (mem, at) in [(mem, 0), (mem, 8), (all, 64)] {
            let x = b.u.var("$x");
            b.f.block_mut(b.cur).stmts.push(Stmt::new(StmtKind::Assign {
                dst: x,
                value: load(mem, at),
            }));
            b.named("system", vec![v(x)]);
        }
    });
    let f = u.func("f", &[], |b| {
        let s = b.u.var("s");
        with_memory(b, "fill", 1, &[(0, s)]);
        with_memory(b, "run", 1, &[(0, s)]);
    });
    let mut g = CallGraph::new(3);
    for (stmt, callee) in [(0, fill), (1, run)] {
        let site = CallSite {
            block: Function::ENTRY,
            stmt,
        };
        g.add(Edge::direct(f, site, Target::Func(callee)));
    }
    let input = Labels::from([origin("input")]);
    let r = analyze_with_policy(&u.unit, &g, &Catalog::parse(C).unwrap());
    let here: Vec<Labels> = r.flows[run.index()]
        .calls
        .iter()
        .map(|c| c.args[0].1.clone())
        .collect();
    let field = |k| Labels::from([Label::Field(0, k)]);
    assert_eq!(
        here,
        [field(0), field(8), Labels::from([Label::Shared(64)])]
    );
    // the caller knows what is in each field
    let there: Vec<Labels> = r.flows[f.index()]
        .calls
        .iter()
        .map(|c| c.args[0].1.clone())
        .collect();
    assert_eq!(there, [input.clone(), Labels::new()]);
    assert_eq!(
        r.flows[fill.index()].shared,
        BTreeSet::from([(64, 72, input)])
    );
}

#[test]
fn a_flow_entry_that_is_not_understood_names_its_line() {
    for bad in [
        "flow read",
        "flow read to=1",
        "flow read to=x from=input",
        "flow f to=0 from=1 often",
    ] {
        assert!(
            Catalog::parse(bad).unwrap_err().starts_with("line 1"),
            "{bad}"
        );
    }
}

/// `fill(p) { *p = input(); fill(p + 8) }`: each round would find one more field.
#[test]
fn a_recursion_that_moves_along_a_buffer_reaches_its_end() {
    let mut u = U::new();
    let fill = u.func("fill", &["p"], |b| {
        let mem = b.u.var("*p");
        b.f.pointees.push((mem, 0));
        let input = b.named("input", vec![]);
        let store = StmtKind::Store {
            place: Place::Memory {
                mem,
                from: 0,
                to: 8,
                replace: true,
            },
            value: v(input),
        };
        b.f.block_mut(b.cur).stmts.push(Stmt::new(store));
        let next = b.p(0);
        b.f.block_mut(b.cur).stmts.push(Stmt::new(StmtKind::Call {
            dst: None,
            callee: Callee::Named("fill".into()),
            args: vec![next],
            kwargs: vec![],
            refs: vec![MemRef {
                arg: 0,
                var: mem,
                from: 8,
                to: END,
                exact: true,
                only: true,
            }],
        }));
    });
    let mut g = CallGraph::new(1);
    let site = CallSite {
        block: Function::ENTRY,
        stmt: 2,
    };
    g.add(Edge::direct(fill, site, Target::Func(fill)));
    let r = analyze_with_policy(&u.unit, &g, &Catalog::parse(C).unwrap());
    let after = &r.summaries[fill.index()].param_outs[&0];
    let input = origin("input");
    for at in [0, 8, 8 * 1000] {
        assert!(after.read(at, at + 8, true).contains(&input), "{at}");
    }
    assert!(!after.read(-8, 0, true).contains(&input));
}

/// A value that may come from very many places comes from "somewhere".
#[test]
fn a_value_from_many_places_does_not_name_them() {
    let sources = |n: i64| {
        let mut u = U::new();
        let f = u.func("f", &["s"], |b| {
            let (mem, all) = (b.u.var("*s"), b.u.var("globals"));
            b.f.pointees.push((mem, 0));
            b.f.shared = Some(all);
            let mut sum = Operand::Const(Const::Int(0));
            for (mem, at) in (0..n).flat_map(|i| [(mem, i * 8), (all, i * 8)]) {
                let (x, y) = (b.u.var("$x"), b.u.var("$y"));
                let value = Rvalue::Load {
                    mem,
                    from: at,
                    to: at + 8,
                    exact: true,
                };
                let add = Rvalue::Binary {
                    op: "+".into(),
                    a: sum,
                    b: v(x),
                };
                for (dst, value) in [(x, value), (y, add)] {
                    b.f.block_mut(b.cur)
                        .stmts
                        .push(Stmt::new(StmtKind::Assign { dst, value }));
                }
                sum = v(y);
            }
            b.named("system", vec![sum]);
        });
        let g = CallGraph::new(1);
        let r = analyze_with_policy(&u.unit, &g, &Catalog::parse(C).unwrap());
        r.flows[f.index()].calls[0].args[0].1.clone()
    };
    let few = sources(2);
    let all = [
        Label::Field(0, 0),
        Label::Field(0, 8),
        Label::Shared(0),
        Label::Shared(8),
    ];
    assert_eq!(few, Labels::from(all));
    assert_eq!(sources(100), Labels::from([Label::Param(0), ANYWHERE]));
}
