use bunkai_flow::*;
use bunkai_py::{Lowered, Source, lower};

fn one(text: &str) -> Lowered {
    lower(&[Source {
        path: "app.py".into(),
        text: text.into(),
    }])
}

fn func<'a>(l: &'a Lowered, name: &str) -> &'a Function {
    l.unit
        .functions
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("no function {name}"))
}

struct CallInfo {
    callee: Callee,
    args: Vec<Operand>,
    kwargs: Vec<(String, Operand)>,
    block: BlockId,
}

fn calls(f: &Function) -> Vec<CallInfo> {
    let mut out = Vec::new();
    for (i, b) in f.blocks.iter().enumerate() {
        for s in &b.stmts {
            if let StmtKind::Call {
                callee,
                args,
                kwargs,
                ..
            } = &s.kind
            {
                out.push(CallInfo {
                    callee: callee.clone(),
                    args: args.clone(),
                    kwargs: kwargs.clone(),
                    block: BlockId(i as u32),
                });
            }
        }
    }
    out
}

fn named<'a>(cs: &'a [CallInfo], name: &str) -> &'a CallInfo {
    cs.iter()
        .find(|c| c.callee == Callee::Named(name.into()))
        .unwrap_or_else(|| panic!("no call to {name}"))
}

fn assigns(f: &Function) -> Vec<(VarId, Rvalue)> {
    f.blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match &s.kind {
            StmtKind::Assign { dst, value } => Some((*dst, value.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn imports_give_calls_their_qualified_names() {
    let l = one("import os\nfrom subprocess import run as r\n\
         def f(x):\n    os.system(x)\n    r(x, shell=True)\n    os.path.join('a', x)\n");
    let f = func(&l, "f");
    let cs = calls(f);
    let x = Operand::Var(f.params[0]);
    assert_eq!(named(&cs, "os.system").args, vec![x.clone()]);
    let run = named(&cs, "subprocess.run");
    assert_eq!(run.args, vec![x.clone()]);
    assert_eq!(
        run.kwargs,
        vec![("shell".to_string(), Operand::Const(Const::Bool(true)))]
    );
    assert_eq!(
        named(&cs, "os.path.join").args[0],
        Operand::Const(Const::Str("a".into()))
    );
    assert!(l.syntax_errors.is_empty() && l.unsupported.is_empty());
}

#[test]
fn reading_an_imported_attribute_is_a_global_read() {
    let l = one("import os\ndef g():\n    return os.environ['A']\n");
    let g = func(&l, "g");
    assert!(
        assigns(g)
            .iter()
            .any(|(_, v)| *v == Rvalue::Global("os.environ".into()))
    );
    assert!(
        assigns(g)
            .iter()
            .any(|(_, v)| matches!(v, Rvalue::Index { .. }))
    );
}

#[test]
fn a_flask_handler_flows_input_to_a_shell_command() {
    let l = one(
        "from flask import Flask, request\nimport os\napp = Flask(__name__)\n\
         @app.route('/ping')\ndef ping():\n    host = request.args.get('host')\n\
         \x20   os.system('ping ' + host)\n",
    );
    assert!(l.syntax_errors.is_empty(), "{:?}", l.syntax_errors);
    let f = func(&l, "ping");
    let cs = calls(f);
    let get = named(&cs, "flask.request.args.get");
    let sys = named(&cs, "os.system");
    // the command is `'ping ' + host`, and host holds the result of get()
    let Operand::Var(cmd) = sys.args[0] else {
        panic!("the command is not a variable")
    };
    let a = assigns(f);
    let (_, bin) = a
        .iter()
        .find(|(d, _)| *d == cmd)
        .expect("command assignment");
    let Rvalue::Binary { op, b, .. } = bin else {
        panic!("not a concatenation: {bin:?}")
    };
    assert_eq!(op, "+");
    let Operand::Var(host) = b else { panic!() };
    assert_eq!(l.unit.symbol(*host).name, "host");
    assert!(
        a.iter()
            .any(|(d, v)| d == host && matches!(v, Rvalue::Use(Operand::Var(_))))
    );
    assert!(get.args.len() == 1);
    // module code: the Flask object is created from a named call
    let m = func(&l, "<module>");
    assert!(
        calls(m)
            .iter()
            .any(|c| c.callee == Callee::Named("flask.Flask".into()))
    );
}

#[test]
fn spans_point_at_the_source() {
    let l = one("import os\n\ndef f(x):\n    os.system(x)\n");
    let f = func(&l, "f");
    let s = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find(|s| matches!(s.kind, StmtKind::Call { .. }))
        .unwrap();
    let sp = s.span.unwrap();
    assert_eq!((sp.line, sp.col, sp.end_line), (4, 5, 4));
    assert_eq!(l.unit.files, vec!["app.py".to_string()]);
}

#[test]
fn if_elif_else_joins_every_branch() {
    let l = one(
        "def f(c):\n    if c:\n        a = 1\n    elif c:\n        a = 2\n    else:\n        a = 3\n    return a\n",
    );
    let f = func(&l, "f");
    let branches = f
        .blocks
        .iter()
        .filter(|b| matches!(b.term, Terminator::Branch { .. }))
        .count();
    assert_eq!(branches, 2);
    let cfg = Cfg::new(f);
    let ret = f
        .blocks
        .iter()
        .position(|b| matches!(b.term, Terminator::Return(Some(_))))
        .map(|i| BlockId(i as u32))
        .unwrap();
    assert!(cfg.is_reachable(ret));
    assert_eq!(cfg.preds(ret).len(), 3);
}

#[test]
fn loops_with_break_and_continue() {
    let l = one(
        "def f(xs):\n    for x in xs:\n        if x:\n            break\n        continue\n    else:\n        pass\n\
         \x20   while xs:\n        xs = 0\n",
    );
    let f = func(&l, "f");
    let cfg = Cfg::new(f);
    let loops = cfg.loops(&cfg.dominators());
    assert_eq!(loops.loops.len(), 2);
    assert!(
        f.blocks
            .iter()
            .any(|b| matches!(b.term, Terminator::Switch { .. }))
    );
}

#[test]
fn try_except_finally_has_exception_edges() {
    let l = one(
        "def f():\n    try:\n        a()\n    except ValueError as e:\n        b()\n    finally:\n        c()\n",
    );
    let f = func(&l, "f");
    let cs = calls(f);
    let (ba, bb, bc) = (
        named(&cs, "a").block,
        named(&cs, "b").block,
        named(&cs, "c").block,
    );
    let cfg = Cfg::new(f);
    // an exception in the body goes to the dispatch of the except clauses
    let dispatch = cfg.handler(ba).expect("the body has a handler");
    let Terminator::Switch { targets, .. } = &f.block(dispatch).term else {
        panic!("dispatch is not a switch")
    };
    assert!(targets.contains(&bb));
    // the last target is the unmatched case, which raises on
    let unmatched = *targets.last().unwrap();
    assert!(matches!(f.block(unmatched).term, Terminator::Raise(_)));
    // an exception in the except clause goes to the finally block
    assert_eq!(cfg.handler(bb), Some(bc));
    // the finally block either continues or re-raises
    let Terminator::Switch { targets, .. } = &f.block(bc).term else {
        panic!("finally does not end in a switch")
    };
    assert!(
        targets
            .iter()
            .any(|t| matches!(f.block(*t).term, Terminator::Raise(_)))
    );
    assert!(cfg.is_reachable(bc) && cfg.is_reachable(bb));
    // the exception variable is bound
    assert!(
        assigns(f)
            .iter()
            .any(|(d, _)| l.unit.symbol(*d).name == "e")
    );
}

#[test]
fn global_and_nonlocal_write_to_the_declared_scope() {
    let l = one("x = 1\ndef f():\n    global x\n    x = 2\n\
         def outer():\n    y = 1\n    def inner():\n        nonlocal y\n        y = 2\n        return y\n    return inner\n");
    let module = func(&l, "<module>").scope;
    let f = func(&l, "f");
    let dst = assigns(f)[0].0;
    assert_eq!(l.unit.symbol(dst).scope, module);
    assert_eq!(l.unit.symbol(dst).name, "x");
    let outer = func(&l, "outer");
    let inner = func(&l, "inner");
    let w = assigns(inner)[0].0;
    assert_eq!(l.unit.symbol(w).scope, outer.scope);
    assert_eq!(inner.symbol, l.unit.declared(outer.scope, "inner"));
}

#[test]
fn closures_read_the_enclosing_variable() {
    let l = one("def outer(p):\n    def inner():\n        return p\n    return inner\n");
    let outer = func(&l, "outer");
    let inner = func(&l, "inner");
    let Terminator::Return(Some(Operand::Var(v))) = inner.blocks[0].term.clone() else {
        panic!("inner does not return a variable")
    };
    assert_eq!(v, outer.params[0]);
}

#[test]
fn syntax_errors_are_reported_and_the_rest_is_lowered() {
    let l = one("def f(:\n  pass\ndef g():\n    eval(input())\n");
    assert!(!l.syntax_errors.is_empty());
    let g = func(&l, "g");
    let cs = calls(g);
    assert_eq!(named(&cs, "eval").args.len(), 1);
    assert!(cs.iter().any(|c| c.callee == Callee::Named("input".into())));
}

#[test]
fn classes_methods_lambdas_and_comprehensions() {
    let l = one(
        "class C:\n    attr = 1\n    def m(self, p):\n        return [os.system(i) for i in p]\nf = lambda q: q\n",
    );
    let c = func(&l, "C");
    let m = func(&l, "m");
    assert_eq!(l.unit.scope(c.scope).kind, ScopeKind::Class);
    assert_eq!(l.unit.scope(m.scope).parent, Some(c.scope));
    assert_eq!(m.symbol, l.unit.declared(c.scope, "m"));
    assert_eq!(m.params.len(), 2);
    let cs = calls(m);
    assert!(
        cs.iter()
            .any(|c| c.callee == Callee::Named("os.system".into()))
    );
    assert!(
        cs.iter()
            .any(|c| c.callee == Callee::Named("<comprehension>".into()))
    );
    let lam = func(&l, "<lambda>");
    assert_eq!(lam.params.len(), 1);
    assert!(matches!(
        lam.blocks[0].term,
        Terminator::Return(Some(Operand::Var(_)))
    ));
}

#[test]
fn f_strings_concatenate_their_parts() {
    let l = one("def f(b):\n    return f'a{b}c'\n");
    let f = func(&l, "f");
    let binaries: Vec<_> = assigns(f)
        .into_iter()
        .filter(|(_, v)| matches!(v, Rvalue::Binary { op, .. } if op == "+"))
        .collect();
    assert_eq!(binaries.len(), 2);
}

#[test]
fn tuple_unpacking_and_stores() {
    let l = one("def f(o, v):\n    a, b = v\n    o.x = a\n    o[1] = b\n");
    let f = func(&l, "f");
    let stores = f
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter(|s| matches!(s.kind, StmtKind::Store { .. }))
        .count();
    assert_eq!(stores, 2);
    let names: Vec<_> = assigns(f)
        .iter()
        .map(|(d, _)| l.unit.symbol(*d).name.clone())
        .collect();
    assert!(names.contains(&"a".to_string()) && names.contains(&"b".to_string()));
}

#[test]
fn modules_are_named_after_their_files() {
    let l = lower(&[
        Source {
            path: "pkg/__init__.py".into(),
            text: "x = 1\n".into(),
        },
        Source {
            path: "util.py".into(),
            text: "y = 2\n".into(),
        },
    ]);
    let names: Vec<_> = l
        .unit
        .functions
        .iter()
        .map(|f| l.unit.scope(f.scope).name.clone())
        .collect();
    assert_eq!(names, vec!["pkg".to_string(), "util".to_string()]);
    assert_eq!(l.unit.files.len(), 2);
}
