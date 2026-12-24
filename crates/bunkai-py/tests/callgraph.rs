use bunkai_flow::*;
use bunkai_py::{Lowered, Source, analyze, call_graph, lower};

fn files(list: &[(&str, &str)]) -> Lowered {
    let srcs: Vec<Source> = list
        .iter()
        .map(|(p, t)| Source {
            path: (*p).into(),
            text: (*t).into(),
        })
        .collect();
    let l = lower(&srcs);
    assert!(l.syntax_errors.is_empty(), "{:?}", l.syntax_errors);
    l
}

fn id(l: &Lowered, name: &str) -> FuncId {
    let i = l
        .unit
        .functions
        .iter()
        .position(|f| f.name == name)
        .unwrap_or_else(|| panic!("no function {name}"));
    FuncId(i as u32)
}

fn ids(l: &Lowered, name: &str) -> Vec<FuncId> {
    l.unit
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.name == name)
        .map(|(i, _)| FuncId(i as u32))
        .collect()
}

fn sink(i: u32, callee: &str, pos: ArgPos) -> (Label, String, ArgPos) {
    (Label::Param(i), callee.to_string(), pos)
}

#[test]
fn calls_resolve_across_files() {
    let l = files(&[
        (
            "proj/util.py",
            "import os\ndef run(cmd):\n    os.system(cmd)\n",
        ),
        (
            "proj/app.py",
            "from util import run\nimport util\nfrom util import run as r\n\
             def a(x):\n    run(x)\ndef b(x):\n    util.run(x)\ndef c(x):\n    r(x)\n",
        ),
    ]);
    let run = id(&l, "run");
    let g = call_graph(&l);
    for caller in ["a", "b", "c"] {
        assert_eq!(
            g.callees(id(&l, caller)),
            std::collections::BTreeSet::from([run]),
            "{caller}"
        );
    }
    let (_, flows) = analyze(&l);
    assert_eq!(
        flows.summaries[run.index()].param_sinks,
        std::collections::BTreeSet::from([sink(0, "os.system", ArgPos::Pos(0))])
    );
    // the sink is visible from each caller
    for caller in ["a", "b", "c"] {
        let s = &flows.summaries[id(&l, caller).index()];
        assert!(
            s.param_sinks
                .contains(&sink(0, "os.system", ArgPos::Pos(0))),
            "{caller}"
        );
    }
}

#[test]
fn relative_imports_resolve_inside_a_package() {
    let l = files(&[
        ("pkg/__init__.py", ""),
        ("pkg/helpers.py", "def h(x):\n    return x\n"),
        (
            "pkg/main.py",
            "from .helpers import h\nfrom . import helpers\ndef f(v):\n    return h(v)\n",
        ),
        ("pkg/sub/__init__.py", ""),
        (
            "pkg/sub/deep.py",
            "from ..helpers import h\ndef g(v):\n    return h(v)\n",
        ),
    ]);
    let h = id(&l, "h");
    let g = call_graph(&l);
    assert!(g.callees(id(&l, "f")).contains(&h));
    assert!(g.callees(id(&l, "g")).contains(&h));
    let (_, flows) = analyze(&l);
    assert_eq!(
        flows.summaries[id(&l, "f").index()].returns,
        Labels::from([Label::Param(0)])
    );
}

#[test]
fn methods_resolve_through_inheritance() {
    let l = files(&[(
        "app.py",
        "import os\n\
         class Base:\n    def run(self, cmd):\n        os.system(cmd)\n\
         class Child(Base):\n    def go(self, c):\n        self.run(c)\n\
         def main(x):\n    Child().go(x)\n",
    )]);
    let g = call_graph(&l);
    let (run, go, main) = (id(&l, "run"), id(&l, "go"), id(&l, "main"));
    assert!(
        g.callees(go).contains(&run),
        "self.run resolves to Base.run"
    );
    assert!(
        g.callees(main).contains(&go),
        "Child().go resolves to Child.go"
    );
    let e = g
        .edges_from(main)
        .find(|e| e.target == Target::Func(go))
        .unwrap();
    assert!(e.bound && !e.constructor);
    let (_, flows) = analyze(&l);
    assert!(flows.summaries[main.index()].param_sinks.contains(&sink(
        0,
        "os.system",
        ArgPos::Pos(0)
    )));
}

#[test]
fn constructors_carry_their_arguments_into_the_object() {
    let l = files(&[(
        "app.py",
        "class Box:\n    def __init__(self, v):\n        self.v = v\n\
         \x20   def get(self):\n        return self.v\n\
         def f(x):\n    b = Box(x)\n    return b.get()\n",
    )]);
    let g = call_graph(&l);
    let f = id(&l, "f");
    let init = id(&l, "__init__");
    let e = g
        .edges_from(f)
        .find(|e| e.target == Target::Func(init))
        .expect("Box(x) calls __init__");
    assert!(e.constructor && e.bound);
    let (_, flows) = analyze(&l);
    assert_eq!(
        flows.summaries[f.index()].returns,
        Labels::from([Label::Param(0)])
    );
}

#[test]
fn overrides_and_super_are_followed() {
    let l = files(&[(
        "app.py",
        "class A:\n    def act(self, v):\n        return v\n\
         class B(A):\n    def act(self, v):\n        return super().act(v)\n\
         def drive(a, x):\n    return a.act(x)\n\
         def make(x):\n    return B().act(x)\n",
    )]);
    let g = call_graph(&l);
    let acts = ids(&l, "act");
    let (a_act, b_act) = (acts[0], acts[1]);
    // super().act goes to A.act
    assert!(g.callees(b_act).contains(&a_act));
    // B().act(x) goes to B.act, with full confidence
    let make = id(&l, "make");
    let e = g
        .edges_from(make)
        .find(|e| e.target == Target::Func(b_act))
        .unwrap();
    assert_eq!(e.confidence, 1.0);
    // an unknown receiver matches the methods of that name, at low confidence
    let drive = id(&l, "drive");
    let cands: Vec<_> = g.edges_from(drive).collect();
    assert_eq!(cands.len(), 2);
    assert!(cands.iter().all(|e| e.confidence < 0.5 && e.bound));
}

#[test]
fn a_taint_path_crosses_files_and_a_method() {
    // the value of input() reaches os.system through a method of another file
    let l = files(&[
        (
            "svc/shell.py",
            "import os\nclass Shell:\n    def execute(self, cmd):\n        os.system('sh -c ' + cmd)\n",
        ),
        (
            "svc/main.py",
            "from svc.shell import Shell\n\
             def main():\n    line = input()\n    sh = Shell()\n    sh.execute(line)\n",
        ),
    ]);
    let (_, flows) = analyze(&l);
    let main = id(&l, "main");
    let hit = flows.flows[main.index()]
        .calls
        .iter()
        .find(|c| c.callee == "os.system")
        .expect("the flow into os.system reaches main");
    assert_eq!(hit.via, Some(id(&l, "execute")));
    assert_eq!(hit.args[0].0, ArgPos::Pos(0));
    assert!(hit.args[0].1.contains(&Label::Origin("input".into())));
}

#[test]
fn aliases_of_functions_are_followed_and_unknown_calls_stay_external() {
    let l = files(&[(
        "app.py",
        "def helper(x):\n    return x\n\
         def f(v):\n    h = helper\n    return h(v)\n\
         def g(v):\n    return mystery(v)\n",
    )]);
    let g = call_graph(&l);
    assert!(g.callees(id(&l, "f")).contains(&id(&l, "helper")));
    assert!(g.callees(id(&l, "g")).is_empty());
    let (_, flows) = analyze(&l);
    // an unknown call hands its arguments on and is itself an origin
    let s = &flows.summaries[id(&l, "g").index()];
    assert!(s.returns.contains(&Label::Param(0)));
    assert!(s.returns.contains(&Label::Origin("mystery".into())));
}

#[test]
fn recursion_across_functions_settles() {
    let l = files(&[(
        "app.py",
        "def even(n, x):\n    if n:\n        return odd(n - 1, x)\n    return x\n\
         def odd(n, x):\n    if n:\n        return even(n - 1, x)\n    return x\n",
    )]);
    let (g, flows) = analyze(&l);
    let (even, odd) = (id(&l, "even"), id(&l, "odd"));
    assert!(
        g.sccs()
            .iter()
            .any(|s| s.contains(&even) && s.contains(&odd))
    );
    assert!(
        flows.summaries[even.index()]
            .returns
            .contains(&Label::Param(1))
    );
}
