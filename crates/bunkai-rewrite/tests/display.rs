use bunkai_decomp::ast::{BinOp, Case, Expr, Function, Stmt, Ty};
use bunkai_rewrite::{Bytecode, rewrite, rewrite_bytecode};
use std::borrow::Cow;

fn function(body: Vec<Stmt>) -> Function {
    Function {
        name: "before".into(),
        ret: Ty::Int(32),
        params: vec![("n".into(), Ty::Int(32))],
        variadic: false,
        locals: vec![("i".into(), Ty::Int(32))],
        slots: vec![],
        structs: vec![],
        reaches: Default::default(),
        body,
    }
}

fn var(name: &str) -> Expr {
    Expr::Var(name.into())
}

fn guard(cond: Expr, label: &str) -> Stmt {
    Stmt::If {
        cond,
        then: vec![Stmt::Goto(label.into())],
        els: vec![],
    }
}

fn switch(edge: Stmt) -> Stmt {
    Stmt::Switch {
        value: var("n"),
        cases: vec![Case {
            values: vec![1],
            chars: false,
            default: false,
            body: vec![edge],
        }],
    }
}

fn branch() -> Function {
    let probe = |bit| Expr::Call {
        callee: Box::new(Expr::Name("probe".into())),
        args: vec![var("n"), Expr::Int(bit)],
    };
    let store = |v| Stmt::Store {
        ty: Ty::Int(32),
        ptr: Expr::AddrOf(Box::new(Expr::Name("memory".into()))),
        val: Expr::Int(v),
    };
    function(vec![
        Stmt::Loc(1),
        guard(probe(1), "hit"),
        guard(probe(2), "hit"),
        Stmt::Loc(2),
        store(10),
        Stmt::Loc(3),
        Stmt::Goto("done".into()),
        Stmt::Loc(4),
        Stmt::Label("hit".into()),
        Stmt::Loc(5),
        store(20),
        Stmt::Loc(6),
        Stmt::Label("done".into()),
        Stmt::Loc(7),
        Stmt::Return(Some(Expr::Name("memory".into()))),
    ])
}

fn mapped(f: &Function) -> Vec<(String, u32)> {
    let (text, map) = f.to_c_mapped();
    assert_eq!(text.lines().count(), map.len());
    text.lines()
        .zip(map)
        .filter_map(|(line, loc)| Some((line.trim().into(), loc?)))
        .collect()
}

#[test]
fn short_circuit_diamond_preserves_locations_and_external_entries() {
    let mut f = branch();
    let display = rewrite(&f);
    assert_eq!(
        mapped(&display),
        vec![
            ("if (probe(n, 1) || probe(n, 2)) {".into(), 1),
            ("memory = 0x14;".into(), 5),
            ("memory = 0xa;".into(), 2),
            ("return memory;".into(), 7),
        ]
    );
    assert!(!display.to_c().contains("goto"));
    assert!(f.to_c().contains("goto"));
    f.body.push(switch(Stmt::Goto("hit".into())));
    assert!(rewrite(&f).to_c().contains("hit:"));
}

#[test]
fn only_captures_edges_owned_by_nested_scopes() {
    for (stmt, safe) in [
        (switch(Stmt::Break), true),
        (switch(Stmt::Continue), false),
        (Stmt::Loop(vec![Stmt::Continue]), true),
        (Stmt::Break, false),
    ] {
        let f = function(vec![Stmt::Loop(vec![
            Stmt::Label("head".into()),
            stmt,
            guard(var("n"), "head"),
        ])]);
        assert_eq!(matches!(rewrite(&f), Cow::Owned(_)), safe);
    }
}

fn counted(work: Stmt) -> Function {
    function(vec![
        Stmt::Loc(1),
        Stmt::Assign("i".into(), Expr::Int(0)),
        Stmt::Loc(2),
        Stmt::While {
            cond: Expr::bin(BinOp::Ne, var("i"), var("n")),
            body: vec![
                Stmt::Loc(3),
                work,
                Stmt::Loc(4),
                Stmt::Assign("i".into(), Expr::bin(BinOp::Add, var("i"), Expr::Int(1))),
            ],
        },
        Stmt::Return(Some(var("i"))),
    ])
}

#[test]
fn for_header_keeps_all_three_locations_and_respects_continue() {
    let lines = mapped(&counted(switch(Stmt::Break)));
    assert_eq!(
        lines,
        vec![
            ("for (i = 0;".into(), 1),
            ("i != n;".into(), 2),
            ("i = i + 1) {".into(), 4),
            ("switch (n) {".into(), 3),
        ]
    );
    assert!(counted(switch(Stmt::Continue)).to_c().contains("while ("));
    assert!(
        counted(Stmt::Loop(vec![Stmt::Continue]))
            .to_c()
            .contains("for (")
    );
}

#[test]
fn folds_only_adjacent_single_use_values_with_the_same_type() {
    let mut f = function(vec![
        Stmt::Loc(8),
        Stmt::Assign("v1".into(), var("n")),
        Stmt::Return(Some(Expr::bin(BinOp::Add, var("v1"), Expr::Int(1)))),
    ]);
    f.locals = vec![("v1".into(), Ty::Int(32))];
    assert_eq!(mapped(&rewrite(&f)), vec![("return n + 1;".into(), 8)]);
    assert!(rewrite(&f).locals.is_empty());
    assert_eq!(f.locals.len(), 1);
    for barrier in [
        Stmt::Loc(9),
        Stmt::Expr(var("v1")),
        Stmt::Label("other".into()),
    ] {
        let mut g = f.clone();
        g.body.insert(2, barrier);
        assert!(matches!(rewrite(&g), Cow::Borrowed(_)));
    }
    f.locals[0].1 = Ty::Int(8);
    assert!(matches!(rewrite(&f), Cow::Borrowed(_)));
    f.locals[0].1 = Ty::Int(32);
    f.body[1] = Stmt::Assign(
        "v1".into(),
        Expr::Call {
            callee: Box::new(Expr::Name("read".into())),
            args: vec![],
        },
    );
    assert!(matches!(rewrite(&f), Cow::Borrowed(_)));
}

#[test]
fn expands_across_independent_assignments_only() {
    let mut f = function(vec![
        Stmt::Assign("v1".into(), Expr::bin(BinOp::Add, var("n"), Expr::Int(1))),
        Stmt::Assign("i".into(), Expr::Int(2)),
        Stmt::Return(Some(Expr::bin(BinOp::Mul, var("v1"), var("i")))),
    ]);
    f.locals.push(("v1".into(), Ty::Int(32)));
    let display = rewrite(&f);
    assert!(display.to_c().contains("return (n + 1) * i;"));
    assert_eq!(display.locals, f.locals[..1]);
    for barrier in [
        Stmt::Assign("n".into(), Expr::Int(0)),
        Stmt::Assign(
            "i".into(),
            Expr::Call {
                callee: Box::new(Expr::Name("read".into())),
                args: vec![],
            },
        ),
        Stmt::Store {
            ty: Ty::Int(32),
            ptr: var("n"),
            val: Expr::Int(0),
        },
        Stmt::Loc(7),
        Stmt::Label("entry".into()),
    ] {
        let mut g = f.clone();
        g.body.insert(1, barrier);
        assert!(matches!(rewrite(&g), Cow::Borrowed(_)));
    }
    f.body.insert(0, Stmt::Loc(8));
    assert_eq!(mapped(&rewrite(&f)), mapped(&f));
    f.body.remove(0);
    f.locals[1].1 = Ty::Int(8);
    assert!(matches!(rewrite(&f), Cow::Borrowed(_)));
}

#[test]
fn bytecode_does_not_cross_handlers_monitors_or_nested_switches() {
    let jump = Stmt::Goto("end".into());
    let mut f = function(vec![
        Stmt::Loop(vec![
            Stmt::Try {
                body: vec![jump.clone()],
                catches: vec![],
                finally: vec![Stmt::Expr(var("cleanup"))],
            },
            Stmt::Synchronized {
                lock: var("lock"),
                body: vec![jump.clone()],
            },
            switch(jump.clone()),
            Stmt::Loc(9),
            jump,
        ]),
        Stmt::Label("end".into()),
        Stmt::Return(None),
    ]);
    let mut expected = f.clone();
    if let Stmt::Loop(body) = &mut expected.body[0] {
        *body.last_mut().unwrap() = Stmt::Break;
    }
    for kind in [Bytecode::Jvm, Bytecode::Wasm] {
        assert_eq!(*rewrite_bytecode(&f, kind), expected);
    }
    f.body = vec![
        Stmt::Assign("v1".into(), var("n")),
        Stmt::Return(Some(var("v1"))),
    ];
    f.locals.push(("v1".into(), Ty::Int(32)));
    for kind in [Bytecode::Jvm, Bytecode::Wasm] {
        assert!(matches!(rewrite_bytecode(&f, kind), Cow::Borrowed(_)));
        assert!(matches!(
            rewrite_bytecode(&branch(), kind),
            Cow::Borrowed(_)
        ));
    }
}

#[test]
fn jvm_keeps_handler_targets_and_persistent_locations() {
    let mut f = function(vec![
        switch(Stmt::Goto("loc_1".into())),
        Stmt::Loc(7),
        Stmt::Label("loc_1".into()),
        Stmt::Return(None),
    ]);
    let jvm = rewrite_bytecode(&f, Bytecode::Jvm);
    assert_eq!(
        jvm.body,
        [switch(Stmt::Break), Stmt::Loc(7), Stmt::Return(None)]
    );
    let wasm = rewrite_bytecode(&f, Bytecode::Wasm);
    assert_eq!(wasm.body, [switch(Stmt::Break), Stmt::Return(None)]);
    f.body.push(Stmt::Comment("Throwable: at loc_1".into()));
    assert_eq!(
        rewrite_bytecode(&f, Bytecode::Jvm).body[2],
        Stmt::Label("loc_1".into())
    );
}

#[test]
fn switch_exits_become_breaks_only_in_their_own_scope() {
    let f = function(vec![
        switch(Stmt::If {
            cond: var("n"),
            then: vec![Stmt::Loc(5), Stmt::Goto("done".into())],
            els: vec![Stmt::Loop(vec![Stmt::Goto("done".into())])],
        }),
        Stmt::Loc(6),
        Stmt::Label("done".into()),
        Stmt::Loc(7),
        Stmt::Return(Some(var("n"))),
    ]);
    let display = rewrite(&f);
    assert_eq!(mapped(&display)[0], ("break;".into(), 5));
    assert_eq!(display.to_c().matches("goto ").count(), 1);
    assert!(display.to_c().contains("done:"));
    let mut blocked = f.clone();
    blocked
        .body
        .insert(1, Stmt::Assign("i".into(), Expr::Int(2)));
    assert!(matches!(rewrite(&blocked), Cow::Borrowed(_)));
}

#[test]
fn loop_exit_and_external_label_references_are_preserved() {
    let f = function(vec![
        Stmt::While {
            cond: var("n"),
            body: vec![guard(var("i"), "exit")],
        },
        Stmt::Label("exit".into()),
        Stmt::Return(Some(var("n"))),
    ]);
    let display = rewrite(&f);
    assert!(display.to_c().contains("break;"));
    assert!(!display.to_c().contains("goto"));
}

#[test]
fn moves_only_the_shared_suffix_out_of_either_arm() {
    for reverse in [false, true] {
        let mut then = vec![
            Stmt::Loc(1),
            Stmt::Assign("i".into(), Expr::Int(1)),
            Stmt::Loc(2),
            Stmt::Goto("tail".into()),
        ];
        let mut els = vec![
            Stmt::Loc(3),
            Stmt::Assign("i".into(), Expr::Int(2)),
            Stmt::Loc(4),
            Stmt::Label("tail".into()),
            Stmt::Loc(5),
            Stmt::Return(Some(var("i"))),
        ];
        if reverse {
            std::mem::swap(&mut then, &mut els);
        }
        let f = function(vec![Stmt::If {
            cond: var("n"),
            then,
            els,
        }]);
        let display = rewrite(&f);
        assert!(
            matches!(&display.body[..], [Stmt::If {then, els, ..}, Stmt::Loc(5), Stmt::Return(_)] if then.len() == 2 && els.len() == 2)
        );
        assert_eq!(mapped(&display).last(), Some(&("return i;".into(), 5)));
        assert_eq!(display.to_c().matches("return ").count(), 1);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn compiled_display_preserves_branch_result_writes_and_call_order() {
    use std::{fs, process::Command};
    let f = branch();
    let mut after = rewrite(&f).into_owned();
    after.name = "after".into();
    let dir = std::env::temp_dir().join(format!("bunkai-display-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let source = format!(
        r#"
#include <stdint.h>
static int memory, trace;
int probe(int n, int bit) {{ trace = 10 * trace + bit; return n & bit; }}
{}
{}
int main(void) {{
    for (int n = 0; n < 4; n++) {{
        memory = trace = 0;
        int result = before(n), written = memory, calls = trace;
        memory = trace = 0;
        if (after(n) != result || written != memory || calls != trace) return 1;
    }}
    return 0;
}}
"#,
        f.to_c(),
        after.to_c()
    );
    fs::write(dir.join("check.c"), &source).unwrap();
    let result = Command::new("cc")
        .current_dir(&dir)
        .args(["check.c", "-o", "check"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{source}\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let status = Command::new(dir.join("check")).status().unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert!(status.success(), "{source}");
}
