//! The routes of decompilation ([ADR-0037]): which stages make the structured function and
//! the printed text of a program, by what the program is.
//!
//! - native code: LLVM IR, then the AST, then the printed C;
//! - WebAssembly: the AST from the typed stack, then the printed text;
//! - JVM and Dalvik: expressions, then the method, then its AST or its printed Java.
//!
//! Each step is a stage of [`bunkai_core::stage`], so that what a goal needs runs in order
//! and nothing else does: the structured form (`ast`) never prints, and a caller that
//! has the IR of a function does not lift it again.
//!
//! [ADR-0037]: ../../../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md

use super::{
    ParsedModule, Rendered, analysis, is_java, line_addrs_now, native_line_addrs, structure,
};
use bunkai_core::stage::{Kind, Need, Route, Stage, Store};
use bunkai_core::{Function, Program};
use bunkai_decomp::{TypeStyle, ast, structs};
use bunkai_lang::Lang;
use bunkai_rewrite::{Bytecode, rewrite_bytecode};
use std::borrow::Cow;
use std::sync::Arc;

/// the function's optimized LLVM IR, read back ([`ParsedModule`])
pub const MODULE: Kind = Kind("decompile-module");
/// the structured function ([`Ast`])
pub const AST: Kind = Kind("ast");
/// the printed C and the machine address of each of its lines ([`Rendered`])
pub const SOURCE: Kind = Kind("source");

const WASM_BLOCKS: Kind = Kind("wasm-blocks");
const JAVA_EXPRESSIONS: Kind = Kind("java-expressions");

/// the method of a JVM or Dalvik program ([`bunkai_java::Method`])
pub const JAVA_METHOD: Kind = Kind("java-method");

/// what the rules for decompiled code found (`Vec<Finding>`)
pub const FINDINGS: Kind = Kind("findings");

/// The structured function, with the structures that it was made against.
pub struct Ast {
    pub functions: Vec<ast::Function>,
    pub structs: Arc<structs::Table>,
}

/// What a request says: the function, and how to print it.
struct Request<'a> {
    p: &'a Program,
    f: &'a Function,
    lang: &'a dyn Lang,
    style: TypeStyle,
    edits: &'a [structs::Edit],
    /// the user's names, which the Java output needs
    renamed: &'a (dyn Fn(u64) -> Option<String> + Sync),
}

/// machine code to the IR that the structurer reads
struct Lift;
impl Stage<Request<'_>> for Lift {
    fn name(&self) -> &'static str {
        "lift"
    }
    fn needs(&self) -> &[Need] {
        &[]
    }
    fn optional(&self) -> &[Kind] {
        &[bunkai_vuln::LLVM_IR]
    }
    fn gives(&self) -> &[Kind] {
        &[MODULE]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        // The legacy pass has no debug locations and cannot supply the line map.
        let raw = store.get::<bunkai_vuln::RawIr>(bunkai_vuln::LLVM_IR);
        let text = raw
            .as_ref()
            .filter(|r| r.frame_entry.is_some())
            .map(|r| r.text.as_str());
        let module = analysis(cx.p, cx.lang).module_with(cx.p, cx.f, cx.lang, text)?;
        store.put(MODULE, module);
        Ok(())
    }
}

/// IR to structured statements, with the structures and the types of calls
struct Structure;
impl Stage<Request<'_>> for Structure {
    fn name(&self) -> &'static str {
        "structure"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(MODULE)]
    }
    fn gives(&self) -> &[Kind] {
        &[AST]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let module = store.need::<ParsedModule>(MODULE)?;
        let (functions, structs) = structure(cx.p, cx.f, &module, cx.lang, cx.edits)?;
        store.put(AST, Ast { functions, structs });
        Ok(())
    }
}

/// the AST to pseudo-C and its line map
struct Print {
    /// Native code gets the full rewrite, Wasm only local control flow.
    native: bool,
}
impl Stage<Request<'_>> for Print {
    fn name(&self) -> &'static str {
        "print"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(AST)]
    }
    fn gives(&self) -> &[Kind] {
        &[SOURCE]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let ast = store.need::<Ast>(AST)?;
        let (text, lines) = if self.native {
            native_line_addrs(cx.f, &ast.functions, cx.style)
        } else {
            bunkai_decomp::with_style(cx.style, || {
                line_addrs_now(
                    cx.f,
                    ast.functions.iter().map(|f| {
                        crate::wasm_names::apply(cx.p, cx.f, rewrite_bytecode(f, Bytecode::Wasm))
                    }),
                )
            })
        };
        store.put(
            SOURCE,
            Rendered {
                functions: ast.functions.clone(),
                structs: Arc::clone(&ast.structs),
                text,
                lines,
            },
        );
        Ok(())
    }
}

/// the rules for decompiled code: the AST says what the code does, the printed text where
/// each statement is, so that a finding has the line of the text and the machine address
struct Detect;
impl Stage<Request<'_>> for Detect {
    fn name(&self) -> &'static str {
        "detect"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(AST), Need::One(SOURCE)]
    }
    fn gives(&self) -> &[Kind] {
        &[FINDINGS]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let ast = store.need::<Ast>(AST)?;
        let text = store.need::<Rendered>(SOURCE)?;
        let base =
            cx.f.blocks
                .iter()
                .map(|b| b.start)
                .min()
                .unwrap_or(cx.f.addr);
        let mut found = vec![];
        // the addresses of the statements in their order
        let mut order = vec![];
        for d in &ast.functions {
            found.extend(bunkai_vuln::recovered::check(d, cx.f.addr, base));
            for s in &d.body {
                s.walk(&mut |x| {
                    if let bunkai_decomp::ast::Stmt::Loc(l) = x {
                        order.push(base + u64::from(*l) - 1);
                    }
                });
            }
        }
        let line_of = |a: u64| text.lines.iter().position(|l| *l == Some(a));
        for f in &mut found {
            // where the statement is in the text that the user reads
            let line = f.location.addr.and_then(|a| {
                line_of(a).or_else(|| {
                    // printed as part of the statement before it (`if (a && b)`)
                    let at = order.iter().position(|o| *o == a)?;
                    order[..at].iter().rev().find_map(|o| line_of(*o))
                })
            });
            if let Some(i) = line {
                let width = text.text.lines().nth(i).map_or(0, |l| l.chars().count());
                f.location.span = Some(bunkai_vuln::SourceSpan {
                    file: format!("{}{}", bunkai_vuln::DECOMPILED, cx.f.name),
                    line: i as u32 + 1,
                    col: 1,
                    end_line: i as u32 + 1,
                    end_col: width as u32 + 1,
                });
            }
        }
        store.put(FINDINGS, found);
        Ok(())
    }
}

struct WasmStack;
impl Stage<Request<'_>> for WasmStack {
    fn name(&self) -> &'static str {
        "wasm-stack"
    }
    fn needs(&self) -> &[Need] {
        &[]
    }
    fn gives(&self) -> &[Kind] {
        &[WASM_BLOCKS]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        store.put(WASM_BLOCKS, crate::wasm_decompile::type_stack(cx.p, cx.f)?);
        Ok(())
    }
}

/// the typed stack of a WebAssembly function to structured statements
struct WasmStructure;
impl Stage<Request<'_>> for WasmStructure {
    fn name(&self) -> &'static str {
        "wasm-structure"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(WASM_BLOCKS)]
    }
    fn gives(&self) -> &[Kind] {
        &[AST]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let mut function = store
            .need::<crate::wasm_decompile::TypedBlocks>(WASM_BLOCKS)?
            .structure()?;
        super::show_names(cx.p, cx.lang, &mut function);
        let functions = vec![function];
        store.put(
            AST,
            Ast {
                functions,
                structs: Arc::default(),
            },
        );
        Ok(())
    }
}

struct JavaExpressions;
impl Stage<Request<'_>> for JavaExpressions {
    fn name(&self) -> &'static str {
        "java-expressions"
    }
    fn needs(&self) -> &[Need] {
        &[]
    }
    fn gives(&self) -> &[Kind] {
        &[JAVA_EXPRESSIONS]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        store.put(
            JAVA_EXPRESSIONS,
            bunkai_java::expressions(cx.p, cx.f, cx.renamed)?,
        );
        Ok(())
    }
}

/// Recover try regions and structure the method.
struct JavaMethod;
impl Stage<Request<'_>> for JavaMethod {
    fn name(&self) -> &'static str {
        "java-decompile"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(JAVA_EXPRESSIONS)]
    }
    fn gives(&self) -> &[Kind] {
        &[JAVA_METHOD]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let expressions = store.need::<bunkai_java::Expressions>(JAVA_EXPRESSIONS)?;
        store.put(
            JAVA_METHOD,
            (*expressions).clone().structure(cx.p, cx.f, cx.renamed)?,
        );
        Ok(())
    }
}

/// the method as an AST, for the callers that want the structure and not the text
struct JavaAst;
impl Stage<Request<'_>> for JavaAst {
    fn name(&self) -> &'static str {
        "java-ast"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(JAVA_METHOD)]
    }
    fn gives(&self) -> &[Kind] {
        &[AST]
    }
    fn run(&self, _: &Request, store: &mut Store) -> Result<(), String> {
        let method = store.need::<bunkai_java::Method>(JAVA_METHOD)?;
        store.put(
            AST,
            Ast {
                functions: vec![method.function.clone()],
                structs: Arc::default(),
            },
        );
        Ok(())
    }
}

/// the method as Java, with the machine address that each line maps to
struct JavaPrint;
impl Stage<Request<'_>> for JavaPrint {
    fn name(&self) -> &'static str {
        "java-print"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(JAVA_METHOD)]
    }
    fn gives(&self) -> &[Kind] {
        &[SOURCE]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let method = store.need::<bunkai_java::Method>(JAVA_METHOD)?;
        // Dalvik uses this printer too, but has its own exception recovery.
        let (text, lines) = if cx.p.bin.info.arch == bunkai_core::Arch::Jvm
            && let Cow::Owned(function) = rewrite_bytecode(&method.function, Bytecode::Jvm)
        {
            bunkai_java::print(&bunkai_java::Method {
                function,
                modifiers: method.modifiers.clone(),
                exceptions: method.exceptions.clone(),
            })
        } else {
            bunkai_java::print(&method)
        };
        store.put(
            SOURCE,
            Rendered {
                structs: Arc::default(),
                functions: vec![method.function.clone()],
                text,
                lines: lines
                    .into_iter()
                    .map(|l| l.map(|l| cx.f.addr + u64::from(l) - 1))
                    .collect(),
            },
        );
        Ok(())
    }
}

/// The stages of the program's kind: what the program is decides them.
fn route<'a>(p: &Program) -> Route<Request<'a>> {
    if p.bin.wasm.is_some() {
        Route::new(vec![
            Box::new(WasmStack),
            Box::new(WasmStructure),
            Box::new(Print { native: false }),
        ])
    } else if is_java(p) {
        Route::new(vec![
            Box::new(JavaExpressions),
            Box::new(JavaMethod),
            Box::new(JavaAst),
            Box::new(JavaPrint),
        ])
    } else {
        Route::new(vec![
            Box::new(Lift),
            Box::new(Structure),
            Box::new(Print { native: true }),
            Box::new(Detect),
        ])
    }
}

/// The structured function, by the route of the program's kind.
pub(super) fn ast(
    p: &Program,
    f: &Function,
    lang: &dyn Lang,
    edits: &[structs::Edit],
) -> Result<Arc<Ast>, String> {
    let cx = Request {
        p,
        f,
        lang,
        style: TypeStyle::Fixed,
        edits,
        renamed: &|_| None,
    };
    let mut store = Store::new();
    let ast = crate::deep::run(|| route(p).run::<Ast>(&cx, &mut store, AST))?;
    // the store held the other reference
    drop(store);
    Ok(ast)
}

/// The printed text, by the route of the program's kind.
pub(super) fn source(
    p: &Program,
    f: &Function,
    lang: &dyn Lang,
    style: TypeStyle,
    renamed: &(dyn Fn(u64) -> Option<String> + Sync),
    edits: &[structs::Edit],
) -> Result<Arc<Rendered>, String> {
    let cx = Request {
        p,
        f,
        lang,
        style,
        edits,
        renamed,
    };
    let mut store = Store::new();
    let source = crate::deep::run(|| route(p).run::<Rendered>(&cx, &mut store, SOURCE))?;
    drop(store);
    Ok(source)
}

/// Prepare the decompiler's view before the scanner drops this function's raw IR.
pub(crate) fn prepare_module(
    p: &Program,
    f: &Function,
    lang: &dyn Lang,
    store: &mut Store,
) -> Result<ParsedModule, String> {
    let cx = Request {
        p,
        f,
        lang,
        style: TypeStyle::Fixed,
        edits: &[],
        renamed: &|_| None,
    };
    let module = route(p).run::<ParsedModule>(&cx, store, MODULE)?;
    Ok(Arc::clone(&module))
}

/// What the rules for decompiled code find in one function. Only native code has them.
pub(crate) fn findings(
    p: &Program,
    f: &Function,
    lang: &dyn Lang,
    module: Option<&ParsedModule>,
) -> Result<Arc<Vec<bunkai_vuln::Finding>>, String> {
    let cx = Request {
        p,
        f,
        lang,
        style: TypeStyle::Fixed,
        edits: &[],
        renamed: &|_| None,
    };
    let mut store = Store::new();
    if let Some(module) = module {
        store.put(MODULE, Arc::clone(module));
    }
    let found = route(p).run::<Vec<bunkai_vuln::Finding>>(&cx, &mut store, FINDINGS)?;
    drop(store);
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bunkai_core::{Binary, LoadOptions};

    fn program(name: &str, bytes: Vec<u8>) -> Program {
        let bin = Binary::load(name, bytes, &LoadOptions::default()).unwrap();
        Program::analyze(bin).unwrap()
    }

    fn sample(name: &str) -> Program {
        let path = format!("{}/../../samples/{name}", env!("CARGO_MANIFEST_DIR"));
        program(&path, std::fs::read(&path).unwrap())
    }

    fn plan(p: &Program, goal: Kind) -> Vec<&'static str> {
        route(p).plan(&[], goal).unwrap()
    }

    #[test]
    fn the_kind_of_the_program_decides_the_stages() {
        let native = sample("hello_x64.elf");
        assert_eq!(plan(&native, AST), ["lift", "structure"]);
        assert_eq!(plan(&native, SOURCE), ["lift", "structure", "print"]);

        let java = sample("java/Hello.class");
        assert_eq!(
            plan(&java, AST),
            ["java-expressions", "java-decompile", "java-ast"]
        );
        assert_eq!(
            plan(&java, SOURCE),
            ["java-expressions", "java-decompile", "java-print"]
        );

        let wasm = program(
            "a.wasm",
            wat::parse_str("(module (func (result i32) i32.const 1))").unwrap(),
        );
        assert_eq!(plan(&wasm, AST), ["wasm-stack", "wasm-structure"]);
        assert_eq!(
            plan(&wasm, SOURCE),
            ["wasm-stack", "wasm-structure", "print"]
        );
    }

    #[test]
    fn bytecode_routes_resume_from_blocks_and_share_structure() {
        let wasm = program(
            "a.wasm",
            wat::parse_str("(module (func (result i32) i32.const 1))").unwrap(),
        );
        for p in [
            &sample("java/Hello.class"),
            &sample("android/dec.dex"),
            &wasm,
        ] {
            let cx = Request {
                p,
                f: p.functions.values().find(|f| !f.blocks.is_empty()).unwrap(),
                lang: bunkai_lang::select(p, None).unwrap(),
                style: TypeStyle::Fixed,
                edits: &[],
                renamed: &|_| None,
            };
            let mut store = Store::new();
            let route = route(p);
            if p.bin.wasm.is_some() {
                route
                    .run::<crate::wasm_decompile::TypedBlocks>(&cx, &mut store, WASM_BLOCKS)
                    .unwrap();
                assert_eq!(store.ran(), ["wasm-stack"]);
            } else {
                route
                    .run::<bunkai_java::Expressions>(&cx, &mut store, JAVA_EXPRESSIONS)
                    .unwrap();
                assert_eq!(store.ran(), ["java-expressions"]);
            }
            route.run::<Ast>(&cx, &mut store, AST).unwrap();
            assert_eq!(store.ran(), plan(p, AST));
            route.run::<Rendered>(&cx, &mut store, SOURCE).unwrap();
            let mut expected = plan(p, AST);
            expected.push(if p.bin.wasm.is_some() {
                "print"
            } else {
                "java-print"
            });
            assert_eq!(store.ran(), expected);
        }
    }

    #[test]
    fn bytecode_printers_map_rewritten_control_flow_but_keep_the_input_ast() {
        use ast::{Expr, Stmt, Ty};
        let wasm = program(
            "a.wasm",
            wat::parse_str("(module (func (param i32) local.get 0 drop local.get 0 drop nop))")
                .unwrap(),
        );
        for p in [&sample("java/Hello.class"), &wasm] {
            let jvm = p.bin.wasm.is_none();
            let f = p
                .functions
                .values()
                .find(|f| f.insns().count() >= 5)
                .unwrap();
            let cx = Request {
                p,
                f,
                lang: bunkai_lang::select(p, None).unwrap(),
                style: TypeStyle::Fixed,
                edits: &[],
                renamed: &|_| None,
            };
            let addrs = f.insns().map(|i| i.addr).take(5).collect::<Vec<_>>();
            let loc = |i: usize| Stmt::Loc(u32::try_from(addrs[i] - f.addr + 1).unwrap());
            let mut body = vec![
                loc(0),
                Stmt::If {
                    cond: Expr::bin(
                        ast::BinOp::FLt,
                        Expr::Var("x".into()),
                        Expr::Var("y".into()),
                    ),
                    then: vec![Stmt::Goto("skip".into())],
                    els: vec![],
                },
                loc(1),
                Stmt::Expr(Expr::Call {
                    callee: Box::new(Expr::Name("effect".into())),
                    args: vec![],
                }),
                Stmt::Label("skip".into()),
                loc(0),
                Stmt::Label("head".into()),
                loc(1),
                Stmt::Assign("n".into(), Expr::Int(1)),
                loc(2),
                Stmt::If {
                    cond: Expr::Var("again".into()),
                    then: vec![Stmt::Goto("head".into())],
                    els: vec![],
                },
                Stmt::Loop(vec![loc(3), Stmt::Goto("done".into())]),
                Stmt::Label("done".into()),
                loc(4),
                Stmt::Return(None),
            ];
            if jvm {
                body = vec![Stmt::Try {
                    body,
                    catches: vec![],
                    finally: vec![Stmt::Comment("cleanup".into())],
                }];
            } else {
                body.splice(
                    0..0,
                    [
                        loc(0),
                        Stmt::Goto("next".into()),
                        Stmt::Label("next".into()),
                    ],
                );
            }
            let original = ast::Function {
                name: "example".into(),
                ret: Ty::Void,
                params: vec![],
                variadic: false,
                locals: vec![],
                slots: vec![],
                structs: vec![],
                reaches: Default::default(),
                body,
            };
            let mut store = Store::new();
            if jvm {
                store.put(
                    JAVA_METHOD,
                    bunkai_java::Method {
                        function: original.clone(),
                        modifiers: "public static".into(),
                        exceptions: vec!["IOException".into()],
                    },
                );
            } else {
                store.put(
                    AST,
                    Ast {
                        functions: vec![original.clone()],
                        structs: Arc::default(),
                    },
                );
            }
            let shown = route(p).run::<Rendered>(&cx, &mut store, SOURCE).unwrap();
            assert_eq!(shown.functions, [original]);
            assert!(!shown.text.contains("goto"), "{}", shown.text);
            assert_eq!(shown.text.lines().count(), shown.lines.len());
            if jvm {
                assert!(
                    shown
                        .text
                        .contains("public static void example() throws IOException")
                );
                assert!(shown.text.contains("} finally {"));
            }
            for (line, addr) in [
                ("if (!(x < y)) {", 0),
                ("effect();", 1),
                ("n = 1;", 1),
                ("} while (again);", 2),
                ("break;", 3),
                ("return;", 4),
            ] {
                let index = shown
                    .text
                    .lines()
                    .position(|s| s.trim() == line)
                    .unwrap_or_else(|| panic!("missing {line} in {}", shown.text));
                assert_eq!(shown.lines[index], Some(addrs[addr]), "{}", shown.text);
            }
        }
    }

    #[test]
    fn the_structure_of_a_java_method_is_asked_for_without_printing_it() {
        let p = sample("java/Hello.class");
        let f = p
            .functions
            .values()
            .find(|f| f.name.ends_with("parse"))
            .unwrap();
        let lang = bunkai_lang::select(&p, None).unwrap();
        let ast = ast(&p, f, lang, &[]).unwrap();
        assert_eq!(ast.functions.len(), 1);
        let shown = source(&p, f, lang, TypeStyle::Fixed, &|_| None, &[]).unwrap();
        assert_eq!(shown.functions, ast.functions);
        assert_eq!(shown.text.lines().count(), shown.lines.len());
        assert!(
            shown
                .lines
                .iter()
                .flatten()
                .all(|a| f.insns().any(|i| i.addr == *a))
        );
        assert!(shown.text.contains("parse"), "{}", shown.text);
    }
}
