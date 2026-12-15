//! The route of native code ([ADR-0037]): LLVM IR, then the AST, then the printed C.
//!
//! Each step is a stage of [`bunkai_core::stage`], so that what a goal needs runs in order
//! and nothing else does: the structured form (`ast`) never prints, and a caller that
//! has the IR of a function does not lift it again.
//!
//! [ADR-0037]: ../../../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md

use super::{ParsedModule, Rendered, analysis, native_line_addrs, structure};
use bunkai_core::stage::{Kind, Need, Route, Stage, Store};
use bunkai_core::{Function, Program};
use bunkai_decomp::{TypeStyle, ast, structs};
use bunkai_lang::Lang;
use std::sync::Arc;

/// the function's optimized LLVM IR, read back ([`ParsedModule`])
pub const LLVM_IR: Kind = Kind("llvm-ir");
/// the structured function ([`Ast`])
pub const AST: Kind = Kind("ast");
/// the printed C and the machine address of each of its lines ([`Rendered`])
pub const SOURCE: Kind = Kind("source");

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
    fn gives(&self) -> &[Kind] {
        &[LLVM_IR]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let module = analysis(cx.p, cx.lang).module(cx.p, cx.f, cx.lang)?;
        store.put(LLVM_IR, module);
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
        &[Need::One(LLVM_IR)]
    }
    fn gives(&self) -> &[Kind] {
        &[AST]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let module = store.need::<ParsedModule>(LLVM_IR)?;
        let (functions, structs) = structure(cx.p, cx.f, &module, cx.lang, cx.edits)?;
        store.put(AST, Ast { functions, structs });
        Ok(())
    }
}

/// the AST to pseudo-C and its line map
struct Print;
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
        let (text, lines) = native_line_addrs(cx.f, &ast.functions, cx.style);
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

fn route<'a>() -> Route<Request<'a>> {
    Route::new(vec![Box::new(Lift), Box::new(Structure), Box::new(Print)])
}

/// The structured function of native code.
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
    };
    let mut store = Store::new();
    let ast = route().run::<Ast>(&cx, &mut store, AST)?;
    // the store held the other reference
    drop(store);
    Ok(ast)
}

/// The printed C of native code.
pub(super) fn source(
    p: &Program,
    f: &Function,
    lang: &dyn Lang,
    style: TypeStyle,
    edits: &[structs::Edit],
) -> Result<Arc<Rendered>, String> {
    let cx = Request {
        p,
        f,
        lang,
        style,
        edits,
    };
    let mut store = Store::new();
    let source = route().run::<Rendered>(&cx, &mut store, SOURCE)?;
    drop(store);
    Ok(source)
}
