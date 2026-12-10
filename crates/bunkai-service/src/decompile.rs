//! Decompilation of one function: lift → LLVM → structure (the glue shared by the CLI and the UI).

use bunkai_core::{Function, Program};
use bunkai_decomp::{Options, ast, ir};

/// Options for the structurer: string literals by global name, argument counts of callees.
pub fn options(p: &Program, module: &[ir::Func]) -> Options {
    let mut o = Options::default();
    for s in &p.strings {
        let n = match p.labels.get(&s.addr) {
            Some(l) => bunkai_llvm::ident(l),
            None => format!("g_{:x}", s.addr),
        };
        o.strings.insert(n, s.value.clone());
    }
    for callee in module.iter().flat_map(|m| m.callees()) {
        if let Some(g) = p
            .functions
            .values()
            .find(|g| g.thunk_of.is_none() && bunkai_llvm::ident(&g.name) == callee)
            && let Ok(t) = optimized(p, g)
            && let Ok(ms) = ir::parse_module(&t)
            && let Some(m) = ms.iter().find(|m| m.name == callee)
        {
            o.arity.insert(callee.clone(), bunkai_decomp::arity(m));
        }
    }
    o
}

/// The function's IR after LLVM's simplification.
pub fn optimized(p: &Program, f: &Function) -> Result<String, String> {
    let l = bunkai_llvm::lift(p, f)?;
    bunkai_llvm::optimize(&l.ir)
}

/// Decompile the function into AST form.
pub fn decompile(p: &Program, f: &Function) -> Result<Vec<ast::Function>, String> {
    let text = optimized(p, f)?;
    let module = ir::parse_module(&text)?;
    let o = options(p, &module);
    Ok(module
        .iter()
        .map(|m| bunkai_decomp::decompile_func(m, &o))
        .collect())
}

/// Identifier as the C output prints it.
pub fn c_ident(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}
