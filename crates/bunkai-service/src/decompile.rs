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
        o.string_addrs.insert(s.addr, s.value.clone());
    }
    for callee in module.iter().flat_map(|m| m.callees()) {
        if let Some(g) = p
            .functions
            .values()
            .find(|g| g.thunk_of.is_none() && bunkai_llvm::ident(&g.name) == callee)
            && let Ok(t) = optimized(p, g, false)
            && let Ok(ms) = ir::parse_module(&t)
            && let Some(m) = ms.iter().find(|m| m.name == callee)
        {
            o.arity.insert(callee.clone(), bunkai_decomp::arity(m));
        }
    }
    o
}

/// The function's IR after LLVM's simplification (`locs`: keep the machine addresses as debug locations).
pub fn optimized(p: &Program, f: &Function, locs: bool) -> Result<String, String> {
    let l = bunkai_llvm::lift_with(p, f, locs)?;
    bunkai_llvm::optimize(&l.ir)
}

/// Decompile the function into AST form (statements carry `Stmt::Loc` markers, see [`line_addrs`]).
pub fn decompile(p: &Program, f: &Function) -> Result<Vec<ast::Function>, String> {
    let text = optimized(p, f, true)?;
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

/// Pseudo-C of the functions and, for each line of it, the machine address it was made from.
pub fn line_addrs(f: &Function, fs: &[ast::Function]) -> (String, Vec<Option<u64>>) {
    let base = f.blocks.iter().map(|b| b.start).min().unwrap_or(f.addr);
    let (mut text, mut map) = (String::new(), vec![]);
    for (k, d) in fs.iter().enumerate() {
        if k > 0 {
            text.push('\n');
            map.push(None);
        }
        let (t, m) = d.to_c_mapped();
        text.push_str(&t);
        map.extend(m.into_iter().map(|l| l.map(|l| base + l as u64 - 1)));
    }
    (text, map)
}
