//! Rebuild structured code from lifted LLVM IR.
//!
//! The input is textual LLVM IR as written by `bunkai-llvm` (and simplified by
//! LLVM's optimizer); the output is an AST ([`ast::Function`]) that prints as
//! pseudo-C. This crate does not depend on LLVM or on the analysis engine:
//! it only reads the IR text.
//!
//! ```text
//! lift.llvm → llvm.opt → parse → structure → ast → pseudo-C
//! ```

pub mod ast;
pub mod cfg;
pub mod datamodel;
pub mod ir;
pub mod proto;
mod structure;

pub use datamodel::{DataModel, TypeStyle, with_style};
pub use structure::{ArityEnv, Options, arity, arity_in, decompile_func};

/// Decompile every function of an IR module.
pub fn decompile(ir_text: &str, opts: &Options) -> Result<Vec<ast::Function>, String> {
    Ok(ir::parse_module(ir_text)?
        .iter()
        .map(|f| decompile_func(f, opts))
        .collect())
}

/// Variables a function reads but never defines (parameters, assignments, local arrays):
/// a non-empty answer means the structuring lost a definition.
pub fn undefined_vars(f: &ast::Function) -> Vec<String> {
    use ast::{Expr, Stmt, Ty};
    use std::collections::BTreeSet;
    let mut defined: BTreeSet<String> = f.params.iter().map(|p| p.0.clone()).collect();
    defined.extend(
        f.locals
            .iter()
            .filter(|l| matches!(&l.1, Ty::Other(t) if t.contains('[')))
            .map(|l| l.0.clone()),
    );
    let mut read = BTreeSet::new();
    for s in &f.body {
        s.walk(&mut |x| {
            if let Stmt::Assign(v, _) = x {
                defined.insert(v.clone());
            }
            x.each_expr_shallow(&mut |e| {
                e.walk(&mut |y| {
                    if let Expr::Var(v) = y {
                        read.insert(v.clone());
                    }
                })
            });
        });
    }
    read.difference(&defined).cloned().collect()
}
