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

mod along;
pub mod ast;
mod bulk;
pub mod catalog;
pub mod cfg;
mod chars;
mod coalesce;
mod crypto;
mod ctype;
pub mod datamodel;
mod early;
pub mod exits;
pub mod extent;
mod frame;
pub mod globals;
mod halves;
mod held;
pub mod implicit;
pub mod ir;
pub mod legalize;
pub mod loops;
pub mod narrow;
mod neon;
mod odd;
mod parts;
mod pointee;
pub mod pointers;
pub mod proto;
mod quotient;
pub mod reach;
mod rebase;
mod scale;
pub mod shortcircuit;
mod signs;
pub mod split;
pub mod sret;
pub mod stack;
pub mod structs;
pub mod structure;
pub mod structurize;
pub mod syscall;
pub mod tail;
pub mod texts;
pub mod thread;
mod tidy;
pub mod unit;
pub mod varargs;
pub mod vector;
mod votes;

pub use datamodel::{DataModel, Layouts, TypeStyle, with_style};

/// Give the pieces of the stack frame their variables and fields, as printing does, for callers
/// that then work on their names. Printing does not do it twice.
pub fn lay_out_frame(f: &mut ast::Function) {
    stack::split(f);
    frame::fields(f);
}
pub use structure::{
    ArityEnv, Options, Variadic, arity, arity_in, decompile_func, unset_arguments, variadic,
};

/// Decompile every function of an IR module.
pub fn decompile(ir_text: &str, opts: &Options) -> Result<Vec<ast::Function>, String> {
    Ok(ir::parse_module(ir_text)?
        .iter()
        .map(|f| decompile_func(f, opts))
        .collect())
}

/// Variables a function reads but never defines (parameters, assignments, local arrays
/// and structures):
/// a non-empty answer means the structuring lost a definition.
pub fn undefined_vars(f: &ast::Function) -> Vec<String> {
    use ast::{Expr, Ty};
    use std::collections::BTreeSet;
    let mut defined: BTreeSet<String> = f.params.iter().map(|p| p.0.clone()).collect();
    defined.extend(
        f.locals
            .iter()
            .filter(|l| {
                // arrays, and structures that a callee fills in (`struct stat stat_buf;`)
                matches!(&l.1, Ty::Other(t) if t.contains('[')
                    || t == varargs::LIST
                    || (t.starts_with("struct ") && !t.ends_with('*')))
            })
            .map(|l| l.0.clone()),
    );
    let mut read = BTreeSet::new();
    for s in &f.body {
        s.walk(&mut |x| {
            defined.extend(x.defines().cloned());
            if let ast::Stmt::Try { catches, .. } = x {
                defined.extend(catches.iter().map(|c| c.var.clone()));
            }
            x.each_expr_shallow(&mut |e| {
                e.walk(&mut |y| {
                    if let Expr::Var(v) = y {
                        read.insert(v.clone());
                    }
                });
            });
        });
    }
    read.difference(&defined).cloned().collect()
}
