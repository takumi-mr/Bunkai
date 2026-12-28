//! Decompile Dalvik bytecode to Java-like code.
//!
//! Dalvik is register based: the values are in registers that the compiler reuses for
//! unrelated variables of different types. The code is first cut into variables (a
//! register's definitions that reach a common use are one variable) and each is given a
//! type from how it is defined and used. Then each block becomes statements, one
//! per defining instruction, and the temporaries that are used once are folded into the
//! statement that uses them. From the blocks on, the work is that of the JVM front end
//! (`simulate`): the shared structuring, `try` clauses and printing.

mod decode;
mod infer;
mod inline;
mod lambda;
mod lift;
mod tries;
mod types;
mod webs;

use crate::Method;
use bunkai_core::{Function, Program};

pub(super) fn expressions(
    p: &Program,
    f: &Function,
    renamed: &dyn Fn(u64) -> Option<String>,
) -> Result<crate::simulate::Simulated, String> {
    lift::run(p, f, renamed, None)
}

pub(super) fn recover(
    p: &Program,
    f: &Function,
    renamed: &dyn Fn(u64) -> Option<String>,
    handlers: &[&bunkai_core::loader::Handler],
    decisions: &[Option<bunkai_decomp::reach::Decision>],
) -> Option<Method> {
    // Try finally and synchronized first, then plain catch clauses.
    for finally in [true, false] {
        if let Some(plan) = tries::analyze(f, handlers, finally)
            && let Ok(sim) = lift::run(p, f, renamed, Some(&plan))
            && let Ok(Some(method)) = crate::finish(sim, decisions)
        {
            return Some(method);
        }
    }
    None
}
