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

pub(crate) fn decompile(
    p: &Program,
    f: &Function,
    renamed: &dyn Fn(u64) -> Option<String>,
) -> Result<Method, String> {
    let first = p.bin.handlers.partition_point(|h| h.start < f.addr);
    let end = f.blocks.iter().map(|b| b.end).max().unwrap_or(f.addr);
    let handlers: Vec<_> = p.bin.handlers[first..]
        .iter()
        .take_while(|h| h.start < end)
        .collect();
    // with `finally` and `synchronized` written, then as plain `catch` clauses, then not at all
    for finally in [true, false] {
        if handlers.is_empty() {
            break;
        }
        if let Some(plan) = tries::analyze(f, &handlers, finally)
            && let Ok(sim) = lift::run(p, f, renamed, Some(&plan))
        {
            // prove on the code as it is in the file, where each copy of a `finally` runs
            let decisions = crate::reach::decide(f, &lift::run(p, f, renamed, None)?);
            if let Ok(Some(method)) = crate::finish(sim, &decisions) {
                return Ok(method);
            }
        }
    }
    let sim = lift::run(p, f, renamed, None)?;
    let decisions = crate::reach::decide(f, &sim);
    crate::finish(sim, &decisions)?.ok_or_else(|| "cannot structure the method".into())
}
