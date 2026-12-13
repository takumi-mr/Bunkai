//! Java's meaning of the values for `bunkai_decomp::reach`.
//!
//! Only locals are followed: nothing but the method's own stores changes them.
//! Fields, arrays and results of calls are unknown, and so are `float` / `double`.

use crate::simulate::Simulated;
use bunkai_core::Function;
use bunkai_decomp::ast::{Stmt, Ty};
use bunkai_decomp::reach::{self, Block, Decision, Int, Semantics};
use std::collections::HashMap;

struct Java<'a> {
    /// variable -> descriptor
    types: HashMap<&'a str, &'a str>,
}

impl Semantics for Java<'_> {
    fn variable(&self, name: &str) -> Option<Int> {
        Some(match *self.types.get(name)? {
            "Z" => Int::Bool,
            "B" => Int::Signed(8),
            "S" => Int::Signed(16),
            "C" => Int::Unsigned(16),
            "I" => Int::Signed(32),
            "J" => Int::Signed(64),
            _ => return None,
        })
    }

    fn reference(&self, name: &str) -> bool {
        self.types
            .get(name)
            .is_some_and(|ty| *ty == crate::types::NULL || ty.starts_with(['L', '[']))
    }

    fn literal(&self, name: &str) -> Option<(i128, Int)> {
        let long: i64 = name.strip_suffix('L')?.parse().ok()?;
        Some((long.into(), Int::Signed(64)))
    }

    fn cast(&self, ty: &Ty) -> Option<Int> {
        let Ty::Other(name) = ty else {
            return None;
        };
        Some(match name.as_str() {
            "byte" => Int::Signed(8),
            "short" => Int::Signed(16),
            "char" => Int::Unsigned(16),
            "int" => Int::Signed(32),
            "long" => Int::Signed(64),
            _ => return None,
        })
    }
}

/// For each block of `f`, how its branch always goes.
pub(crate) fn decide(f: &Function, sim: &Simulated) -> Vec<Option<Decision>> {
    let index: HashMap<u64, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();
    let handlers: Vec<Vec<usize>> = f
        .blocks
        .iter()
        .map(|b| {
            b.handlers
                .iter()
                .filter_map(|h| index.get(h).copied())
                .collect()
        })
        .collect();
    let java = Java {
        types: sim
            .params
            .iter()
            .chain(&sim.locals)
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .collect(),
    };
    let blocks: Vec<Block> = sim
        .blocks
        .iter()
        .zip(&handlers)
        .map(|(b, handlers)| Block {
            stmts: &b.stmts,
            exit: &b.exit,
            handlers,
        })
        .collect();
    reach::decide(&blocks, sim.entry, &java)
}

/// Turn the decided branches into jumps, each with a note of what was there.
/// `true` if any was.
pub(crate) fn apply(sim: &mut Simulated, decisions: &[Option<Decision>]) -> bool {
    let mut any = false;
    for ((block, decision), shared) in sim.blocks.iter_mut().zip(decisions).zip(&sim.shared) {
        let Some(decision) = decision.filter(|_| !shared) else {
            continue;
        };
        let Some(cond) = reach::apply(&mut block.exit, decision) else {
            continue;
        };
        let cond = crate::print::expr(&cond, 0);
        let note = match decision {
            Decision::Branch(truth) => format!("`{cond}` is always {truth} here"),
            Decision::Switch(_) => format!("`switch ({cond})` always takes the same case here"),
        };
        block.stmts.push(Stmt::Comment(note));
        any = true;
    }
    any
}
