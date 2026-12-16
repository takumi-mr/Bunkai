//! The `try` statements of a Dalvik method, from its handler table: the handlers of one
//! protected range are the `catch` clauses of one `try`. (There is no `finally`: the
//! compiler copies its code to each exit, and that stays as it is.)

use crate::exceptions::{Code, Kind, Plan, Ranges, nest};
use bunkai_core::loader::Handler;
use bunkai_core::{Function, Insn};

/// Whether running the instruction can raise an exception.
pub(super) fn may_throw(i: &Insn) -> bool {
    matches!(
        i.bytes.first(),
        // constants that load a class or string, monitors, casts, allocation, `throw`
        Some(0x1a..=0x1e | 0x1f | 0x21..=0x27)
            // arrays, fields, invokes
            | Some(0x44..=0x78)
            // integer division and remainder
            | Some(0x93 | 0x94 | 0x9e | 0x9f | 0xb3 | 0xb4 | 0xbe | 0xbf | 0xd3 | 0xd4 | 0xdb | 0xdc)
            | Some(0xfa..=0xff)
    )
}

/// `None` if the ranges do not nest, as no statements could express them.
pub(super) fn analyze(f: &Function, handlers: &[&Handler]) -> Option<Plan> {
    let all: Code = f.insns().map(|i| (i.addr, i)).collect();
    // per handler, in table order: the ranges and the classes
    let mut table: Vec<(u64, Ranges, Vec<Option<String>>)> = vec![];
    for h in handlers {
        if h.end <= h.start || !all.contains_key(&h.target) {
            continue;
        }
        let k = match table.iter().position(|t| t.0 == h.target) {
            Some(k) => k,
            None => {
                table.push((h.target, vec![], vec![]));
                table.len() - 1
            }
        };
        let (_, ranges, classes) = &mut table[k];
        if !ranges.contains(&(h.start, h.end)) {
            ranges.push((h.start, h.end));
        }
        if !classes.contains(&h.catch) {
            classes.push(h.catch.clone());
        }
    }
    let mut found: Vec<(Kind, Ranges)> = vec![];
    for (target, mut ranges, classes) in table {
        ranges.sort_unstable();
        match found.iter_mut().find(|x| x.1 == ranges) {
            Some((Kind::Catch(list), _)) => list.push((target, classes)),
            _ => found.push((Kind::Catch(vec![(target, classes)]), ranges)),
        }
    }
    nest(
        found,
        &all,
        Plan::default(),
        // a `goto` does nothing a handler could see
        &|i| matches!(i.bytes.first(), Some(0x28..=0x2a)),
        &may_throw,
    )
}
