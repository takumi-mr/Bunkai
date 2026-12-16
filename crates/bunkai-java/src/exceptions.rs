//! Find the `try`, `finally` and `synchronized` statements in a method.
//!
//! The exception table says which instructions a handler covers. `finally` is not
//! in the class file at all: compilers copy its code to every way out of the `try`
//! and add a handler for any exception that runs it and throws again. When every
//! way out has such a copy, the copies are left out and the handler becomes the
//! `finally` block. `synchronized` is the same with `monitorexit` as its code.

use crate::simulate::stored;
use bunkai_core::loader::Handler;
use bunkai_core::{Function, Insn};
use std::collections::{BTreeMap, HashMap, HashSet};

const ASTORE_KIND: char = 'A';
const GOTO: u8 = 0xa7;
const ATHROW: u8 = 0xbf;
const MONITORENTER: u8 = 0xc2;
const MONITOREXIT: u8 = 0xc3;

pub(crate) enum Kind {
    /// handler address and the classes it catches, in the order they are tried
    Catch(Vec<(u64, Vec<Option<String>>)>),
    /// address of the handler
    Finally(u64),
    /// address of the `monitorenter`
    Synchronized(u64),
}

pub(crate) struct Try {
    pub kind: Kind,
    /// the instructions inside
    pub covered: HashSet<u64>,
}

#[derive(Default)]
pub(crate) struct Plan {
    /// outermost first
    pub tries: Vec<Try>,
    /// instructions that are not written -> where the code goes on after them
    pub skip: HashMap<u64, u64>,
    /// the `athrow` that ends a `finally` handler
    pub leave: HashSet<u64>,
}

pub(crate) type Code<'a> = BTreeMap<u64, &'a Insn>;
pub(crate) type Ranges = Vec<(u64, u64)>;

fn opcode(i: &Insn) -> u8 {
    i.bytes.first().copied().unwrap_or(0)
}

/// Whether running the instruction can raise an exception.
pub(crate) fn may_throw(i: &Insn) -> bool {
    matches!(
        opcode(i),
        // arrays, integer division, members, calls, allocation, casts, `athrow`, monitors
        0x2e..=0x35 | 0x4f..=0x56 | 0x6c | 0x6d | 0x70 | 0x71 | 0xb2..=0xc0 | 0xc2 | 0xc3 | 0xc5
    )
}

/// A local variable instruction as (what it does, slot, rest of the operands).
fn local(i: &Insn) -> Option<(u8, u16, &[u8])> {
    let wide = |h: u8, l: u8| u16::from_be_bytes([h, l]);
    Some(match *i.bytes.as_slice() {
        [op @ (0x15..=0x19 | 0x36..=0x3a), slot] => (op, slot.into(), &[]),
        [op @ 0x1a..=0x2d] => (0x15 + (op - 0x1a) / 4, u16::from((op - 0x1a) % 4), &[]),
        [op @ 0x3b..=0x4e] => (0x36 + (op - 0x3b) / 4, u16::from((op - 0x3b) % 4), &[]),
        [0x84, slot, _] => (0x84, slot.into(), &i.bytes[2..]),
        [0xc4, op, h, l, ..] => (op, wide(h, l), &i.bytes[4..]),
        _ => return None,
    })
}

/// If the code at `at` does the same as `code`, where it ends. Local variables
/// may sit in other slots, consistently.
fn copy_at(all: &Code, code: &[&Insn], mut at: u64) -> Option<u64> {
    let mut slots: HashMap<u16, u16> = HashMap::new();
    for a in code {
        let b = all.get(&at)?;
        match (local(a), local(b)) {
            (Some((op, slot, rest)), Some((op2, slot2, rest2))) => {
                if op != op2 || rest != rest2 || *slots.entry(slot).or_insert(slot2) != slot2 {
                    return None;
                }
            }
            (None, None) if a.bytes == b.bytes => {}
            _ => return None,
        }
        at = b.end();
    }
    Some(at)
}

pub(crate) fn within(ranges: &Ranges, at: u64) -> bool {
    ranges.iter().any(|r| r.0 <= at && at < r.1)
}

/// A handler of any exception that runs some code and throws it again.
struct Rethrow<'a> {
    store: &'a Insn,
    code: Vec<&'a Insn>,
    load: &'a Insn,
    throw: &'a Insn,
}

fn rethrow<'a>(all: &Code<'a>, handler: u64) -> Option<Rethrow<'a>> {
    let store = *all.get(&handler)?;
    let (slot, ASTORE_KIND) = stored(&store.bytes)? else {
        return None;
    };
    let mut code: Vec<&Insn> = vec![];
    for (_, &i) in all.range(store.end()..) {
        if opcode(i) == ATHROW
            && let Some(&load) = code.last()
            && local(load).is_some_and(|l| l.0 == 0x19 && l.1 == slot)
        {
            code.pop();
            let inside = |t: u64| (store.end()..=load.addr).contains(&t);
            let plain = code.iter().all(|c| {
                // a copy that returns or jumps elsewhere cannot be left out
                !matches!(opcode(c), 0xa8 | 0xa9 | 0xac..=0xb1 | 0xc9)
                    && (!matches!(opcode(c), 0x99..=0xa7 | 0xc6..=0xc8)
                        || c.target.is_some_and(inside))
                    && c.targets.iter().all(|&t| inside(t))
            });
            return (!code.is_empty() && plain).then_some(Rethrow {
                store,
                code,
                load,
                throw: i,
            });
        }
        code.push(i);
    }
    None
}

/// The copies of a `finally` (address and end), if each way out of the `try` has one.
fn copies(f: &Function, all: &Code, ranges: &Ranges, r: &Rethrow) -> Option<Vec<(u64, u64)>> {
    let monitor = r.code.len() == 2 && opcode(r.code[1]) == MONITOREXIT;
    let mut found: Vec<(u64, u64)> = vec![];
    for &(_, end) in ranges {
        // `javac` covers the `monitorexit` of a `synchronized` block by the handler
        if monitor
            && let Some((&at, _)) = all.range(..end).nth_back(r.code.len() - 1)
            && copy_at(all, &r.code, at) == Some(end)
        {
            found.push((at, end));
        } else if let Some(to) = copy_at(all, &r.code, end) {
            found.push((end, to));
        } else {
            // what does not fall through leaves by a jump, which is checked below
            let jumps = all
                .range(..end)
                .next_back()
                .is_some_and(|(_, i)| matches!(opcode(i), GOTO | 0xaa | 0xab | ATHROW | 0xc8));
            if !jumps && !within(ranges, end) {
                return None;
            }
        }
    }
    // no branch may leave the `try` around the copies
    for b in &f.blocks {
        if !within(ranges, b.start) {
            continue;
        }
        let ends_with_copy = found.iter().any(|c| b.start <= c.0 && c.1 == b.end);
        let leaves = b
            .succs
            .iter()
            .any(|&s| !within(ranges, s) && !found.iter().any(|c| c.0 == s));
        if leaves && !ends_with_copy {
            return None;
        }
    }
    Some(found)
}

/// `None` if the ranges do not nest, as no statements could express them.
pub(crate) fn analyze(f: &Function, handlers: &[&Handler]) -> Option<Plan> {
    let all: Code = f.insns().map(|i| (i.addr, i)).collect();
    let mut plan = Plan::default();
    // per handler, in table order: the ranges and the classes
    let mut table: Vec<(u64, Ranges, Vec<Option<String>>)> = vec![];
    for h in handlers {
        // a handler that covers itself only says that `monitorexit` (or the store of
        // the exception) is retried: what is before it counts
        let end = match (h.start..h.end).contains(&h.target) {
            true => h.target,
            false => h.end,
        };
        if end <= h.start || !all.contains_key(&h.target) {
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
        if !ranges.contains(&(h.start, end)) {
            ranges.push((h.start, end));
        }
        if !classes.contains(&h.catch) {
            classes.push(h.catch.clone());
        }
    }

    let mut found: Vec<(Kind, Ranges)> = vec![];
    let mut catches: Vec<(u64, Ranges, Vec<Option<String>>)> = vec![];
    for (target, mut ranges, classes) in table {
        ranges.sort_unstable();
        let finally = (classes == [None])
            .then(|| rethrow(&all, target))
            .flatten()
            .and_then(|r| Some((copies(f, &all, &ranges, &r)?, r)));
        let Some((copies, r)) = finally else {
            catches.push((target, ranges, classes));
            continue;
        };
        for (from, to) in copies {
            plan.skip.extend(all.range(from..to).map(|(&a, _)| (a, to)));
        }
        let monitor = r.code.len() == 2 && opcode(r.code[1]) == MONITOREXIT;
        let start = ranges.first()?.0;
        let enter = all
            .range(..start)
            .next_back()
            .filter(|(_, i)| monitor && opcode(i) == MONITORENTER);
        match enter {
            Some((&at, _)) => found.push((Kind::Synchronized(at), ranges)),
            None => {
                plan.skip.insert(r.store.addr, r.store.end());
                plan.skip.insert(r.load.addr, r.load.end());
                plan.leave.insert(r.throw.addr);
                found.push((Kind::Finally(target), ranges));
            }
        }
    }
    // handlers of the same ranges are the clauses of one `try`
    for (target, ranges, classes) in catches {
        let same = found.iter_mut().find(|x| x.1 == ranges);
        match same {
            Some((Kind::Catch(list), _)) => list.push((target, classes)),
            _ => found.push((Kind::Catch(vec![(target, classes)]), ranges)),
        }
    }

    nest(found, &all, plan, &|i| opcode(i) == GOTO, &may_throw)
}

/// The statements for `found` (each with the ranges it covers) as a plan, outermost first;
/// `None` if they do not nest. `inert` is an instruction no handler could see (a plain jump),
/// `throws` one that can raise an exception.
pub(crate) fn nest(
    found: Vec<(Kind, Ranges)>,
    all: &Code,
    mut plan: Plan,
    inert: &dyn Fn(&Insn) -> bool,
    throws: &dyn Fn(&Insn) -> bool,
) -> Option<Plan> {
    // (statement, instructions inside, those of them that can throw)
    let mut tries: Vec<(Try, HashSet<u64>)> = found
        .into_iter()
        .map(|(kind, ranges)| {
            let covered: HashSet<u64> = all
                .iter()
                .filter(|(a, i)| {
                    within(&ranges, **a)
                        && !plan.skip.contains_key(a)
                        && !plan.leave.contains(a)
                        // `goto` does nothing a handler could see
                        && !inert(i)
                })
                .map(|(&a, _)| a)
                .collect();
            let throwing = covered.iter().copied().filter(|a| throws(all[a])).collect();
            (Try { kind, covered }, throwing)
        })
        // what covered only copies is gone with them
        .filter(|(t, _)| !t.covered.is_empty())
        .collect();
    // the outer one covers more; of equal ones, `finally` is around the `catch`es
    tries.sort_by_key(|(t, throwing)| {
        let catch = matches!(t.kind, Kind::Catch(_));
        (
            std::cmp::Reverse(throwing.len()),
            catch,
            std::cmp::Reverse(t.covered.len()),
        )
    });
    for inner in (1..tries.len()).rev() {
        let (outers, rest) = tries.split_at_mut(inner);
        let (t, throwing) = &rest[0];
        for (o, outer_throwing) in outers.iter_mut() {
            let shared = throwing.intersection(outer_throwing).count();
            if shared != 0 && shared != throwing.len() {
                return None;
            }
            if shared != 0 || (throwing.is_empty() && !t.covered.is_disjoint(&o.covered)) {
                o.covered.extend(t.covered.iter().copied());
            }
        }
    }
    plan.tries = tries.into_iter().map(|t| t.0).collect();
    Some(plan)
}
