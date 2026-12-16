//! The `try`, `finally` and `synchronized` statements of a Dalvik method, from its handler
//! table: the handlers of one protected range are the `catch` clauses of one `try`.
//!
//! A `finally` is not in the file: the compiler copies its code to each way out of the
//! `try` (and of its `catch` clauses) and adds a handler for any exception that runs the
//! code and throws again. When every way out has such a copy, the copies are left out and
//! the handler becomes the `finally` block. `synchronized` is the same with `monitor-exit`
//! as its code.

use super::decode::{self, Op, defines};
use crate::exceptions::{Code, Kind, Plan, Ranges, nest};
use bunkai_core::loader::Handler;
use bunkai_core::{Function, Insn};
use std::collections::{BTreeMap, HashMap, HashSet};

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

fn opcode(i: &Insn) -> u8 {
    i.bytes.first().copied().unwrap_or(0)
}

/// An instruction that runs on into the next one.
fn straight(i: &Insn) -> bool {
    !matches!(opcode(i), 0x0e..=0x11 | 0x27..=0x3d)
}

/// Every register an instruction names, in a fixed order.
fn registers(o: &Op) -> Vec<u16> {
    defines(o)
        .map(|d| d.0)
        .into_iter()
        .chain(decode::reads(o))
        .collect()
}

type Ops = BTreeMap<u64, Op>;

/// If the code at `at` does the same as `code`, where it ends. Registers may differ,
/// consistently.
fn copy_at(ops: &Ops, code: &[&Op], mut at: u64) -> Option<u64> {
    let mut map: HashMap<u16, u16> = HashMap::new();
    for a in code {
        let b = ops.get(&at)?;
        if a.op != b.op
            || a.units != b.units
            || a.idx != b.idx
            || a.proto != b.proto
            || a.lit != b.lit
            || a.target.is_some()
            || b.target.is_some()
        {
            return None;
        }
        let (ra, rb) = (registers(a), registers(b));
        if ra.len() != rb.len() {
            return None;
        }
        for (x, y) in ra.into_iter().zip(rb) {
            if *map.entry(x).or_insert(y) != y {
                return None;
            }
        }
        at += b.units as u64 * 2;
    }
    Some(at)
}

/// A handler of any exception that runs some code and throws it again.
struct Rethrow<'a> {
    store: &'a Insn,
    code: Vec<&'a Op>,
    throw: &'a Insn,
}

fn rethrow<'a>(all: &Code<'a>, ops: &'a Ops, handler: u64) -> Option<Rethrow<'a>> {
    let store = *all.get(&handler)?;
    if opcode(store) != 0x0d {
        return None;
    }
    let reg = ops.get(&handler)?.a;
    let mut code: Vec<&Op> = vec![];
    let mut next = store.end();
    for (&addr, &i) in all.range(store.end()..) {
        if addr != next {
            return None;
        }
        let o = ops.get(&addr)?;
        if opcode(i) == 0x27 && o.a == reg {
            return (!code.is_empty()).then_some(Rethrow {
                store,
                code,
                throw: i,
            });
        }
        // the exception stays untouched, and the code has no branches
        if !straight(i) || registers(o).contains(&reg) {
            return None;
        }
        code.push(o);
        next = i.end();
    }
    None
}

/// Where the copies of a `finally` are, and the blocks of the `try` and its `catch` clauses
/// (the ranges of the table cover only what can throw, and the code between is not in them).
/// `None` if some way out has no copy.
fn copies(
    f: &Function,
    ops: &Ops,
    ranges: &Ranges,
    r: &Rethrow,
    catches: &[u64],
) -> Option<(Vec<(u64, u64)>, Ranges)> {
    let index: HashMap<u64, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();
    let own: HashSet<usize> = std::iter::once(r.store.addr)
        .chain(catches.iter().copied())
        .filter_map(|a| index.get(&a).copied())
        .collect();
    // the copies inside a block, one after the other
    let copies_in = |k: usize| -> Vec<(u64, u64)> {
        let mut found = vec![];
        let mut taken = 0;
        for i in &f.blocks[k].insns {
            if i.addr >= taken
                && let Some(to) = copy_at(ops, &r.code, i.addr)
            {
                found.push((i.addr, to));
                taken = to;
            }
        }
        found
    };
    // The blocks from `from` on, up to those that hold a copy (the ways out). `None` if
    // the code returns without one, or runs into `stop`.
    let walk = |from: Vec<usize>,
                stop: &HashSet<usize>,
                found: &mut Vec<(u64, u64)>,
                exits: &mut Vec<usize>|
     -> Option<Vec<usize>> {
        let mut seen: Vec<usize> = vec![];
        let mut work = from;
        while let Some(k) = work.pop() {
            if seen.contains(&k) {
                continue;
            }
            if stop.contains(&k) {
                return None;
            }
            seen.push(k);
            let here = copies_in(k);
            if !here.is_empty() {
                found.extend(here);
                exits.push(k);
                continue;
            }
            let b = &f.blocks[k];
            if b.insns
                .last()
                .is_some_and(|i| matches!(opcode(i), 0x0e..=0x11))
            {
                return None;
            }
            work.extend(
                b.succs
                    .iter()
                    .chain(&b.handlers)
                    .filter_map(|s| index.get(s).copied())
                    .filter(|k| !own.contains(k)),
            );
        }
        Some(seen)
    };
    let start: Vec<usize> = f
        .blocks
        .iter()
        .enumerate()
        .filter(|(_, b)| ranges.iter().any(|r| r.0 < b.end && b.start < r.1))
        .map(|(k, _)| k)
        .collect();
    let mut found = vec![];
    let mut exits = vec![];
    let body = walk(start, &HashSet::new(), &mut found, &mut exits)?;
    // what the `try` goes on to
    let mut after: HashSet<usize> = HashSet::new();
    let mut work: Vec<usize> = exits
        .iter()
        .flat_map(|&k| {
            f.blocks[k]
                .succs
                .iter()
                .filter_map(|s| index.get(s).copied())
        })
        .collect();
    while let Some(k) = work.pop() {
        if !body.contains(&k) && after.insert(k) {
            work.extend(
                f.blocks[k]
                    .succs
                    .iter()
                    .filter_map(|s| index.get(s).copied()),
            );
        }
    }
    let mut stop = after;
    stop.extend(body.iter().copied());
    let clauses = walk(
        catches
            .iter()
            .filter_map(|c| index.get(c).copied())
            .collect(),
        &stop,
        &mut found,
        &mut exits,
    )?;
    if found.is_empty() {
        return None;
    }
    found.sort_unstable();
    found.dedup();
    let mut around: Ranges = body
        .iter()
        .chain(&clauses)
        .map(|&k| (f.blocks[k].start, f.blocks[k].end))
        .collect();
    around.sort_unstable();
    Some((found, around))
}

/// The blocks that run between a `monitor-enter` and the `monitor-exit`s of its lock, as
/// ranges, and the `monitor-exit`s. `None` if the lock is released on no path or the
/// ranges of the handler are not in it.
fn locked(f: &Function, ops: &Ops, enter: u64, lock: u16, own: u64) -> Option<(Ranges, Vec<u64>)> {
    let index: HashMap<u64, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();
    let first = f
        .blocks
        .iter()
        .position(|b| b.start <= enter && enter < b.end)?;
    let own = index.get(&own).copied();
    let mut ranges: Ranges = vec![];
    let mut exits = vec![];
    let mut seen: HashSet<usize> = HashSet::new();
    // (block, where the part that is inside starts)
    let mut work = match f.blocks[first].insns.iter().find(|i| i.addr > enter) {
        Some(i) => vec![(first, i.addr)],
        None => f.blocks[first]
            .succs
            .iter()
            .chain(&f.blocks[first].handlers)
            .filter_map(|s| index.get(s).copied())
            .map(|k| (k, f.blocks[k].start))
            .collect(),
    };
    while let Some((k, from)) = work.pop() {
        if !seen.insert(k) {
            continue;
        }
        let b = &f.blocks[k];
        let release = b
            .insns
            .iter()
            .find(|i| i.addr >= from && opcode(i) == 0x1e && ops[&i.addr].a == lock);
        if let Some(i) = release {
            exits.push(i.addr);
            ranges.push((from, i.end()));
            continue;
        }
        ranges.push((from, b.end));
        work.extend(
            b.succs
                .iter()
                .chain(&b.handlers)
                .filter_map(|s| index.get(s).copied())
                .filter(|&k| Some(k) != own)
                .map(|k| (k, f.blocks[k].start)),
        );
    }
    (!exits.is_empty()).then_some((ranges, exits))
}

/// `None` if the ranges do not nest, as no statements could express them. Without `finally`,
/// the copies of its code stay as they are.
pub(super) fn analyze(f: &Function, handlers: &[&Handler], finally: bool) -> Option<Plan> {
    let all: Code = f.insns().map(|i| (i.addr, i)).collect();
    let ops: Ops = all
        .iter()
        .filter_map(|(&a, i)| decode::of_insn(i).map(|o| (a, o)))
        .collect();
    let mut plan = Plan::default();
    // per handler, in table order: the ranges and the classes
    let mut table: Vec<(u64, Ranges, Vec<Option<String>>)> = vec![];
    for h in handlers {
        // a handler that covers itself only says that `monitor-exit` is retried: what is
        // before it counts
        let end = if (h.start..h.end).contains(&h.target) {
            h.target
        } else {
            h.end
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
    for t in &mut table {
        t.1.sort_unstable();
    }

    let mut found: Vec<(Kind, Ranges)> = vec![];
    let mut catches: Vec<(u64, Ranges, Vec<Option<String>>)> = vec![];
    for (k, (target, ranges, classes)) in table.iter().enumerate() {
        let others: Vec<u64> = table
            .iter()
            .enumerate()
            .filter(|(j, t)| *j != k && t.1 == *ranges && t.2 != [None])
            .map(|(_, t)| t.0)
            .collect();
        let rethrown = (finally && *classes == [None])
            .then(|| rethrow(&all, &ops, *target))
            .flatten();
        let Some(r) = rethrown else {
            catches.push((*target, ranges.clone(), classes.clone()));
            continue;
        };
        let start = ranges.first()?.0;
        let lock = (r.code.len() == 1 && r.code[0].op == 0x1e).then(|| r.code[0].a);
        let enter = lock.and_then(|lock| {
            all.range(..start)
                .rev()
                .find(|(a, i)| opcode(i) == 0x1d && ops[a].a == lock)
                .map(|(&a, _)| a)
        });
        if let (Some(lock), Some(enter)) = (lock, enter)
            && let Some((inside, exits)) = locked(f, &ops, enter, lock, *target)
        {
            for a in exits.into_iter().chain([r.code[0].addr]) {
                plan.skip.insert(a, a + 2);
            }
            plan.skip.insert(r.store.addr, r.store.end());
            plan.leave.insert(r.throw.addr);
            found.push((Kind::Synchronized(enter), inside));
            continue;
        }
        let Some((copies, extra)) = copies(f, &ops, ranges, &r, &others) else {
            catches.push((*target, ranges.clone(), classes.clone()));
            continue;
        };
        for (from, to) in copies {
            plan.skip.extend(all.range(from..to).map(|(&a, _)| (a, to)));
        }
        plan.skip.insert(r.store.addr, r.store.end());
        plan.leave.insert(r.throw.addr);
        found.push((Kind::Finally(*target), extra));
    }
    // handlers of the same ranges are the clauses of one `try`
    for (target, ranges, classes) in catches {
        let same = found.iter_mut().find(|x| x.1 == ranges);
        match same {
            Some((Kind::Catch(list), _)) => list.push((target, classes)),
            _ => found.push((Kind::Catch(vec![(target, classes)]), ranges)),
        }
    }
    nest(
        found,
        &all,
        plan,
        // a `goto` does nothing a handler could see
        &|i| matches!(i.bytes.first(), Some(0x28..=0x2a)),
        &may_throw,
    )
}
