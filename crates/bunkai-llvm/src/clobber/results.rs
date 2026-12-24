//! Functions that return nothing.
//!
//! The register of a result holds something at every `ret`, whether the function returns a value
//! or not. A function is taken to return nothing when no call in the program reads the register
//! afterwards, and what is in it is only a leftover on every way out: a value the function also
//! used for something else, or what its last call left there. A compiler does not write a register
//! that nobody reads, so a write that only the caller can be the reader of (`mov eax, 1; ret`)
//! says that there is a result, even one that every caller ignores.
//!
//! A way out on which the function never wrote the register (or on which a call that returns
//! nothing was the last to do so) says the same without any caller. AArch64 and RISC-V return
//! values in the register of the first argument, which is there from the start, so there it only
//! counts as a leftover.

use super::*;

/// What is in the result register at the returns of a function.
#[derive(Default)]
struct Left {
    /// a way out has the value from the entry of the function
    entry: bool,
    /// a way out has a value written for the caller alone
    returned: bool,
    /// a way out has what a call left: the callee, `None` for one that is not known
    calls: BTreeSet<Option<u64>>,
}

/// Whether the value that instruction `k` leaves in the register is a by-product: the check of a
/// stack canary, a subtraction made for its flags, a `pop` that realigns the stack.
fn by_product(insns: &[Insn], k: usize) -> bool {
    let i = &insns[k];
    let m = i.mnemonic.as_str();
    let flags = matches!(
        m,
        "add" | "sub" | "and" | "or" | "xor" | "inc" | "dec" | "neg" | "shl" | "shr" | "sar"
    );
    m == "pop"
        || flags
            && (i.op_str.contains("fs:")
                || insns
                    .get(k + 1)
                    .is_some_and(|n| n.flow == Flow::CondJump || n.mnemonic.starts_with("cmov")))
}

fn left(f: &Function, blocks: &[Block], summaries: &Summaries, c: Convention) -> Left {
    let result = c.result;
    /// where the value comes from
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    enum From {
        Entry,
        /// a block and a step in it
        Step(usize, usize),
    }
    let index: HashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(k, b)| (b.start, k))
        .collect();
    let mut reach: Vec<BTreeSet<From>> = vec![BTreeSet::new(); blocks.len()];
    let mut read: HashSet<From> = HashSet::new();
    let mut returned: BTreeSet<From> = BTreeSet::new();
    let mut out = Left::default();
    let first = index.get(&f.addr).copied().unwrap_or(0);
    reach[first].insert(From::Entry);
    let mut pending = BTreeSet::from([first]);
    while let Some(k) = pending.pop_first() {
        let mut now = reach[k].clone();
        for (n, s) in blocks[k].steps.iter().enumerate() {
            if s.reads & result != 0 {
                read.extend(now.iter().copied());
            }
            match s.transfer {
                Transfer::Ret => returned.extend(now.iter().copied()),
                // a callee that leaves the register alone keeps what is in it
                Transfer::Call if summaries.of(s.target, c).writes & result == 0 => {}
                Transfer::Call => now = BTreeSet::from([From::Step(k, n)]),
                Transfer::Tail | Transfer::Branch => {
                    out.calls.insert(s.target);
                }
                Transfer::None if s.kills & result != 0 => {
                    now = BTreeSet::from([From::Step(k, n)]);
                }
                Transfer::None if s.writes & result != 0 => {
                    now.insert(From::Step(k, n));
                }
                Transfer::None => {}
            }
        }
        for t in &blocks[k].succs {
            if let Some(&t) = index.get(t) {
                let before = reach[t].len();
                reach[t].extend(now.iter().copied());
                if reach[t].len() != before {
                    pending.insert(t);
                }
            }
        }
    }
    for from in returned {
        match from {
            From::Entry => out.entry = true,
            From::Step(k, n) => {
                let s = &blocks[k].steps[n];
                if s.transfer == Transfer::Call {
                    out.calls.insert(s.target);
                } else if !read.contains(&from) && !by_product(&f.blocks[k].insns, n) {
                    out.returned = true;
                }
            }
        }
    }
    out
}

/// What the callers of a function make of its result.
#[derive(Default)]
struct Callers {
    known: bool,
    read: bool,
    /// functions that return what this one returns
    passed_on: Vec<u64>,
}

/// See the module documentation. Imports that return nothing are included, by the address they
/// are called at.
pub(crate) fn without_result(prog: &Program, abi: &Abi, result: usize) -> Arc<HashSet<u64>> {
    if abi.uses_go_stack() || !abi.results.is_empty() || abi.swift.is_some() {
        return Arc::default();
    }
    prog.artifacts
        .get_or_init_shared(&format!("llvm.no-result.{}", abi.name), || {
            let c = Convention::new(abi, result);
            find(prog, &shared(prog, abi, c), c)
        })
}

fn find(prog: &Program, summaries: &Summaries, c: Convention) -> HashSet<u64> {
    let mut none: HashSet<u64> = HashSet::new();
    let slots = prog
        .labels
        .iter()
        .filter_map(|(&a, l)| Some((a, l.strip_prefix("__imp_")?)));
    let thunks = prog
        .functions
        .iter()
        .filter_map(|(&a, f)| Some((a, f.thunk_of.as_deref()?)));
    for (a, name) in slots.chain(thunks) {
        if (c.imports)(name.split('@').next().unwrap_or(name)).is_some_and(|s| s.void) {
            none.insert(a);
        }
    }

    let mut callers: HashMap<u64, Callers> = HashMap::new();
    let mut lefts: Vec<(u64, Left)> = vec![];
    for (&addr, f) in &prog.functions {
        if f.thunk_of.is_some() || f.blocks.is_empty() {
            continue;
        }
        let blocks = blocks_of(prog, f);
        // read by the function itself, and if its own result is
        for exit in [0, c.result] {
            let entry = liveness(&blocks, exit, summaries, c);
            for b in &blocks {
                let out = b
                    .succs
                    .iter()
                    .fold(0, |s, t| s | entry.get(t).copied().unwrap_or(0));
                b.steps.iter().rev().fold(out, |live, s| {
                    let after = match s.transfer {
                        Transfer::Call => live,
                        Transfer::Tail | Transfer::Branch => exit,
                        Transfer::None | Transfer::Ret => 0,
                    };
                    if s.transfer != Transfer::None
                        && let Some(t) = s.target
                    {
                        let t = callers.entry(t).or_default();
                        t.known = true;
                        if after & c.result != 0 && exit == 0 {
                            t.read = true;
                        } else if after & c.result != 0 {
                            t.passed_on.push(addr);
                        }
                    }
                    before(s, live, exit, summaries, c, &mut |_, _| {})
                });
            }
        }
        lefts.push((addr, left(f, &blocks, summaries, c)));
    }

    // whose callers are not all in the program
    let program = prog.bin.sections.iter().any(|s| s.name == ".interp");
    let mut outside: HashSet<u64> = prog.bin.exports.iter().map(|e| e.addr).collect();
    if program {
        outside.clear();
    }
    outside.insert(prog.bin.info.entry);
    let known = |a: u64| {
        !outside.contains(&a)
            && callers.get(&a).is_some_and(|c| c.known)
            && prog
                .xrefs_to
                .get(&a)
                .is_none_or(|x| x.iter().all(|x| x.kind != bunkai_core::XrefKind::Data))
    };
    let known: HashSet<u64> = lefts.iter().map(|l| l.0).filter(|&a| known(a)).collect();
    // the register is that of the first argument
    let argument = c.ints[0] & c.result != 0;
    loop {
        let unknown = |a: &u64| !known.contains(a) && !none.contains(a);
        let mut read: HashSet<u64> = callers
            .iter()
            .filter(|(_, c)| c.read)
            .map(|(&a, _)| a)
            .collect();
        read.extend(lefts.iter().map(|l| l.0).filter(unknown));
        loop {
            let more: Vec<u64> = callers
                .iter()
                .filter(|(a, c)| !read.contains(a) && c.passed_on.iter().any(|f| read.contains(f)))
                .map(|(&a, _)| a)
                .collect();
            if more.is_empty() {
                break;
            }
            read.extend(more);
        }
        let before = none.len();
        for (addr, l) in &lefts {
            let nothing = l.entry && !argument
                || l.calls.iter().any(|t| t.is_some_and(|t| none.contains(&t)));
            let certain = nothing && callers.get(addr).is_none_or(|c| !c.read);
            if certain || !l.returned && !read.contains(addr) {
                none.insert(*addr);
            }
        }
        if none.len() == before {
            return none;
        }
    }
}
