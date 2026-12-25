//! Going back from an indirect jump, along the paths that lead to it: what the jump
//! table resolvers read the table, the index and its bound from.

use crate::disasm::{Flow, Insn};
use std::collections::{BTreeMap, BTreeSet};

/// How many instructions on the paths back are searched for what sets a register.
const FAR: usize = 2048;

/// The instructions decoded so far, with where each can be reached from.
pub struct Back<'a> {
    before: &'a BTreeMap<u64, Insn>,
    jumps_to: BTreeMap<u64, Vec<u64>>,
}

/// What an instruction does to a value that is looked for backwards.
pub enum Step<T> {
    /// it makes the value
    Found(T),
    /// it makes something else of it
    Lost,
    /// it has nothing to do with it
    Past,
}

impl<'a> Back<'a> {
    pub fn new(before: &'a BTreeMap<u64, Insn>) -> Back<'a> {
        let mut jumps_to: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for i in before.values() {
            if matches!(i.flow, Flow::Jump | Flow::CondJump)
                && let Some(t) = i.target
            {
                jumps_to.entry(t).or_default().push(i.addr);
            }
            for &t in &i.targets {
                jumps_to.entry(t).or_default().push(i.addr);
            }
        }
        Back { before, jumps_to }
    }

    /// The instructions that run right before `a`.
    fn preds(&self, a: u64) -> Vec<u64> {
        let fall = self
            .before
            .range(..a)
            .next_back()
            .filter(|(_, p)| p.end() == a && p.flow.falls_through())
            .map(|(&p, _)| p);
        fall.into_iter()
            .chain(self.jumps_to.get(&a).into_iter().flatten().copied())
            .collect()
    }

    /// The path that leads to `a`, nearest first, as far back as it is the only one
    /// (up to `n` instructions).
    pub fn path(&self, a: u64, n: usize) -> Vec<&'a Insn> {
        let mut out = vec![];
        let mut seen = BTreeSet::new();
        let mut cur = a;
        while out.len() < n {
            let [p] = self.preds(cur)[..] else { break };
            if !seen.insert(p) {
                break;
            }
            out.push(&self.before[&p]);
            cur = p;
        }
        out
    }

    /// The value that every path leading to `a`, through the instructions decoded so far,
    /// finds the same. Paths are followed rather than addresses, so that a write on another
    /// path, such as the `pop` of an epilogue placed between them, does not count.
    pub fn on_every_path<T: PartialEq>(
        &self,
        a: u64,
        step: impl Fn(&Insn) -> Step<T>,
    ) -> Option<T> {
        let mut found = None;
        let mut seen = BTreeSet::new();
        let mut work = self.preds(a);
        while let Some(a) = work.pop() {
            if !seen.insert(a) {
                continue;
            }
            if seen.len() > FAR {
                return None;
            }
            match step(&self.before[&a]) {
                Step::Lost => return None,
                Step::Found(v) => {
                    if found.as_ref().is_some_and(|f| *f != v) {
                        return None;
                    }
                    found = Some(v);
                }
                Step::Past => {
                    let known = work.len();
                    work.extend(self.preds(a));
                    // the entry, or code not decoded yet: what the value is there is unknown
                    if work.len() == known {
                        return None;
                    }
                }
            }
        }
        found
    }
}
