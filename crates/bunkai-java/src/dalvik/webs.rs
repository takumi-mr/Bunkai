//! Cut the registers into variables: the definitions of a register that reach one use
//! belong together (a "web"), and the other definitions of that register are other variables.

use std::collections::HashMap;
use std::ops::Range;

pub(super) struct Block {
    pub ops: Range<usize>,
    pub succs: Vec<usize>,
    /// the blocks an exception raised in this one continues in
    pub handlers: Vec<usize>,
}

pub(super) struct Webs {
    pub count: usize,
    /// per instruction: the web that it defines
    pub def: Vec<Option<usize>>,
    /// (instruction, register) -> the web it reads
    pub read: HashMap<(usize, u16), usize>,
    /// the register of each web
    pub reg: Vec<u16>,
    /// the web each incoming register starts as
    pub incoming: Vec<usize>,
}

type State = Vec<Vec<u32>>;

fn merge(into: &mut State, from: &State) -> bool {
    let mut changed = false;
    for (a, b) in into.iter_mut().zip(from) {
        for &d in b {
            if let Err(at) = a.binary_search(&d) {
                a.insert(at, d);
                changed = true;
            }
        }
    }
    changed
}

struct Unions(Vec<u32>);

impl Unions {
    fn find(&mut self, mut x: u32) -> u32 {
        while self.0[x as usize] != x {
            self.0[x as usize] = self.0[self.0[x as usize] as usize];
            x = self.0[x as usize];
        }
        x
    }
    fn union(&mut self, a: u32, b: u32) {
        let (a, b) = (self.find(a), self.find(b));
        if a != b {
            self.0[a.max(b) as usize] = a.min(b);
        }
    }
}

/// `reads[i]` are the registers instruction `i` reads, `writes[i]` the register it writes and
/// whether it takes two. `incoming` are the registers that hold the arguments on entry.
pub(super) fn build(
    blocks: &[Block],
    entry: usize,
    reads: &[Vec<u16>],
    writes: &[Option<(u16, bool)>],
    registers: usize,
    incoming: &[u16],
) -> Webs {
    let n = registers
        .max(
            reads
                .iter()
                .flatten()
                .copied()
                .chain(writes.iter().flatten().map(|w| w.0 + 1))
                .chain(incoming.iter().copied())
                .map(|r| usize::from(r) + 2)
                .max()
                .unwrap_or(0),
        )
        .max(1);
    // definitions: the incoming ones, then one per writing instruction, then the undefined
    let mut regs: Vec<u16> = incoming.to_vec();
    let mut def: Vec<Option<u32>> = vec![None; writes.len()];
    for (i, w) in writes.iter().enumerate() {
        if let Some((r, _)) = w {
            def[i] = Some(regs.len() as u32);
            regs.push(*r);
        }
    }
    let mut undefined: HashMap<u16, u32> = HashMap::new();

    let step = |state: &mut State, i: usize| {
        if let (Some(d), Some((r, wide))) = (def[i], writes[i]) {
            state[usize::from(r)] = vec![d];
            if wide {
                state[usize::from(r) + 1].clear();
            }
        }
    };

    // which definitions reach the start of each block
    let mut start: Vec<Option<State>> = vec![None; blocks.len()];
    let mut first: State = vec![vec![]; n];
    for (k, &r) in incoming.iter().enumerate() {
        first[usize::from(r)] = vec![k as u32];
    }
    start[entry] = Some(first);
    let mut work = vec![entry];
    while let Some(b) = work.pop() {
        let Some(mut state) = start[b].clone() else {
            continue;
        };
        let mut thrown = (!blocks[b].handlers.is_empty()).then(|| state.clone());
        for i in blocks[b].ops.clone() {
            step(&mut state, i);
            if let Some(t) = &mut thrown {
                merge(t, &state);
            }
        }
        let edges = blocks[b].succs.iter().map(|&s| (s, &state)).chain(
            thrown
                .as_ref()
                .into_iter()
                .flat_map(|t| blocks[b].handlers.iter().map(move |&h| (h, t))),
        );
        let mut next = vec![];
        for (s, st) in edges {
            let changed = match &mut start[s] {
                Some(cur) => merge(cur, st),
                none => {
                    *none = Some(st.clone());
                    true
                }
            };
            if changed {
                next.push(s);
            }
        }
        work.extend(next);
    }

    // the reads join the definitions that reach them
    let mut unions = Unions(vec![]);
    let mut seen: Vec<((usize, u16), u32)> = vec![];
    let mut pairs: Vec<(u32, u32)> = vec![];
    for (b, block) in blocks.iter().enumerate() {
        let Some(mut state) = start[b].clone() else {
            continue;
        };
        for i in block.ops.clone() {
            for &r in &reads[i] {
                let defs = &state[usize::from(r)];
                let rep = match defs.first() {
                    Some(&d) => d,
                    None => {
                        let next = (regs.len() + undefined.len()) as u32;
                        *undefined.entry(r).or_insert(next)
                    }
                };
                for &d in defs {
                    pairs.push((rep, d));
                }
                seen.push(((i, r), rep));
            }
            step(&mut state, i);
        }
    }
    let total = regs.len() + undefined.len();
    unions.0 = (0..total as u32).collect();
    for (a, b) in pairs {
        unions.union(a, b);
    }
    let mut undefined: Vec<(u16, u32)> = undefined.into_iter().collect();
    undefined.sort_by_key(|u| u.1);
    regs.extend(undefined.iter().map(|u| u.0));

    // number the webs
    let mut ids: HashMap<u32, usize> = HashMap::new();
    let mut reg = vec![];
    let mut web_of = |d: u32, unions: &mut Unions| {
        let root = unions.find(d);
        *ids.entry(root).or_insert_with(|| {
            reg.push(regs[root as usize]);
            reg.len() - 1
        })
    };
    let incoming_webs = (0..incoming.len() as u32)
        .map(|d| web_of(d, &mut unions))
        .collect();
    let def_webs = def
        .iter()
        .map(|d| d.map(|d| web_of(d, &mut unions)))
        .collect();
    let read = seen
        .into_iter()
        .map(|(k, d)| (k, web_of(d, &mut unions)))
        .collect();
    Webs {
        count: reg.len(),
        def: def_webs,
        read,
        reg,
        incoming: incoming_webs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(ops: usize, succs: Vec<usize>, handlers: Vec<usize>, range: Range<usize>) -> Block {
        let _ = ops;
        Block {
            ops: range,
            succs,
            handlers,
        }
    }

    #[test]
    fn a_register_that_is_reused_is_two_variables() {
        // 0: v0 = ..   1: use v0   2: v0 = ..   3: use v0
        let blocks = [one(4, vec![], vec![], 0..4)];
        let reads = vec![vec![], vec![0], vec![], vec![0]];
        let writes = vec![Some((0, false)), None, Some((0, false)), None];
        let w = build(&blocks, 0, &reads, &writes, 1, &[]);
        assert_eq!(w.count, 2);
        assert_ne!(w.read[&(1, 0)], w.read[&(3, 0)]);
        assert_eq!(w.def[0], Some(w.read[&(1, 0)]));
    }

    #[test]
    fn definitions_that_meet_at_a_use_are_one_variable() {
        // b0: if .. -> b1, b2;  b1: v0 = 1;  b2: v0 = 2;  b3: use v0
        let blocks = [
            one(4, vec![1, 2], vec![], 0..1),
            one(4, vec![3], vec![], 1..2),
            one(4, vec![3], vec![], 2..3),
            one(4, vec![], vec![], 3..4),
        ];
        let reads = vec![vec![], vec![], vec![], vec![0]];
        let writes = vec![None, Some((0, false)), Some((0, false)), None];
        let w = build(&blocks, 0, &reads, &writes, 1, &[]);
        assert_eq!(w.count, 1);
    }

    #[test]
    fn a_handler_sees_what_was_set_inside_the_block() {
        // b0: v0 = 1; v0 = 2   (handler b1)   b1: use v0
        let blocks = [one(3, vec![], vec![1], 0..2), one(3, vec![], vec![], 2..3)];
        let reads = vec![vec![], vec![], vec![0]];
        let writes = vec![Some((0, false)), Some((0, false)), None];
        let w = build(&blocks, 0, &reads, &writes, 1, &[]);
        // both values can reach the handler
        assert_eq!(w.count, 1);
    }
}
