//! Control flow graph analysis: dominators, post-dominators, natural loops.

use std::collections::BTreeMap;

pub struct Cfg {
    pub n: usize,
    pub succs: Vec<Vec<usize>>,
    pub preds: Vec<Vec<usize>>,
    /// position in reverse postorder; `usize::MAX` when unreachable from the entry (block 0)
    pub rpo_idx: Vec<usize>,
    pub idom: Vec<Option<usize>>,
    /// immediate post-dominator; `None` for the exits and for blocks that cannot reach one
    pub ipdom: Vec<Option<usize>>,
    /// loop header -> blocks of the natural loop (all back edges to the header merged)
    pub loops: BTreeMap<usize, Vec<bool>>,
}

fn reverse_postorder(n: usize, root: usize, succs: &dyn Fn(usize) -> Vec<usize>) -> Vec<usize> {
    let mut seen = vec![false; n];
    let mut post = vec![];
    let mut stack = vec![(root, succs(root), 0usize)];
    seen[root] = true;
    while let Some((b, ss, i)) = stack.last_mut() {
        if let Some(&s) = ss.get(*i) {
            *i += 1;
            if !seen[s] {
                seen[s] = true;
                let next = succs(s);
                stack.push((s, next, 0));
            }
        } else {
            post.push(*b);
            stack.pop();
        }
    }
    post.reverse();
    post
}

/// Cooper, Harvey and Kennedy: "A Simple, Fast Dominance Algorithm".
fn idoms(
    n: usize,
    root: usize,
    rpo: &[usize],
    preds: &dyn Fn(usize) -> Vec<usize>,
) -> Vec<Option<usize>> {
    let mut pos = vec![usize::MAX; n];
    for (i, &b) in rpo.iter().enumerate() {
        pos[b] = i;
    }
    let mut idom: Vec<Option<usize>> = vec![None; n];
    idom[root] = Some(root);
    let mut changed = true;
    while changed {
        changed = false;
        for &b in rpo.iter().skip(1) {
            let mut new: Option<usize> = None;
            for p in preds(b) {
                if idom[p].is_none() {
                    continue;
                }
                new = Some(match new {
                    None => p,
                    Some(mut q) => {
                        let mut a = p;
                        while a != q {
                            while pos[a] > pos[q] {
                                a = idom[a].unwrap();
                            }
                            while pos[q] > pos[a] {
                                q = idom[q].unwrap();
                            }
                        }
                        a
                    }
                });
            }
            if new != idom[b] {
                idom[b] = new;
                changed = true;
            }
        }
    }
    idom
}

impl Cfg {
    pub fn new(succs: &[Vec<usize>]) -> Cfg {
        Cfg::rooted(succs, 0)
    }

    /// Like [`Cfg::new`], with `root` as the entry: only what it reaches is analysed.
    pub fn rooted(succs: &[Vec<usize>], root: usize) -> Cfg {
        Cfg::with_dead_ends(succs, root, &[])
    }

    /// Like [`Cfg::rooted`], where the blocks marked in `dead` end in code that is never
    /// reached (a call that does not return). Post-dominance looks only at the other
    /// exits, so that a branch whose one side ends there still has a merge: the
    /// `if (p == 0) { abort(); }` before the code both sides lead to. When every exit is
    /// dead, they all count.
    pub fn with_dead_ends(succs: &[Vec<usize>], root: usize, dead: &[bool]) -> Cfg {
        let n = succs.len();
        let mut preds = vec![vec![]; n];
        for (u, ss) in succs.iter().enumerate() {
            for &v in ss {
                preds[v].push(u);
            }
        }
        let mut c = Cfg {
            n,
            succs: succs.to_vec(),
            preds,
            rpo_idx: vec![usize::MAX; n],
            idom: vec![None; n],
            ipdom: vec![None; n],
            loops: BTreeMap::new(),
        };
        if n == 0 {
            return c;
        }
        let rpo = reverse_postorder(n, root, &|b| succs[b].clone());
        for (i, &b) in rpo.iter().enumerate() {
            c.rpo_idx[b] = i;
        }
        c.idom = idoms(n, root, &rpo, &|b| {
            c.preds[b]
                .iter()
                .copied()
                .filter(|p| c.rpo_idx[*p] != usize::MAX)
                .collect()
        });

        // post-dominators on the reversed graph with a virtual exit `n`
        let all_exits: Vec<usize> = (0..n)
            .filter(|&b| succs[b].is_empty() && c.rpo_idx[b] != usize::MAX)
            .collect();
        let is_dead = |b: usize| dead.get(b).copied().unwrap_or(false);
        let live: Vec<usize> = all_exits.iter().copied().filter(|&b| !is_dead(b)).collect();
        let exits = if live.is_empty() { all_exits } else { live };
        let rsucc = |b: usize| -> Vec<usize> {
            if b == n {
                exits.clone()
            } else {
                c.preds[b]
                    .iter()
                    .copied()
                    .filter(|p| c.rpo_idx[*p] != usize::MAX)
                    .collect()
            }
        };
        let rrpo = reverse_postorder(n + 1, n, &rsucc);
        let rpred = |b: usize| -> Vec<usize> {
            let mut v = c.succs[b].clone();
            if exits.contains(&b) {
                v.push(n);
            }
            v
        };
        let pd = idoms(n + 1, n, &rrpo, &rpred);
        for (slot, p) in c.ipdom.iter_mut().zip(&pd) {
            *slot = p.filter(|&p| p != n);
        }

        // natural loops
        let mut loops: BTreeMap<usize, Vec<bool>> = BTreeMap::new();
        for (u, out) in succs.iter().enumerate() {
            if c.rpo_idx[u] == usize::MAX {
                continue;
            }
            for &h in out {
                if c.dominates(h, u) {
                    let body = loops.entry(h).or_insert_with(|| vec![false; n]);
                    body[h] = true;
                    let mut work = vec![u];
                    while let Some(x) = work.pop() {
                        if body[x] {
                            continue;
                        }
                        body[x] = true;
                        work.extend(
                            c.preds[x]
                                .iter()
                                .copied()
                                .filter(|p| c.rpo_idx[*p] != usize::MAX),
                        );
                    }
                }
            }
        }
        c.loops = loops;
        c
    }

    pub fn dominates(&self, a: usize, mut b: usize) -> bool {
        loop {
            if a == b {
                return true;
            }
            match self.idom[b] {
                Some(p) if p != b => b = p,
                _ => return false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diamond_and_loop() {
        // 0 -> 1, 2 ; 1 -> 3 ; 2 -> 3 ; 3 -> 4 ; 4 -> 3, 5
        let c = Cfg::new(&[vec![1, 2], vec![3], vec![3], vec![4], vec![3, 5], vec![]]);
        assert_eq!(c.idom[3], Some(0));
        assert_eq!(c.ipdom[0], Some(3));
        assert_eq!(c.ipdom[3], Some(4));
        assert_eq!(c.ipdom[4], Some(5));
        assert_eq!(c.ipdom[5], None);
        let body = &c.loops[&3];
        assert_eq!(body.iter().filter(|b| **b).count(), 2);
        assert!(body[3] && body[4]);
    }

    #[test]
    fn a_dead_end_does_not_hide_the_merge() {
        // 0 -> 1, 3 ; 1 -> 2, 3 ; 2 dead (abort) ; 3 returns
        let succs = [vec![1, 3], vec![2, 3], vec![], vec![]];
        assert_eq!(Cfg::new(&succs).ipdom[0], None);
        let c = Cfg::with_dead_ends(&succs, 0, &[false, false, true, false]);
        assert_eq!(c.ipdom[0], Some(3));
        assert_eq!(c.ipdom[1], Some(3));
        assert_eq!(c.ipdom[2], None);
        // with only dead ends, they count
        let c = Cfg::with_dead_ends(&[vec![1, 2], vec![], vec![]], 0, &[false, true, true]);
        assert_eq!(c.ipdom[0], None);
        assert_eq!(c.ipdom[1], None);
    }
}
