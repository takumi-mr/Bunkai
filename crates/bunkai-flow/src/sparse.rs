//! A map from variables to shared values, for facts that hardly change from one block to the next:
//! it is kept in pieces, and a copy shares every piece until it is changed. Copying, comparing and
//! joining two of them then costs what is different, and not what is there.

use crate::ir::VarId;
use std::sync::Arc;

const SIZE: usize = 32;

#[derive(Debug, PartialEq, Eq)]
struct Piece<T> {
    /// which of the variables are there
    mask: u32,
    /// their values, in order
    values: Vec<Arc<T>>,
}

// by hand, because `T` does not have to be `Clone`
impl<T> Clone for Piece<T> {
    fn clone(&self) -> Self {
        Piece {
            mask: self.mask,
            values: self.values.clone(),
        }
    }
}

impl<T> Piece<T> {
    /// Where the value of `bit` is, or would be.
    fn rank(&self, bit: usize) -> usize {
        (self.mask & ((1 << bit) - 1)).count_ones() as usize
    }

    fn get(&self, bit: usize) -> Option<&Arc<T>> {
        (self.mask & (1 << bit) != 0).then(|| &self.values[self.rank(bit)])
    }
}

/// The variables of a [`Sparse`] that something is wanted of.
#[derive(Debug, Default)]
pub(crate) struct Mask(Vec<u32>);

impl FromIterator<VarId> for Mask {
    fn from_iter<I: IntoIterator<Item = VarId>>(vars: I) -> Self {
        let mut m = Vec::new();
        for v in vars {
            let (at, bit) = place(v);
            if m.len() <= at {
                m.resize(at + 1, 0);
            }
            m[at] |= 1 << bit;
        }
        Mask(m)
    }
}

fn place(v: VarId) -> (usize, usize) {
    (v.index() / SIZE, v.index() % SIZE)
}

/// See the module. The last piece is never missing, so that equal maps look the same.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Sparse<T> {
    pieces: Vec<Option<Arc<Piece<T>>>>,
}

impl<T> Default for Sparse<T> {
    fn default() -> Self {
        Sparse { pieces: vec![] }
    }
}

impl<T> Clone for Sparse<T> {
    fn clone(&self) -> Self {
        Sparse {
            pieces: self.pieces.clone(),
        }
    }
}

impl<T> Sparse<T> {
    pub fn get(&self, v: VarId) -> Option<&Arc<T>> {
        let (at, bit) = place(v);
        self.pieces.get(at)?.as_ref()?.get(bit)
    }

    pub fn insert(&mut self, v: VarId, value: Arc<T>) {
        *self.entry(v, || Arc::clone(&value)) = Arc::clone(&value);
    }

    /// The value of `v`, which is made when it is missing.
    pub fn entry(&mut self, v: VarId, new: impl FnOnce() -> Arc<T>) -> &mut Arc<T> {
        let (at, bit) = place(v);
        if self.pieces.len() <= at {
            self.pieces.resize_with(at + 1, || None);
        }
        let piece = Arc::make_mut(self.pieces[at].get_or_insert_with(|| {
            Arc::new(Piece {
                mask: 0,
                values: vec![],
            })
        }));
        let i = piece.rank(bit);
        if piece.mask & (1 << bit) == 0 {
            piece.mask |= 1 << bit;
            piece.values.insert(i, new());
        }
        &mut piece.values[i]
    }

    pub fn remove(&mut self, v: VarId) {
        if self.get(v).is_none() {
            return;
        }
        let (at, bit) = place(v);
        if let Some(piece) = self.pieces[at].as_mut().map(Arc::make_mut) {
            piece.values.remove(piece.rank(bit));
            piece.mask &= !(1 << bit);
        }
        if self.pieces[at].as_ref().is_some_and(|p| p.mask == 0) {
            self.pieces[at] = None;
        }
        self.trim();
    }

    /// Drops all that is not in `keep`.
    pub fn retain(&mut self, keep: &Mask) {
        for (at, slot) in self.pieces.iter_mut().enumerate() {
            let keep = keep.0.get(at).copied().unwrap_or(0);
            let Some(piece) = slot else { continue };
            if piece.mask & keep == 0 {
                *slot = None;
            } else if piece.mask & !keep != 0 {
                let piece = Arc::make_mut(piece);
                let mut bits = (0..SIZE).filter(|b| piece.mask & (1 << b) != 0);
                piece
                    .values
                    .retain(|_| bits.next().is_some_and(|b| keep & (1 << b) != 0));
                piece.mask &= keep;
            }
        }
        self.trim();
    }

    fn trim(&mut self) {
        while let Some(None) = self.pieces.last() {
            self.pieces.pop();
        }
    }

    /// Every variable gets what `join` makes of its two values. `join` gives back one of them, not
    /// a copy, when that says all.
    pub fn join(&mut self, other: &Sparse<T>, join: impl Fn(&Arc<T>, &Arc<T>) -> Arc<T>) {
        if self.pieces.len() < other.pieces.len() {
            self.pieces.resize_with(other.pieces.len(), || None);
        }
        for (mine, theirs) in self.pieces.iter_mut().zip(&other.pieces) {
            let Some(b) = theirs else { continue };
            let Some(a) = mine else {
                *mine = Some(Arc::clone(b));
                continue;
            };
            if Arc::ptr_eq(a, b) {
                continue;
            }
            let mask = a.mask | b.mask;
            let values: Vec<Arc<T>> = (0..SIZE)
                .filter(|bit| mask & (1 << bit) != 0)
                .filter_map(|bit| match (a.get(bit), b.get(bit)) {
                    (Some(x), Some(y)) if Arc::ptr_eq(x, y) => Some(Arc::clone(x)),
                    (Some(x), Some(y)) => Some(join(x, y)),
                    (x, y) => x.or(y).cloned(),
                })
                .collect();
            let is = |p: &Piece<T>| {
                p.mask == mask && p.values.iter().zip(&values).all(|(x, y)| Arc::ptr_eq(x, y))
            };
            if is(a) {
                continue;
            }
            *mine = Some(if is(b) {
                Arc::clone(b)
            } else {
                Arc::new(Piece { mask, values })
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(of: &[(u32, u32)]) -> Sparse<u32> {
        let mut m = Sparse::default();
        for (k, v) in of {
            m.insert(VarId(*k), Arc::new(*v));
        }
        m
    }

    fn max(a: &Arc<u32>, b: &Arc<u32>) -> Arc<u32> {
        Arc::clone(if a >= b { a } else { b })
    }

    #[test]
    fn values_are_found_replaced_and_removed() {
        let mut m = map(&[(0, 1), (31, 2), (32, 3), (100, 4), (5, 5), (31, 6)]);
        for (k, v) in [(0, 1), (31, 6), (32, 3), (100, 4), (5, 5)] {
            assert_eq!(m.get(VarId(k)).map(|v| **v), Some(v));
        }
        assert!(m.get(VarId(6)).is_none() && m.get(VarId(1000)).is_none());
        m.remove(VarId(100));
        m.remove(VarId(7));
        assert_eq!(m, map(&[(0, 1), (5, 5), (31, 6), (32, 3)]));
        m.retain(&[VarId(5), VarId(77)].into_iter().collect());
        assert_eq!(m, map(&[(5, 5)]));
        // pieces in the middle and at the end go away
        let mut wide = map(&[(1, 1), (40, 2), (70, 3), (71, 4), (130, 5), (200, 6)]);
        wide.retain(&[VarId(1), VarId(71)].into_iter().collect());
        assert_eq!(wide, map(&[(1, 1), (71, 4)]));
        m.retain(&Mask::default());
        assert_eq!(m, Sparse::default());
    }

    #[test]
    fn a_join_takes_both_sides_and_shares_what_is_the_same() {
        let a = map(&[(1, 1), (2, 9), (40, 4)]);
        let mut b = a.clone();
        b.insert(VarId(2), Arc::new(5));
        b.insert(VarId(70), Arc::new(7));
        let mut j = b.clone();
        j.join(&a, max);
        assert_eq!(j, map(&[(1, 1), (2, 9), (40, 4), (70, 7)]));
        // the piece of `a` holds all that the joined one does
        let same = |x: &Sparse<u32>, i: usize| {
            Arc::ptr_eq(x.pieces[i].as_ref().unwrap(), a.pieces[i].as_ref().unwrap())
        };
        assert!(same(&j, 0) && same(&j, 1));
        // the copy did not change the original
        assert_eq!(a, map(&[(1, 1), (2, 9), (40, 4)]));
    }
}
