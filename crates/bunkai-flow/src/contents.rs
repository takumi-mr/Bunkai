//! What a piece of memory holds, by byte offset: a list of ranges with the
//! labels of each. It covers all offsets, so that a read of a place that was
//! never written finds what the memory held at first.

use crate::summary::{Label, Labels, covers, unite};
use std::sync::Arc;

/// The first offset.
pub const START: i64 = i64::MIN;
/// The offset after the last one.
pub const END: i64 = i64::MAX;

/// Where it begins, and what is there.
type Range = (i64, Arc<Labels>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contents {
    /// Where each range begins (it ends where the next begins), in order. The
    /// first is [`START`], and neighbors differ.
    ranges: Vec<Range>,
}

impl Default for Contents {
    fn default() -> Self {
        Contents::holding(Labels::new())
    }
}

/// Goes on to the next place where a range of `a` or `b` begins.
fn next(a: &[Range], b: &[Range], i: &mut usize, j: &mut usize) -> bool {
    let start = |r: &[Range], k: usize| r.get(k + 1).map(|(at, _)| *at);
    let (p, q) = (start(a, *i), start(b, *j));
    let Some(at) = p.into_iter().chain(q).min() else {
        return false;
    };
    *i += usize::from(p == Some(at));
    *j += usize::from(q == Some(at));
    true
}

impl Contents {
    pub fn holding(labels: Labels) -> Contents {
        Contents {
            ranges: vec![(START, Arc::new(labels))],
        }
    }

    /// Nothing is known to be in it, at any place.
    pub fn is_empty(&self) -> bool {
        matches!(&self.ranges[..], [(_, l)] if l.is_empty())
    }

    /// The range that holds `at`.
    fn index(&self, at: i64) -> usize {
        self.ranges.partition_point(|(start, _)| *start <= at) - 1
    }

    /// The labels in `from..to`. When the place is `exact`, what a parameter's
    /// memory held at first is told apart by the offset where the place begins.
    pub fn read(&self, from: i64, to: i64, exact: bool) -> Labels {
        let mut out = Labels::new();
        for (start, labels) in &self.ranges[self.index(from)..] {
            if *start >= to && *start > from {
                break;
            }
            let read = labels.iter().map(|l| match l {
                Label::Held(i) if exact => Label::Field(*i, from),
                Label::Held(i) => Label::Param(*i),
                Label::HeldShared => Label::Shared(from),
                _ => l.clone(),
            });
            unite(&mut out, &read.collect());
        }
        out
    }

    /// Changes the labels in `from..to`, with a boundary at both ends.
    fn change(&mut self, from: i64, to: i64, f: impl Fn(&mut Arc<Labels>)) {
        if from >= to {
            return;
        }
        for at in [from, to] {
            let i = self.index(at);
            if at != END && self.ranges[i].0 != at {
                let same = Arc::clone(&self.ranges[i].1);
                self.ranges.insert(i + 1, (at, same));
            }
        }
        for (start, labels) in &mut self.ranges {
            if (from..to).contains(start) {
                f(labels);
            }
        }
        self.ranges.dedup_by(|b, a| a.1 == b.1);
    }

    /// `from..to` holds these labels and nothing else.
    pub fn replace(&mut self, from: i64, to: i64, labels: &Labels) {
        let new = Arc::new(labels.clone());
        self.change(from, to, |l| *l = Arc::clone(&new));
    }

    /// `from..to` may hold these labels as well.
    pub fn add(&mut self, from: i64, to: i64, labels: &Labels) {
        if labels.is_empty() {
            return;
        }
        self.change(from, to, |l| {
            if !covers(l, labels) {
                unite(Arc::make_mut(l), labels);
            }
        });
    }

    /// This says all that `other` says.
    pub(crate) fn covers(&self, other: &Contents) -> bool {
        let (a, b) = (&self.ranges, &other.ranges);
        let (mut i, mut j) = (0, 0);
        loop {
            if !Arc::ptr_eq(&a[i].1, &b[j].1) && !covers(&a[i].1, &b[j].1) {
                return false;
            }
            if !next(a, b, &mut i, &mut j) {
                return true;
            }
        }
    }

    /// Every place may hold what it holds here or in `other`.
    pub fn join(&mut self, other: &Contents) {
        if self == other {
            return;
        }
        let (a, b) = (&self.ranges, &other.ranges);
        let mut out: Vec<Range> = Vec::with_capacity(a.len().max(b.len()));
        let (mut i, mut j) = (0, 0);
        loop {
            let (x, y) = (&a[i].1, &b[j].1);
            let at = a[i].0.max(b[j].0);
            // most sets are shared, or hold the other
            let both = if Arc::ptr_eq(x, y) || covers(x, y) {
                Arc::clone(x)
            } else if covers(y, x) {
                Arc::clone(y)
            } else {
                let mut both = (**x).clone();
                unite(&mut both, y);
                Arc::new(both)
            };
            if out.last().is_none_or(|(_, last)| *last != both) {
                out.push((at, both));
            }
            if !next(a, b, &mut i, &mut j) {
                break;
            }
        }
        self.ranges = out;
    }

    /// The ranges, as `(from, to, labels)`.
    pub fn ranges(&self) -> impl Iterator<Item = (i64, i64, &Labels)> {
        self.ranges.iter().enumerate().map(|(i, (from, l))| {
            let to = self.ranges.get(i + 1).map_or(END, |(next, _)| *next);
            (*from, to, &**l)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(name: &str) -> Labels {
        Labels::from([Label::Origin(name.into())])
    }

    #[test]
    fn a_write_changes_its_range_only() {
        let mut c = Contents::holding(o("first"));
        c.replace(8, 16, &o("a"));
        assert_eq!(c.read(0, 8, true), o("first"));
        assert_eq!(c.read(8, 9, true), o("a"));
        assert_eq!(c.read(16, 17, true), o("first"));
        let both = Labels::from([Label::Origin("first".into()), Label::Origin("a".into())]);
        assert_eq!(c.read(0, 16, true), both);
        // the second write splits the first
        c.replace(10, 12, &Labels::new());
        assert_eq!(c.read(10, 12, true), Labels::new());
        assert_eq!(c.read(12, 13, true), o("a"));
        c.replace(START, END, &o("b"));
        assert_eq!(c, Contents::holding(o("b")));
    }

    #[test]
    fn a_join_keeps_both_sides() {
        let mut a = Contents::holding(Labels::new());
        a.replace(0, 8, &o("a"));
        let mut b = Contents::holding(Labels::new());
        b.replace(4, 12, &o("b"));
        a.join(&b);
        assert_eq!(a.read(0, 4, true), o("a"));
        assert_eq!(a.read(4, 8, true).len(), 2);
        assert_eq!(a.read(8, 12, true), o("b"));
        assert!(a.read(12, 99, true).is_empty() && a.read(-9, 0, true).is_empty());
    }

    #[test]
    fn what_a_parameter_points_at_is_known_by_its_offset() {
        let c = Contents::holding(Labels::from([Label::Held(1)]));
        assert_eq!(c.read(8, 16, true), Labels::from([Label::Field(1, 8)]));
        assert_eq!(c.read(8, 16, false), Labels::from([Label::Param(1)]));
        let g = Contents::holding(Labels::from([Label::HeldShared]));
        assert_eq!(g.read(64, 72, true), Labels::from([Label::Shared(64)]));
    }
}
