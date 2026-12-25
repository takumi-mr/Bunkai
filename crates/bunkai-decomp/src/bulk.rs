//! Copies and fills of memory that compilers write as one move after the other.
//!
//! ```text
//! v1 = *(int128_u *)&return_catch;                   memcpy((char *)frame + 0x1d0, &return_catch, 0xc8);
//! v2 = *(int128_u *)((char *)&return_catch + 0x10);
//! *(int128_u *)((char *)frame + 0x1d0) = v1;
//! ..
//! ```
//!
//! The moves of one block that go on where another one ends become a call where the last of them
//! was. Nothing between the first and the last may touch the memory: what does ends the run. A
//! copy to a place that overlaps where it comes from stays as it is, as far as that is known.

use crate::ast::Ty;
use crate::ir::{Block, Func, Inst, Op, Term, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

/// The least number of bytes to be filled, and of a copy without a move of 16 bytes: less may be
/// single fields. Zeros of 16 bytes on their own are taken for two of them.
const LEAST: i128 = 24;
const LEAST_OF_WORDS: i128 = 32;

/// Something that is an address and is known no better.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Root {
    Frame,
    Global(String),
    /// global variables that are named after their address, which is the offset
    Image,
    /// what the function was given: never its own frame
    Parameter(String),
    Local(String),
}

/// Bytes of memory from a root on.
#[derive(Debug, Clone, PartialEq)]
struct Place {
    root: Root,
    at: Range<i128>,
}

impl Place {
    fn meets(&self, other: &Place) -> bool {
        if self.root == other.root {
            return self.at.start < other.at.end && other.at.start < self.at.end;
        }
        let mut two = [&self.root, &other.root];
        two.sort();
        // the frame and each global are objects of their own
        !matches!(
            two,
            [
                Root::Frame,
                Root::Global(_) | Root::Image | Root::Parameter(_)
            ] | [Root::Global(_), Root::Global(_) | Root::Image]
        )
    }
}

/// What a run puts into its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum From {
    /// the root they are read from, and how much further that is than where they go
    Copy(Root, i128),
    Fill(u8),
}

/// One store.
struct Piece {
    to: Place,
    /// the load of the value, and what it reads
    load: Option<(usize, Place)>,
    store: usize,
}

struct Pass<'a> {
    params: HashSet<&'a str>,
    defs: HashMap<&'a str, &'a Inst>,
    uses: HashMap<&'a str, usize>,
    /// of this block
    index: HashMap<&'a str, usize>,
}

impl Pass<'_> {
    fn root(&self, v: &Value) -> Option<(Root, i128)> {
        let (mut v, mut at) = (v, 0i128);
        loop {
            if let Some(address) = crate::structure::address(v) {
                return Some((Root::Image, at + i128::from(address)));
            }
            let name = match v {
                Value::Global(g) => return Some((Root::Global(g.clone()), at)),
                Value::GlobalOff(g, k) => {
                    return Some((Root::Global(g.clone()), at + i128::from(*k)));
                }
                Value::Local(name) => name,
                _ => return None,
            };
            let step = self.defs.get(name.as_str()).and_then(|i| match &i.op {
                Op::Gep { ptr, idx } if i.opty == Ty::Int(8) => match idx.as_slice() {
                    [Value::Int(k)] => Some((ptr, *k)),
                    _ => None,
                },
                Op::Bin {
                    op,
                    a,
                    b: Value::Int(k),
                } if op == "add" => Some((a, *k)),
                Op::Cast { op, v } if op == "inttoptr" || op == "ptrtoint" => Some((v, 0)),
                Op::Copy(v) => Some((v, 0)),
                _ => None,
            });
            match step {
                Some((next, k)) => (v, at) = (next, at + k),
                None if name == "frame" => return Some((Root::Frame, at)),
                None if self.params.contains(name.as_str()) => {
                    return Some((Root::Parameter(name.clone()), at));
                }
                None => return Some((Root::Local(name.clone()), at)),
            }
        }
    }

    fn place(&self, ptr: &Value, ty: &Ty) -> Option<Place> {
        let (root, at) = self.root(ptr)?;
        let bytes = i128::from(ty.bits().div_ceil(8));
        Some(Place {
            root,
            at: at..at + bytes,
        })
    }

    /// The store `i` as a part of a run.
    fn piece(&self, b: &Block, i: usize) -> Option<(From, Piece)> {
        let Op::Store { val, ptr } = &b.insts[i].op else {
            return None;
        };
        let ty = &b.insts[i].opty;
        if !matches!(ty, Ty::Int(8 | 16 | 32 | 64 | 128)) {
            return None;
        }
        let to = self.place(ptr, ty)?;
        let name = match val {
            Value::Int(0) => {
                let piece = Piece {
                    to,
                    load: None,
                    store: i,
                };
                return Some((From::Fill(0), piece));
            }
            Value::Local(name) => name.as_str(),
            _ => return None,
        };
        let at = *self.index.get(name)?;
        let Op::Load { ptr } = &b.insts[at].op else {
            return None;
        };
        let of = self.place(ptr, &b.insts[at].ty)?;
        let from = From::Copy(of.root.clone(), of.at.start - to.at.start);
        let piece = Piece {
            to,
            load: Some((at, of)),
            store: i,
        };
        (at < i && b.insts[at].ty == *ty).then_some((from, piece))
    }

    /// May the `pieces` all happen where the last of them does?
    fn moves(&self, b: &Block, pieces: &[&Piece]) -> bool {
        let own: HashSet<usize> = pieces
            .iter()
            .flat_map(|p| [Some(p.store), p.load.as_ref().map(|l| l.0)])
            .flatten()
            .collect();
        let (Some(&first), Some(&last)) = (own.iter().min(), own.iter().max()) else {
            return false;
        };
        (first..last).filter(|i| !own.contains(i)).all(|i| {
            let (place, writes) = match &b.insts[i].op {
                Op::Load { ptr } => (self.place(ptr, &b.insts[i].ty), false),
                Op::Store { ptr, .. } => (self.place(ptr, &b.insts[i].opty), true),
                Op::Call { callee, .. } => return is_pure(callee),
                Op::Other(_) => return false,
                _ => return true,
            };
            let Some(place) = place else { return false };
            pieces.iter().all(|p| {
                // what was done before `i` comes after it now
                let read = p.load.as_ref().filter(|l| l.0 < i && writes);
                let moved = p.store < i && place.meets(&p.to);
                !moved && read.is_none_or(|(_, of)| !place.meets(of))
            })
        })
    }

    /// The runs of one block, as (what, pieces in the order of their addresses).
    fn runs(&self, b: &Block) -> Vec<(From, Vec<Piece>)> {
        let mut by_kind: BTreeMap<(Root, From), Vec<Piece>> = BTreeMap::new();
        for i in 0..b.insts.len() {
            if let Some((from, piece)) = self.piece(b, i) {
                let key = (piece.to.root.clone(), from);
                by_kind.entry(key).or_default().push(piece);
            }
        }
        let mut out = vec![];
        for ((_, from), mut pieces) in by_kind {
            while !pieces.is_empty() {
                // as many as can go to one place
                let mut n = 1;
                while n < pieces.len() && self.moves(b, &pieces[..=n].iter().collect::<Vec<_>>()) {
                    n += 1;
                }
                let rest = pieces.split_off(n);
                pieces.sort_by_key(|p| p.to.at.start);
                let mut run: Vec<Piece> = vec![];
                for p in std::mem::replace(&mut pieces, rest) {
                    if run.last().is_some_and(|l| l.to.at.end != p.to.at.start) {
                        out.push((from.clone(), std::mem::take(&mut run)));
                    }
                    run.push(p);
                }
                out.push((from.clone(), run));
            }
        }
        out.retain(|(from, run)| {
            self.is_run(from, run) && self.moves(b, &run.iter().collect::<Vec<_>>())
        });
        out
    }

    fn is_run(&self, from: &From, run: &[Piece]) -> bool {
        let bytes: i128 = run.iter().map(|p| p.to.at.end - p.to.at.start).sum();
        let wide = run.iter().any(|p| p.to.at.end - p.to.at.start == 16);
        let words = run.iter().all(|p| p.to.at.end - p.to.at.start == 8);
        let least = match from {
            From::Copy(..) if words => LEAST_OF_WORDS,
            From::Copy(..) if wide => 16,
            _ if wide => LEAST,
            _ => return false,
        };
        let apart = match (from, run) {
            (From::Copy(root, by), [first, ..]) => {
                *root != first.to.root || by.unsigned_abs() >= bytes.unsigned_abs()
            }
            _ => true,
        };
        bytes >= least && apart
    }
}

/// The store of 16 bytes of zeros as one of two numbers.
fn two_zeros(store: &Inst, name: &str) -> Vec<Inst> {
    let Op::Store { ptr, .. } = &store.op else {
        return vec![store.clone()];
    };
    let place = Inst {
        dest: Some(name.to_string()),
        ty: Ty::Ptr,
        opty: Ty::Int(8),
        op: Op::Gep {
            ptr: ptr.clone(),
            idx: vec![Value::Int(8)],
        },
        loc: store.loc,
    };
    let zero = |ptr: Value| Inst {
        opty: Ty::Int(64),
        op: Op::Store {
            val: Value::Int(0),
            ptr,
        },
        ..store.clone()
    };
    let next = zero(Value::Local(name.to_string()));
    vec![zero(ptr.clone()), place, next]
}

/// Is it a computation, without an effect on memory?
fn is_pure(callee: &Value) -> bool {
    const MEMORY: [&str; 6] = ["mem", "va", "stack", "masked", "prefetch", "trap"];
    let Value::Global(g) = callee else {
        return false;
    };
    g.strip_prefix("llvm.")
        .is_some_and(|g| !MEMORY.iter().any(|m| g.starts_with(m)))
}

/// `f` with calls in the place of its runs of moves (`None`: it has none).
pub(crate) fn gather(f: &Func) -> Option<Func> {
    // the library's own: they would call themselves
    if f.name.contains("mem") {
        return None;
    }
    let all = || f.blocks.iter().flat_map(|b| &b.insts);
    let stores = all().filter(|i| matches!(&i.op, Op::Store { .. }) && i.opty.bits() >= 64);
    if stores.count() < 2 {
        return None;
    }
    let mut uses: HashMap<&str, usize> = HashMap::new();
    let ends = f.blocks.iter().filter_map(|b| match &b.term {
        Term::CondBr(v, ..) | Term::Ret(Some(v)) | Term::Switch { v, .. } => Some(v),
        _ => None,
    });
    for v in all().flat_map(|i| i.op.values()).chain(ends) {
        if let Value::Local(n) = v {
            *uses.entry(n).or_default() += 1;
        }
    }
    let mut pass = Pass {
        params: f.params.iter().map(|p| p.0.as_str()).collect(),
        defs: all()
            .filter_map(|i| Some((i.dest.as_deref()?, i)))
            .collect(),
        uses,
        index: HashMap::new(),
    };
    let mut new: Option<Func> = None;
    let mut lost: HashSet<&str> = HashSet::new();
    for (k, b) in f.blocks.iter().enumerate() {
        pass.index = (b.insts.iter().enumerate())
            .filter_map(|(k, i)| Some((i.dest.as_deref()?, k)))
            .collect();
        let runs = pass.runs(b);
        let zeros = |i: &Inst| {
            i.opty == Ty::Int(128)
                && matches!(
                    &i.op,
                    Op::Store {
                        val: Value::Int(0),
                        ..
                    }
                )
        };
        if runs.is_empty() && !b.insts.iter().any(zeros) {
            continue;
        }
        let mut gone: HashSet<usize> = HashSet::new();
        let mut calls: HashMap<usize, Inst> = HashMap::new();
        for (from, run) in runs {
            let pointer = |i: usize| match &b.insts[i].op {
                Op::Store { ptr, .. } | Op::Load { ptr } => ptr.clone(),
                _ => Value::Undef,
            };
            let bytes = run.iter().map(|p| p.to.at.end - p.to.at.start).sum();
            let to = pointer(run[0].store);
            let (name, second) = match from {
                From::Copy(..) => ("memcpy", pointer(run[0].load.as_ref().map_or(0, |l| l.0))),
                From::Fill(byte) => ("memset", Value::Int(byte.into())),
            };
            let last = run.iter().map(|p| p.store).max().unwrap_or(0);
            let first = run.iter().map(|p| p.store).min().unwrap_or(0);
            calls.insert(
                last,
                Inst {
                    dest: None,
                    ty: Ty::Void,
                    opty: Ty::Void,
                    op: Op::Call {
                        callee: Value::Global(name.into()),
                        args: vec![to, second, Value::Int(bytes)],
                    },
                    loc: b.insts[first].loc,
                },
            );
            for p in run {
                gone.insert(p.store);
                // (one that something else needs as well stays where it is)
                let single = |i: usize| pass.uses[b.insts[i].dest.as_deref().unwrap_or("")] == 1;
                if let Some((load, _)) = p.load.filter(|l| single(l.0)) {
                    gone.insert(load);
                    lost.extend(b.insts[load].dest.as_deref());
                }
            }
        }
        let block = &mut new.get_or_insert_with(|| f.clone()).blocks[k];
        block.insts = std::mem::take(&mut block.insts)
            .into_iter()
            .enumerate()
            .flat_map(|(i, inst)| match calls.remove(&i) {
                None if gone.contains(&i) => vec![],
                None if zeros(&inst) => two_zeros(&inst, &format!("zero.{}.{i}", b.label)),
                None => vec![inst],
                Some(call) => vec![call],
            })
            .collect();
    }
    for b in new.iter_mut().flat_map(|f| &mut f.blocks) {
        let named = |i: &Inst| matches!(&i.op, Op::Dbg { v: Value::Local(n), .. } if lost.contains(n.as_str()));
        b.insts.retain(|i| !named(i));
    }
    new
}
