//! The type of each variable, from the instructions that define and use it.

use super::decode::Op;
use super::types::{T, element};
use super::webs::Webs;
use crate::types as desc;
use bunkai_core::dex::Dex;
use std::collections::HashMap;

/// A call as far as typing goes.
#[derive(Clone)]
pub(super) struct Sig {
    /// (first register, descriptor) of the receiver and the arguments in order
    pub args: Vec<(u16, String)>,
    pub ret: String,
}

struct Infer<'a> {
    group: Vec<usize>,
    ty: Vec<T>,
    webs: &'a Webs,
}

impl Infer<'_> {
    fn find(&mut self, mut x: usize) -> usize {
        while self.group[x] != x {
            self.group[x] = self.group[self.group[x]];
            x = self.group[x];
        }
        x
    }

    fn unify(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        if a != b {
            let t = self.ty[a].join(&self.ty[b]);
            self.group[b] = a;
            self.ty[a] = t;
        }
    }

    fn def(&mut self, web: usize, t: T) {
        let r = self.find(web);
        self.ty[r] = self.ty[r].join(&t);
    }

    fn want(&mut self, web: usize, t: T) {
        let r = self.find(web);
        self.ty[r] = self.ty[r].refine(&t);
    }

    fn get(&mut self, web: usize) -> T {
        let r = self.find(web);
        self.ty[r].clone()
    }

    fn read(&self, i: usize, reg: u16) -> Option<usize> {
        self.webs.read.get(&(i, reg)).copied()
    }
}

/// `and`, `or` and `xor` of `int`: they take the type of their operands (`boolean` too).
fn bitwise(op: u8) -> bool {
    arithmetic(op).is_some_and(|a| a.0 == 0 && (5..=7).contains(&a.1))
        || literal_op(op).is_some_and(|l| (5..=7).contains(&l.0))
}

/// The kind of arithmetic of an opcode of the binary families: 0 int, 1 long, 2 float,
/// 3 double; and which operation (add, sub, mul, div, rem, and, or, xor, shl, shr, ushr).
pub(super) fn arithmetic(op: u8) -> Option<(u8, u8, bool)> {
    let (base, two) = match op {
        0x90..=0xaf => (op - 0x90, false),
        0xb0..=0xcf => (op - 0xb0, true),
        _ => return None,
    };
    Some(match base {
        0..=10 => (0, base, two),
        11..=21 => (1, base - 11, two),
        22..=26 => (2, base - 22, two),
        _ => (3, base - 27, two),
    })
}

fn kind_type(kind: u8) -> T {
    [T::Int, T::Long, T::Float, T::Double][usize::from(kind)].clone()
}

/// The literal forms: the operation (as for [`arithmetic`]) and whether the literal is the
/// first operand (`rsub`).
pub(super) fn literal_op(op: u8) -> Option<(u8, bool)> {
    Some(match op {
        0xd0 | 0xd8 => (0, false),
        0xd1 | 0xd9 => (1, true),
        0xd2 | 0xda => (2, false),
        0xd3 | 0xdb => (3, false),
        0xd4 | 0xdc => (4, false),
        0xd5 | 0xdd => (5, false),
        0xd6 | 0xde => (6, false),
        0xd7 | 0xdf => (7, false),
        0xe0 => (8, false),
        0xe1 => (9, false),
        0xe2 => (10, false),
        _ => return None,
    })
}

/// One type per variable.
pub(super) fn run(
    dex: &Dex,
    ops: &[Op],
    sigs: &[Option<Sig>],
    webs: &Webs,
    ret: &str,
    caught: &HashMap<u64, String>,
    params: &[(usize, String)],
) -> Vec<T> {
    let mut s = Infer {
        group: (0..webs.count).collect(),
        ty: vec![T::Unknown; webs.count],
        webs,
    };
    let defw = |i: usize| webs.def[i];
    // what the value that move-result takes is
    let previous = |i: usize| (i > 0).then(|| i - 1);

    // variables that are one: copies, and the bitwise operations that keep a type
    for (i, o) in ops.iter().enumerate() {
        let Some(d) = defw(i) else {
            continue;
        };
        match o.op {
            0x01..=0x09 => {
                if let Some(a) = s.read(i, o.b) {
                    s.unify(d, a);
                }
            }
            _ if bitwise(o.op) => {
                let (x, y) = match o.op {
                    0x90..=0xaf => (o.b, Some(o.c)),
                    0xb0..=0xcf => (o.a, Some(o.b)),
                    _ => (o.b, None),
                };
                for reg in std::iter::once(x).chain(y) {
                    if let Some(a) = s.read(i, reg) {
                        s.unify(d, a);
                    }
                }
            }
            _ => {}
        }
    }
    for (k, t) in params {
        s.def(*k, T::of(t));
    }

    // definitions
    for (i, o) in ops.iter().enumerate() {
        let Some(d) = defw(i) else { continue };
        let op = o.op;
        match op {
            0x12..=0x15 => s.def(d, if o.lit == 0 { T::Zero } else { T::Narrow }),
            0x16..=0x19 => s.def(d, T::Wide),
            0x1a | 0x1b => s.def(d, T::Ref(desc::STRING.into())),
            0x1c => s.def(d, T::Ref("Ljava/lang/Class;".into())),
            0xfe => s.def(d, T::Ref("Ljava/lang/invoke/MethodHandle;".into())),
            0xff => s.def(d, T::Ref("Ljava/lang/invoke/MethodType;".into())),
            0x0a..=0x0c => {
                let t = previous(i)
                    .and_then(|p| match ops[p].op {
                        0x24 | 0x25 => dex.type_name(ops[p].idx).map(|t| T::of(&t)),
                        _ => sigs[p].as_ref().map(|g| T::of(&g.ret)),
                    })
                    .unwrap_or(match op {
                        0x0a => T::Narrow,
                        0x0b => T::Wide,
                        _ => T::Ref(desc::OBJECT.into()),
                    });
                s.def(d, t);
            }
            0x0d => {
                let t = caught
                    .get(&o.addr)
                    .cloned()
                    .unwrap_or_else(|| "Ljava/lang/Throwable;".into());
                s.def(d, T::Ref(t));
            }
            0x1f | 0x22 | 0x23 => {
                if let Some(t) = dex.type_name(o.idx) {
                    s.def(d, T::of(&t));
                }
            }
            0x20 => s.def(d, T::Bool),
            0x21 => s.def(d, T::Int),
            0x2d..=0x31 => s.def(d, T::Int),
            0x44..=0x46 => {
                let w = match op {
                    0x44 => T::Narrow,
                    0x45 => T::Wide,
                    _ => T::Ref(desc::OBJECT.into()),
                };
                s.def(d, w);
            }
            0x47 => s.def(d, T::Bool),
            0x48 => s.def(d, T::Byte),
            0x49 => s.def(d, T::Char),
            0x4a => s.def(d, T::Short),
            0x52..=0x58 | 0x60..=0x66 => {
                if let Some((_, _, ty)) = dex.field_parts(o.idx) {
                    s.def(d, T::of(&ty));
                }
            }
            0x7b | 0x7c => s.def(d, T::Int),
            0x7d | 0x7e => s.def(d, T::Long),
            0x7f => s.def(d, T::Float),
            0x80 => s.def(d, T::Double),
            0x81 | 0x88 => s.def(d, T::Long),
            0x82 | 0x85 | 0x8c => s.def(d, T::Float),
            0x83 | 0x86 | 0x89 => s.def(d, T::Double),
            0x84 | 0x87 | 0x8a => s.def(d, T::Int),
            0x8b => s.def(d, T::Long),
            0x8d => s.def(d, T::Byte),
            0x8e => s.def(d, T::Char),
            0x8f => s.def(d, T::Short),
            _ => {
                if let Some((kind, k, _)) = arithmetic(op) {
                    if !bitwise(op) || kind != 0 {
                        s.def(d, kind_type(kind));
                    }
                    let _ = k;
                } else if literal_op(op).is_some() && !bitwise(op) {
                    s.def(d, T::Int);
                }
            }
        }
    }

    // uses
    for (i, o) in ops.iter().enumerate() {
        let op = o.op;
        let r = |s: &Infer, reg: u16| s.read(i, reg);
        match op {
            0x0f => {
                if let Some(a) = r(&s, o.a) {
                    s.want(a, T::of(ret));
                }
            }
            0x10 => {
                if let Some(a) = r(&s, o.a) {
                    s.want(a, T::of(ret));
                }
            }
            0x11 => {
                if let Some(a) = r(&s, o.a) {
                    s.want(a, T::of(ret));
                }
            }
            0x1d | 0x1e => {
                if let Some(a) = r(&s, o.a) {
                    s.want(a, T::Ref(desc::OBJECT.into()));
                }
            }
            0x27 => {
                if let Some(a) = r(&s, o.a) {
                    s.want(a, T::Ref("Ljava/lang/Throwable;".into()));
                }
            }
            0x2d..=0x31 => {
                let t = match op {
                    0x2d | 0x2e => T::Float,
                    0x31 => T::Long,
                    _ => T::Double,
                };
                for reg in [o.b, o.c] {
                    if let Some(a) = r(&s, reg) {
                        s.want(a, t.clone());
                    }
                }
            }
            0x32 | 0x33 => {
                if let (Some(a), Some(b)) = (r(&s, o.a), r(&s, o.b)) {
                    s.unify(a, b);
                }
            }
            0x34..=0x37 => {
                for reg in [o.a, o.b] {
                    if let Some(a) = r(&s, reg) {
                        s.want(a, T::Int);
                    }
                }
            }
            0x3a..=0x3d => {
                if let Some(a) = r(&s, o.a) {
                    s.want(a, T::Int);
                }
            }
            0x2b | 0x2c => {
                if let Some(a) = r(&s, o.a) {
                    s.want(a, T::Int);
                }
            }
            0x23 => {
                if let Some(a) = r(&s, o.b) {
                    s.want(a, T::Int);
                }
            }
            0x52..=0x58 => {
                if let (Some(a), Some((class, _, _))) = (r(&s, o.b), dex.field_parts(o.idx)) {
                    s.want(a, T::Ref(class));
                }
            }
            0x59..=0x5f => {
                if let Some((class, _, ty)) = dex.field_parts(o.idx) {
                    if let Some(a) = r(&s, o.a) {
                        s.want(a, T::of(&ty));
                    }
                    if let Some(a) = r(&s, o.b) {
                        s.want(a, T::Ref(class));
                    }
                }
            }
            0x67..=0x6d => {
                if let (Some(a), Some((_, _, ty))) = (r(&s, o.a), dex.field_parts(o.idx)) {
                    s.want(a, T::of(&ty));
                }
            }
            0x6e..=0x78 | 0xfa..=0xfd => {
                if let Some(g) = &sigs[i] {
                    for (reg, d) in &g.args {
                        if let Some(a) = r(&s, *reg) {
                            s.want(a, T::of(d));
                        }
                    }
                }
            }
            0x44..=0x51 => {
                // the index is an int
                if let Some(a) = r(&s, o.c) {
                    s.want(a, T::Int);
                }
            }
            0x7b..=0x8f => {
                let t = match op {
                    0x7b | 0x7c | 0x81..=0x83 => T::Int,
                    0x7d | 0x7e | 0x84..=0x86 => T::Long,
                    0x7f | 0x87..=0x89 => T::Float,
                    0x80 | 0x8a..=0x8c => T::Double,
                    _ => T::Int,
                };
                if let Some(a) = r(&s, o.b) {
                    s.want(a, t);
                }
            }
            _ => {
                if let Some((kind, k, two)) = arithmetic(op) {
                    let both = !bitwise(op);
                    let (x, y) = if two { (o.a, o.b) } else { (o.b, o.c) };
                    if both {
                        if let Some(a) = r(&s, x) {
                            s.want(a, kind_type(kind));
                        }
                        // the amount of a shift is always an int
                        let ty = if kind == 1 && k >= 8 {
                            T::Int
                        } else {
                            kind_type(kind)
                        };
                        if let Some(b) = r(&s, y) {
                            s.want(b, ty);
                        }
                    }
                } else if literal_op(op).is_some()
                    && !bitwise(op)
                    && let Some(a) = r(&s, o.b)
                {
                    s.want(a, T::Int);
                }
            }
        }
    }

    // what is read from or written to an array has the element type of the array
    for _ in 0..3 {
        for (i, o) in ops.iter().enumerate() {
            let op = o.op;
            match op {
                0x44..=0x4a => {
                    let (Some(d), Some(arr)) = (defw(i), s.read(i, o.b)) else {
                        continue;
                    };
                    if let T::Ref(a) = s.get(arr)
                        && let Some(e) = element(&a)
                    {
                        s.def(d, T::of(e));
                    }
                }
                0x4b..=0x51 => {
                    let (Some(v), Some(arr)) = (s.read(i, o.a), s.read(i, o.b)) else {
                        continue;
                    };
                    if let T::Ref(a) = s.get(arr)
                        && let Some(e) = element(&a)
                    {
                        s.want(v, T::of(e));
                    }
                }
                _ => {}
            }
        }
    }

    (0..webs.count)
        .map(|w| match s.get(w) {
            T::Unknown | T::Zero | T::Narrow => T::Int,
            T::Wide => T::Long,
            t => t,
        })
        .collect()
}
