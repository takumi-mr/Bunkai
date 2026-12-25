//! Divisions by constants, which compilers write as multiplications.
//!
//! ```text
//! v1 = (unsigned __int128)x * 0xcccccccccccccccd >> 0x43;      v1 = x / 10;
//! v2 = v1 * -0xa + x;                                          v2 = x % 10;
//! ```
//!
//! `x * m >> s` is `x / d` for every `x` of `n` bits when `m * d` is no less than `2^s` and no
//! more than `2^(s - n)` above it. For a signed `x` the shift rounds down, so one is added where
//! `x` is negative, and `x` has a bit less. A division by a power of two adds `d - 1` to a
//! negative `x` before it shifts. All of this is checked for the constants of each place, so what
//! is written here gives the same number for every `x`.

use crate::ast::Ty;
use crate::ir::{Func, Inst, Op, Term, Value};
use std::collections::{HashMap, HashSet};

type Defs = HashMap<String, Inst>;

/// What the extension of a number that is not negative is called in [`Defs`]: the sign makes no
/// difference to it.
const POSITIVE: &str = "nneg";

fn bits(t: &Ty) -> Option<u32> {
    match t {
        Ty::Int(n) | Ty::UInt(n) => Some(*n),
        _ => None,
    }
}

fn def<'a>(v: &Value, defs: &'a Defs) -> Option<&'a Inst> {
    match v {
        Value::Local(n) => defs.get(n),
        _ => None,
    }
}

/// `op v, k`
fn by_constant<'a>(v: &Value, op: &str, defs: &'a Defs) -> Option<(&'a Value, i128)> {
    match &def(v, defs)?.op {
        Op::Bin { op: o, a, b } if o == op => match (a, b) {
            (a, Value::Int(k)) => Some((a, *k)),
            _ => None,
        },
        _ => None,
    }
}

/// The operands of `op`.
fn both<'a>(v: &Value, op: &str, defs: &'a Defs) -> Option<(&'a Value, &'a Value)> {
    match &def(v, defs)?.op {
        Op::Bin { op: o, a, b } if o == op => Some((a, b)),
        _ => None,
    }
}

fn cast<'a>(v: &Value, op: &str, defs: &'a Defs) -> Option<(&'a Value, u32)> {
    let i = def(v, defs)?;
    match &i.op {
        Op::Cast { op: o, v } if o == op => Some((v, bits(&i.opty)?)),
        _ => None,
    }
}

/// The low `n` bits of a number, as they are.
fn low(k: i128, n: u32) -> u128 {
    k as u128 & (u128::MAX >> (128 - n.clamp(1, 128)))
}

/// A number that is divided: the low `ty` bits of `x`.
#[derive(Debug, Clone, PartialEq)]
struct Dividend {
    /// what they come from (see [`low_bits_of`])
    x: Value,
    ty: u32,
    /// how many of them may be set
    bits: u32,
    signed: bool,
    /// signed, but never negative
    positive: bool,
}

/// `floor(x * m / 2^shift)`, of which the low `right` bits are right.
struct Scaled {
    x: Dividend,
    m: u128,
    shift: u32,
    right: u32,
    ty: u32,
}

/// How many bits of the unsigned `v` of type `ty` may be set.
fn width(v: &Value, ty: u32, defs: &Defs) -> u32 {
    if let Some((_, k)) = by_constant(v, "and", defs)
        && k >= 0
    {
        return ty.min(128 - k.leading_zeros());
    }
    if let Some((x, k)) = by_constant(v, "lshr", defs)
        && let Ok(k) = u32::try_from(k)
        && k < ty
    {
        return width(x, ty, defs).saturating_sub(k);
    }
    match cast(v, "zext", defs) {
        Some((x, n)) => width(x, n, defs),
        None => ty,
    }
}

/// `v` as something wide enough to be multiplied.
fn dividend(v: &Value, ty: u32, defs: &Defs) -> Dividend {
    let of = |x: &Value, ty: u32, bits: u32, signed: bool| Dividend {
        x: low_bits_of(x, ty, defs).clone(),
        ty,
        bits,
        signed,
        positive: false,
    };
    if let Some((x, n)) = cast(v, POSITIVE, defs) {
        let bits = width(x, n, defs).min(n - 1);
        return Dividend {
            positive: true,
            ..of(x, n, bits, false)
        };
    }
    if let Some((x, n)) = cast(v, "sext", defs) {
        return of(x, n, n, true);
    }
    // the same, of a value that is in a wider register
    if let Some((up, k)) = by_constant(v, "ashr", defs)
        && let Some((x, by)) = by_constant(up, "shl", defs)
        && by == k
        && let Some(n @ (8 | 16 | 32)) = u32::try_from(k).ok().and_then(|k| ty.checked_sub(k))
    {
        return of(x, n, n, true);
    }
    if let Some((x, n)) = cast(v, "zext", defs).filter(|(_, n)| *n > 1) {
        return of(x, n, width(x, n, defs), false);
    }
    if let Some((x, m @ (0xff | 0xffff | 0xffff_ffff))) = by_constant(v, "and", defs) {
        let n = m.count_ones();
        return of(x, n, width(x, ty, defs).min(n), false);
    }
    of(v, ty, width(v, ty, defs), false)
}

impl Scaled {
    fn of(v: &Value, defs: &Defs) -> Option<Scaled> {
        let i = def(v, defs)?;
        let ty = bits(&i.ty)?;
        match &i.op {
            Op::Bin { op, a, b } if op == "lshr" || op == "ashr" => {
                let Value::Int(k) = b else { return None };
                let k = u32::try_from(*k).ok().filter(|k| *k < ty)?;
                if let Some((e, m)) = by_constant(a, "mul", defs) {
                    let x = dividend(e, ty, defs);
                    let m = u128::try_from(m).ok().filter(|m| *m > 1)?;
                    // the product fits
                    let whole = x.bits + (128 - m.leading_zeros());
                    let fits = whole <= ty;
                    let right = if x.signed && op == "lshr" { ty - k } else { ty };
                    let right = right.min(ty);
                    return fits.then_some(Scaled {
                        x,
                        m,
                        shift: k,
                        right,
                        ty,
                    });
                }
                // `((x - high) >> 1) + high` is half of `x + high`
                let inner = Scaled::of(a, defs).filter(|s| s.right == ty)?;
                // nothing of it was cut off, and it is shifted as the number it is
                let whole = inner.x.bits + (128 - inner.m.leading_zeros());
                let fits = whole.saturating_sub(inner.shift) <= ty;
                let right = match (inner.x.signed, op == "ashr") {
                    (true, true) | (false, false) => ty,
                    (true, false) => ty - k,
                    (false, true) => return None,
                };
                fits.then_some(Scaled {
                    shift: inner.shift + k,
                    right,
                    ..inner
                })
            }
            Op::Cast { op, v } if op == "trunc" => {
                let from = Scaled::of(v, defs)?;
                Some(Scaled {
                    right: from.right.min(ty),
                    ty,
                    ..from
                })
            }
            Op::Bin { op, a, b } if op == "add" => Scaled::carried(a, b, ty, defs)
                .or_else(|| Scaled::carried(b, a, ty, defs))
                .or_else(|| Scaled::past(a, b, ty, defs))
                .or_else(|| Scaled::past(b, a, ty, defs)),
            _ => None,
        }
    }

    /// `half + high`, where `half` is `(x - high) >> 1`, or `high + x`: the constant has one more
    /// bit than fits.
    fn carried(half: &Value, high: &Value, ty: u32, defs: &Defs) -> Option<Scaled> {
        let of = high_half(high, ty, defs)?;
        if of.x.ty != ty {
            return None;
        }
        if of.x.signed {
            let own = *low_bits_of(half, ty, defs) == of.x.x;
            let m = u128::try_from(of.negative? + (1 << ty)).ok()?;
            return own.then_some(Scaled {
                x: of.x,
                m,
                shift: ty,
                right: ty,
                ty,
            });
        }
        let (difference, 1) = by_constant(half, "lshr", defs)? else {
            return None;
        };
        let (x, taken) = both(difference, "sub", defs)?;
        let same = *low_bits_of(x, ty, defs) == of.x.x;
        (same && taken == high).then(|| Scaled {
            m: of.m + (1 << ty),
            x: of.x,
            shift: ty + 1,
            right: ty,
            ty,
        })
    }

    /// `(x - high) + (high << 1)`, which is `x + high` as far as it fits.
    fn past(less: &Value, twice: &Value, ty: u32, defs: &Defs) -> Option<Scaled> {
        let (high, 1) = by_constant(twice, "shl", defs)? else {
            return None;
        };
        let (x, taken) = both(less, "sub", defs)?;
        let of = high_half(high, ty, defs).filter(|h| !h.x.signed && h.x.ty == ty)?;
        let same = taken == high && *low_bits_of(x, ty, defs) == of.x.x;
        same.then(|| Scaled {
            m: of.m + (1 << ty),
            x: of.x,
            shift: ty,
            right: ty,
            ty,
        })
    }

    /// The number that `x` is divided by.
    fn divisor(&self) -> Option<u128> {
        if self.shift > 126 || self.m.is_power_of_two() {
            return None;
        }
        let one = 1u128 << self.shift;
        let n = if self.x.signed {
            self.x.bits - 1
        } else {
            self.x.bits
        };
        let slack = one.checked_shr(n)?;
        let near = one / self.m;
        [near, near + 1].into_iter().find(|&d| {
            let fits = d >= 2 && (!self.x.signed || d < 1 << (self.x.bits - 1));
            fits && self.m.checked_mul(d).is_some_and(|p| {
                let above = if self.x.signed { p > one } else { p >= one };
                above && p - one <= slack
            })
        })
    }
}

/// The value that `v` has its low `n` bits from.
fn low_bits_of<'a>(mut v: &'a Value, n: u32, defs: &'a Defs) -> &'a Value {
    loop {
        let cut = ["trunc", "zext", "sext", POSITIVE].iter().find_map(|op| {
            let (x, from) = cast(v, op, defs)?;
            let to = bits(&def(v, defs)?.ty)?;
            (from.min(to) >= n).then_some(x)
        });
        let masked = || by_constant(v, "and", defs).filter(|(_, m)| low(*m, n) == low(-1, n));
        match cut.or_else(|| Some(masked()?.0)) {
            Some(x) => v = x,
            None => return v,
        }
    }
}

/// The high half of `x` times a constant.
struct High {
    x: Dividend,
    m: u128,
    /// the constant, if it is negative
    negative: Option<i128>,
}

fn high_half(v: &Value, ty: u32, defs: &Defs) -> Option<High> {
    let (wide, from) = cast(v, "trunc", defs)?;
    if from != 2 * ty {
        return None;
    }
    let shifted = by_constant(wide, "lshr", defs).or_else(|| by_constant(wide, "ashr", defs));
    let (product, k) = shifted?;
    let (e, m) = by_constant(product, "mul", defs)?;
    let x = dividend(e, from, defs);
    let fits = k == i128::from(ty) && low(m, 128) != 0;
    let half = 1i128 << (ty - 1);
    let negative = (m < 0 && m >= -half).then_some(m);
    let positive = u128::try_from(m).ok().filter(|m| *m < 1 << ty);
    (fits && (negative.is_some() || positive.is_some())).then(|| High {
        x,
        m: positive.unwrap_or(0),
        negative,
    })
}

/// `v` is 1 (`false`) or -1 (`true`) where the signed `x` is negative, and 0 otherwise.
fn sign_of(v: &Value, x: &Dividend, defs: &Defs) -> Option<bool> {
    if let Some((of, n)) = cast(v, "trunc", defs).or_else(|| cast(v, "sext", defs))
        && n > 1
    {
        return sign_of(of, x, defs);
    }
    if let Some((of, _)) = cast(v, "zext", defs) {
        return sign_of(of, x, defs).filter(|minus| !minus);
    }
    // the one bit of a wider register
    if let Some((of, 1)) = by_constant(v, "and", defs)
        && let Some((of, k)) = by_constant(of, "lshr", defs)
    {
        let n = u32::try_from(k).ok()? + 1;
        return (n == x.ty && *low_bits_of(of, n, defs) == x.x).then_some(false);
    }
    let ty = bits(&def(v, defs)?.ty)?;
    let from = |of: &Value, k: u32| {
        let own = ty == x.ty && *low_bits_of(of, ty, defs) == x.x;
        let wide = || {
            let of = dividend(of, ty, defs);
            of.signed && of.x == x.x && of.ty == x.ty
        };
        (own && k == ty - 1) || (k >= x.ty - 1 && k < ty && wide())
    };
    let shifted = |op| by_constant(v, op, defs).map(|(of, k)| (of, k as u32));
    if let Some((of, k)) = shifted("lshr") {
        return (k == ty - 1 && from(of, k)).then_some(false);
    }
    let (of, k) = shifted("ashr")?;
    from(of, k).then_some(true)
}

/// What is added to a negative `x` before it is shifted by `k`.
fn is_bias(v: &Value, x: &Value, k: u32, ty: u32, defs: &Defs) -> bool {
    if let Some((sign, m)) = by_constant(v, "and", defs) {
        return m == (1 << k) - 1 && sign_is(sign, x, ty, defs);
    }
    let Some((sign, shift)) = by_constant(v, "lshr", defs) else {
        return false;
    };
    let whole = || by_constant(sign, "ashr", defs).is_some_and(|(of, n)| of == x && n < ty.into());
    shift == i128::from(ty - k)
        && (if k == 1 {
            sign == x || whole()
        } else {
            sign_is(sign, x, ty, defs)
        })
}

fn sign_is(v: &Value, x: &Value, ty: u32, defs: &Defs) -> bool {
    by_constant(v, "ashr", defs).is_some_and(|(of, n)| of == x && n == i128::from(ty) - 1)
}

/// `x` if `v` is `x`, or `x + 2^k - 1` where `x` is negative.
fn biased(v: &Value, k: u32, ty: u32, defs: &Defs) -> Option<Value> {
    if let Some((a, b)) = both(v, "add", defs) {
        for (x, bias) in [(a, b), (b, a)] {
            if is_bias(bias, x, k, ty, defs) {
                return Some(x.clone());
            }
        }
    }
    let Op::Select { c, a, b } = &def(v, defs)?.op else {
        return None;
    };
    let Op::Icmp {
        pred,
        a: x,
        b: with,
    } = &def(c, defs)?.op
    else {
        return None;
    };
    let (below, other) = match (pred.as_str(), with) {
        ("slt", Value::Int(0)) => (a, b),
        ("sgt", Value::Int(-1)) => (b, a),
        _ => return None,
    };
    let (of, more) = by_constant(below, "add", defs)?;
    (other == x && of == x && more == (1 << k) - 1).then(|| x.clone())
}

/// `x / d` or `x % d`
#[derive(Debug, Clone, PartialEq)]
struct Division {
    x: Value,
    ty: u32,
    signed: bool,
    d: i128,
}

struct Pass {
    defs: Defs,
    /// how wide the integers are
    types: HashMap<String, u32>,
    /// value -> how many of its low bits are looked at
    asked: HashMap<String, u32>,
    /// value -> the quotient that it is, shifted to the left
    quotients: HashMap<String, (Division, u32)>,
    /// the first value of each quotient
    first: Vec<(Division, String)>,
}

impl Pass {
    fn quotient(&self, name: &str) -> Option<Division> {
        let defs = &self.defs;
        let v = Value::Local(name.to_string());
        let i = defs.get(name)?;
        let ty = bits(&i.ty).filter(|t| *t <= 64)?;
        if let Op::Bin { op, a, b } = &i.op {
            // `(x + bias) >> k`
            if op == "ashr"
                && let Value::Int(k) = b
                && let Some(k) = u32::try_from(*k).ok().filter(|k| (1..ty - 1).contains(k))
                && let Some(x) = biased(a, k, ty, defs)
            {
                return Some(Division {
                    x,
                    ty,
                    signed: true,
                    d: 1 << k,
                });
            }
            let signs = [(a, b, op == "add"), (b, a, op == "add")];
            for (high, sign, plus) in signs {
                if !(plus || (op == "sub" && high == a)) {
                    continue;
                }
                let Some(s) = Scaled::of(high, defs).filter(|s| s.x.signed) else {
                    continue;
                };
                let asked = self.asked.get(name).copied().unwrap_or(ty);
                if s.right < asked.min(ty) || sign_of(sign, &s.x, defs) != Some(!plus) {
                    continue;
                }
                if let Some(d) = s.divisor() {
                    return Some(Division {
                        x: s.x.x,
                        ty: s.x.ty,
                        signed: true,
                        d: d as i128,
                    });
                }
            }
        }
        let s = Scaled::of(&v, defs).filter(|s| !s.x.signed && s.right == s.ty)?;
        self.unsigned(s)
    }

    /// `x * m >> s & -8`, which is `x / d << 3`.
    fn multiple(&self, name: &str) -> Option<(Division, u32)> {
        let defs = &self.defs;
        let ty = bits(&defs.get(name)?.ty).filter(|t| *t <= 64)?;
        let v = Value::Local(name.to_string());
        let (of, mask) = by_constant(&v, "and", defs)?;
        let mask = low(mask, ty);
        let by = mask.trailing_zeros();
        let ones = mask >> by.min(127);
        if by == 0 || !(ones + 1).is_power_of_two() {
            return None;
        }
        let (of, up) = match by_constant(of, "shl", defs) {
            Some((of, k)) => (of, u32::try_from(k).ok().filter(|k| *k <= by)?),
            None => (of, 0),
        };
        let s = Scaled::of(of, defs).filter(|s| !s.x.signed && s.right == s.ty)?;
        let shift = s.shift + by - up;
        // the mask cuts nothing off at the top
        let most = (s.x.bits + (128 - s.m.leading_zeros())).saturating_sub(shift);
        (ones.count_ones() + by == ty || most <= ones.count_ones())
            .then(|| self.unsigned(Scaled { shift, ..s }))
            .flatten()
            .map(|q| (q, by))
    }

    /// `x % 2^k`, where the sign of `x` is looked at first:
    /// `x < 0 ? -(-x & 63) : x & 63`.
    fn signed_rest(&self, name: &str) -> Option<Division> {
        let defs = &self.defs;
        let i = defs.get(name)?;
        let ty = bits(&i.ty).filter(|t| *t <= 64)?;
        let Op::Select { c, a, b } = &i.op else {
            return None;
        };
        let negated = |v: &'_ Value| both(v, "sub", defs).filter(|(z, _)| **z == Value::Int(0));
        let mask = |v: &Value| by_constant(v, "and", defs).map(|(x, m)| (x.clone(), m));
        // the branch of a positive number has no sign of its own
        let (minus, plus, first) = match (negated(a), negated(b)) {
            (Some((_, r)), None) => (r, b, true),
            (None, Some((_, r))) => (r, a, false),
            _ => return None,
        };
        let ((x, m), (y, n)) = (mask(plus)?, mask(minus)?);
        let k = (m + 1).trailing_zeros();
        let power = m > 0 && m == n && (m + 1).count_ones() == 1 && k < ty - 1;
        let opposite = |y: &Value| negated(y).is_some_and(|(_, of)| *of == x);
        if !power || !(opposite(&y) || (m == 1 && x == y)) {
            return None;
        }
        let Op::Icmp {
            pred,
            a: t,
            b: with,
        } = &def(c, defs)?.op
        else {
            return None;
        };
        let Value::Int(with) = with else { return None };
        // is `x` negative (or 0) where this holds?
        let negative = match (pred.as_str(), *with, *t == x) {
            ("slt", 0 | 1, true) => true,
            ("sgt", -1 | 0, true) => false,
            ("slt", 0, false) if opposite(t) => false,
            ("sgt", -1, false) if opposite(t) => true,
            _ => return None,
        };
        (negative == first).then_some(Division {
            x,
            ty,
            signed: true,
            d: m + 1,
        })
    }

    fn unsigned(&self, s: Scaled) -> Option<Division> {
        let defs = &self.defs;
        let mut d = s.divisor()?;
        let mut x = s.x.x.clone();
        let mut ty = s.x.ty;
        let mut signed = s.x.positive;
        // `(x >> 1) / 7`
        if self.width_of(&x) == Some(ty)
            && let Some((whole, k @ 1..32)) = by_constant(&x, "lshr", defs)
            && d << k < 1 << (ty - 1)
        {
            d <<= k;
            signed = false;
            x = low_bits_of(whole, ty, defs).clone();
        } else if let Some((of, m)) = by_constant(&x, "and", defs)
            && let Some((whole, k @ 1..8)) = by_constant(of, "lshr", defs)
            && m > 0
            && let Some(n) = [8u32, 16, 32]
                .into_iter()
                .find(|n| m == (1 << (n - k as u32)) - 1)
            && d << k < 1 << (n - 1)
        {
            d <<= k;
            signed = false;
            ty = n;
            x = low_bits_of(whole, n, defs).clone();
        }
        Some(Division {
            x,
            ty,
            signed,
            d: d as i128,
        })
    }

    fn width_of(&self, v: &Value) -> Option<u32> {
        let Value::Local(n) = v else { return None };
        self.types.get(n).copied()
    }

    /// The value that has the same low `n` bits, or the first `quotient` on the way to it.
    fn root(&self, v: &Value, n: u32, quotient: bool) -> Value {
        let mut v = v.clone();
        loop {
            if quotient && matches!(&v, Value::Local(v) if self.quotients.contains_key(v)) {
                return v;
            }
            let next = ["trunc", "zext", "sext", POSITIVE].iter().find_map(|op| {
                let (x, from) = cast(&v, op, &self.defs)?;
                let to = bits(&def(&v, &self.defs)?.ty)?;
                (from.min(to) >= n).then_some(x)
            });
            let next = next.or_else(|| {
                let (x, m) = by_constant(&v, "and", &self.defs)?;
                (low(m, n) == low(-1, n)).then_some(x)
            });
            match next {
                Some(x) => v = x.clone(),
                None => return v,
            }
        }
    }

    /// `v` as how many times something is taken, in `n` bits.
    fn times(&self, v: &Value, n: u32) -> (Value, i128) {
        let v = self.root(v, n, true);
        let known = |name: &String| {
            let (q, by) = self.quotients.get(name)?;
            let (_, first) = self.first.iter().find(|(f, _)| f == q)?;
            Some((Value::Local(first.clone()), 1 << by))
        };
        if let Value::Local(name) = &v
            && let Some(found) = known(name)
        {
            return found;
        }
        // the whole quotient in a wider type
        for (op, signed) in [
            ("sext", true),
            ("zext", false),
            (POSITIVE, true),
            (POSITIVE, false),
        ] {
            if let Some((Value::Local(q), _)) = cast(&v, op, &self.defs)
                && (self.quotients.get(q)).is_some_and(|(q, by)| q.signed == signed && *by == 0)
                && let Some(found) = known(q)
            {
                return found;
            }
        }
        let found = || {
            let i = def(&v, &self.defs)?;
            let Op::Bin { op, a, b } = &i.op else {
                return None;
            };
            Some(match (op.as_str(), b) {
                ("mul", Value::Int(k)) => {
                    let (x, m) = self.times(a, n);
                    (x, m.wrapping_mul(*k))
                }
                ("shl", Value::Int(k @ 0..64)) => {
                    let (x, m) = self.times(a, n);
                    (x, m.wrapping_mul(1 << k))
                }
                ("add" | "sub", b) => {
                    let ((x, m), (y, k)) = (self.times(a, n), self.times(b, n));
                    if x != y {
                        return None;
                    }
                    (
                        x,
                        if op == "add" {
                            m.wrapping_add(k)
                        } else {
                            m.wrapping_sub(k)
                        },
                    )
                }
                _ => return None,
            })
        };
        found().unwrap_or((v, 1))
    }

    /// Is `x`, of which `n` bits are looked at, what `q` divides?
    fn is_dividend(&self, x: &Value, n: u32, q: &Division) -> bool {
        let same = |n| low_bits_of(x, n, &self.defs) == low_bits_of(&q.x, n, &self.defs);
        if n <= q.ty {
            return same(n);
        }
        let ty = def(x, &self.defs).and_then(|i| bits(&i.ty));
        ty.is_some_and(|ty| {
            let of = dividend(x, ty, &self.defs);
            of.ty == q.ty && (of.signed == q.signed || of.positive) && of.x == q.x
        })
    }

    /// `x - x / d * d`, of which `n` bits are looked at.
    fn remainder(&self, v: &Value, n: u32) -> Option<Division> {
        let defs = &self.defs;
        let v = &self.root(v, n, false);
        let ty = bits(&def(v, defs)?.ty)?;
        let (a, b, minus) = match (both(v, "add", defs), both(v, "sub", defs)) {
            (Some((a, b)), _) => (a, b, false),
            (_, Some((a, b))) => (a, b, true),
            _ => return None,
        };
        for (x, product) in [(a, b), (b, a)] {
            if minus && x != a {
                continue;
            }
            let (of, k) = self.times(product, n);
            if let Value::Local(name) = &of
                && let Some((q, _)) = self.quotients.get(name)
                && low(if minus { k } else { -k }, n) == low(q.d, n)
                && n <= 64
                && self.is_dividend(x, n, q)
            {
                return Some(q.clone());
            }
            // `x - ((x + bias) & -8)`
            if minus
                && n == ty
                && let Some((sum, m)) = by_constant(product, "and", defs)
                && m < 0
                && (-m).count_ones() == 1
                && let k @ 1.. = (-m).trailing_zeros()
                && k < ty - 1
                && biased(sum, k, ty, defs).as_ref() == Some(x)
            {
                return Some(Division {
                    x: x.clone(),
                    ty,
                    signed: true,
                    d: 1 << k,
                });
            }
        }
        // `((x + bias) & 7) - bias`
        if minus
            && n == ty
            && let Some((sum, m)) = by_constant(a, "and", defs)
            && m > 0
            && (m + 1).count_ones() == 1
            && let k = (m + 1).trailing_zeros()
            && k < ty - 1
            && let Some((p, q)) = both(sum, "add", defs)
        {
            for (x, bias) in [(p, q), (q, p)] {
                if bias == b && is_bias(bias, x, k, ty, defs) {
                    return Some(Division {
                        x: x.clone(),
                        ty,
                        signed: true,
                        d: m + 1,
                    });
                }
            }
        }
        None
    }
}

/// How many low bits of each value are looked at.
fn asked(f: &Func) -> HashMap<String, u32> {
    let mut asked: HashMap<String, u32> = HashMap::new();
    let ask = |asked: &mut HashMap<String, u32>, v: &Value, n: u32| -> bool {
        let Value::Local(name) = v else { return false };
        let old = asked.entry(name.clone()).or_insert(0);
        let more = n > *old;
        *old = n.max(*old);
        more
    };
    for b in &f.blocks {
        match &b.term {
            Term::CondBr(v, ..) | Term::Ret(Some(v)) | Term::Switch { v, .. } => {
                ask(&mut asked, v, 128);
            }
            _ => {}
        }
    }
    loop {
        let mut changed = false;
        for i in f.blocks.iter().rev().flat_map(|b| b.insts.iter().rev()) {
            let own = match &i.dest {
                Some(d) => asked.get(d).copied().unwrap_or(0),
                None => 128,
            };
            let ty = bits(&i.ty).unwrap_or(128);
            let n = match &i.op {
                Op::Cast { op, .. } if op == "trunc" => own.min(ty),
                Op::Bin { op, .. } if matches!(op.as_str(), "add" | "sub" | "mul") => own,
                Op::Bin { op, b, .. } if op == "and" => match b {
                    Value::Int(m) if *m >= 0 => own.min(128 - m.leading_zeros()),
                    _ => own,
                },
                Op::Bin { op, .. } if op == "or" || op == "xor" => own,
                Op::Bin {
                    op,
                    b: Value::Int(k),
                    ..
                } if op == "shl" => own.min(ty).saturating_sub(u32::try_from(*k).unwrap_or(0)),
                _ => 128,
            };
            for v in i.op.values() {
                changed |= ask(&mut asked, v, n);
            }
        }
        if !changed {
            return asked;
        }
    }
}

/// `f` with the divisions by constants it had in its source (`None`: there are none).
pub(crate) fn restore(f: &Func) -> Option<Func> {
    let all = || f.blocks.iter().flat_map(|b| &b.insts);
    // a multiplication by a large number or a shift that keeps the sign
    let worth = |i: &Inst| match &i.op {
        Op::Bin { op, b, .. } => match b {
            Value::Int(k) => op == "ashr" || (op == "mul" && k.unsigned_abs() > 0xff),
            _ => op == "sub",
        },
        _ => false,
    };
    if !all().any(worth) {
        return None;
    }
    let defs: Defs = all()
        .filter_map(|i| Some((i.dest.clone()?, i.clone())))
        .map(|(d, mut i)| {
            if let Op::Cast { op, .. } = &mut i.op
                && f.positive.contains(&d)
            {
                *op = POSITIVE.into();
            }
            (d, i)
        })
        .collect();
    let types = (f.params.iter().map(|(n, t)| (n, t)))
        .chain(all().filter_map(|i| Some((i.dest.as_ref()?, &i.ty))))
        .filter_map(|(n, t)| Some((n.clone(), bits(t)?)))
        .collect();
    let mut pass = Pass {
        defs,
        types,
        asked: asked(f),
        quotients: HashMap::new(),
        first: vec![],
    };
    for i in all() {
        if let Some(d) = &i.dest
            && let Some((q, by)) = pass
                .quotient(d)
                .map(|q| (q, 0))
                .or_else(|| pass.multiple(d))
        {
            // (one that stands for its quotient is that number itself)
            if by == 0 && pass.first.iter().all(|(f, _)| *f != q) {
                pass.first.push((q.clone(), d.clone()));
            }
            pass.quotients.insert(d.clone(), (q, by));
        }
    }
    let mut found: HashMap<String, (&str, Division, u32)> = HashMap::new();
    for i in all() {
        let Some(d) = &i.dest else { continue };
        let Some(ty) = bits(&i.ty).filter(|t| *t <= 64) else {
            continue;
        };
        if let Some((q, by)) = pass.quotients.get(d) {
            found.insert(d.clone(), ("div", q.clone(), *by));
            continue;
        }
        let v = Value::Local(d.clone());
        let rest = match &i.op {
            Op::Bin { op, .. } if op == "add" || op == "sub" => {
                let n = pass.asked.get(d).map_or(ty, |n| ty.min(*n));
                (n > 0).then(|| pass.remainder(&v, n)).flatten()
            }
            // `(q * -10 + x) & 0xffffffff`
            Op::Bin {
                op,
                a,
                b: Value::Int(m),
            } if op == "and" && *m > 0 && (*m + 1).count_ones() == 1 => {
                let n = (*m + 1).trailing_zeros();
                let whole = |r: &Division| !r.signed && r.d <= *m + 1;
                pass.remainder(a, n).filter(whole)
            }
            Op::Select { .. } => pass.signed_rest(d),
            _ => None,
        };
        if let Some(r) = rest {
            found.insert(d.clone(), ("rem", r, 0));
        }
    }
    if found.is_empty() {
        return None;
    }
    let mut new = f.clone();
    let mut names: HashSet<String> = pass.defs.keys().cloned().collect();
    names.extend(f.params.iter().map(|p| p.0.clone()));
    let mut fresh = |base: &str, end: &str| {
        let mut name = format!("{base}.{end}");
        while !names.insert(name.clone()) {
            name.push('_');
        }
        name
    };
    // (value, width) -> the value of that width that is its low bits, in this block and before
    // all others
    let mut first: HashMap<(String, u32), Value> = HashMap::new();
    for (k, b) in new.blocks.iter_mut().enumerate() {
        let mut out = Vec::with_capacity(b.insts.len());
        let mut cuts = first.clone();
        for mut i in b.insts.drain(..) {
            if let Op::Cast { op, v } = &i.op
                && op == "trunc"
                && let (Value::Local(v), Some(d), Some(n)) = (v, &i.dest, bits(&i.ty))
            {
                let cut = Value::Local(d.clone());
                cuts.entry((v.clone(), n)).or_insert(cut);
            }
            let division = i.dest.as_ref().and_then(|d| found.get(d));
            let (Some((op, q, by)), Some(ty)) = (division, bits(&i.ty)) else {
                out.push(i);
                continue;
            };
            let dest = i.dest.clone().unwrap_or_default();
            let mut x = q.x.clone();
            if let Value::Local(of) = &q.x
                && let Some(from) = pass.width_of(&x).filter(|n| *n != q.ty)
            {
                let cut = cuts.entry((of.clone(), q.ty)).or_insert_with(|| {
                    let name = fresh(&dest, "x");
                    out.push(Inst {
                        dest: Some(name.clone()),
                        ty: Ty::Int(q.ty),
                        opty: Ty::Int(from),
                        op: Op::Cast {
                            op: "trunc".into(),
                            v: x,
                        },
                        loc: i.loc,
                    });
                    Value::Local(name)
                });
                x = cut.clone();
            }
            let op = Op::Bin {
                op: format!("{}{op}", if q.signed { "s" } else { "u" }),
                a: x,
                b: Value::Int(q.d),
            };
            let mut next = |op: Op, from: u32, to: &Ty| {
                let name = fresh(&dest, "d");
                out.push(Inst {
                    dest: Some(name.clone()),
                    ty: to.clone(),
                    opty: Ty::Int(from),
                    op,
                    loc: i.loc,
                });
                Value::Local(name)
            };
            // the steps, of which the last gets the name of the value
            let shift = |v: Value| Op::Bin {
                op: "shl".into(),
                a: v,
                b: Value::Int((*by).into()),
            };
            if ty == q.ty {
                i.op = if *by == 0 {
                    op
                } else {
                    shift(next(op, q.ty, &Ty::Int(q.ty)))
                };
                i.opty = i.ty.clone();
                out.push(i);
                continue;
            }
            let quotient = next(op, q.ty, &Ty::Int(q.ty));
            let to = match (ty < q.ty, q.signed) {
                (true, _) => "trunc",
                (false, true) => "sext",
                (false, false) => "zext",
            };
            let cast = Op::Cast {
                op: to.into(),
                v: quotient,
            };
            (i.op, i.opty) = if *by == 0 {
                (cast, Ty::Int(q.ty))
            } else {
                (shift(next(cast, q.ty, &i.ty)), i.ty.clone())
            };
            out.push(i);
        }
        b.insts = out;
        if k == 0 {
            first = cuts;
        }
    }
    drop_unused(&mut new);
    Some(new)
}

/// Take out the values that nothing uses any more, with what was computed only for them.
pub(crate) fn drop_unused(f: &mut Func) {
    loop {
        let mut used: HashSet<String> = HashSet::new();
        let mut take = |v: &Value| {
            if let Value::Local(n) = v {
                used.insert(n.clone());
            }
        };
        for b in &f.blocks {
            b.insts
                .iter()
                .flat_map(|i| i.op.values())
                .for_each(&mut take);
            match &b.term {
                Term::CondBr(v, ..) | Term::Ret(Some(v)) | Term::Switch { v, .. } => take(v),
                _ => {}
            }
        }
        let gone = |i: &Inst| {
            let pure = matches!(
                i.op,
                Op::Bin { .. } | Op::Cast { .. } | Op::Icmp { .. } | Op::Select { .. }
            );
            pure && i.dest.as_ref().is_some_and(|d| !used.contains(d))
        };
        let lost: HashSet<String> = (f.blocks.iter().flat_map(|b| &b.insts))
            .filter(|i| gone(i))
            .filter_map(|i| i.dest.clone())
            .collect();
        if lost.is_empty() {
            return;
        }
        for b in &mut f.blocks {
            b.insts.retain(|i| match &i.op {
                Op::Dbg {
                    v: Value::Local(n), ..
                } => !lost.contains(n),
                _ => !gone(i),
            });
        }
    }
}
