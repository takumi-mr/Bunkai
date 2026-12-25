//! The packed operations of AArch64 (`vceqq_u8`), as GNU C over integers of 64 and 128 bits, for a
//! file that compiles for any CPU. See `vector.rs` for those of x86.

use std::fmt::Write;

/// How the lanes of the operands and the result relate.
#[derive(Clone, Copy, PartialEq)]
enum Shape {
    /// all the same
    Same,
    /// the result is a mask: unsigned, all ones or zero
    Mask,
    /// lanes twice as wide, from operands of 64 bits
    Long,
    /// the same, with a first operand like the result
    Wide,
    /// lanes half as wide, from operands of 128 bits
    Narrow,
    /// half as many lanes, each twice as wide
    PairLong,
    /// the same, with a first operand like the result
    PairWide,
    /// the operands but the first have lanes a quarter as wide
    Dot,
    /// a table of 16 bytes for each operand but the last
    Table,
}
use Shape::*;

/// The operands are `x`, `y` and `z` in the order of the call; `T` is the type of a lane, `W` one
/// twice as wide, `B` the bits of `T`, `N` the lanes of the result and `n` an immediate.
const OPS: &[(&str, Shape, &str)] = &[
    ("add", Same, "x[i] + y[i]"),
    ("sub", Same, "x[i] - y[i]"),
    ("mul", Same, "(W)x[i] * y[i]"),
    ("div", Same, "x[i] / y[i]"),
    ("max", Same, "x[i] > y[i] ? x[i] : y[i]"),
    ("min", Same, "x[i] < y[i] ? x[i] : y[i]"),
    ("maxnm", Same, "y[i] != y[i] || x[i] > y[i] ? x[i] : y[i]"),
    ("minnm", Same, "y[i] != y[i] || x[i] < y[i] ? x[i] : y[i]"),
    ("abd", Same, "x[i] > y[i] ? x[i] - y[i] : y[i] - x[i]"),
    ("hadd", Same, "((W)x[i] + y[i]) >> 1"),
    ("rhadd", Same, "((W)x[i] + y[i] + 1) >> 1"),
    ("qadd", Same, "SAT((W)x[i] + y[i])"),
    ("qsub", Same, "SAT((W)x[i] - y[i])"),
    // by the low byte of each lane, to the right if negative
    (
        "shl",
        Same,
        "(int8_t)y[i] >= B ? 0 : (int8_t)y[i] >= 0 ? (U)x[i] << (int8_t)y[i] : (int8_t)y[i] > -B ? x[i] >> -(int8_t)y[i] : x[i] < 0 ? -1 : 0",
    ),
    ("ceq", Mask, "x[i] == y[i]"),
    ("cgt", Mask, "x[i] > y[i]"),
    ("cge", Mask, "x[i] >= y[i]"),
    ("clt", Mask, "x[i] < y[i]"),
    ("cle", Mask, "x[i] <= y[i]"),
    ("tst", Mask, "(x[i] & y[i]) != 0"),
    (
        "padd",
        Same,
        "i < N / 2 ? x[2 * i] + x[2 * i + 1] : y[2 * i - N] + y[2 * i - N + 1]",
    ),
    (
        "pmax",
        Same,
        "MAX(i < N / 2 ? x[2 * i] : y[2 * i - N], i < N / 2 ? x[2 * i + 1] : y[2 * i - N + 1])",
    ),
    (
        "pmin",
        Same,
        "MIN(i < N / 2 ? x[2 * i] : y[2 * i - N], i < N / 2 ? x[2 * i + 1] : y[2 * i - N + 1])",
    ),
    ("zip1", Same, "i & 1 ? y[i / 2] : x[i / 2]"),
    ("zip2", Same, "i & 1 ? y[N / 2 + i / 2] : x[N / 2 + i / 2]"),
    ("uzp1", Same, "i < N / 2 ? x[2 * i] : y[2 * i - N]"),
    ("uzp2", Same, "i < N / 2 ? x[2 * i + 1] : y[2 * i - N + 1]"),
    ("trn1", Same, "i & 1 ? y[i - 1] : x[i]"),
    ("trn2", Same, "i & 1 ? y[i] : x[i + 1]"),
    // lane `i` of one of three vectors that interleave in memory, and lane `i` of one of the
    // three that they are stored as: `vld3a`, `vld3b`, `vld3c`
    ("ld3a", Same, "PICK(3 * i)"),
    ("ld3b", Same, "PICK(3 * i + 1)"),
    ("ld3c", Same, "PICK(3 * i + 2)"),
    ("st3a", Same, "TURN(i)"),
    ("st3b", Same, "TURN(N + i)"),
    ("st3c", Same, "TURN(2 * N + i)"),
    (
        "dot",
        Dot,
        "x[i] + y[4 * i] * z[4 * i] + y[4 * i + 1] * z[4 * i + 1] + y[4 * i + 2] * z[4 * i + 2] + y[4 * i + 3] * z[4 * i + 3]",
    ),
    ("ext", Same, "i + n < N ? x[i + n] : y[i + n - N]"),
    ("mla", Same, "x[i] + (W)y[i] * z[i]"),
    ("mls", Same, "x[i] - (W)y[i] * z[i]"),
    (
        "aba",
        Same,
        "x[i] + (y[i] > z[i] ? y[i] - z[i] : z[i] - y[i])",
    ),
    ("fma", Same, "FMA(y[i], z[i], x[i])"),
    ("fms", Same, "FMA(-y[i], z[i], x[i])"),
    ("abs", Same, "x[i] < 0 ? -(U)x[i] : x[i]"),
    ("neg", Same, "-(U)x[i]"),
    ("cnt", Same, "__builtin_popcountll(x[i])"),
    ("clz", Same, "x[i] ? __builtin_clzll(x[i]) - (64 - B) : B"),
    (
        "cls",
        Same,
        "(U)(x[i] ^ x[i] >> (B - 1)) ? __builtin_clzll((U)(x[i] ^ x[i] >> (B - 1))) - (64 - B) - 1 : B - 1",
    ),
    (
        "rbit",
        Same,
        "((x[i] * 0x0202020202ull) & 0x010884422010ull) % 1023",
    ),
    ("rev16", Same, "x[i ^ (16 / B - 1)]"),
    ("rev32", Same, "x[i ^ (32 / B - 1)]"),
    ("rev64", Same, "x[i ^ (64 / B - 1)]"),
    ("sqrt", Same, "F(sqrt)(x[i])"),
    ("rndn", Same, "F(roundeven)(x[i])"),
    ("rnda", Same, "F(round)(x[i])"),
    ("rndm", Same, "F(floor)(x[i])"),
    ("rndp", Same, "F(ceil)(x[i])"),
    ("rnd", Same, "F(trunc)(x[i])"),
    ("rndx", Same, "F(rint)(x[i])"),
    ("rndi", Same, "F(nearbyint)(x[i])"),
    ("shl_n", Same, "(U)x[i] << n"),
    (
        "shr_n",
        Same,
        "x[i] >> (n < B ? n : B - 1) >> (n < B ? 0 : 1)",
    ),
    ("rshr_n", Same, "((W)x[i] + ((W)1 << (n - 1))) >> n"),
    (
        "sra_n",
        Same,
        "x[i] + (y[i] >> (n < B ? n : B - 1) >> (n < B ? 0 : 1))",
    ),
    (
        "sli_n",
        Same,
        "((U)y[i] << n) | (x[i] & (U)(((U)1 << n) - 1))",
    ),
    (
        "sri_n",
        Same,
        "n < B ? (x[i] & (U)~((U)-1 >> n)) | y[i] >> n : x[i]",
    ),
    ("dup_n", Same, "s"),
    ("mull", Long, "(W)x[i] * y[i]"),
    ("addl", Long, "(W)x[i] + y[i]"),
    ("subl", Long, "(W)x[i] - y[i]"),
    (
        "abdl",
        Long,
        "x[i] > y[i] ? (W)x[i] - y[i] : (W)y[i] - x[i]",
    ),
    ("movl", Long, "x[i]"),
    ("shll_n", Long, "(UW)x[i] << n"),
    ("addw", Wide, "x[i] + y[i]"),
    ("subw", Wide, "x[i] - y[i]"),
    ("mlal", Wide, "x[i] + (W)y[i] * z[i]"),
    ("mlsl", Wide, "x[i] - (W)y[i] * z[i]"),
    (
        "abal",
        Wide,
        "x[i] + (y[i] > z[i] ? (W)y[i] - z[i] : (W)z[i] - y[i])",
    ),
    ("movn", Narrow, "x[i]"),
    ("qmovn", Narrow, "SATH(x[i])"),
    ("qmovun", Narrow, "SATU(x[i])"),
    ("shrn_n", Narrow, "x[i] >> n"),
    ("rshrn_n", Narrow, "(x[i] + ((U)1 << (n - 1))) >> n"),
    ("qshrn_n", Narrow, "SATH(x[i] >> n)"),
    ("qshrun_n", Narrow, "SATU(x[i] >> n)"),
    ("addhn", Narrow, "(U)(x[i] + y[i]) >> B / 2"),
    ("subhn", Narrow, "(U)(x[i] - y[i]) >> B / 2"),
    ("paddl", PairLong, "(W)x[2 * i] + x[2 * i + 1]"),
    ("padal", PairWide, "x[i] + y[2 * i] + y[2 * i + 1]"),
    ("qtbl1", Table, "y[i] < 16 ? x[y[i]] : 0"),
    (
        "qtbl2",
        Table,
        "z[i] < 16 ? x[z[i]] : z[i] < 32 ? y[z[i] - 16] : 0",
    ),
    ("qtbx1", Table, "z[i] < 16 ? y[z[i]] : x[i]"),
];

/// One number from all lanes.
const ACROSS: &[(&str, &str)] = &[
    ("addv", "r + x[i]"),
    ("addlv", "r + x[i]"),
    ("maxv", "x[i] > r ? x[i] : r"),
    ("minv", "x[i] < r ? x[i] : r"),
    ("maxnmv", "r != r || x[i] > r ? x[i] : r"),
    ("minnmv", "r != r || x[i] < r ? x[i] : r"),
];

struct Name<'a> {
    op: String,
    wide: bool,
    kind: char,
    bits: u32,
    /// `f32` of `vcvtq_f32_s32`
    to: Option<&'a str>,
}

fn parse(name: &str) -> Option<Name<'_>> {
    let (head, suffix) = name.strip_prefix('v')?.rsplit_once('_')?;
    let kind = suffix.chars().next().filter(|c| "sufp".contains(*c))?;
    let bits: u32 = suffix[1..].parse().ok()?;
    if !matches!(bits, 8 | 16 | 32 | 64) || kind == 'f' && bits < 32 {
        return None;
    }
    let (head, to) = match head.strip_prefix("cvt").and(head.split_once('_')) {
        Some((h, to)) => (h, Some(to)),
        None => (head, None),
    };
    let (head, n) = match head.strip_suffix("_n") {
        Some(h) => (h, "_n"),
        None => (head, ""),
    };
    let known = |op: &str| match to {
        Some(_) => matches!(op, "cvt" | "cvtn" | "cvta" | "cvtm" | "cvtp"),
        None => OPS.iter().any(|o| o.0 == op) || ACROSS.iter().any(|o| o.0 == op),
    };
    // (`vceq_u8` ends in a `q` of its own)
    let whole = format!("{head}{n}");
    let (op, wide) = if known(&whole) {
        (whole, false)
    } else {
        (format!("{}{n}", head.strip_suffix('q')?), true)
    };
    known(&op).then_some(Name {
        op,
        wide,
        kind,
        bits,
        to,
    })
}

pub fn is_neon(name: &str) -> bool {
    parse(name).is_some()
}

fn ty(kind: char, bits: u32) -> String {
    match (kind, bits) {
        ('f', 32) => "float".into(),
        ('f', _) => "double".into(),
        ('s', 128) => "__int128".into(),
        (_, 128) => "unsigned __int128".into(),
        ('s', _) => format!("int{bits}_t"),
        _ => format!("uint{bits}_t"),
    }
}

/// `(e) < lo ? lo : (e) > hi ? hi : (e)`
fn clamp(e: &str, signed: bool, bits: u32, wide: &str) -> String {
    let (lo, hi) = if signed {
        (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
    } else {
        (0, (1i128 << bits) - 1)
    };
    let limit = |v: i128| match v {
        v if v == i128::from(i64::MIN) => "INT64_MIN".to_string(),
        v if v == i128::from(i64::MAX) => "INT64_MAX".to_string(),
        v if v == i128::from(u64::MAX) => "UINT64_MAX".to_string(),
        v => format!("{v}ll"),
    };
    let (lo, hi) = (limit(lo), limit(hi));
    format!("({wide})({e}) < {lo} ? {lo} : ({wide})({e}) > {hi} ? {hi} : ({e})")
}

/// `NAME(inner)` at the start of an expression, as `inner`.
fn wrapped<'a>(expr: &'a str, name: &str) -> Option<&'a str> {
    expr.strip_prefix(name)?
        .strip_prefix('(')?
        .strip_suffix(')')
}

/// Replace `name` where it stands alone.
fn put(text: &str, name: &str, with: &str) -> String {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(name) {
        let after = &rest[at + name.len()..];
        let alone = !rest[..at].ends_with(part) && !after.starts_with(part);
        out.push_str(&rest[..at]);
        out.push_str(if alone { with } else { name });
        rest = after;
    }
    out + rest
}

pub fn definition(name: &str) -> Option<String> {
    let n = parse(name)?;
    let total = if n.wide { 128 } else { 64 };
    let (t, bits) = (ty(n.kind, n.bits), n.bits);
    let word = |bits: u32| if bits == 128 { "__int128" } else { "int64_t" };
    if let Some(to) = n.to {
        return convert(name, &n, to, total, word(total));
    }
    if let Some((op, fold)) = ACROSS.iter().find(|o| o.0 == n.op) {
        let r = if *op == "addlv" {
            ty(n.kind, 2 * bits)
        } else {
            t.clone()
        };
        let (count, w) = (total / bits, word(total));
        // a function returns the bits of a floating-point lane like the other vectors
        let (ret, end) = if n.kind == 'f' {
            let u = ty('u', bits);
            (
                u.clone(),
                format!("{u} o; __builtin_memcpy(&o, &r, sizeof o); return o;"),
            )
        } else {
            (r.clone(), "return r;".into())
        };
        return Some(format!(
            "static inline {ret} {name}({w} X) {{ {t} x[{count}]; __builtin_memcpy(x, &X, {}); {r} r = x[0]; for (unsigned i = 1; i < {count}; i++) r = {fold}; {end} }}",
            total / 8
        ));
    }
    let &(_, shape, expr) = OPS.iter().find(|o| o.0 == n.op)?;
    // one lane of the three operands behind each other, or by turns
    let picked = |of: &str| {
        if let Some(j) = wrapped(of, "PICK") {
            Some(format!(
                "{j} < N ? x[{j}] : {j} < 2 * N ? y[{j} - N] : z[{j} - 2 * N]"
            ))
        } else {
            let j = wrapped(of, "TURN")?;
            Some(format!(
                "({j}) % 3 == 0 ? x[({j}) / 3] : ({j}) % 3 == 1 ? y[({j}) / 3] : z[({j}) / 3]"
            ))
        }
    };
    let picked = picked(expr);
    let expr = picked.as_deref().unwrap_or(expr);
    // the polynomial product
    if n.kind == 'p' {
        return polynomial(name, bits);
    }
    let double = if n.kind == 'f' {
        t.clone()
    } else {
        ty(n.kind, 2 * bits)
    };
    // widths of the operands and the result, and the types of their lanes
    let (args, result, out) = match shape {
        Same | Dot => ([total; 3], total, t.clone()),
        Mask => ([total; 3], total, ty('u', bits)),
        Long => ([64; 3], 128, double.clone()),
        Wide => ([128, 64, 64], 128, double.clone()),
        Narrow => {
            let kind = if n.op.contains("un") { 'u' } else { n.kind };
            ([128; 3], 64, ty(kind, bits / 2))
        }
        PairLong | PairWide => ([total; 3], total, double.clone()),
        Table => {
            let last = if expr.contains("z[") { 2 } else { 1 };
            let mut a = [128; 3];
            a[last] = total;
            if n.op == "qtbx1" {
                a[0] = total;
            }
            (a, total, t.clone())
        }
    };
    let quarter = ty(n.kind, bits / 4);
    let first_wide = matches!(shape, Wide | PairWide);
    let out_bits = match shape {
        Long | Wide | PairLong | PairWide => 2 * bits,
        Narrow => bits / 2,
        _ => bits,
    };
    let count = result / out_bits;
    // the wide type of a saturating or averaging operation must hold a sign
    let w = if wrapped(expr, "SAT").is_some() {
        if bits == 64 {
            "__int128".to_string()
        } else {
            "int64_t".into()
        }
    } else {
        double.clone()
    };
    let mut e = if let Some(inner) = wrapped(expr, "SAT") {
        clamp(inner, n.kind == 's', bits, &w)
    } else if let Some(inner) = wrapped(expr, "SATH") {
        clamp(inner, n.kind == 's', bits / 2, "__int128")
    } else if let Some(inner) = wrapped(expr, "SATU") {
        clamp(inner, false, bits / 2, "__int128")
    } else if let Some(inner) = wrapped(expr, "MAX").or_else(|| wrapped(expr, "MIN")) {
        let (a, b) = inner.split_once(", ")?;
        let sign = if expr.starts_with("MAX") { '>' } else { '<' };
        format!("({a}) {sign} ({b}) ? ({a}) : ({b})")
    } else if shape == Mask {
        format!("{expr} ? -1 : 0")
    } else {
        expr.to_string()
    };
    let suffix = if t == "float" { "f" } else { "" };
    e = e.replace("FMA(", &format!("__builtin_fma{suffix}("));
    if let Some((f, rest)) = e.strip_prefix("F(").and_then(|r| r.split_once(')')) {
        e = format!("__builtin_{f}{suffix}{rest}");
    }
    let unsigned = if n.kind == 'f' {
        String::new()
    } else {
        ty('u', bits)
    };
    if n.kind == 'f' {
        e = e.replace("(U)", "");
        // `-0.0`, and the sign of a NaN
        if n.op == "abs" {
            e = format!("__builtin_fabs{suffix}(x[i])");
        }
        if n.op == "abd" {
            e = format!("__builtin_fabs{suffix}(x[i] - y[i])");
        }
    }
    for (from, to) in [
        ("UW", ty('u', 2 * bits).as_str()),
        ("W", &w),
        ("U", &unsigned),
        ("B", &format!("{bits}")),
        ("N", &format!("{count}")),
    ] {
        e = put(&e, from, to);
    }
    let mut params = Vec::new();
    let mut lanes = String::new();
    for (k, v) in ["x", "y", "z"].into_iter().enumerate() {
        if !expr.contains(&format!("{v}[")) {
            continue;
        }
        let (each, b) = if k == 0 && first_wide {
            (&double, 2 * bits)
        } else if k > 0 && shape == Dot {
            (&quarter, bits / 4)
        } else {
            (&t, bits)
        };
        let upper = v.to_uppercase();
        params.push(format!("{} {upper}", word(args[k])));
        let _ = write!(
            lanes,
            "{each} {v}[{}]; __builtin_memcpy({v}, &{upper}, {}); ",
            args[k] / b,
            args[k] / 8
        );
    }
    if n.op == "dup_n" {
        params.push(format!("{} s", ty('u', bits)));
    }
    if put(expr, "n", "") != expr {
        params.push("unsigned n".into());
    }
    let w = word(result);
    Some(format!(
        "static inline {w} {name}({}) {{ {out} r[{count}]; {lanes}for (unsigned i = 0; i < {count}; i++) r[i] = {e}; {w} o; __builtin_memcpy(&o, r, {}); return o; }}",
        params.join(", "),
        result / 8
    ))
}

/// `vcvtq_f32_s32` / `vcvtm_s32_f32`; a number out of range becomes the nearest one there is.
fn convert(name: &str, n: &Name, to: &str, total: u32, word: &str) -> Option<String> {
    let (from, bits) = (ty(n.kind, n.bits), n.bits);
    let kind = to.chars().next()?;
    let into = ty(kind, bits);
    let count = total / bits;
    let suffix = if from == "float" { "f" } else { "" };
    let value = match &n.op[3..] {
        "" => "x[i]".to_string(),
        mode => {
            let f = match mode {
                "n" => "roundeven",
                "a" => "round",
                "m" => "floor",
                _ => "ceil",
            };
            format!("__builtin_{f}{suffix}(x[i])")
        }
    };
    let e = if kind == 'f' {
        value
    } else {
        let max = format!("{}INT{bits}_MAX", if kind == 'u' { "U" } else { "" });
        let (lo, min) = if kind == 'u' {
            ("0".to_string(), "0".to_string())
        } else {
            (format!("-0x1p{}", bits - 1), format!("INT{bits}_MIN"))
        };
        let hi = if kind == 'u' { bits } else { bits - 1 };
        format!(
            "x[i] != x[i] ? 0 : {value} >= 0x1p{hi} ? {max} : {value} <= {lo} ? {min} : ({into}){value}"
        )
    };
    Some(format!(
        "static inline {word} {name}({word} X) {{ {from} x[{count}]; {into} r[{count}]; __builtin_memcpy(x, &X, {0}); for (unsigned i = 0; i < {count}; i++) r[i] = {e}; {word} o; __builtin_memcpy(&o, r, {0}); return o; }}",
        total / 8
    ))
}

/// `vmull_p8` / `vmull_p64`: a product without carries.
fn polynomial(name: &str, bits: u32) -> Option<String> {
    let (t, w, count) = (ty('u', bits), ty('u', 2 * bits), 64 / bits);
    name.starts_with("vmull_").then(|| {
        format!(
            "static inline __int128 {name}(int64_t X, int64_t Y) {{ {t} x[{count}], y[{count}]; {w} r[{count}]; __builtin_memcpy(x, &X, 8); __builtin_memcpy(y, &Y, 8); for (unsigned i = 0; i < {count}; i++) {{ r[i] = 0; for (unsigned k = 0; k < {bits}; k++) if (y[i] >> k & 1) r[i] ^= ({w})x[i] << k; }} __int128 o; __builtin_memcpy(&o, r, 16); return o; }}"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_say_the_width_of_the_operands() {
        let d = definition("vceq_u8").unwrap();
        assert!(
            d.starts_with("static inline int64_t vceq_u8(int64_t X, int64_t Y)"),
            "{d}"
        );
        let d = definition("vceqq_u8").unwrap();
        assert!(
            d.contains("__int128 vceqq_u8(__int128 X, __int128 Y)"),
            "{d}"
        );
        let d = definition("vshrn_n_u16").unwrap();
        assert!(
            d.contains("int64_t vshrn_n_u16(__int128 X, unsigned n)"),
            "{d}"
        );
        assert!(
            d.contains("uint8_t r[8]") && d.contains("uint16_t x[8]"),
            "{d}"
        );
        let d = definition("vmlal_s16").unwrap();
        assert!(d.contains("(__int128 X, int64_t Y, int64_t Z)"), "{d}");
        assert!(
            definition("vaddvq_u8")
                .unwrap()
                .contains("inline uint8_t vaddvq_u8(")
        );
        assert!(definition("vcvtq_f32_s32").unwrap().contains("float r[4]"));
        for other in ["vfork", "v_add", "vsnprintf", "vadd", "vfoo_u8"] {
            assert!(!is_neon(other), "{other}");
        }
    }

    #[test]
    fn no_placeholder_is_left() {
        for (op, shape, expr) in OPS {
            let types: &[&str] = match *shape {
                Table => &["u8"],
                Dot => &["u32", "s32"],
                _ if expr.contains("F(") || expr.contains("FMA(") => &["f32", "f64"],
                Narrow => &["u16", "s32"],
                Long | Wide | PairLong | PairWide => &["u8", "s32"],
                _ => &["u8", "s64"],
            };
            let op = op.strip_suffix("_n").map_or((*op, ""), |op| (op, "_n"));
            for t in types {
                let d = definition(&format!("v{}{}_{t}", op.0, op.1)).unwrap();
                for name in [
                    "W", "UW", "U", "B", "N", "T", "SAT", "SATH", "SATU", "F", "MAX",
                ] {
                    assert_eq!(put(&d, name, ""), d, "{d}");
                }
            }
        }
    }
}
