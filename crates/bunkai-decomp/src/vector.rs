//! What the lifter calls for operations C has no operator for, defined for a file that compiles
//! on its own: the packed operations on 128-bit values (`_mm_add_epi8`), the state of the x87 and
//! the atomic operations. Written in GNU C for any CPU, not with the intrinsics of x86.

use crate::ast::Ty;
use crate::proto::Proto;
use std::fmt::Write;

/// Does a call to this function depend on nothing but its arguments, and change nothing?
pub fn is_pure(name: &str) -> bool {
    if let Some(op) = name.strip_prefix("_mm_") {
        return !matches!(op, "getcsr" | "setcsr");
    }
    if crate::neon::is_neon(name) || crate::crypto::is_crypto(name) {
        return true;
    }
    const MATH: &[&str] = &[
        "fabs",
        "sqrt",
        "fma",
        "rint",
        "floor",
        "ceil",
        "trunc",
        "round",
        "roundeven",
        "fmin",
        "fmax",
        "copysign",
        "fmod",
        "remainder",
        "atan2",
        "tan",
    ];
    // (a library may set `errno` in the same functions; that is not what the code calls here)
    let base = name.strip_suffix(['l', 'f']).unwrap_or(name);
    if MATH.contains(&name) || MATH.contains(&base) {
        return true;
    }
    if matches!(
        name,
        "isnan"
            | "isunordered"
            | "__x87_fxam"
            | "__x87_quotient_bits"
            | "__builtin_thread_pointer"
            | "__riscv_fclass_s"
            | "__riscv_fclass_d"
            | "__x86_cpuid_eax"
            | "__x86_cpuid_ebx"
            | "__x86_cpuid_ecx"
            | "__x86_cpuid_edx"
    ) || name.starts_with("__builtin_bswap")
        || name.starts_with("__builtin_rotate")
        || name.starts_with("__overflow_")
    {
        return true;
    }
    // `smin_i32`
    let Some((op, _)) = name.rsplit_once("_i") else {
        return false;
    };
    matches!(
        op,
        "smin"
            | "smax"
            | "umin"
            | "umax"
            | "uadd_sat"
            | "usub_sat"
            | "sadd_sat"
            | "ssub_sat"
            | "abs"
            | "ctpop"
            | "ctlz"
            | "cttz"
            | "bitreverse"
            | "fshl"
            | "fshr"
    )
}

const V: &str = "unsigned __int128";
/// The type of a vector in a signature.
const S: &str = "__int128";

/// `r[i] = <expression>` for each lane, with `x`, `y` and `z` the lanes of the operands.
/// (operation, type of the operand's lanes, type of the result's, count of results, expression)
const LANES: &[(&str, &str, &str, u32, &str)] = &[
    (
        "adds_epi8",
        "int8_t",
        "int8_t",
        16,
        "SAT(x[i] + y[i], -128, 127)",
    ),
    (
        "adds_epi16",
        "int16_t",
        "int16_t",
        8,
        "SAT(x[i] + y[i], -32768, 32767)",
    ),
    (
        "adds_epu8",
        "uint8_t",
        "uint8_t",
        16,
        "SAT(x[i] + y[i], 0, 255)",
    ),
    (
        "adds_epu16",
        "uint16_t",
        "uint16_t",
        8,
        "SAT(x[i] + y[i], 0, 65535)",
    ),
    (
        "subs_epi8",
        "int8_t",
        "int8_t",
        16,
        "SAT(x[i] - y[i], -128, 127)",
    ),
    (
        "subs_epi16",
        "int16_t",
        "int16_t",
        8,
        "SAT(x[i] - y[i], -32768, 32767)",
    ),
    (
        "subs_epu8",
        "uint8_t",
        "uint8_t",
        16,
        "SAT(x[i] - y[i], 0, 255)",
    ),
    (
        "subs_epu16",
        "uint16_t",
        "uint16_t",
        8,
        "SAT(x[i] - y[i], 0, 65535)",
    ),
    (
        "mullo_epi16",
        "uint16_t",
        "uint16_t",
        8,
        "(uint32_t)x[i] * y[i]",
    ),
    ("mullo_epi32", "uint32_t", "uint32_t", 4, "x[i] * y[i]"),
    ("mulhi_epi16", "int16_t", "int16_t", 8, "x[i] * y[i] >> 16"),
    (
        "mulhi_epu16",
        "uint16_t",
        "uint16_t",
        8,
        "(uint32_t)x[i] * y[i] >> 16",
    ),
    (
        "mulhrs_epi16",
        "int16_t",
        "int16_t",
        8,
        "((x[i] * y[i] >> 14) + 1) >> 1",
    ),
    (
        "madd_epi16",
        "int16_t",
        "uint32_t",
        4,
        "(uint32_t)(x[2 * i] * y[2 * i]) + (uint32_t)(x[2 * i + 1] * y[2 * i + 1])",
    ),
    (
        "maddubs_epi16",
        "int8_t",
        "int16_t",
        8,
        "SAT((uint8_t)x[2 * i] * y[2 * i] + (uint8_t)x[2 * i + 1] * y[2 * i + 1], -32768, 32767)",
    ),
    (
        "avg_epu8",
        "uint8_t",
        "uint8_t",
        16,
        "(x[i] + y[i] + 1) >> 1",
    ),
    (
        "avg_epu16",
        "uint16_t",
        "uint16_t",
        8,
        "(x[i] + y[i] + 1) >> 1",
    ),
    (
        "hadd_epi16",
        "uint16_t",
        "uint16_t",
        8,
        "i < 4 ? x[2 * i] + x[2 * i + 1] : y[2 * i - 8] + y[2 * i - 7]",
    ),
    (
        "hadd_epi32",
        "uint32_t",
        "uint32_t",
        4,
        "i < 2 ? x[2 * i] + x[2 * i + 1] : y[2 * i - 4] + y[2 * i - 3]",
    ),
    (
        "hadd_ps",
        "float",
        "float",
        4,
        "i < 2 ? x[2 * i] + x[2 * i + 1] : y[2 * i - 4] + y[2 * i - 3]",
    ),
    (
        "packus_epi16",
        "int16_t",
        "uint8_t",
        16,
        "SAT(i < 8 ? x[i] : y[i - 8], 0, 255)",
    ),
    (
        "packs_epi16",
        "int16_t",
        "int8_t",
        16,
        "SAT(i < 8 ? x[i] : y[i - 8], -128, 127)",
    ),
    (
        "packs_epi32",
        "int32_t",
        "int16_t",
        8,
        "SAT(i < 4 ? x[i] : y[i - 4], -32768, 32767)",
    ),
    (
        "packus_epi32",
        "int32_t",
        "uint16_t",
        8,
        "SAT(i < 4 ? x[i] : y[i - 4], 0, 65535)",
    ),
    (
        "unpacklo_epi8",
        "uint8_t",
        "uint8_t",
        16,
        "i & 1 ? y[i / 2] : x[i / 2]",
    ),
    (
        "unpackhi_epi8",
        "uint8_t",
        "uint8_t",
        16,
        "i & 1 ? y[8 + i / 2] : x[8 + i / 2]",
    ),
    (
        "unpacklo_epi16",
        "uint16_t",
        "uint16_t",
        8,
        "i & 1 ? y[i / 2] : x[i / 2]",
    ),
    (
        "unpackhi_epi16",
        "uint16_t",
        "uint16_t",
        8,
        "i & 1 ? y[4 + i / 2] : x[4 + i / 2]",
    ),
    (
        "shuffle_epi8",
        "uint8_t",
        "uint8_t",
        16,
        "y[i] & 128 ? 0 : x[y[i] & 15]",
    ),
    (
        "abs_epi8",
        "int8_t",
        "uint8_t",
        16,
        "x[i] < 0 ? -x[i] : x[i]",
    ),
    (
        "abs_epi16",
        "int16_t",
        "uint16_t",
        8,
        "x[i] < 0 ? -x[i] : x[i]",
    ),
    (
        "abs_epi32",
        "int32_t",
        "uint32_t",
        4,
        "x[i] < 0 ? 0u - (uint32_t)x[i] : (uint32_t)x[i]",
    ),
    ("cvtepu8_epi16", "uint8_t", "uint16_t", 8, "x[i]"),
    ("cvtepi8_epi16", "int8_t", "int16_t", 8, "x[i]"),
    ("sqrt_ps", "float", "float", 4, "__builtin_sqrtf(x[i])"),
    ("rcp_ps", "float", "float", 4, "1.0f / x[i]"),
    (
        "rsqrt_ps",
        "float",
        "float",
        4,
        "1.0f / __builtin_sqrtf(x[i])",
    ),
    (
        "cvttps_epi32",
        "float",
        "int32_t",
        4,
        "x[i] >= -0x1p31f && x[i] < 0x1p31f ? (int32_t)x[i] : INT32_MIN",
    ),
    (
        "cvtps_epi32",
        "float",
        "int32_t",
        4,
        "x[i] >= -0x1p31f && x[i] < 0x1p31f ? (int32_t)__builtin_rintf(x[i]) : INT32_MIN",
    ),
    (
        "shufflelo_epi16",
        "uint16_t",
        "uint16_t",
        8,
        "i < 4 ? x[n >> 2 * i & 3] : x[i]",
    ),
    (
        "shufflehi_epi16",
        "uint16_t",
        "uint16_t",
        8,
        "i < 4 ? x[i] : x[4 + (n >> 2 * (i - 4) & 3)]",
    ),
    (
        "round_ps",
        "float",
        "float",
        4,
        "(n & 7) == 1 ? __builtin_floorf(x[i]) : (n & 7) == 2 ? __builtin_ceilf(x[i]) : (n & 7) == 3 ? __builtin_truncf(x[i]) : __builtin_rintf(x[i])",
    ),
    (
        "alignr_epi8",
        "uint8_t",
        "uint8_t",
        16,
        "n + i < 16 ? y[n + i] : n + i < 32 ? x[n + i - 16] : 0",
    ),
    (
        "blend_epi16",
        "uint16_t",
        "uint16_t",
        8,
        "n >> i & 1 ? y[i] : x[i]",
    ),
    (
        "blendv_epi8",
        "uint8_t",
        "uint8_t",
        16,
        "z[i] & 128 ? y[i] : x[i]",
    ),
    (
        "permutex2var_epi32",
        "uint32_t",
        "uint32_t",
        4,
        "y[i] & 4 ? z[y[i] & 3] : x[y[i] & 3]",
    ),
    (
        "blendv_ps",
        "uint32_t",
        "uint32_t",
        4,
        "z[i] >> 31 ? y[i] : x[i]",
    ),
];

/// The lanes of `add_epi8`: (type, count), and whether they are signed or floating point.
fn lane(suffix: &str) -> Option<(String, u32)> {
    if suffix == "ps" {
        return Some(("float".into(), 4));
    }
    let (t, bits) = match suffix.strip_prefix("epi") {
        Some(b) => ("int", b),
        None => ("uint", suffix.strip_prefix("epu")?),
    };
    let bits: u32 = bits
        .parse()
        .ok()
        .filter(|b| matches!(b, 8 | 16 | 32 | 64))?;
    Some((format!("{t}{bits}_t"), 128 / bits))
}

fn function(name: &str, from: &str, to: &str, count: u32, expr: &str) -> String {
    let operands: Vec<&str> = ["x", "y", "z"]
        .into_iter()
        .filter(|v| expr.contains(&format!("{v}[")))
        .collect();
    let mut params: Vec<String> = operands
        .iter()
        .map(|v| format!("{S} {}", v.to_uppercase()))
        .collect();
    if expr.contains("n ") || expr.contains("(n") {
        params.push("unsigned n".into());
    }
    let mut out = format!(
        "static inline {S} {name}({}) {{ {to} r[{}]; ",
        params.join(", "),
        {
            // the lanes that are not set are 0
            128 / bits(to)
        }
    );
    out.push_str("__builtin_memset(r, 0, 16); ");
    for v in &operands {
        let _ = write!(
            out,
            "{from} {v}[{}]; __builtin_memcpy({v}, &{}, 16); ",
            128 / bits(from),
            v.to_uppercase()
        );
    }
    // a saturating conversion, without a macro that would leak into the file
    let expr = match expr.strip_prefix("SAT(").and_then(|e| e.strip_suffix(')')) {
        Some(inner) => {
            let mut parts = inner.rsplitn(3, ", ");
            let (hi, lo, v) = (parts.next(), parts.next(), parts.next());
            let (hi, lo, v) = (hi.unwrap_or(""), lo.unwrap_or(""), v.unwrap_or(""));
            format!("({v}) < {lo} ? {lo} : ({v}) > {hi} ? {hi} : ({v})")
        }
        None => expr.to_string(),
    };
    let _ = write!(
        out,
        "for (unsigned i = 0; i < {count}; i++) r[i] = {expr}; {V} o; __builtin_memcpy(&o, r, 16); return o; }}"
    );
    out
}

fn bits(t: &str) -> u32 {
    match t {
        "float" => 32,
        t => t
            .chars()
            .filter(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap_or(32),
    }
}

/// The types of a function defined here, as its definition says them.
pub fn prototype(name: &str) -> Option<Proto> {
    if name == "__builtin_thread_pointer" {
        return Some(Proto {
            ret: Ty::Ptr,
            params: Vec::new(),
            variadic: false,
        });
    }
    let prefixes = [
        "_mm_", "atomic_", "__x87_", "__read_", "__write_", "__dc_", "__ic_", "__arm_", "__riscv_",
        "__x86_",
    ];
    if !prefixes.iter().any(|p| name.starts_with(p))
        && !crate::neon::is_neon(name)
        && !crate::crypto::is_crypto(name)
    {
        return None;
    }
    let text = definition(name)?;
    // (what it uses comes before)
    let (_, text) = text.rsplit_once("static inline ")?;
    let (head, rest) = text.split_once('(')?;
    let ty = |t: &str| {
        Some(match t.trim() {
            "void" => Ty::Void,
            "bool" => Ty::Bool,
            "volatile void *" => Ty::Ptr,
            "__int128" => Ty::Int(128),
            "int" => Ty::Int(32),
            "unsigned" => Ty::UInt(32),
            "long double" => Ty::Other("x86_fp80".into()),
            t => {
                let (signed, bits) = match t.strip_prefix('u') {
                    Some(t) => (false, t),
                    None => (true, t),
                };
                let bits = bits.strip_prefix("int")?.strip_suffix("_t")?.parse().ok()?;
                if signed {
                    Ty::Int(bits)
                } else {
                    Ty::UInt(bits)
                }
            }
        })
    };
    let params = rest.split_once(')')?.0;
    Some(Proto {
        ret: ty(head.strip_suffix(name)?)?,
        params: params
            .split(", ")
            .filter(|p| *p != "void")
            // the name is one letter
            .map(|p| ty(&p[..p.len() - 1]))
            .collect::<Option<_>>()?,
        variadic: false,
    })
}

/// The definition of a function the lifter made up, if it is one that has a definition.
pub fn definition(name: &str) -> Option<String> {
    if let Some(d) = crate::crypto::definition(name) {
        return Some(d);
    }
    if let Some(op) = name.strip_prefix("_mm_") {
        return packed(name, op);
    }
    if let Some(d) = crate::neon::definition(name).or_else(|| atomic(name)) {
        return Some(d);
    }
    Some(match name {
        "isnan" => "#define isnan(x) __builtin_isnan(x)".into(),
        "isunordered" => "#define isunordered(x, y) __builtin_isunordered(x, y)".into(),
        "__x87_fxam" => "static inline uint16_t __x87_fxam(long double x) { unsigned s = __builtin_signbit(x) ? 0x200 : 0; return s | (__builtin_isnan(x) ? 0x100 : __builtin_isinf(x) ? 0x500 : x == 0 ? 0x4000 : 0x400); }".into(),
        "__x87_quotient_bits" => "static inline uint16_t __x87_quotient_bits(long double x, long double y) { int q; __builtin_remquol(x, y, &q); long double r = __builtin_fmodl(x, y), n = __builtin_remainderl(x, y); q = q < 0 ? -q : q; if (r != n) q--; return (q & 4 ? 0x100 : 0) | (q & 2 ? 0x4000 : 0) | (q & 1 ? 0x200 : 0); }".into(),
        "__riscv_fclass_s" => fclass(name, 32, 23),
        "__riscv_fclass_d" => fclass(name, 64, 52),
        _ if name.starts_with("__x86_") => return processor(name),
        "__dc_zva" => "static inline void __dc_zva(uint64_t p) { __builtin_memset((void *)(uintptr_t)(p & ~63ull), 0, 64); }".into(),
        _ if name.starts_with("__dc_") || name.starts_with("__ic_") => {
            format!("static inline void {name}(uint64_t p) {{ (void)p; }}")
        }
        // memory without tags
        "__arm_mte_create_random_tag" => format!("static inline uint64_t {name}(uint64_t p, uint64_t m) {{ (void)m; return p; }}"),
        "__arm_mte_exclude_tag" => format!("static inline uint64_t {name}(uint64_t p, uint64_t m) {{ return m | 1ull << (p >> 56 & 15); }}"),
        "__arm_mte_get_tag" => format!("static inline uint64_t {name}(uint64_t p, uint64_t v) {{ (void)p; return v & ~(15ull << 56); }}"),
        "__arm_mte_set_tag" | "__arm_mte_set_tag_2" => format!("static inline void {name}(uint64_t p, uint64_t v) {{ (void)p; (void)v; }}"),
        "__arm_mte_set_tag_zero" | "__arm_mte_set_tag_zero_2" => {
            let n = if name.ends_with('2') { 32 } else { 16 };
            format!("static inline void {name}(uint64_t p, uint64_t v) {{ (void)v; __builtin_memset((void *)(uintptr_t)p, 0, {n}); }}")
        }
        // the state of the processor is not followed: the default modes, and no exception raised
        _ if name.starts_with("__read_") => {
            format!("static inline uint64_t {name}(void) {{ return 0; }}")
        }
        _ if name.starts_with("__write_") => {
            format!("static inline void {name}(uint64_t v) {{ (void)v; }}")
        }
        // see `x87_call` of the lifter
        "__x87_significandl" => "static inline long double __x87_significandl(long double x) { return x == 0 || !__builtin_isfinite(x) ? x : __builtin_scalbnl(x, -__builtin_ilogbl(x)); }".into(),
        "__x87_tanl" | "__x87_logbl" => {
            let f = &name["__x87_".len()..];
            format!("static inline long double {name}(long double x) {{ return __builtin_{f}(x); }}")
        }
        "__x87_atan2l" | "__x87_remainderl" => {
            let f = &name["__x87_".len()..];
            format!("static inline long double {name}(long double x, long double y) {{ return __builtin_{f}(x, y); }}")
        }
        // the ten bytes of a `long double` as a number, and back
        "__x87_bits" => "static inline __int128 __x87_bits(long double x) { __int128 v = 0; __builtin_memcpy(&v, &x, 10); return v; }".into(),
        "__x87_from_bits" => "static inline long double __x87_from_bits(__int128 v) { long double x = 0; __builtin_memcpy(&x, &v, 10); return x; }".into(),
        // the exceptions raised so far are not followed
        "__x87_status" => "static inline uint16_t __x87_status(void) { return 0; }".into(),
        _ => {
            let (op, width) = name.strip_prefix("__overflow_")?.split_at_checked(4)?;
            let bits: u32 = width.strip_prefix("_i")?.parse().ok()?;
            let sign = if op.starts_with('u') { "u" } else { "" };
            let t = if bits == 128 {
                if sign.is_empty() { "__int128".into() } else { V.to_string() }
            } else {
                format!("{sign}int{bits}_t")
            };
            let op = &op[1..];
            format!("static inline bool {name}({t} a, {t} b) {{ {t} r; return __builtin_{op}_overflow(a, b, &r); }}")
        }
    })
}

/// What an instruction of x86 says about the processor; 0 on another one.
fn processor(name: &str) -> Option<String> {
    let (ret, params, body) = match name {
        "__x86_rdtsc" => (
            "uint64_t",
            "void".into(),
            "uint32_t l, h; __asm__ volatile(\"rdtsc\" : \"=a\"(l), \"=d\"(h)); return (uint64_t)h << 32 | l;".to_string(),
        ),
        "__x86_processor_id" => (
            "uint32_t",
            "void".into(),
            "uint32_t c; __asm__ volatile(\"rdtscp\" : \"=c\"(c) : : \"eax\", \"edx\"); return c;".into(),
        ),
        "__x86_xgetbv" => (
            "uint64_t",
            "uint32_t n".to_string(),
            "uint32_t l, h; __asm__(\"xgetbv\" : \"=a\"(l), \"=d\"(h) : \"c\"(n)); return (uint64_t)h << 32 | l;".into(),
        ),
        _ => {
            let r = name.strip_prefix("__x86_cpuid_e")?;
            (
                "uint32_t",
                "uint32_t a, uint32_t c".into(),
                format!("uint32_t b, d; __asm__(\"cpuid\" : \"+a\"(a), \"=b\"(b), \"+c\"(c), \"=d\"(d)); return {};", r.strip_suffix('x')?),
            )
        }
    };
    let unused: String = params
        .split(", ")
        .filter(|p| *p != "void")
        .map(|p| format!("(void){}; ", &p[p.len() - 1..]))
        .collect();
    Some(format!(
        "static inline {ret} {name}({params}) {{\n#if defined(__x86_64__)\n    {body}\n#else\n    {unused}return 0;\n#endif\n}}"
    ))
}

/// The class of a floating-point number as RISC-V numbers it, from its bits.
fn fclass(name: &str, bits: u32, fraction: u32) -> String {
    let max = if bits == 32 { 255 } else { 2047 };
    format!(
        "static inline uint64_t {name}(uint{bits}_t b) {{ unsigned s = b >> {}, e = b >> {fraction} & {max}; uint{bits}_t f = b << {} >> {1}; int k = e == {max} ? f == 0 ? s ? 0 : 7 : f >> {} ? 9 : 8 : e ? s ? 1 : 6 : f ? s ? 2 : 5 : s ? 3 : 4; return 1u << k; }}",
        bits - 1,
        bits - fraction,
        fraction - 1
    )
}

fn packed(name: &str, op: &str) -> Option<String> {
    if let Some(&(_, from, to, count, expr)) = LANES.iter().find(|l| l.0 == op) {
        return Some(function(name, from, to, count, expr));
    }
    match op {
        "getcsr" => {
            return Some("static inline uint32_t _mm_getcsr(void) { return 0x1f80; }".into());
        }
        "setcsr" => return Some("static inline void _mm_setcsr(uint32_t v) { (void)v; }".into()),
        "movemask_epi8" => {
            return Some(format!(
                "static inline int {name}({S} x) {{ int r = 0; for (unsigned i = 0; i < 16; i++) r |= (int)(x >> (8 * i + 7) & 1) << i; return r; }}"
            ));
        }
        "sad_epu8" => {
            return Some(format!(
                "static inline {S} {name}({S} x, {S} y) {{ {V} r = 0; for (unsigned i = 0; i < 16; i++) {{ int d = (int)(x >> 8 * i & 255) - (int)(y >> 8 * i & 255); r += ({V})(d < 0 ? -d : d) << (i < 8 ? 0 : 64); }} return r; }}"
            ));
        }
        "clmulepi64_si128" => {
            return Some(format!(
                "static inline {S} {name}({S} x, {S} y, unsigned n) {{ uint64_t a = x >> (n & 1 ? 64 : 0), b = y >> (n & 16 ? 64 : 0); {V} r = 0; for (unsigned i = 0; i < 64; i++) if (b >> i & 1) r ^= ({V})a << i; return r; }}"
            ));
        }
        _ => {}
    }
    if let Some(w) = op.strip_prefix("crc32_u") {
        let w: u32 = w.parse().ok()?;
        return Some(format!(
            "static inline uint32_t {name}(uint32_t c, uint{w}_t v) {{ uint64_t x = v; for (unsigned i = 0; i < {w}; i += 8) {{ c ^= x >> i & 255; for (int k = 0; k < 8; k++) c = c >> 1 ^ (c & 1 ? 0x82f63b78u : 0); }} return c; }}"
        ));
    }
    let (op, suffix) = op.split_once('_')?;
    let (t, count) = lane(suffix)?;
    if op == "set1" {
        let w = 128 / count;
        return Some(format!(
            "static inline {S} {name}(uint{w}_t v) {{ {V} r = v; for (unsigned i = {w}; i < 128; i *= 2) r |= r << i; return r; }}"
        ));
    }
    let unsigned = t.replace("int", "uint").replace("uuint", "uint");
    let wide = 128 / count;
    if let Some(pred) = op.strip_prefix("cmp") {
        let c = match pred {
            "eq" => "x[i] == y[i]",
            "lt" => "x[i] < y[i]",
            "le" => "x[i] <= y[i]",
            "gt" => "x[i] > y[i]",
            "ge" => "x[i] >= y[i]",
            "neq" => "x[i] != y[i]",
            "nlt" => "!(x[i] < y[i])",
            "nle" => "!(x[i] <= y[i])",
            "nge" => "!(x[i] >= y[i])",
            "ngt" => "!(x[i] > y[i])",
            "ord" => "x[i] == x[i] && y[i] == y[i]",
            "unord" => "x[i] != x[i] || y[i] != y[i]",
            "eq_uq" => "!(x[i] < y[i] || x[i] > y[i])",
            "neq_oq" => "x[i] < y[i] || x[i] > y[i]",
            _ => return None,
        };
        let to = format!("int{wide}_t");
        return Some(function(name, &t, &to, count, &format!("({c}) ? -1 : 0")));
    }
    let shift = |by: &str, over: &str| {
        let (kind, right) = (&op[..3], !op.starts_with("sll"));
        let lanes = if kind == "sra" { &t } else { &unsigned };
        let e = if right { ">>" } else { "<<" };
        (
            lanes.clone(),
            format!(
                "{over} ? {} : x[i] {e} {by}",
                if kind == "sra" {
                    format!("x[i] >> {}", wide - 1)
                } else {
                    "0".into()
                }
            ),
        )
    };
    Some(match op {
        "add" | "sub" | "mul" | "div" => {
            let sign = match op {
                "add" => "+",
                "sub" => "-",
                "mul" => "*",
                _ => "/",
            };
            function(
                name,
                &unsigned,
                &unsigned,
                count,
                &format!("x[i] {sign} y[i]"),
            )
        }
        "min" => function(name, &t, &t, count, "x[i] < y[i] ? x[i] : y[i]"),
        "max" => function(name, &t, &t, count, "x[i] > y[i] ? x[i] : y[i]"),
        // each lane by the count of its own
        "sllv" | "srlv" => {
            let e = if op == "sllv" { "<<" } else { ">>" };
            let e = format!("y[i] >= {wide} ? 0 : x[i] {e} y[i]");
            function(name, &unsigned, &unsigned, count, &e)
        }
        "srav" => {
            let e = format!("x[i] >> (({unsigned})y[i] >= {wide} ? {} : y[i])", wide - 1);
            function(name, &t, &t, count, &e)
        }
        "slli" | "srli" | "srai" => {
            let (lanes, e) = shift("n", &format!("(n >= {wide})"));
            function(name, &lanes, &lanes, count, &e)
        }
        "sll" | "srl" | "sra" => {
            let (lanes, e) = shift("(uint64_t)Y", &format!("((uint64_t)Y >= {wide})"));
            function(name, &lanes, &lanes, count, &e).replacen(
                &format!("({S} X)"),
                &format!("({S} X, {S} Y)"),
                1,
            )
        }
        _ => return None,
    })
}

/// `atomic_fetch_add_i32(p, v)`: the value before; all of them sequentially consistent.
fn atomic(name: &str) -> Option<String> {
    let (op, bits) = name.strip_prefix("atomic_")?.rsplit_once("_i")?;
    let bits: u32 = bits.parse().ok()?;
    let (t, s) = match bits {
        8 | 16 | 32 | 64 => (format!("uint{bits}_t"), format!("int{bits}_t")),
        128 => (V.to_string(), "__int128".into()),
        _ => return None,
    };
    let p = format!("volatile void *p, {s}");
    Some(match op {
        "exchange" => format!(
            "static inline {s} {name}({p} v) {{ return __atomic_exchange_n((volatile {t} *)p, v, __ATOMIC_SEQ_CST); }}"
        ),
        "compare_exchange" => format!(
            "static inline {s} {name}({p} e, {s} v) {{ __atomic_compare_exchange_n((volatile {s} *)p, &e, v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return e; }}"
        ),
        "compare_exchange_ok" => format!(
            "static inline bool {name}({p} e, {s} v) {{ return __atomic_compare_exchange_n((volatile {s} *)p, &e, v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }}"
        ),
        "fetch_max" | "fetch_min" | "fetch_umax" | "fetch_umin" => {
            let c = if op.contains('u') { &t } else { &s };
            let sign = if op.ends_with("max") { ">" } else { "<" };
            format!(
                "static inline {s} {name}({p} v) {{ {t} e = __atomic_load_n((volatile {t} *)p, __ATOMIC_SEQ_CST); while (!__atomic_compare_exchange_n((volatile {t} *)p, &e, ({c})e {sign} ({c})v ? e : v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)); return e; }}"
            )
        }
        "fetch_add" | "fetch_sub" | "fetch_and" | "fetch_or" | "fetch_xor" | "fetch_nand" => {
            format!(
                "static inline {s} {name}({p} v) {{ return __atomic_{op}((volatile {t} *)p, v, __ATOMIC_SEQ_CST); }}"
            )
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_definition_says_its_types() {
        let p = prototype("_mm_add_epi8").unwrap();
        assert_eq!((p.ret, p.params), (Ty::Int(128), vec![Ty::Int(128); 2]));
        let p = prototype("_mm_slli_epi16").unwrap();
        assert_eq!(p.params, vec![Ty::Int(128), Ty::UInt(32)]);
        let p = prototype("atomic_compare_exchange_i32").unwrap();
        assert_eq!(p.params, vec![Ty::Ptr, Ty::Int(32), Ty::Int(32)]);
        assert_eq!(p.ret, Ty::Int(32));
        for (op, ..) in LANES {
            assert!(prototype(&format!("_mm_{op}")).is_some(), "{op}");
        }
        assert!(prototype("_mm_getcsr").unwrap().params.is_empty());
        assert_eq!(prototype("__x87_fxam").unwrap().params.len(), 1);
        assert_eq!(prototype("__write_fpsr").unwrap().params.len(), 1);
        assert_eq!(prototype("__arm_mte_get_tag").unwrap().ret, Ty::UInt(64));
        assert_eq!(
            prototype("__riscv_fclass_s").unwrap().params,
            [Ty::UInt(32)]
        );
        assert!(prototype("strlen").is_none());
    }

    #[test]
    fn what_reads_the_processor_is_zero_elsewhere() {
        let p = prototype("__x86_cpuid_ebx").unwrap();
        assert_eq!((p.ret, p.params), (Ty::UInt(32), vec![Ty::UInt(32); 2]));
        for name in ["__x86_rdtsc", "__x86_xgetbv", "__x86_processor_id"] {
            assert!(prototype(name).is_some(), "{name}");
            assert!(definition(name).unwrap().contains("#else"), "{name}");
        }
        assert!(definition("_mm_sllv_epi64").unwrap().contains("y[i] >= 64"));
    }

    #[test]
    fn a_saturating_lane_is_clamped() {
        let d = definition("_mm_packus_epi16").unwrap();
        assert!(d.contains("< 0 ? 0 : "), "{d}");
        assert!(!d.contains("SAT"), "{d}");
    }
}
