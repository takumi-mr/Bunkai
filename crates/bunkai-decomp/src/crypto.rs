//! The instructions of x86-64, AArch64 and RISC-V for AES, SHA-1, SHA-256 and products without
//! carries, as GNU C over 128-bit integers for any CPU. See `vector.rs`.

/// What the steps of AES are made of; the rows of the state are every fourth byte.
const AES: &str = "\
#ifndef BUNKAI_AES
#define BUNKAI_AES
static uint8_t __aes_mul(uint8_t a, uint8_t b) { uint8_t r = 0; for (; b; b >>= 1) { if (b & 1) r ^= a; a = (uint8_t)(a << 1 ^ (a >> 7) * 0x1b); } return r; }
static uint8_t __aes_rotate(uint8_t b, int n) { return (uint8_t)(b << n | b >> (8 - n)); }
static uint8_t __aes_box(uint8_t b, int inverse) { if (inverse) b = __aes_rotate(b, 1) ^ __aes_rotate(b, 3) ^ __aes_rotate(b, 6) ^ 5; uint8_t p = 1; for (int k = 1; k < 8; k++) { b = __aes_mul(b, b); p = __aes_mul(p, b); } return inverse ? p : p ^ __aes_rotate(p, 1) ^ __aes_rotate(p, 2) ^ __aes_rotate(p, 3) ^ __aes_rotate(p, 4) ^ 0x63; }
static unsigned __int128 __aes_rows(unsigned __int128 x, int inverse) { uint8_t a[16], r[16]; __builtin_memcpy(a, &x, 16); for (int i = 0; i < 16; i++) r[i] = __aes_box(a[(i + (inverse ? 12 : 4) * (i % 4)) % 16], inverse); __builtin_memcpy(&x, r, 16); return x; }
static unsigned __int128 __aes_mix(unsigned __int128 x, int inverse) { const uint8_t c[2][4] = { { 2, 3, 1, 1 }, { 14, 11, 13, 9 } }; uint8_t a[16], r[16] = { 0 }; __builtin_memcpy(a, &x, 16); for (int i = 0; i < 16; i++) for (int k = 0; k < 4; k++) r[i] ^= __aes_mul(a[i / 4 * 4 + (i + k) % 4], c[inverse][k]); __builtin_memcpy(&x, r, 16); return x; }
#endif
";

const SHA: &str = "\
#ifndef BUNKAI_SHA
#define BUNKAI_SHA
static uint32_t __sha_ror(uint32_t x, int n) { return x >> n | x << (32 - n); }
static uint32_t __sha_mix(uint32_t x, int a, int b, int c) { return __sha_ror(x, a) ^ __sha_ror(x, b) ^ (c > 32 ? __sha_ror(x, c - 32) : x >> c); }
static uint32_t __sha_choose(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); }
static uint32_t __sha_major(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
static void __sha256_round(uint32_t s[8], uint32_t w) { uint32_t t = s[7] + __sha_mix(s[4], 6, 11, 57) + __sha_choose(s[4], s[5], s[6]) + w, u = __sha_mix(s[0], 2, 13, 54) + __sha_major(s[0], s[1], s[2]); for (int i = 7; i > 0; i--) s[i] = s[i - 1]; s[4] += t; s[0] = t + u; }
static void __sha1_round(uint32_t s[5], uint32_t f, uint32_t w) { uint32_t t = __sha_ror(s[0], 27) + f + s[4] + w; s[4] = s[3]; s[3] = s[2]; s[2] = __sha_ror(s[1], 2); s[1] = s[0]; s[0] = t; }
#endif
";

/// (name, count of 128-bit operands, body). The operands are `X`, `Y` and `Z`; those of the
/// SHA functions are also there as the lanes `x`, `y` and `z`, and `r` is the result.
const OPS: &[(&str, usize, &str)] = &[
    ("vaeseq_u8", 2, "return __aes_rows(X ^ Y, 0);"),
    ("vaesdq_u8", 2, "return __aes_rows(X ^ Y, 1);"),
    ("vaesmcq_u8", 1, "return __aes_mix(X, 0);"),
    ("vaesimcq_u8", 1, "return __aes_mix(X, 1);"),
    (
        "_mm_aesenc_si128",
        2,
        "return __aes_mix(__aes_rows(X, 0), 0) ^ Y;",
    ),
    ("_mm_aesenclast_si128", 2, "return __aes_rows(X, 0) ^ Y;"),
    (
        "_mm_aesdec_si128",
        2,
        "return __aes_mix(__aes_rows(X, 1), 1) ^ Y;",
    ),
    ("_mm_aesdeclast_si128", 2, "return __aes_rows(X, 1) ^ Y;"),
    ("_mm_aesimc_si128", 1, "return __aes_mix(X, 1);"),
    // four rounds; the first four words of the state, then the last four
    (
        "vsha256hq_u32",
        3,
        "uint32_t s[8]; __builtin_memcpy(s, x, 16); __builtin_memcpy(s + 4, y, 16); for (int i = 0; i < 4; i++) __sha256_round(s, z[i]); __builtin_memcpy(r, s, 16);",
    ),
    (
        "vsha256h2q_u32",
        3,
        "uint32_t s[8]; __builtin_memcpy(s, y, 16); __builtin_memcpy(s + 4, x, 16); for (int i = 0; i < 4; i++) __sha256_round(s, z[i]); __builtin_memcpy(r, s + 4, 16);",
    ),
    (
        "vsha256su0q_u32",
        2,
        "for (int i = 0; i < 4; i++) r[i] = x[i] + __sha_mix(i < 3 ? x[i + 1] : y[0], 7, 18, 3);",
    ),
    (
        "vsha256su1q_u32",
        3,
        "for (int i = 0; i < 4; i++) r[i] = x[i] + (i < 3 ? y[i + 1] : z[0]) + __sha_mix(i < 2 ? z[i + 2] : r[i - 2], 17, 19, 10);",
    ),
    (
        "_mm_sha256rnds2_epu32",
        3,
        "uint32_t s[8] = { y[3], y[2], x[3], x[2], y[1], y[0], x[1], x[0] }; __sha256_round(s, z[0]); __sha256_round(s, z[1]); r[3] = s[0]; r[2] = s[1]; r[1] = s[4]; r[0] = s[5];",
    ),
    (
        "_mm_sha256msg1_epu32",
        2,
        "for (int i = 0; i < 4; i++) r[i] = x[i] + __sha_mix(i < 3 ? x[i + 1] : y[0], 7, 18, 3);",
    ),
    (
        "_mm_sha256msg2_epu32",
        2,
        "for (int i = 0; i < 4; i++) r[i] = x[i] + __sha_mix(i < 2 ? y[i + 2] : r[i - 2], 17, 19, 10);",
    ),
    (
        "vsha1su0q_u32",
        3,
        "for (int i = 0; i < 4; i++) r[i] = x[i] ^ (i < 2 ? x[i + 2] : y[i - 2]) ^ z[i];",
    ),
    (
        "vsha1su1q_u32",
        2,
        "for (int i = 0; i < 4; i++) r[i] = __sha_ror(x[i] ^ (i < 3 ? y[i + 1] : r[0]), 31);",
    ),
    (
        "_mm_sha1nexte_epu32",
        2,
        "for (int i = 0; i < 4; i++) r[i] = y[i]; r[3] += __sha_ror(x[3], 2);",
    ),
    (
        "_mm_sha1msg1_epu32",
        2,
        "for (int i = 0; i < 4; i++) r[i] = x[i] ^ (i < 2 ? y[i + 2] : x[i - 2]);",
    ),
    (
        "_mm_sha1msg2_epu32",
        2,
        "for (int i = 3; i >= 0; i--) r[i] = __sha_ror(x[i] ^ (i > 0 ? y[i - 1] : r[3]), 31);",
    ),
];

/// The functions with operands of their own kind.
const OTHERS: &[&str] = &[
    "vsha1cq_u32",
    "vsha1mq_u32",
    "vsha1pq_u32",
    "vsha1h_u32",
    "_mm_sha1rnds4_epu32",
    "_mm_aeskeygenassist_si128",
    "__riscv_clmul",
    "__riscv_clmulh",
    "__riscv_clmulr",
    "__crc32b",
    "__crc32h",
    "__crc32w",
    "__crc32d",
    "__crc32cb",
    "__crc32ch",
    "__crc32cw",
    "__crc32cd",
];

pub fn is_crypto(name: &str) -> bool {
    OTHERS.contains(&name) || OPS.iter().any(|o| o.0 == name)
}

/// The body with the state of SHA-1 worked on by four rounds of `f`.
fn sha1(f: &str) -> String {
    let f = match f {
        "c" => "__sha_choose(s[1], s[2], s[3])",
        "m" => "__sha_major(s[1], s[2], s[3])",
        _ => "s[1] ^ s[2] ^ s[3]",
    };
    format!("for (int i = 0; i < 4; i++) __sha1_round(s, {f}, w[i]);")
}

pub fn definition(name: &str) -> Option<String> {
    let v = "unsigned __int128";
    if let Some(&(_, count, body)) = OPS.iter().find(|o| o.0 == name) {
        let operands = &["X", "Y", "Z"][..count];
        let params: Vec<String> = operands.iter().map(|o| format!("__int128 {o}")).collect();
        let head = format!("static inline __int128 {name}({}) {{", params.join(", "));
        if body.starts_with("return") {
            return Some(format!("{AES}{head} {body} }}"));
        }
        let lanes: String = operands
            .iter()
            .map(|o| {
                let l = o.to_lowercase();
                format!("uint32_t {l}[4]; __builtin_memcpy({l}, &{o}, 16); ")
            })
            .collect();
        return Some(format!(
            "{SHA}{head} {lanes}uint32_t r[4]; {body} {v} o; __builtin_memcpy(&o, r, 16); return o; }}"
        ));
    }
    if let Some(f) = name
        .strip_prefix("vsha1")
        .and_then(|n| n.strip_suffix("q_u32"))
        && matches!(f, "c" | "m" | "p")
    {
        return Some(format!(
            "{SHA}static inline __int128 {name}(__int128 X, uint32_t E, __int128 W) {{ uint32_t s[5], w[4]; __builtin_memcpy(s, &X, 16); __builtin_memcpy(w, &W, 16); s[4] = E; {} {v} o; __builtin_memcpy(&o, s, 16); return o; }}",
            sha1(f)
        ));
    }
    Some(match name {
        "vsha1h_u32" => {
            format!("static inline uint32_t {name}(uint32_t x) {{ return x << 30 | x >> 2; }}")
        }
        "_mm_sha1rnds4_epu32" => format!(
            "{SHA}static inline __int128 {name}(__int128 X, __int128 Y, unsigned n) {{ const uint32_t k[4] = {{ 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6 }}; uint32_t x[4], y[4], s[5]; __builtin_memcpy(x, &X, 16); __builtin_memcpy(y, &Y, 16); for (int i = 0; i < 4; i++) s[i] = x[3 - i]; s[4] = 0; for (int i = 0; i < 4; i++) __sha1_round(s, n == 0 ? __sha_choose(s[1], s[2], s[3]) : n == 2 ? __sha_major(s[1], s[2], s[3]) : s[1] ^ s[2] ^ s[3], y[3 - i] + k[n & 3]); for (int i = 0; i < 4; i++) x[3 - i] = s[i]; {v} o; __builtin_memcpy(&o, x, 16); return o; }}"
        ),
        "_mm_aeskeygenassist_si128" => format!(
            "{AES}static inline __int128 {name}(__int128 X, unsigned n) {{ uint8_t a[16], r[16]; __builtin_memcpy(a, &X, 16); for (int i = 0; i < 16; i++) r[i] = __aes_box(a[i / 8 * 8 + 4 + (i + i / 4 % 2) % 4], 0) ^ (i % 8 == 4 ? n : 0); {v} o; __builtin_memcpy(&o, r, 16); return o; }}"
        ),
        "__riscv_clmul" | "__riscv_clmulh" | "__riscv_clmulr" => {
            let by = match &name["__riscv_clmul".len()..] {
                "" => 0,
                "h" => 64,
                _ => 63,
            };
            format!(
                "static inline uint64_t {name}(uint64_t x, uint64_t y) {{ {v} r = 0; for (int i = 0; i < 64; i++) if (y >> i & 1) r ^= ({v})x << i; return (uint64_t)(r >> {by}); }}"
            )
        }
        _ if name.starts_with("__crc32") => {
            let kind = name.strip_prefix("__crc32")?;
            let by = if kind.len() == 2 {
                "0x82f63b78u"
            } else {
                "0xedb88320u"
            };
            let bits = match kind.strip_prefix('c').unwrap_or(kind) {
                "b" => 8,
                "h" => 16,
                "w" => 32,
                _ => 64,
            };
            format!(
                "static inline uint32_t {name}(uint32_t c, uint{bits}_t v) {{ uint64_t x = v; for (unsigned i = 0; i < {bits}; i += 8) {{ c ^= x >> i & 255; for (int k = 0; k < 8; k++) c = c >> 1 ^ (c & 1 ? {by} : 0); }} return c; }}"
            )
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::Ty;

    #[test]
    fn every_function_has_a_definition_with_its_types() {
        for name in OTHERS.iter().copied().chain(OPS.iter().map(|o| o.0)) {
            let p = crate::vector::prototype(name).unwrap_or_else(|| panic!("{name}"));
            let scalar = name.starts_with("__") || name == "vsha1h_u32";
            assert_eq!(p.ret == Ty::Int(128), !scalar, "{name}");
            assert!(crate::vector::is_pure(name), "{name}");
        }
        let p = crate::vector::prototype("vsha1cq_u32").unwrap();
        assert_eq!(p.params, [Ty::Int(128), Ty::UInt(32), Ty::Int(128)]);
        assert!(!is_crypto("vsha512hq_u64"));
    }
}
