//! Packed SSE / AVX (128-bit) operations, and the scalar ones that go with them (`cmpsd`,
//! `roundsd`, FMA).
//!
//! An xmm register is an i128. Operations on one or two lanes, shuffles of up to four lanes and
//! bitwise logic are written out, so that LLVM folds them where a lane is a scalar in disguise.
//! What works on more lanes is a call to a pure function with the name of the Intel intrinsic
//! (`_mm_add_epi8`): written out, one `packuswb` would fill a page. `bunkai-decomp` defines these
//! functions for `--standalone`.

use super::*;

/// Two operands and a result, one intrinsic each.
const BINARY: &[(&str, &str)] = &[
    ("paddb", "add_epi8"),
    ("paddw", "add_epi16"),
    ("paddd", "add_epi32"),
    ("psubb", "sub_epi8"),
    ("psubw", "sub_epi16"),
    ("psubd", "sub_epi32"),
    ("paddsb", "adds_epi8"),
    ("paddsw", "adds_epi16"),
    ("paddusb", "adds_epu8"),
    ("paddusw", "adds_epu16"),
    ("psubsb", "subs_epi8"),
    ("psubsw", "subs_epi16"),
    ("psubusb", "subs_epu8"),
    ("psubusw", "subs_epu16"),
    ("pmullw", "mullo_epi16"),
    ("pmulld", "mullo_epi32"),
    ("pmulhw", "mulhi_epi16"),
    ("pmulhuw", "mulhi_epu16"),
    ("pmulhrsw", "mulhrs_epi16"),
    ("pmaddwd", "madd_epi16"),
    ("pmaddubsw", "maddubs_epi16"),
    ("pcmpeqb", "cmpeq_epi8"),
    ("pcmpeqw", "cmpeq_epi16"),
    ("pcmpgtb", "cmpgt_epi8"),
    ("pcmpgtw", "cmpgt_epi16"),
    ("pcmpgtd", "cmpgt_epi32"),
    ("pminub", "min_epu8"),
    ("pminuw", "min_epu16"),
    ("pminud", "min_epu32"),
    ("pminsb", "min_epi8"),
    ("pminsw", "min_epi16"),
    ("pminsd", "min_epi32"),
    ("pmaxub", "max_epu8"),
    ("pmaxuw", "max_epu16"),
    ("pmaxud", "max_epu32"),
    ("pmaxsb", "max_epi8"),
    ("pmaxsw", "max_epi16"),
    ("pmaxsd", "max_epi32"),
    ("pavgb", "avg_epu8"),
    ("pavgw", "avg_epu16"),
    ("psadbw", "sad_epu8"),
    ("packuswb", "packus_epi16"),
    ("packsswb", "packs_epi16"),
    ("packssdw", "packs_epi32"),
    ("packusdw", "packus_epi32"),
    ("punpcklbw", "unpacklo_epi8"),
    ("punpckhbw", "unpackhi_epi8"),
    ("punpcklwd", "unpacklo_epi16"),
    ("punpckhwd", "unpackhi_epi16"),
    ("pshufb", "shuffle_epi8"),
    ("phaddw", "hadd_epi16"),
    ("phaddd", "hadd_epi32"),
    ("addps", "add_ps"),
    ("subps", "sub_ps"),
    ("mulps", "mul_ps"),
    ("divps", "div_ps"),
    ("minps", "min_ps"),
    ("maxps", "max_ps"),
    ("haddps", "hadd_ps"),
    ("aesenc", "aesenc_si128"),
    ("aesenclast", "aesenclast_si128"),
    ("aesdec", "aesdec_si128"),
    ("aesdeclast", "aesdeclast_si128"),
    ("psllvd", "sllv_epi32"),
    ("psllvq", "sllv_epi64"),
    ("psrlvd", "srlv_epi32"),
    ("psrlvq", "srlv_epi64"),
    ("psravd", "srav_epi32"),
    ("sha256msg1", "sha256msg1_epu32"),
    ("sha256msg2", "sha256msg2_epu32"),
    ("sha1nexte", "sha1nexte_epu32"),
    ("sha1msg1", "sha1msg1_epu32"),
    ("sha1msg2", "sha1msg2_epu32"),
];

/// One operand and a result, and perhaps an immediate.
const UNARY: &[(&str, &str)] = &[
    ("pabsb", "abs_epi8"),
    ("pabsw", "abs_epi16"),
    ("pabsd", "abs_epi32"),
    ("sqrtps", "sqrt_ps"),
    ("rcpps", "rcp_ps"),
    ("rsqrtps", "rsqrt_ps"),
    ("cvtps2dq", "cvtps_epi32"),
    ("cvttps2dq", "cvttps_epi32"),
    ("aesimc", "aesimc_si128"),
    ("pshuflw", "shufflelo_epi16"),
    ("pshufhw", "shufflehi_epi16"),
    ("aeskeygenassist", "aeskeygenassist_si128"),
    ("roundps", "round_ps"),
];

/// Two operands and an immediate.
const TERNARY: &[(&str, &str)] = &[
    ("palignr", "alignr_epi8"),
    ("pblendw", "blend_epi16"),
    ("pclmulqdq", "clmulepi64_si128"),
    ("sha1rnds4", "sha1rnds4_epu32"),
];

/// The predicates of `cmpps` and the like by their names, in the order of the immediate, with
/// the comparison of LLVM.
const PREDICATES: [(&str, &str); 16] = [
    ("eq", "oeq"),
    ("lt", "olt"),
    ("le", "ole"),
    ("unord", "uno"),
    ("neq", "une"),
    ("nlt", "uge"),
    ("nle", "ugt"),
    ("ord", "ord"),
    ("eq_uq", "ueq"),
    ("nge", "ult"),
    ("ngt", "ule"),
    ("false", "false"),
    ("neq_oq", "one"),
    ("ge", "oge"),
    ("gt", "ogt"),
    ("true", "true"),
];

/// The names of the predicates 16 to 31 of AVX, which only differ from those of the first 16 in
/// whether a quiet NaN raises an exception.
const SIGNALING: [&str; 16] = [
    "eq_os", "lt_oq", "le_oq", "unord_s", "neq_us", "nlt_uq", "nle_uq", "ord_s", "eq_us", "nge_uq",
    "ngt_uq", "false_os", "neq_os", "ge_oq", "gt_oq", "true_us",
];

fn named(table: &[(&str, &'static str)], m: &str) -> Option<&'static str> {
    table.iter().find(|e| e.0 == m).map(|e| e.1)
}

fn is_xmm(o: &Operand) -> bool {
    matches!(o, Operand::Reg(r) if r.id >= XMM)
}

/// `(type, width)` of the lanes of `addpd`, `cmpss`, ...
fn float_lane(m: &str) -> Option<(&'static str, u32, bool)> {
    Some(match m.get(m.len().checked_sub(2)?..)? {
        "ss" => ("float", 32, true),
        "sd" => ("double", 64, true),
        "ps" => ("float", 32, false),
        "pd" => ("double", 64, false),
        _ => return None,
    })
}

impl Lifter<'_> {
    /// A pure function named after an Intel intrinsic. `args` are (type, value) pairs.
    pub(super) fn intrinsic(&mut self, name: &str, ret: &str, args: &[(&str, String)]) -> String {
        let name = format!("_mm_{name}");
        let types: Vec<&str> = args.iter().map(|a| a.0).collect();
        self.decls.entry(name.clone()).or_insert_with(|| {
            format!(
                "declare {ret} @{name}({}) memory(none) nounwind willreturn",
                types.join(", ")
            )
        });
        let args: Vec<String> = args.iter().map(|(t, v)| format!("{t} {v}")).collect();
        self.calc(format!("call {ret} @{name}({})", args.join(", ")))
    }

    /// Lane `n` of an xmm value as an integer of `w` bits.
    pub(super) fn lane(&mut self, x: &str, n: u32, w: u32) -> String {
        let v = if n == 0 {
            x.to_owned()
        } else {
            self.calc(format!("lshr i128 {x}, {}", n * w))
        };
        self.calc(format!("trunc i128 {v} to i{w}"))
    }

    fn float_of(&mut self, x: &str, n: u32, t: &str, w: u32) -> String {
        let v = self.lane(x, n, w);
        self.calc(format!("bitcast i{w} {v} to {t}"))
    }

    /// The xmm value of these lanes, the lowest first.
    pub(super) fn join(&mut self, lanes: &[String], w: u32) -> String {
        let mut result = String::from("0");
        for (n, lane) in lanes.iter().enumerate() {
            let v = self.calc(format!("zext i{w} {lane} to i128"));
            let v = if n == 0 {
                v
            } else {
                self.calc(format!("shl i128 {v}, {}", n as u32 * w))
            };
            result = if n == 0 {
                v
            } else {
                self.calc(format!("or i128 {result}, {v}"))
            };
        }
        result
    }

    fn join_floats(&mut self, lanes: &[String], t: &str, w: u32) -> String {
        let bits: Vec<String> = lanes
            .iter()
            .map(|v| self.calc(format!("bitcast {t} {v} to i{w}")))
            .collect();
        self.join(&bits, w)
    }

    fn float_function(&mut self, f: &str, t: &str, w: u32, args: &[&str]) -> String {
        let name = format!("llvm.{f}.f{w}");
        self.decls
            .entry(name.clone())
            .or_insert_with(|| format!("declare {t} @{name}({})", vec![t; args.len()].join(", ")));
        let args: Vec<String> = args.iter().map(|a| format!("{t} {a}")).collect();
        self.calc(format!("call {t} @{name}({})", args.join(", ")))
    }

    /// `add`, `min`, ... of two lanes.
    fn float_op(&mut self, op: &str, t: &str, w: u32, x: &str, y: &str) -> String {
        match op {
            "sqrt" => self.float_function("sqrt", t, w, &[y]),
            "min" | "max" => {
                // the second operand wins when they are equal or unordered
                let pred = if op == "min" { "olt" } else { "ogt" };
                let c = self.calc(format!("fcmp {pred} {t} {x}, {y}"));
                self.calc(format!("select i1 {c}, {t} {x}, {t} {y}"))
            }
            _ => self.calc(format!("f{op} {t} {x}, {y}")),
        }
    }

    /// `None`: not one of them; `Some(None)`: one whose operands are not understood.
    pub(super) fn packed(&mut self, m: &str, ops: &[Operand], i: &Insn) -> Option<Option<()>> {
        let base = m.strip_prefix('v').unwrap_or(m);
        // memory, control and flags first: their operands are of every kind
        match base {
            "ldmxcsr" | "stmxcsr" => {
                return Some((|| {
                    if base == "stmxcsr" {
                        self.decls
                            .entry("_mm_getcsr".into())
                            .or_insert_with(|| "declare i32 @_mm_getcsr()".into());
                        let v = self.calc("call i32 @_mm_getcsr()");
                        self.write(ops.first()?, &v, 32, i)
                    } else {
                        let v = self.read(ops.first()?, 32, i)?;
                        self.decls
                            .entry("_mm_setcsr".into())
                            .or_insert_with(|| "declare void @_mm_setcsr(i32)".into());
                        self.emit(format!("call void @_mm_setcsr(i32 {v})"));
                        Some(())
                    }
                })());
            }
            "crc32" => {
                return Some((|| {
                    let [d, s] = ops else { return None };
                    let w = width_of(s);
                    let crc = self.read(d, width_of(d), i)?;
                    let crc = if width_of(d) == 64 {
                        self.calc(format!("trunc i64 {crc} to i32"))
                    } else {
                        crc
                    };
                    let v = self.read(s, w, i)?;
                    let t = ty(w);
                    let r = self.intrinsic(
                        &format!("crc32_u{w}"),
                        "i32",
                        &[("i32", crc), (t.as_str(), v)],
                    );
                    let r = if width_of(d) == 64 {
                        self.calc(format!("zext i32 {r} to i64"))
                    } else {
                        r
                    };
                    self.write(d, &r, width_of(d), i)
                })());
            }
            "movntps" | "movntpd" | "movntdq" | "movntdqa" | "movapd" | "movupd" | "lddqu"
                if ops.len() == 2 && ops.iter().any(is_xmm) =>
            {
                return Some((|| {
                    let v = self.read(&ops[1], 128, i)?;
                    self.write(&ops[0], &v, 128, i)
                })());
            }
            "movnti" => {
                return Some((|| {
                    let w = width_of(ops.get(1)?);
                    let v = self.read(&ops[1], w, i)?;
                    self.write(&ops[0], &v, w, i)
                })());
            }
            _ => {}
        }
        if !ops.iter().any(is_xmm) {
            return None;
        }
        self.vector(m, base, ops, i)
    }

    fn vector(&mut self, m: &str, base: &str, ops: &[Operand], i: &Insn) -> Option<Option<()>> {
        let vex = base.len() != m.len();
        let (args, imm) = match ops.split_last() {
            Some((Operand::Imm(n), rest)) => (rest, Some(*n as u8 as u32)),
            _ => (ops, None),
        };
        let (dst, sources) = args.split_first()?;
        // the two sources: `d, b` reads its destination, `d, a, b` (AVX) does not
        let two = || match sources {
            [b] => Some((dst, b)),
            [a, b] => Some((a, b)),
            _ => None,
        };
        let one = || match sources {
            [b] => Some(b),
            _ => None,
        };
        macro_rules! run {
            ($body:expr) => {
                return Some((|| $body)())
            };
        }

        if let Some(name) = named(BINARY, base) {
            run!({
                let (a, b) = two()?;
                if !is_xmm(dst) {
                    return None;
                }
                let v = if a == b && base.starts_with("pcmpeq") {
                    "-1".into()
                } else if a == b && (base.starts_with("psub") || base.starts_with("pcmpgt")) {
                    "0".into()
                } else {
                    let a = self.read(a, 128, i)?;
                    let b = self.read(b, 128, i)?;
                    self.intrinsic(name, "i128", &[("i128", a), ("i128", b)])
                };
                self.write(dst, &v, 128, i)
            });
        }
        if let Some(name) = named(UNARY, base) {
            run!({
                let a = self.read(one()?, 128, i)?;
                let mut args = vec![("i128", a)];
                args.extend(imm.map(|n| ("i32", n.to_string())));
                let v = self.intrinsic(name, "i128", &args);
                self.write(dst, &v, 128, i)
            });
        }
        if let Some(name) = named(TERNARY, base) {
            run!({
                let (a, b) = two()?;
                let a = self.read(a, 128, i)?;
                let b = self.read(b, 128, i)?;
                let args = [("i128", a), ("i128", b), ("i32", imm?.to_string())];
                let v = self.intrinsic(name, "i128", &args);
                self.write(dst, &v, 128, i)
            });
        }

        match base {
            "pandn" | "andnps" | "andnpd" | "andps" | "andpd" | "pand" | "orps" | "orpd"
            | "por" | "xorps" | "xorpd" | "pxor" => run!({
                let (a, b) = two()?;
                if base.contains("xor") && a == b {
                    return self.write(dst, "0", 128, i);
                }
                let x = self.read(a, 128, i)?;
                let y = match self.constant(b, 128, i) {
                    Some(c) => c,
                    None => self.read(b, 128, i)?,
                };
                let x = if base.contains("andn") || base == "pandn" {
                    self.calc(format!("xor i128 {x}, -1"))
                } else {
                    x
                };
                let op = if base.contains("xor") {
                    "xor"
                } else if base.contains("or") {
                    "or"
                } else {
                    "and"
                };
                let v = self.calc(format!("{op} i128 {x}, {y}"));
                self.write(dst, &v, 128, i)
            }),
            "paddq" | "psubq" | "pmuludq" | "pmuldq" | "pcmpeqq" | "pcmpgtq" | "pcmpeqd" => {
                run!({
                    let (a, b) = two()?;
                    if a == b && base.starts_with("pcmpeq") {
                        return self.write(dst, "-1", 128, i);
                    }
                    if a == b && base == "psubq" {
                        return self.write(dst, "0", 128, i);
                    }
                    let x = self.read(a, 128, i)?;
                    let y = self.read(b, 128, i)?;
                    let w = if base == "pcmpeqd" { 32 } else { 64 };
                    let mut lanes = vec![];
                    for n in 0..128 / w {
                        let (p, q) = (self.lane(&x, n, w), self.lane(&y, n, w));
                        lanes.push(match base {
                            "paddq" => self.calc(format!("add i64 {p}, {q}")),
                            "psubq" => self.calc(format!("sub i64 {p}, {q}")),
                            "pmuludq" | "pmuldq" => {
                                let ext = if base == "pmuludq" { "zext" } else { "sext" };
                                let mut half = |v: &str| {
                                    let v = self.calc(format!("trunc i64 {v} to i32"));
                                    self.calc(format!("{ext} i32 {v} to i64"))
                                };
                                let (p, q) = (half(&p), half(&q));
                                self.calc(format!("mul i64 {p}, {q}"))
                            }
                            _ => {
                                let pred = if base == "pcmpgtq" { "sgt" } else { "eq" };
                                let c = self.calc(format!("icmp {pred} i{w} {p}, {q}"));
                                self.calc(format!("sext i1 {c} to i{w}"))
                            }
                        });
                    }
                    let v = self.join(&lanes, w);
                    self.write(dst, &v, 128, i)
                })
            }
            "psllw" | "pslld" | "psllq" | "psrlw" | "psrld" | "psrlq" | "psraw" | "psrad" => {
                run!({
                    let (kind, w) = (
                        &base[1..4],
                        match base.as_bytes()[4] {
                            b'w' => 16,
                            b'd' => 32,
                            _ => 64,
                        },
                    );
                    let (a, count) = match (imm, sources) {
                        (Some(_), []) => (dst, None),
                        (Some(_), [a]) => (a, None),
                        (None, _) => two().map(|(a, b)| (a, Some(b)))?,
                        _ => return None,
                    };
                    let a = self.read(a, 128, i)?;
                    let v = match (count, imm) {
                        (Some(c), _) => {
                            let c = self.read(c, 128, i)?;
                            let name = format!("{kind}_epi{w}");
                            self.intrinsic(&name, "i128", &[("i128", a), ("i128", c)])
                        }
                        (None, Some(n)) if n >= w && kind != "sra" => "0".into(),
                        (None, Some(n)) if w == 64 => {
                            let op = if kind == "sll" { "shl" } else { "lshr" };
                            let lanes: Vec<String> = (0..2)
                                .map(|k| {
                                    let x = self.lane(&a, k, 64);
                                    self.calc(format!("{op} i64 {x}, {n}"))
                                })
                                .collect();
                            self.join(&lanes, 64)
                        }
                        (None, Some(n)) => {
                            let name = format!("{kind}i_epi{w}");
                            let n = n.min(w - 1).to_string();
                            self.intrinsic(&name, "i128", &[("i128", a), ("i32", n)])
                        }
                        (None, None) => return None,
                    };
                    self.write(dst, &v, 128, i)
                })
            }
            "pslldq" | "psrldq" => run!({
                let a = self.read(sources.first().unwrap_or(dst), 128, i)?;
                let n = imm?;
                let op = if base == "pslldq" { "shl" } else { "lshr" };
                let v = if n >= 16 {
                    "0".into()
                } else {
                    self.calc(format!("{op} i128 {a}, {}", n * 8))
                };
                self.write(dst, &v, 128, i)
            }),
            // (source, lane) of each lane of the result
            "punpckldq" | "punpckhdq" | "punpcklqdq" | "punpckhqdq" | "unpcklps" | "unpckhps"
            | "unpcklpd" | "unpckhpd" | "shufps" | "shufpd" | "blendps" | "blendpd" | "pblendd" => {
                run!({
                    let (a, b) = two()?;
                    let a = self.read(a, 128, i)?;
                    let b = self.read(b, 128, i)?;
                    let w = if base.ends_with("pd") || base.ends_with("qdq") {
                        64
                    } else {
                        32
                    };
                    let count = 128 / w;
                    let lanes: Vec<(bool, u32)> = match base {
                        "shufps" => {
                            let n = imm?;
                            (0..4).map(|k| (k >= 2, n >> (2 * k) & 3)).collect()
                        }
                        "shufpd" => {
                            let n = imm?;
                            (0..2).map(|k| (k == 1, n >> k & 1)).collect()
                        }
                        "blendps" | "blendpd" | "pblendd" => {
                            let n = imm?;
                            (0..count).map(|k| (n >> k & 1 == 1, k)).collect()
                        }
                        _ => {
                            let high = base.contains("ckh");
                            let from = if high { count / 2 } else { 0 };
                            (0..count).map(|k| (k % 2 == 1, from + k / 2)).collect()
                        }
                    };
                    let lanes: Vec<String> = lanes
                        .into_iter()
                        .map(|(second, n)| self.lane(if second { &b } else { &a }, n, w))
                        .collect();
                    let v = self.join(&lanes, w);
                    self.write(dst, &v, 128, i)
                })
            }
            "pshufd" | "permilps" | "movshdup" | "movsldup" => run!({
                let a = self.read(one()?, 128, i)?;
                let n = match base {
                    "movshdup" => 0b1111_0101,
                    "movsldup" => 0b1010_0000,
                    _ => imm?,
                };
                let lanes: Vec<String> = (0..4)
                    .map(|k| self.lane(&a, n >> (2 * k) & 3, 32))
                    .collect();
                let v = self.join(&lanes, 32);
                self.write(dst, &v, 128, i)
            }),
            "permilpd" => run!({
                let a = self.read(one()?, 128, i)?;
                let n = imm?;
                let lanes = [self.lane(&a, n & 1, 64), self.lane(&a, n >> 1 & 1, 64)];
                let v = self.join(&lanes, 64);
                self.write(dst, &v, 128, i)
            }),
            "movddup" => run!({
                let s = one()?;
                let v = if is_xmm(s) {
                    let a = self.read(s, 128, i)?;
                    self.lane(&a, 0, 64)
                } else {
                    self.read(s, 64, i)?
                };
                let v = self.join(&[v.clone(), v], 64);
                self.write(dst, &v, 128, i)
            }),
            // the AVX forms: the untouched half comes from the first source
            "movhps" | "movhpd" | "movlps" | "movlpd" | "movlhps" | "movhlps"
                if vex && args.len() == 3 =>
            {
                run!({
                    let (a, b) = two()?;
                    let a = self.read(a, 128, i)?;
                    let v = if is_xmm(b) {
                        let b = self.read(b, 128, i)?;
                        self.lane(&b, u32::from(base == "movhlps"), 64)
                    } else {
                        self.read(b, 64, i)?
                    };
                    let high = base.starts_with("movh") && base != "movhlps" || base == "movlhps";
                    let kept = self.lane(&a, u32::from(!high), 64);
                    let lanes = if high { [kept, v] } else { [v, kept] };
                    let v = self.join(&lanes, 64);
                    self.write(dst, &v, 128, i)
                })
            }
            "movhps" | "movhpd" | "movlps" | "movlpd" if vex && args.len() == 2 => run!({
                let a = self.read(one()?, 128, i)?;
                let v = self.lane(&a, u32::from(base.starts_with("movh")), 64);
                self.write(dst, &v, 64, i)
            }),
            "movsd" | "movss" if vex && args.len() == 3 => run!({
                let (a, b) = two()?;
                let w = if base == "movsd" { 64 } else { 32 };
                let a = self.read(a, 128, i)?;
                let b = self.scalar(b, w, i)?;
                self.put_scalar(dst, &a, &b, w, i)
            }),
            "pinsrb" | "pinsrw" | "pinsrd" | "pinsrq" => run!({
                let (a, b) = two()?;
                let w = match base.as_bytes()[5] {
                    b'b' => 8,
                    b'w' => 16,
                    b'd' => 32,
                    _ => 64,
                };
                let at = imm? % (128 / w) * w;
                let a = self.read(a, 128, i)?;
                let v = match b {
                    Operand::Reg(r) => {
                        let v = self.read_reg(*r);
                        if r.bits > w {
                            self.calc(format!("trunc i{} {v} to i{w}", r.bits))
                        } else {
                            v
                        }
                    }
                    _ => self.read(b, w, i)?,
                };
                let v = self.calc(format!("zext i{w} {v} to i128"));
                let v = self.calc(format!("shl i128 {v}, {at}"));
                let mask = !(((1u128 << w) - 1) << at) as i128;
                let kept = self.calc(format!("and i128 {a}, {mask}"));
                let v = self.calc(format!("or i128 {kept}, {v}"));
                self.write(dst, &v, 128, i)
            }),
            "pextrb" | "pextrw" | "pextrd" | "pextrq" | "extractps" => run!({
                let w = match base {
                    "pextrb" => 8,
                    "pextrw" => 16,
                    "pextrq" => 64,
                    _ => 32,
                };
                let a = self.read(one()?, 128, i)?;
                let v = self.lane(&a, imm? % (128 / w), w);
                match dst {
                    Operand::Reg(r) if r.bits > w => {
                        let v = self.calc(format!("zext i{w} {v} to i{}", r.bits));
                        self.write(dst, &v, r.bits, i)
                    }
                    _ => self.write(dst, &v, w, i),
                }
            }),
            "pmovmskb" | "movmskpd" | "movmskps" => run!({
                let a = self.read(one()?, 128, i)?;
                let v = self.mask_of(base, &a);
                self.put_mask(dst, v, i)
            }),
            "ptest" => run!({
                let a = self.read(dst, 128, i)?;
                let b = self.read(one()?, 128, i)?;
                self.bit_test(&[a], &[b]);
                Some(())
            }),
            "sha256rnds2" => run!({
                // the words are in xmm0, which may be printed
                let a = self.read(dst, 128, i)?;
                let b = self.read(sources.first()?, 128, i)?;
                let words = self.read(&parse("xmm0")?, 128, i)?;
                let args = [("i128", a), ("i128", b), ("i128", words)];
                let v = self.intrinsic("sha256rnds2_epu32", "i128", &args);
                self.write(dst, &v, 128, i)
            }),
            "pblendvb" | "blendvps" | "blendvpd" => run!({
                // the mask of the SSE form is xmm0, which may be printed
                let (a, b, mask) = match sources {
                    [a, b, mask] => (a, b, mask.clone()),
                    [b] | [b, _] => (dst, b, parse("xmm0")?),
                    _ => return None,
                };
                let a = self.read(a, 128, i)?;
                let b = self.read(b, 128, i)?;
                let mask = self.read(&mask, 128, i)?;
                let v = if base == "blendvpd" {
                    let lanes: Vec<String> = (0..2)
                        .map(|n| {
                            let s = self.lane(&mask, n, 64);
                            let c = self.calc(format!("icmp slt i64 {s}, 0"));
                            let (x, y) = (self.lane(&a, n, 64), self.lane(&b, n, 64));
                            self.calc(format!("select i1 {c}, i64 {y}, i64 {x}"))
                        })
                        .collect();
                    self.join(&lanes, 64)
                } else {
                    let name = if base == "pblendvb" {
                        "blendv_epi8"
                    } else {
                        "blendv_ps"
                    };
                    let args = [("i128", a), ("i128", b), ("i128", mask)];
                    self.intrinsic(name, "i128", &args)
                };
                self.write(dst, &v, 128, i)
            }),
            "cvtps2pd" | "cvtpd2ps" | "cvtpd2dq" | "cvttpd2dq" | "cvtdq2pd" | "cvtdq2ps" => {
                run!({
                    let s = one()?;
                    let narrow_source = matches!(base, "cvtps2pd" | "cvtdq2pd");
                    let a = if narrow_source && !is_xmm(s) {
                        let v = self.read(s, 64, i)?;
                        self.calc(format!("zext i64 {v} to i128"))
                    } else {
                        self.read(s, 128, i)?
                    };
                    let lanes = if base == "cvtdq2ps" { 4 } else { 2 };
                    let mut out = vec![];
                    for n in 0..lanes {
                        out.push(match base {
                            "cvtps2pd" => {
                                let x = self.float_of(&a, n, "float", 32);
                                self.calc(format!("fpext float {x} to double"))
                            }
                            "cvtpd2ps" => {
                                let x = self.float_of(&a, n, "double", 64);
                                self.calc(format!("fptrunc double {x} to float"))
                            }
                            "cvtdq2pd" | "cvtdq2ps" => {
                                let x = self.lane(&a, n, 32);
                                let t = if lanes == 4 { "float" } else { "double" };
                                self.calc(format!("sitofp i32 {x} to {t}"))
                            }
                            _ => {
                                let mut x = self.float_of(&a, n, "double", 64);
                                if base == "cvtpd2dq" {
                                    x = self.float_function("roundeven", "double", 64, &[&x]);
                                }
                                self.calc(format!("fptosi double {x} to i32"))
                            }
                        });
                    }
                    let v = match base {
                        "cvtps2pd" | "cvtdq2pd" => self.join_floats(&out, "double", 64),
                        "cvtpd2ps" | "cvtdq2ps" => self.join_floats(&out, "float", 32),
                        _ => self.join(&out, 32),
                    };
                    self.write(dst, &v, 128, i)
                })
            }
            _ if base.starts_with("pmovzx") || base.starts_with("pmovsx") => run!({
                let of = |c: u8| match c {
                    b'b' => 8,
                    b'w' => 16,
                    b'd' => 32,
                    _ => 64,
                };
                let [from, to] = *base.as_bytes().get(6..8)? else {
                    return None;
                };
                let (from, to) = (of(from), of(to));
                let s = one()?;
                let a = if is_xmm(s) {
                    self.read(s, 128, i)?
                } else {
                    let w = 128 / to * from;
                    let v = self.read(s, w, i)?;
                    self.calc(format!("zext i{w} {v} to i128"))
                };
                let signed = base.starts_with("pmovsx");
                let v = if to == 16 {
                    let name = if signed {
                        "cvtepi8_epi16"
                    } else {
                        "cvtepu8_epi16"
                    };
                    self.intrinsic(name, "i128", &[("i128", a)])
                } else {
                    let ext = if signed { "sext" } else { "zext" };
                    let lanes: Vec<String> = (0..128 / to)
                        .map(|n| {
                            let x = self.lane(&a, n, from);
                            self.calc(format!("{ext} i{from} {x} to i{to}"))
                        })
                        .collect();
                    self.join(&lanes, to)
                };
                self.write(dst, &v, 128, i)
            }),
            _ if base.starts_with("fm") || base.starts_with("fnm") => {
                self.multiply_add(base, args, i)
            }
            _ => self.packed_floats(base, args, imm, i),
        }
    }

    /// The sign bits of the lanes of `a`, for `pmovmskb`, `movmskps` and `movmskpd`.
    pub(super) fn mask_of(&mut self, base: &str, a: &str) -> String {
        if base == "pmovmskb" {
            return self.intrinsic("movemask_epi8", "i32", &[("i128", a.to_owned())]);
        }
        let w = if base == "movmskpd" { 64 } else { 32 };
        let mut v = String::from("0");
        for n in 0..128 / w {
            let x = self.lane(a, n, w);
            let c = self.calc(format!("icmp slt i{w} {x}, 0"));
            let c = self.calc(format!("zext i1 {c} to i32"));
            let c = self.calc(format!("shl i32 {c}, {n}"));
            v = self.calc(format!("or i32 {v}, {c}"));
        }
        v
    }

    /// The flags of `ptest`, over the parts of the two operands.
    pub(super) fn bit_test(&mut self, a: &[String], b: &[String]) {
        let mut any = |invert: bool| {
            let mut set = String::new();
            for (a, b) in a.iter().zip(b) {
                let a = if invert {
                    self.calc(format!("xor i128 {a}, -1"))
                } else {
                    a.clone()
                };
                let both = self.calc(format!("and i128 {a}, {b}"));
                set = if set.is_empty() {
                    both
                } else {
                    self.calc(format!("or i128 {set}, {both}"))
                };
            }
            self.calc(format!("icmp eq i128 {set}, 0"))
        };
        let (zf, cf) = (any(false), any(true));
        self.emit(format!("store i1 {zf}, ptr %zf"));
        self.emit(format!("store i1 {cf}, ptr %cf"));
        for f in ["pf", "sf", "of"] {
            self.emit(format!("store i1 false, ptr %{f}"));
        }
        self.flags = Some(Flags::Comis);
    }

    /// The mask `movmskpd` and the like leave in a register of 32 or 64 bits.
    pub(super) fn put_mask(&mut self, dst: &Operand, v: String, i: &Insn) -> Option<()> {
        let w = width_of(dst);
        let v = if w == 64 {
            self.calc(format!("zext i32 {v} to i64"))
        } else {
            v
        };
        self.write(dst, &v, w, i)
    }

    /// `addpd`, `cmpltsd`, `roundss`, ... (`addps` and the like are in [`BINARY`]).
    fn packed_floats(
        &mut self,
        base: &str,
        args: &[Operand],
        imm: Option<u32>,
        i: &Insn,
    ) -> Option<Option<()>> {
        let (t, w, scalar) = float_lane(base)?;
        let op = &base[..base.len() - 2];
        let pred = op.strip_prefix("cmp").map(|name| {
            if name.is_empty() {
                PREDICATES.get((imm? & 15) as usize)
            } else {
                let other = SIGNALING.iter().position(|p| *p == name);
                PREDICATES
                    .iter()
                    .find(|p| p.0 == name)
                    .or_else(|| PREDICATES.get(other?))
            }
        });
        let known = pred.is_some()
            || op == "round"
            || matches!(op, "hadd" | "addsub") && w == 64
            || !scalar && matches!(op, "add" | "sub" | "mul" | "div" | "min" | "max" | "sqrt");
        if !known {
            return None;
        }
        Some((|| {
            let (dst, sources) = args.split_first()?;
            let (a, b) = match sources {
                [b] => (dst, b),
                [a, b] => (a, b),
                _ => return None,
            };
            let x = self.read(a, 128, i)?;
            let y = if scalar {
                let v = self.scalar(b, w, i)?;
                self.calc(format!("zext i{w} {v} to i128"))
            } else {
                self.read(b, 128, i)?
            };
            if let Some(pred) = pred
                && w == 32
                && !scalar
            {
                let name = format!("cmp{}_ps", pred?.0);
                let v = self.intrinsic(&name, "i128", &[("i128", x), ("i128", y)]);
                return self.write(dst, &v, 128, i);
            }
            let mut lanes = vec![];
            for n in 0..if scalar { 1 } else { 128 / w } {
                let p = self.float_of(&x, n, t, w);
                let q = self.float_of(&y, n, t, w);
                if let Some(pred) = pred {
                    let c = self.calc(format!("fcmp {} {t} {p}, {q}", pred?.1));
                    lanes.push(self.calc(format!("sext i1 {c} to i{w}")));
                    continue;
                }
                let v = match op {
                    "round" => {
                        let f = match imm? & 7 {
                            0 => "roundeven",
                            1 => "floor",
                            2 => "ceil",
                            3 => "trunc",
                            _ => "rint",
                        };
                        self.float_function(f, t, w, &[&q])
                    }
                    "hadd" => {
                        let s = if n == 0 { &x } else { &y };
                        let (p, q) = (self.float_of(s, 0, t, w), self.float_of(s, 1, t, w));
                        self.calc(format!("fadd {t} {p}, {q}"))
                    }
                    "addsub" => {
                        let op = if n == 0 { "sub" } else { "add" };
                        self.float_op(op, t, w, &p, &q)
                    }
                    _ => self.float_op(op, t, w, &p, &q),
                };
                lanes.push(self.calc(format!("bitcast {t} {v} to i{w}")));
            }
            if scalar {
                self.put_scalar(dst, &x, &lanes[0], w, i)
            } else {
                let v = self.join(&lanes, w);
                self.write(dst, &v, 128, i)
            }
        })())
    }

    /// `vfmadd213sd d, a, b` (FMA3: the digits say which operands are multiplied) and
    /// `vfmaddsd d, a, b, c` (FMA4).
    fn multiply_add(&mut self, base: &str, args: &[Operand], i: &Insn) -> Option<Option<()>> {
        let (negate, rest) = match base.strip_prefix("fnm") {
            Some(r) => (true, r),
            None => (false, base.strip_prefix("fm")?),
        };
        let (subtract, rest) = match rest.strip_prefix("sub") {
            Some(r) => (true, r),
            None => (false, rest.strip_prefix("add")?),
        };
        let (t, w, scalar) = float_lane(rest)?;
        let order = &rest[..rest.len() - 2];
        Some((|| {
            let (d, a, b, c, upper) = match (order, args) {
                ("132", [d, y, z]) => (d, d, z, y, Some(d)),
                ("213", [d, y, z]) => (d, y, d, z, Some(d)),
                ("231", [d, y, z]) => (d, y, z, d, Some(d)),
                ("", [d, x, y, z]) => (d, x, y, z, None),
                _ => return None,
            };
            let upper = match upper {
                Some(o) if scalar => self.read(o, 128, i)?,
                _ => "0".into(),
            };
            let mut read = |o: &Operand| {
                if scalar {
                    let v = self.scalar(o, w, i)?;
                    Some(self.calc(format!("zext i{w} {v} to i128")))
                } else {
                    self.read(o, 128, i)
                }
            };
            let (a, b, c) = (read(a)?, read(b)?, read(c)?);
            let mut lanes = vec![];
            for n in 0..if scalar { 1 } else { 128 / w } {
                let mut x = self.float_of(&a, n, t, w);
                let y = self.float_of(&b, n, t, w);
                let mut z = self.float_of(&c, n, t, w);
                if negate {
                    x = self.calc(format!("fneg {t} {x}"));
                }
                if subtract {
                    z = self.calc(format!("fneg {t} {z}"));
                }
                let v = self.float_function("fma", t, w, &[&x, &y, &z]);
                lanes.push(self.calc(format!("bitcast {t} {v} to i{w}")));
            }
            if scalar {
                self.put_scalar(d, &upper, &lanes[0], w, i)
            } else {
                let v = self.join(&lanes, w);
                self.write(d, &v, 128, i)
            }
        })())
    }
}
