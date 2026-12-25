//! AVX on 256-bit registers.
//!
//! A ymm register is two i128: the xmm register, and a slot of its own for the upper half. Nearly
//! every operation works on the two halves alone, so it is the 128-bit operation done twice. The
//! ones that carry a lane over to the other half are written out here.

use super::*;

/// Moves of a whole register.
const MOVES: &[&str] = &[
    "movups", "movaps", "movupd", "movapd", "movdqu", "movdqa", "lddqu",
];

fn is_vector(o: &Operand) -> bool {
    matches!(o, Operand::Reg(r) if r.id >= XMM)
}

/// The lower or the upper half of a 256-bit operand; any other as it is.
fn half(op: &Operand, high: bool) -> Operand {
    match op {
        Operand::Reg(r) if r.bits == 256 => Operand::Reg(Reg {
            id: if high { r.id - XMM + YMM_HIGH } else { r.id },
            bits: 128,
            shift: 0,
        }),
        Operand::Mem(m) if m.size == 32 => Operand::Mem(Mem {
            size: 16,
            disp: if high { m.disp + 16 } else { m.disp },
            ..m.clone()
        }),
        _ => op.clone(),
    }
}

fn halves(op: &Operand) -> [Operand; 2] {
    [half(op, false), half(op, true)]
}

/// The instruction with its memory operand at the upper half.
fn upper(i: &Insn) -> Insn {
    Insn {
        mem_ref: i.mem_ref.map(|a| a.wrapping_add(16)),
        ..i.clone()
    }
}

fn temp(n: usize) -> Operand {
    Operand::Reg(Reg {
        id: VECTOR_TEMP + n,
        bits: 128,
        shift: 0,
    })
}

impl Lifter<'_> {
    /// `None`: not an operation on 256 bits (or a broadcast); `Some(None)`: not a known one.
    pub(super) fn wide(&mut self, m: &str, ops: &[Operand], i: &Insn) -> Option<Option<()>> {
        let base = m.strip_prefix('v')?;
        if matches!(base, "zeroupper" | "zeroall") {
            for k in 0..16 {
                if self.uses_ymm {
                    self.emit(format!("store i128 0, ptr %ymm{k}_high"));
                }
                if base == "zeroall" {
                    self.emit(format!("store i128 0, ptr %xmm{k}"));
                }
            }
            return Some(Some(()));
        }
        if let Some(of) = base
            .strip_prefix("broadcast")
            .or_else(|| base.strip_prefix("pbroadcast"))
        {
            return Some(self.broadcast(of, ops, i));
        }
        if !ops.iter().any(|o| width_of(o) == 256) {
            return None;
        }
        Some(self.wide_op(m, base, ops, i))
    }

    /// One value in every lane.
    fn broadcast(&mut self, of: &str, ops: &[Operand], i: &Insn) -> Option<()> {
        let [dst, s] = ops else { return None };
        if !is_vector(dst) || !(is_vector(s) || matches!(s, Operand::Mem(_))) {
            return None;
        }
        let v = match of {
            "f128" | "i128" => self.read(s, 128, i)?,
            "sd" | "q" => {
                let v = self.scalar(s, 64, i)?;
                self.join(&[v.clone(), v], 64)
            }
            _ => {
                let w = match of {
                    "ss" | "d" => 32,
                    "w" => 16,
                    "b" => 8,
                    _ => return None,
                };
                let v = self.scalar(s, w, i)?;
                let t = ty(w);
                self.intrinsic(&format!("set1_epi{w}"), "i128", &[(t.as_str(), v)])
            }
        };
        if width_of(dst) == 256 {
            self.write(&half(dst, true), &v, 128, i)?;
        }
        self.write(&half(dst, false), &v, 128, i)
    }

    fn read_halves(&mut self, op: &Operand, i: &Insn) -> Option<[String; 2]> {
        let [low, high] = halves(op);
        Some([self.read(&low, 128, i)?, self.read(&high, 128, &upper(i))?])
    }

    fn write_halves(&mut self, op: &Operand, v: [&str; 2], i: &Insn) -> Option<()> {
        let [low, high] = halves(op);
        self.write(&low, v[0], 128, i)?;
        self.write(&high, v[1], 128, &upper(i))
    }

    /// The operation on 128 bits.
    fn half_op(&mut self, m: &str, ops: &[Operand], i: &Insn) -> Option<()> {
        if let [d, s] = ops
            && m.strip_prefix('v').is_some_and(|b| MOVES.contains(&b))
        {
            let v = self.read(s, 128, i)?;
            return self.write(d, &v, 128, i);
        }
        self.packed(m, ops, i)?
    }

    fn wide_op(&mut self, m: &str, base: &str, ops: &[Operand], i: &Insn) -> Option<()> {
        // what the lanes of the source are extended by
        let widening = match base {
            "cvtps2pd" | "cvtdq2pd" => Some(2),
            _ => match base
                .strip_prefix("pmovzx")
                .or_else(|| base.strip_prefix("pmovsx"))
            {
                Some("bw" | "wd" | "dq") => Some(2),
                Some("bd" | "wq") => Some(4),
                Some("bq") => Some(8),
                _ => None,
            },
        };
        if let Some(by) = widening {
            let [dst, s] = ops else { return None };
            let from = if is_vector(s) {
                self.read(s, 128, i)?
            } else {
                let w = 256 / by;
                let v = self.read(s, w, i)?;
                if w < 128 {
                    self.calc(format!("zext i{w} {v} to i128"))
                } else {
                    v
                }
            };
            let rest = self.calc(format!("lshr i128 {from}, {}", 128 / by));
            let [low, high] = halves(dst);
            self.write(&temp(0), &from, 128, i)?;
            self.write(&temp(1), &rest, 128, i)?;
            self.half_op(m, &[low, temp(0)], i)?;
            return self.half_op(m, &[high, temp(1)], i);
        }
        match (base, ops) {
            ("cvtpd2ps" | "cvtpd2dq" | "cvttpd2dq", [dst, s]) => {
                let [low, high] = halves(s);
                self.half_op(m, &[temp(0), low], i)?;
                self.half_op(m, &[temp(1), high], &upper(i))?;
                let low = self.read(&temp(0), 128, i)?;
                let high = self.read(&temp(1), 128, i)?;
                let high = self.calc(format!("shl i128 {high}, 64"));
                let v = self.calc(format!("or i128 {low}, {high}"));
                self.write(dst, &v, 128, i)
            }
            ("pmovmskb" | "movmskps" | "movmskpd", [dst, s]) => {
                let [low, high] = self.read_halves(s, i)?;
                let low = self.mask_of(base, &low);
                let high = self.mask_of(base, &high);
                let by = match base {
                    "pmovmskb" => 16,
                    "movmskps" => 4,
                    _ => 2,
                };
                let high = self.calc(format!("shl i32 {high}, {by}"));
                let v = self.calc(format!("or i32 {low}, {high}"));
                self.put_mask(dst, v, i)
            }
            ("ptest", [a, b]) => {
                let same = a == b;
                let a = self.read_halves(a, i)?;
                let b = if same {
                    a.clone()
                } else {
                    self.read_halves(b, i)?
                };
                self.bit_test(&a, &b);
                Some(())
            }
            ("extracti128" | "extractf128", [dst, s, Operand::Imm(n)]) => {
                let v = self.read(&half(s, n & 1 == 1), 128, i)?;
                self.write(dst, &v, 128, i)
            }
            ("inserti128" | "insertf128", [dst, a, b, Operand::Imm(n)]) => {
                let b = self.read(b, 128, i)?;
                let kept = self.read(&half(a, n & 1 == 0), 128, i)?;
                let v = if n & 1 == 0 { [&b, &kept] } else { [&kept, &b] };
                self.write_halves(dst, [v[0], v[1]], i)
            }
            ("perm2i128" | "perm2f128", [dst, a, b, Operand::Imm(n)]) => {
                let [a0, a1] = self.read_halves(a, i)?;
                let [b0, b1] = self.read_halves(b, i)?;
                let all = [a0, a1, b0, b1];
                let pick = |n: i64| match n & 8 {
                    0 => all[(n & 3) as usize].as_str(),
                    _ => "0",
                };
                self.write_halves(dst, [pick(*n), pick(n >> 4)], i)
            }
            ("permq" | "permpd", [dst, s, Operand::Imm(n)]) => {
                let s = self.read_halves(s, i)?;
                let lanes: Vec<String> = (0..4)
                    .map(|k| {
                        let from = (n >> (2 * k) & 3) as usize;
                        self.lane(&s[from / 2], from as u32 % 2, 64)
                    })
                    .collect();
                let low = self.join(&lanes[..2], 64);
                let high = self.join(&lanes[2..], 64);
                self.write_halves(dst, [&low, &high], i)
            }
            ("permd" | "permps", [dst, index, s]) => {
                let index = self.read_halves(index, i)?;
                let [low, high] = self.read_halves(s, i)?;
                let v = index.map(|n| {
                    let args = [("i128", low.clone()), ("i128", n), ("i128", high.clone())];
                    self.intrinsic("permutex2var_epi32", "i128", &args)
                });
                self.write_halves(dst, [&v[0], &v[1]], i)
            }
            _ => {
                let [mut low, mut high] =
                    [false, true].map(|h| ops.iter().map(|o| half(o, h)).collect::<Vec<Operand>>());
                // the bits of the immediate that say which of two or four lanes to take
                let by = match base {
                    "shufpd" | "permilpd" | "blendpd" => 2,
                    "blendps" | "pblendd" => 4,
                    _ => 0,
                };
                if by > 0
                    && let (Some(Operand::Imm(a)), Some(Operand::Imm(b))) =
                        (low.last_mut(), high.last_mut())
                {
                    *a &= (1 << by) - 1;
                    *b = *b >> by & ((1 << by) - 1);
                }
                self.half_op(m, &low, i)?;
                self.half_op(m, &high, &upper(i))
            }
        }
    }

    /// The upper half of the register that a VEX instruction on 128 bits writes becomes zero.
    pub(super) fn clear_upper(&mut self, m: &str, dst: Option<&Operand>) {
        if self.uses_ymm
            && m.starts_with('v')
            && !(m.contains("comis") || m.contains("test"))
            && let Some(Operand::Reg(r)) = dst
            && r.bits == 128
            && (XMM..YMM_HIGH).contains(&r.id)
        {
            self.emit(format!("store i128 0, ptr %{}", vector_slot(r.id + 16)));
        }
    }
}
