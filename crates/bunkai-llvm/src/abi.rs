//! Calling conventions: which registers carry the arguments of a call, and which a call destroys.
//! The lifter models a function as `T f(T %arg_<reg>, ...)` over these registers.

use crate::operand::{GPRS, XMM};
pub use crate::x87::LongSig;
use bunkai_core::{Arch, Format, Program};

#[derive(Debug, Clone)]
pub struct Abi {
    pub name: &'static str,
    /// argument registers, in order (indices into [`GPRS`] or `Registers::names`)
    pub args: Vec<usize>,
    /// registers a call leaves undefined (the callee may use them freely)
    pub clobbered: Vec<usize>,
    /// registers besides the return register that carry return values (Go register ABIs)
    pub results: Vec<usize>,
    /// callees that never return, by name (beyond what the analysis finds by itself)
    pub never_returns: fn(&str) -> bool,
    /// where the arguments that do not fit in registers start, as an offset from `sp` at the call
    /// (`None`: stack arguments are not modelled)
    pub stack_args: Option<i64>,
    /// non-argument registers carrying an incoming runtime/context/FP value on entry
    pub live_in: Vec<usize>,
    /// registers that carry floating-point arguments, in order (each takes the next argument of
    /// that class); the first also carries a floating-point result. Empty where functions get no
    /// floating-point parameters.
    pub float_args: Vec<usize>,
    /// the floating-point parameters and result of an imported function, by name (`sqrt`: one
    /// `double` in, one out), from a catalog of library prototypes. Its `params` go by the
    /// position of the argument (`ldexp`: `[Some("double"), None]`) and list the integer ones too,
    /// which tells the registers a call reads (`strcpy`: `[None, None]`); see [`Abi::import_sig`]
    pub import_floats: fn(&str) -> Option<FloatSig>,
    /// the same for one that takes or returns a `long double` (`fabsl`), which System V x86-64
    /// passes on the stack and returns in st(0)
    pub import_longs: fn(&str) -> Option<LongSig>,
    /// runtime helpers that preserve general registers except the returned slice (index 0 receives
    /// the call return value; any remaining indices receive `undef`)
    pub custom_clobbers: fn(&str) -> Option<&'static [usize]>,
    /// Classify named calls that use Swift's dedicated context and error registers.
    pub swift: Option<fn(&Program, &str) -> SwiftCall>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SwiftCall {
    pub context: bool,
    pub throws: bool,
}

fn none(_: &str) -> bool {
    false
}

fn no_custom_clobbers(_: &str) -> Option<&'static [usize]> {
    None
}

fn no_import_longs(_: &str) -> Option<LongSig> {
    None
}

fn no_import_floats(_: &str) -> Option<FloatSig> {
    None
}

/// The floating-point parameters and result of a function, by type (`double` / `float`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FloatSig {
    /// the type of the parameter each floating-point argument register (`Abi::float_args`)
    /// carries, `None` for one that carries none (Microsoft x64 `f(int, double)`: `[None,
    /// Some("double")]`)
    pub params: Vec<Option<&'static str>>,
    pub result: Option<&'static str>,
    /// returns nothing at all
    pub void: bool,
    /// takes more arguments than `params` (`printf`): a call passes as many floating-point ones as
    /// it says in `al` (x86-64) or sets before it (AArch64)
    pub variadic: bool,
}

impl FloatSig {
    /// The parameters, by the index of their register in `Abi::float_args`.
    pub fn floats(&self) -> impl Iterator<Item = (usize, &'static str)> + '_ {
        self.params
            .iter()
            .enumerate()
            .filter_map(|(k, t)| Some((k, (*t)?)))
    }
}

/// A signature by argument position turned into one by register: where each argument has a
/// position (Microsoft x64) the first `registers` positions; elsewhere each floating-point
/// argument takes the next register of its class.
pub(crate) fn by_register(mut sig: FloatSig, positional: bool, registers: usize) -> FloatSig {
    if !positional {
        sig.params = sig.params.into_iter().flatten().map(Some).collect();
    }
    sig.params.truncate(registers);
    while sig.params.last() == Some(&None) {
        sig.params.pop();
    }
    sig
}

pub(crate) fn strip_go_abi(n: &str) -> &str {
    n.strip_suffix(".abi0")
        .or_else(|| n.strip_suffix(".abiinternal"))
        .unwrap_or(n)
}

/// Go's runtime: the stack-growth slow path (it re-runs the function afterwards) and panics.
fn go_never_returns(n: &str) -> bool {
    let n = strip_go_abi(n);
    matches!(
        n,
        "runtime.morestack"
            | "runtime.morestack_noctxt"
            | "runtime.gopanic"
            | "runtime.throw"
            | "runtime.goexit"
            | "os.Exit"
    ) || n.starts_with("runtime.fatal")
        // `unsafe.Slice` / `unsafe.String` / `make` with a bad length, and failed assertions
        || n.starts_with("runtime.panicunsafe")
        || n.starts_with("runtime.panicmakeslice")
        || n.starts_with("runtime.panicdottype")
        || matches!(
            n,
            "runtime.panicmem" | "runtime.panicnildottype" | "runtime.panicwrap"
        )
        || (n.starts_with("runtime.panic")
            && n[13..].starts_with(|c: char| {
                c.is_ascii_uppercase()
                    || n == "runtime.panicdivide"
                    || n == "runtime.panicshift"
                    || n == "runtime.panicoverflow"
                    || n == "runtime.panicfloat"
            }))
}

/// Go amd64 GC write-barrier stubs preserve `rax..r10`; `gcWriteBarrier1..8` only write `r11`.
/// `duffzero` moves `rdi` on (and zeroes with `xmm15`), `duffcopy` moves `rsi` and `rdi`
/// (and goes through `xmm0`): every other register survives.
fn go_custom_clobbers(n: &str) -> Option<&'static [usize]> {
    let n = strip_go_abi(n);
    match n {
        "runtime.duffzero" => return Some(&[7]),
        "runtime.duffcopy" => return Some(&[7, 6]),
        _ => {}
    }
    if let Some(rest) = n.strip_prefix("runtime.gcWriteBarrier") {
        if rest.is_empty() {
            return Some(&[]);
        }
        if matches!(rest, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8") {
            return Some(&[11]);
        }
    }
    None
}

/// Go arm64 GC write-barrier stubs only write `r25` (returned buffer), `r27` (tmp), `r30` (LR).
fn go_arm64_custom_clobbers(n: &str) -> Option<&'static [usize]> {
    let n = strip_go_abi(n);
    if let Some(rest) = n.strip_prefix("runtime.gcWriteBarrier") {
        if rest.is_empty() {
            return Some(&[27, 30]);
        }
        if matches!(rest, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8") {
            return Some(&[25, 27, 30]);
        }
    }
    None
}

/// Go riscv64 GC write-barrier stubs only write `s8` (x24, buffer), `t6` (x31, tmp), `ra` (x1).
fn go_riscv64_custom_clobbers(n: &str) -> Option<&'static [usize]> {
    let n = strip_go_abi(n);
    if let Some(rest) = n.strip_prefix("runtime.gcWriteBarrier") {
        if rest.is_empty() {
            return Some(&[31, 1]);
        }
        if matches!(rest, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8") {
            return Some(&[24, 31, 1]);
        }
    }
    None
}

fn idx(r: &str) -> usize {
    GPRS.iter()
        .position(|g| *g == r)
        .expect("a general register")
}

fn regs(names: &[&str]) -> Vec<usize> {
    names.iter().map(|n| idx(n)).collect()
}

impl Abi {
    /// The convention modelled by the lifter on this architecture.
    pub fn name_for_arch(&self, arch: Arch) -> Option<&'static str> {
        if matches!(self.name, "go-arm64" | "go-riscv64" | "swift-arm64") {
            return Some(self.name);
        }
        match arch {
            Arch::X86_64 => Some(self.name),
            Arch::Arm64 => Some("aapcs64"),
            Arch::RiscV32 | Arch::RiscV64 => Some("riscv"),
            _ => None,
        }
    }

    /// The convention of the platform a file format belongs to: Microsoft x64 for PE, System V
    /// elsewhere.
    pub fn of(format: Format) -> Abi {
        match format {
            Format::Pe => Self::win64(),
            _ => Self::sysv(),
        }
    }

    /// System V AMD64 (Linux, BSD, macOS): rdi rsi rdx rcx r8 r9, then the stack right above the
    /// return address. Floating-point values go in xmm0..xmm7, and a call may change every xmm
    /// register.
    pub fn sysv() -> Abi {
        Abi {
            name: "sysv",
            args: regs(&["rdi", "rsi", "rdx", "rcx", "r8", "r9"]),
            clobbered: regs(&["rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "rax"])
                .into_iter()
                .chain(XMM..XMM + 16)
                .collect(),
            results: vec![],
            never_returns: none,
            stack_args: Some(0),
            // the floating-point argument registers a function takes no parameter in
            live_in: (XMM..XMM + 8).collect(),
            float_args: (XMM..XMM + 8).collect(),
            import_floats: no_import_floats,
            import_longs: no_import_longs,
            custom_clobbers: no_custom_clobbers,
            swift: None,
        }
    }

    /// Microsoft x64 (Windows): rcx rdx r8 r9, then the stack above the 32 bytes of shadow space
    /// the caller reserves for the callee; rsi and rdi are preserved. Floating-point arguments
    /// go in xmm0..xmm3 (by position, shared with the integer ones); xmm6..xmm15 are preserved.
    pub fn win64() -> Abi {
        Abi {
            name: "win64",
            args: regs(&["rcx", "rdx", "r8", "r9"]),
            clobbered: regs(&["rcx", "rdx", "r8", "r9", "r10", "r11", "rax"])
                .into_iter()
                .chain(XMM..XMM + 6)
                .collect(),
            results: vec![],
            never_returns: none,
            stack_args: Some(0x20),
            live_in: (XMM..XMM + 4).collect(),
            float_args: (XMM..XMM + 4).collect(),
            import_floats: no_import_floats,
            import_longs: no_import_longs,
            custom_clobbers: no_custom_clobbers,
            swift: None,
        }
    }

    /// Whether each argument has a position, which a register of either class carries (Microsoft
    /// x64: the first in rcx or xmm0, the second in rdx or xmm1, ...). A function then lists its
    /// parameters by position, `double %arg_xmm1` in place of `i64 %arg_rdx`, not the
    /// floating-point ones last.
    pub fn positional(&self) -> bool {
        self.name == "win64"
    }

    /// The floating-point signature of an imported function, by register (see
    /// [`Abi::import_floats`], which gives it by argument position).
    pub fn import_sig(&self, name: &str) -> Option<FloatSig> {
        let sig = (self.import_floats)(name)?;
        Some(by_register(sig, self.positional(), self.float_args.len()))
    }

    /// Go's register ABI on amd64 (1.17+): rax rbx rcx rdi rsi r8 r9 r10 r11; nothing survives a call.
    pub fn go() -> Abi {
        Abi {
            name: "go",
            args: regs(&["rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"]),
            clobbered: regs(&[
                "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
            ]),
            results: regs(&["rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"]),
            never_returns: go_never_returns,
            stack_args: None,
            live_in: regs(&["rdx", "r14"]),
            float_args: vec![],
            import_floats: no_import_floats,
            import_longs: no_import_longs,
            custom_clobbers: go_custom_clobbers,
            swift: None,
        }
    }

    /// Go's original amd64 ABI: arguments and results are in the caller's frame.
    pub fn go_stack() -> Abi {
        Abi {
            name: "go-stack",
            args: vec![],
            clobbered: (0..GPRS.len())
                .filter(|r| *r != crate::operand::RSP)
                .collect(),
            results: vec![],
            never_returns: go_never_returns,
            stack_args: None,
            live_in: regs(&["rdx"]),
            float_args: vec![],
            import_floats: no_import_floats,
            import_longs: no_import_longs,
            custom_clobbers: no_custom_clobbers,
            swift: None,
        }
    }

    pub fn uses_go_stack(&self) -> bool {
        self.name == "go-stack"
    }

    /// AAPCS64 (AArch64 standard C ABI): x0..x7, v0..v7, stack args starting at sp + 0.
    /// Floating-point values go in v0..v7; a call may change v0..v7 and v16..v31 (and the upper
    /// halves of v8..v15, which the lifter does not tell apart).
    pub fn aapcs64() -> Abi {
        Abi {
            name: "aapcs64",
            args: (0..=7).collect(),
            clobbered: (0..=18).chain([30]).chain(33..=40).chain(49..=64).collect(),
            results: vec![],
            never_returns: none,
            stack_args: Some(0),
            live_in: (33..=40).collect(),
            float_args: (33..=40).collect(),
            import_floats: no_import_floats,
            import_longs: no_import_longs,
            custom_clobbers: no_custom_clobbers,
            swift: None,
        }
    }

    /// RISC-V standard calling convention (ILP32 / LP64): a0..a7, fa0..fa7, stack args at sp + 0.
    /// Floating-point values go in fa0..fa7 under the hard-float ABIs (LP64D), except the
    /// variadic arguments, which travel in the integer registers.
    pub fn riscv() -> Abi {
        Abi {
            name: "riscv",
            args: (10..=17).collect(),
            clobbered: [1, 5, 6, 7]
                .into_iter()
                .chain(10..=17)
                .chain(28..=31)
                .chain(32..=39)
                .chain(42..=49)
                .chain(60..=63)
                .collect(),
            results: vec![],
            never_returns: none,
            stack_args: Some(0),
            live_in: (42..=49).collect(),
            float_args: (42..=49).collect(),
            import_floats: no_import_floats,
            import_longs: no_import_longs,
            custom_clobbers: no_custom_clobbers,
            swift: None,
        }
    }

    /// Go's register ABI on arm64 (1.18+): x0..x15, v0..v15, x26 (ctxt), x28 (g), stack at sp + 8.
    pub fn go_arm64() -> Abi {
        Abi {
            name: "go-arm64",
            args: (0..=15).collect(),
            clobbered: (0..=17).chain(19..=27).chain([30]).chain(33..=64).collect(),
            results: (1..=15).collect(),
            never_returns: go_never_returns,
            stack_args: Some(8),
            live_in: [26, 28].into_iter().chain(33..=48).collect(),
            float_args: vec![],
            import_floats: no_import_floats,
            import_longs: no_import_longs,
            custom_clobbers: go_arm64_custom_clobbers,
            swift: None,
        }
    }

    /// Go's register ABI on riscv64 (1.18+): a0..a7 s0..s7, 16 FP regs, s10 (ctxt), s11 (g), sp + 8.
    pub fn go_riscv64() -> Abi {
        Abi {
            name: "go-riscv64",
            args: vec![10, 11, 12, 13, 14, 15, 16, 17, 8, 9, 18, 19, 20, 21, 22, 23],
            clobbered: [1].into_iter().chain(5..=26).chain(28..=63).collect(),
            results: vec![11, 12, 13, 14, 15, 16, 17, 8, 9, 18, 19, 20, 21, 22, 23],
            never_returns: go_never_returns,
            stack_args: Some(8),
            live_in: [26, 27].into_iter().chain(40..=49).chain(50..=55).collect(),
            float_args: vec![],
            import_floats: no_import_floats,
            import_longs: no_import_longs,
            custom_clobbers: go_riscv64_custom_clobbers,
            swift: None,
        }
    }

    pub fn by_name(n: &str) -> Option<Abi> {
        match n {
            "sysv" => Some(Self::sysv()),
            "win64" => Some(Self::win64()),
            "go" => Some(Self::go()),
            "go-stack" => Some(Self::go_stack()),
            "aapcs64" => Some(Self::aapcs64()),
            "riscv" => Some(Self::riscv()),
            "go-arm64" => Some(Self::go_arm64()),
            "go-riscv64" => Some(Self::go_riscv64()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_resolve() {
        assert_eq!(Abi::sysv().args, vec![7, 6, 2, 1, 8, 9]);
        assert_eq!(Abi::win64().args.len(), 4);
        assert_eq!(Abi::go().args.len(), 9);
        assert_eq!(Abi::aapcs64().args.len(), 8);
        assert_eq!(Abi::riscv().args.len(), 8);
        assert_eq!(Abi::go_arm64().args.len(), 16);
        assert_eq!(Abi::go_riscv64().args.len(), 16);
        assert!(Abi::by_name("nope").is_none());
    }
}
