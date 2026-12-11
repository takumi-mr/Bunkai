//! Calling conventions: which registers carry the arguments of a call, and which a call destroys.
//! The lifter models a function as `i64 f(i64 %arg_<reg>, ...)` over exactly these registers.

use crate::operand::GPRS;
use bunkai_core::{Arch, Format};

#[derive(Debug, Clone)]
pub struct Abi {
    pub name: &'static str,
    /// argument registers, in order (indices into [`GPRS`])
    pub args: Vec<usize>,
    /// registers a call leaves undefined (the callee may use them freely)
    pub clobbered: Vec<usize>,
    /// registers besides `rax` that carry return values (Go returns up to nine words)
    pub results: Vec<usize>,
    /// callees that never return, by name (beyond what the analysis finds by itself)
    pub never_returns: fn(&str) -> bool,
    /// where the arguments that do not fit in registers start, as an offset from `rsp` at the call
    /// (`None`: stack arguments are not modelled)
    pub stack_args: Option<i64>,
    /// non-argument registers carrying an incoming runtime/context value on entry (indices into [`GPRS`])
    pub live_in: Vec<usize>,
    /// runtime helpers that preserve general registers except the returned slice (index 0 receives
    /// the call return value; any remaining indices receive `undef`)
    pub custom_clobbers: fn(&str) -> Option<&'static [usize]>,
}

fn none(_: &str) -> bool {
    false
}

fn no_custom_clobbers(_: &str) -> Option<&'static [usize]> {
    None
}

fn strip_go_abi(n: &str) -> &str {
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
        || (n.starts_with("runtime.panic")
            && n[13..].starts_with(|c: char| {
                c.is_ascii_uppercase()
                    || n == "runtime.panicdivide"
                    || n == "runtime.panicshift"
                    || n == "runtime.panicoverflow"
                    || n == "runtime.panicfloat"
            }))
}

/// Go GC write-barrier stubs preserve `rax..r10`; `gcWriteBarrier1..8` only write `r11`.
fn go_custom_clobbers(n: &str) -> Option<&'static [usize]> {
    let n = strip_go_abi(n);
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

    /// System V AMD64 (Linux, BSD, macOS): rdi rsi rdx rcx r8 r9.
    pub fn sysv() -> Abi {
        Abi {
            name: "sysv",
            args: regs(&["rdi", "rsi", "rdx", "rcx", "r8", "r9"]),
            clobbered: regs(&["rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "rax"]),
            results: vec![],
            never_returns: none,
            stack_args: None,
            live_in: vec![],
            custom_clobbers: no_custom_clobbers,
        }
    }

    /// Microsoft x64 (Windows): rcx rdx r8 r9, then the stack above the 32 bytes of shadow space
    /// the caller reserves for the callee; rsi and rdi are preserved.
    pub fn win64() -> Abi {
        Abi {
            name: "win64",
            args: regs(&["rcx", "rdx", "r8", "r9"]),
            clobbered: regs(&["rcx", "rdx", "r8", "r9", "r10", "r11", "rax"]),
            results: vec![],
            never_returns: none,
            stack_args: Some(0x20),
            live_in: vec![],
            custom_clobbers: no_custom_clobbers,
        }
    }

    /// Go's register ABI (1.17+): rax rbx rcx rdi rsi r8 r9 r10 r11; nothing survives a call.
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
            custom_clobbers: go_custom_clobbers,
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
            custom_clobbers: no_custom_clobbers,
        }
    }

    pub fn uses_go_stack(&self) -> bool {
        self.name == "go-stack"
    }

    pub fn by_name(n: &str) -> Option<Abi> {
        match n {
            "sysv" => Some(Self::sysv()),
            "win64" => Some(Self::win64()),
            "go" => Some(Self::go()),
            "go-stack" => Some(Self::go_stack()),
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
        assert!(Abi::by_name("nope").is_none());
    }
}
