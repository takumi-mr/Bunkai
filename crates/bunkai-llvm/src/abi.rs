//! Calling conventions: which registers carry the arguments of a call, and which a call destroys.
//! The lifter models a function as `i64 f(i64 %arg_<reg>, ...)` over exactly these registers.

use crate::operand::GPRS;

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
}

fn none(_: &str) -> bool {
    false
}

/// Go's runtime: the stack-growth slow path (it re-runs the function afterwards) and panics.
fn go_never_returns(n: &str) -> bool {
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

fn idx(r: &str) -> usize {
    GPRS.iter()
        .position(|g| *g == r)
        .expect("a general register")
}

fn regs(names: &[&str]) -> Vec<usize> {
    names.iter().map(|n| idx(n)).collect()
}

impl Abi {
    /// System V AMD64 (Linux, BSD, macOS): rdi rsi rdx rcx r8 r9.
    pub fn sysv() -> Abi {
        Abi {
            name: "sysv",
            args: regs(&["rdi", "rsi", "rdx", "rcx", "r8", "r9"]),
            clobbered: regs(&["rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "rax"]),
            results: vec![],
            never_returns: none,
        }
    }

    /// Microsoft x64 (Windows): rcx rdx r8 r9; rsi and rdi are preserved.
    pub fn win64() -> Abi {
        Abi {
            name: "win64",
            args: regs(&["rcx", "rdx", "r8", "r9"]),
            clobbered: regs(&["rcx", "rdx", "r8", "r9", "r10", "r11", "rax"]),
            results: vec![],
            never_returns: none,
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
        }
    }

    pub fn by_name(n: &str) -> Option<Abi> {
        match n {
            "sysv" => Some(Self::sysv()),
            "win64" => Some(Self::win64()),
            "go" => Some(Self::go()),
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
