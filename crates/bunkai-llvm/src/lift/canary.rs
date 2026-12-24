//! The check of the stack canary (`-fstack-protector`), which says nothing about what a function
//! does: `mov rax, fs:[0x28]; mov [rsp+0x18], rax` on entry, and before the return
//! `mov rax, [rsp+0x18]; sub rax, fs:[0x28]; jne fail`.
//!
//! The branch to the call of `__stack_chk_fail` is lifted as never taken and the canary as an
//! unknown value, so that LLVM removes the rest, the store on entry included.

use super::*;

/// Where the C library keeps the canary, relative to the thread pointer (x86-64).
const OFFSET: i64 = 0x28;

/// More instructions than this are not only the call.
const FAIL_LEN: usize = 8;

fn is(name: Option<&String>, what: &str) -> bool {
    name.is_some_and(|n| {
        let n = n.strip_prefix("__imp_").unwrap_or(n);
        n.split('@').next().unwrap_or(n).trim_start_matches('_') == what
    })
}

/// The blocks of `f` that only report a canary that was overwritten.
pub(crate) fn reports(prog: &Program, f: &Function) -> HashSet<u64> {
    let name = |a: u64| {
        prog.labels
            .get(&a)
            .or_else(|| prog.functions.get(&a).map(|f| &f.name))
    };
    f.blocks
        .iter()
        .filter(|b| b.start != f.addr && b.insns.len() <= FAIL_LEN)
        .filter(|b| {
            let mut calls = b
                .insns
                .iter()
                .filter(|i| matches!(i.flow, Flow::Call | Flow::IndirectCall));
            calls.next().is_some_and(|i| {
                let callee = i.target.or(i.mem_ref).and_then(name);
                is(callee, "stack_chk_fail") || is(callee, "stack_chk_fail_local")
            }) && calls.next().is_none()
        })
        .map(|b| b.start)
        .collect()
}

impl Lifter<'_> {
    /// Whether a memory operand is the canary.
    pub(super) fn is_canary(&self, m: &Mem) -> bool {
        !self.canary.is_empty()
            && m.seg.is_some()
            && m.disp == OFFSET
            && m.base.is_none()
            && m.index.is_none()
    }

    /// Whether `a` is the variable that holds the canary (AArch64, RISC-V), or its GOT slot.
    pub(crate) fn guard(&self, a: i128) -> Option<Guard> {
        if self.canary.is_empty() {
            return None;
        }
        let l = self.prog.labels.get(&u64::try_from(a).ok()?);
        is(l, "stack_chk_guard").then(|| match l {
            Some(l) if l.starts_with("__imp_") => Guard::Slot,
            _ => Guard::Variable,
        })
    }

    /// `br i1 cond, yes, no`, without the way to a block that reports an overwritten canary.
    pub(crate) fn branch(&mut self, cond: &str, yes: (Option<u64>, &str), no: (Option<u64>, &str)) {
        let fails = |a: Option<u64>| a.is_some_and(|a| self.canary.contains(&a));
        let to = match (fails(yes.0), fails(no.0)) {
            (true, false) => no.1,
            (false, true) => yes.1,
            _ => {
                self.emit(format!("br i1 {cond}, label {}, label {}", yes.1, no.1));
                return;
            }
        };
        self.emit(format!("br label {to}"));
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Guard {
    Slot,
    Variable,
}
