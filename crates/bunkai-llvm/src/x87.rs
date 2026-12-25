//! `long double` parameters and results under System V x86-64.
//!
//! A `long double` comes back in st(0), and the x87 stack is empty at every other call and
//! return. How deep it is follows from the instructions, so a function that has one value left on
//! it at every return returns that value. Its `long double` arguments are on the stack, sixteen
//! bytes each: those the function loads whole (`fld xword ptr [rsp + 8]`).

use crate::abi::Abi;
use bunkai_core::{Arch, Flow, Insn, Program};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// The type of a `long double` in the IR.
pub(crate) const LONG: &str = "x86_fp80";

/// The `long double` parameters and result of an imported function that takes no other
/// arguments on the stack.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LongSig {
    pub params: usize,
    pub result: bool,
}

/// Whether functions may pass values on the x87 stack at all.
pub(crate) fn applies(prog: &Program, abi: &Abi) -> bool {
    prog.bin.info.arch == Arch::X86_64 && abi.stack_args == Some(0) && !abi.uses_go_stack()
}

/// How many values more are on the x87 stack after the instruction `m`; `None` where that is not
/// known.
fn change(m: &str) -> Option<i32> {
    Some(match m {
        "fld" | "fild" | "fbld" | "fld1" | "fldz" | "fldpi" | "fldl2e" | "fldl2t" | "fldlg2"
        | "fldln2" | "fptan" | "fsincos" | "fxtract" => 1,
        "fstp" | "fistp" | "fisttp" | "fbstp" | "faddp" | "fmulp" | "fsubp" | "fsubrp"
        | "fdivp" | "fdivrp" | "fcomp" | "fucomp" | "fcomip" | "fucomip" | "fcompi" | "fucompi"
        | "ficomp" | "ffreep" | "fyl2x" | "fyl2xp1" | "fpatan" => -1,
        "fcompp" | "fucompp" => -2,
        "fninit" | "finit" | "frstor" | "fnsave" | "fsave" | "fxrstor" | "fxrstor64"
        | "fincstp" | "fdecstp" | "ffree" | "emms" | "femms" => return None,
        _ => 0,
    })
}

/// Whether the function that starts at `t` returns one, by its own code or by its name.
pub(crate) fn returns(prog: &Program, abi: &Abi, t: u64, found: &HashSet<u64>) -> bool {
    match prog.functions.get(&t).and_then(|f| f.thunk_of.as_deref()) {
        Some(name) => imported(abi, name),
        None => found.contains(&t),
    }
}

fn imported(abi: &Abi, name: &str) -> bool {
    (abi.import_longs)(name).is_some_and(|s| s.result)
}

/// The functions of the binary that return a `long double`.
pub(crate) fn results(prog: &Program, abi: &Abi) -> Arc<HashSet<u64>> {
    prog.artifacts
        .get_or_init_shared(&format!("llvm.x87-results.{}", abi.name), || {
            if applies(prog, abi) {
                find(prog, abi)
            } else {
                HashSet::new()
            }
        })
}

fn find(prog: &Program, abi: &Abi) -> HashSet<u64> {
    let mut found = HashSet::new();
    // a function that calls (or jumps to) one found in a round is looked at in the next
    const ROUNDS: usize = 16;
    let uses: Vec<&bunkai_core::Function> = prog
        .functions
        .values()
        .filter(|f| f.thunk_of.is_none())
        .collect();
    let own: HashSet<u64> = uses
        .iter()
        .filter(|f| {
            let mut insns = f.blocks.iter().flat_map(|b| &b.insns);
            insns.any(|i| i.mnemonic.starts_with('f') && change(&i.mnemonic) != Some(0))
        })
        .map(|f| f.addr)
        .collect();
    for _ in 0..ROUNDS {
        let round: Vec<u64> = uses
            .iter()
            .filter(|f| !found.contains(&f.addr))
            .filter(|f| {
                own.contains(&f.addr) || {
                    let mut insns = f.blocks.iter().flat_map(|b| &b.insns);
                    insns.any(|i| i.target.is_some_and(|t| returns(prog, abi, t, &found)))
                }
            })
            .filter(|f| leaves_one(prog, abi, f, &found))
            .map(|f| f.addr)
            .collect();
        if round.is_empty() {
            break;
        }
        found.extend(round);
    }
    found
}

/// Whether one value is on the x87 stack at every return of `f`.
fn leaves_one(prog: &Program, abi: &Abi, f: &bunkai_core::Function, found: &HashSet<u64>) -> bool {
    let index: HashMap<u64, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(k, b)| (b.start, k))
        .collect();
    let Some(&first) = index.get(&f.addr) else {
        return false;
    };
    let called = |i: &Insn| match i.target {
        Some(t) => returns(prog, abi, t, found),
        None => i
            .mem_ref
            .and_then(|a| prog.labels.get(&a)?.strip_prefix("__imp_"))
            .is_some_and(|n| imported(abi, n)),
    };
    let mut at: Vec<Option<i32>> = vec![None; f.blocks.len()];
    at[first] = Some(0);
    let mut work = vec![first];
    let mut returned = false;
    while let Some(k) = work.pop() {
        let b = &f.blocks[k];
        let mut depth = at[k].unwrap_or(0);
        let leaves = |i: &Insn| i.target.is_none_or(|t| !index.contains_key(&t));
        for i in &b.insns {
            match i.flow {
                Flow::Ret => {
                    if depth != 1 {
                        return false;
                    }
                    returned = true;
                }
                Flow::Call | Flow::IndirectCall => depth += i32::from(called(i)),
                // on to another function
                Flow::Jump | Flow::IndirectJump if b.succs.is_empty() && leaves(i) => {
                    if depth + i32::from(called(i)) != 1 {
                        return false;
                    }
                    returned = true;
                }
                Flow::CondJump if leaves(i) => return false,
                _ => match change(&i.mnemonic) {
                    Some(n) => depth += n,
                    None => return false,
                },
            }
            if !(0..=8).contains(&depth) {
                return false;
            }
        }
        for s in &b.succs {
            let Some(&n) = index.get(s) else { continue };
            match at[n] {
                None => {
                    at[n] = Some(depth);
                    work.push(n);
                }
                Some(d) if d != depth => return false,
                Some(_) => {}
            }
        }
    }
    returned
}
