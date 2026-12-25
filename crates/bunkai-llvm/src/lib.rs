//! Decompiler front end: lift machine code to LLVM IR and let LLVM simplify it.
//!
//! - [`lift::lift`] turns one function into a textual LLVM IR module (pure Rust,
//!   no LLVM needed).
//! - [`opt::optimize`] runs LLVM's scalar optimizations on it: in process with
//!   the `llvm` feature, otherwise through an `opt` binary on PATH.
//! - [`register`] adds both as analysis passes (`lift.llvm` → `ir.llvm`,
//!   `llvm.opt` → `ir.llvm.opt`) to a plugin registry.

pub mod abi;
mod clobber;
pub mod globals;
pub mod lift;
pub mod operand;
pub mod opt;
mod syscall;
mod x87;

use bunkai_core::disasm::{Flow, Insn};
use bunkai_core::{AnalysisPass, Function, PluginInfo, PluginKind, PluginRegistry, Program};
use std::collections::BTreeMap;

pub use abi::{Abi, FloatSig};
pub use lift::{Lifted, ident, lift, lift_abi, lift_with};
pub use opt::optimize;

/// How many named parameters the function has, if it takes a variable number of arguments after
/// them (`void die(const char *fmt, ...)`: 1).
pub fn named_parameters(p: &Program, f: &Function, abi: &Abi) -> Option<usize> {
    clobber::named_parameters(p, f, abi)
}

/// The function of this binary that the x86-64 `call` or `jmp` `i` reaches through
/// a GOT slot, which makes it as good as a direct one.
fn through_got(p: &Program, i: &Insn) -> Option<u64> {
    if !matches!(i.flow, Flow::IndirectCall | Flow::IndirectJump)
        || !i.op_str.starts_with("qword ptr [rip")
    {
        return None;
    }
    let target = *p.bin.got.get(&i.mem_ref?)?;
    p.functions.contains_key(&target).then_some(target)
}

/// Artifact `ir.llvm` / `ir.llvm.opt`: IR text per function address.
#[derive(Debug, Default, Clone)]
pub struct IrModules(pub BTreeMap<u64, String>);

pub struct LiftPass;
pub struct OptPass;

impl AnalysisPass for LiftPass {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            builtin: false,
            ..PluginInfo::builtin(
                PluginKind::Pass,
                "lift.llvm",
                "Lift x86-64, AArch64 and RISC-V functions to LLVM IR",
            )
        }
    }
    fn requires(&self) -> &[&str] {
        &["cfg"]
    }
    fn provides(&self) -> &[&str] {
        &["ir.llvm"]
    }
    fn run(&self, p: &mut Program) -> Result<(), String> {
        let mut out = IrModules::default();
        for f in p.functions.values().filter(|f| f.thunk_of.is_none()) {
            if let Ok(l) = lift(p, f) {
                out.0.insert(f.addr, l.ir);
            }
        }
        p.artifacts.insert("ir.llvm", out);
        Ok(())
    }
}

impl AnalysisPass for OptPass {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            builtin: false,
            ..PluginInfo::builtin(
                PluginKind::Pass,
                "llvm.opt",
                "Simplify lifted IR with LLVM (sroa, mem2reg, instcombine, simplifycfg, gvn, dce)",
            )
        }
    }
    fn requires(&self) -> &[&str] {
        &["ir.llvm"]
    }
    fn provides(&self) -> &[&str] {
        &["ir.llvm.opt"]
    }
    fn run(&self, p: &mut Program) -> Result<(), String> {
        let src = p
            .artifacts
            .get::<IrModules>("ir.llvm")
            .cloned()
            .unwrap_or_default();
        let mut out = IrModules::default();
        for (a, ir) in src.0 {
            out.0.insert(a, optimize(&ir)?);
        }
        p.artifacts.insert("ir.llvm.opt", out);
        Ok(())
    }
}

/// Add the LLVM passes to a registry.
pub fn register(reg: &mut PluginRegistry) {
    reg.add_pass(LiftPass);
    reg.add_pass(OptPass);
}
