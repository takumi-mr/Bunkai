//! Decompiler front end: lift machine code to LLVM IR and let LLVM simplify it.
//!
//! - [`lift::lift`] turns one function into a textual LLVM IR module (pure Rust,
//!   no LLVM needed).
//! - [`opt::optimize`] runs LLVM's scalar optimizations on it: in process with
//!   the `llvm` feature, otherwise through an `opt` binary on PATH.
//! - [`register`] adds both as analysis passes (`lift.llvm` → `ir.llvm`,
//!   `llvm.opt` → `ir.llvm.opt`) to a plugin registry.

pub mod abi;
pub mod lift;
pub mod operand;
pub mod opt;

use bunkai_core::{AnalysisPass, PluginInfo, PluginKind, PluginRegistry, Program};
use std::collections::BTreeMap;

pub use abi::Abi;
pub use lift::{Lifted, ident, lift, lift_abi, lift_with};
pub use opt::optimize;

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
                "Lift x86-64 functions to LLVM IR (registers / flags / stack frame as allocas)",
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
