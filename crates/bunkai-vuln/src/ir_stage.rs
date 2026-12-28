//! Per-function IR shared before the two consumers apply different LLVM passes.

use super::{Detector, Finding, IrContext, keep_calls, taint};
use bunkai_core::stage::{Kind, Need, Stage, Store};
use bunkai_core::{Function, Program};
use std::collections::HashMap;
use std::sync::Arc;

/// The unoptimized LLVM module of one function ([`RawIr`]).
pub const LLVM_IR: Kind = Kind("llvm-ir");

pub struct RawIr {
    pub text: String,
    /// Absent for the legacy `ir.llvm` pass, which also omits debug locations.
    pub frame_entry: Option<i64>,
}

impl From<bunkai_llvm::Lifted> for RawIr {
    fn from(lifted: bunkai_llvm::Lifted) -> Self {
        Self {
            text: lifted.ir,
            frame_entry: Some(lifted.frame_entry),
        }
    }
}

pub(super) const FINDINGS: Kind = Kind("findings:ir-function");
pub(super) type Scanned = (bool, Vec<Finding>, Option<taint::Piece>);

pub(super) struct Request<'a> {
    pub prog: &'a Program,
    pub f: &'a Function,
    pub active: &'a [Arc<dyn Detector>],
    pub globals: &'a HashMap<String, u64>,
    pub can_opt: bool,
    pub taint: Option<&'a taint::Taint>,
}

pub(super) struct Detect;
impl Stage<Request<'_>> for Detect {
    fn name(&self) -> &'static str {
        "detect-ir"
    }
    fn needs(&self) -> &[Need] {
        &[Need::One(LLVM_IR)]
    }
    fn gives(&self) -> &[Kind] {
        &[FINDINGS]
    }
    fn run(&self, cx: &Request, store: &mut Store) -> Result<(), String> {
        let raw = store.need::<RawIr>(LLVM_IR)?;
        let optimized = cx
            .can_opt
            .then(|| bunkai_llvm::optimize(&keep_calls(&raw.text)).ok())
            .flatten();
        let is_opt = optimized.is_some();
        let text = optimized.as_deref().unwrap_or(&raw.text);
        let parsed = bunkai_decomp::ir::parse_module(text)?;
        let ir_fn = parsed.first().ok_or("no function in LLVM IR")?;
        let mut found = Vec::new();
        let mut piece = None;
        if !cx.active.is_empty() {
            let ctx = IrContext::new(
                cx.prog,
                cx.f,
                ir_fn,
                text,
                is_opt,
                cx.globals,
                raw.frame_entry,
            );
            for det in cx.active {
                det.check_ir(&ctx, &mut found);
            }
            piece = cx.taint.filter(|_| is_opt).map(|t| t.lower(&ctx));
        }
        store.put(FINDINGS, (is_opt, found, piece));
        Ok(())
    }
}
