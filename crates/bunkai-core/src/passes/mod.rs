//! Built-in analysis passes, run in this order by [`Program::analyze`](crate::Program::analyze):
//!
//! 1. `labels`    — names from symbols, exports, imports and strings
//! 2. `functions` — seed collection + recursive-descent discovery, CFG
//! 3. `thunks`    — functions that only jump to an import
//! 4. `xrefs`     — code and data cross references

pub mod functions;
pub mod labels;
pub mod thunks;
pub mod xrefs;

use crate::plugin::PluginRegistry;

pub(crate) fn register(r: &mut PluginRegistry) {
    r.add_pass(labels::LabelsPass);
    r.add_pass(functions::FunctionsPass);
    r.add_pass(thunks::ThunksPass);
    r.add_pass(xrefs::XrefsPass);
}
