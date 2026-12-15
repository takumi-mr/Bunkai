//! bunkai-core: multi-format, multi-architecture binary analysis engine.
//!
//! Formats, instruction sets and analysis steps are plugins registered in a
//! [`PluginRegistry`]; see [`plugin`] for the interfaces.

pub mod analysis;
pub mod android;
pub mod arch;
pub mod debuginfo;
pub mod dex;
pub mod disasm;
pub mod lift;
pub mod loader;
pub mod loaders;
pub mod passes;
pub mod plugin;
pub mod protections;
pub mod signature;
pub mod stage;
pub mod strings;

pub use analysis::{
    AnalysisSnapshot, Artifacts, BasicBlock, CANCELLED, Function, PassObserver, Program, Xref,
    XrefKind,
};
pub use disasm::{Flow, Insn, JumpTable};
pub use loader::{
    Arch, Binary, Endian, ExternalArch, Format, LoadOptions, PeEnvironment, Toolchain, os_abi_name,
};
pub use plugin::{
    AnalysisPass, ArchPlugin, CodeDecoder, LoaderPlugin, PluginInfo, PluginKind, PluginRegistry,
};
