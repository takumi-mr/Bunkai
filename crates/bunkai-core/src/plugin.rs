//! Plugin interfaces and the registry.
//!
//! Every format, instruction set and analysis step is a plugin. The built-in
//! ones live in this crate; the trait shapes deliberately use plain data
//! (byte slices, instruction batches, address pairs) so they can later be
//! mirrored 1:1 as a WIT interface for WASM plugins.

use crate::analysis::Program;
use crate::disasm::Insn;
use crate::loader::{Arch, Binary, LoadError, LoadOptions};
use serde::Serialize;
use std::sync::{Arc, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginKind {
    Loader,
    Arch,
    Pass,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginInfo {
    pub name: String,
    pub kind: PluginKind,
    pub description: String,
    /// compiled into Bunkai (as opposed to loaded at runtime)
    pub builtin: bool,
}

impl PluginInfo {
    pub fn builtin(kind: PluginKind, name: &str, description: &str) -> PluginInfo {
        PluginInfo {
            name: name.into(),
            kind,
            description: description.into(),
            builtin: true,
        }
    }
}

// ------------------------------------------------------------------ loaders

/// Recognises a file format and turns it into a [`Binary`].
pub trait LoaderPlugin: Send + Sync {
    fn info(&self) -> PluginInfo;
    /// Cheap check of the header / magic bytes.
    fn probe(&self, data: &[u8]) -> bool;
    /// Parse `data`. The registry fills in `Binary::data` and normalises symbols afterwards.
    fn load(&self, path: &str, data: &[u8]) -> Result<Binary, LoadError>;
}

// ------------------------------------------------------------------ architectures

/// Decodes instructions. Created once per analysis thread (decoder engines such as
/// Capstone are not thread-safe), so it does not need to be `Send`.
pub trait CodeDecoder {
    /// Decode one instruction at `addr`, with control flow classified
    /// ([`crate::Flow`], direct target, single-instruction memory reference).
    fn decode(&self, bin: &Binary, code: &[u8], addr: u64) -> Option<Insn>;
    /// Step used to skip bytes that cannot be decoded.
    fn align(&self, bin: &Binary, addr: u64) -> u64;
    /// Branches execute the following instruction before transferring control (MIPS).
    fn has_delay_slot(&self) -> bool {
        false
    }
}

/// Everything that is specific to an instruction set.
pub trait ArchPlugin: Send + Sync {
    fn info(&self) -> PluginInfo;
    fn supports(&self, arch: Arch) -> bool;
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String>;
    /// Data references of one basic block, as `(instruction, referenced address)`
    /// pairs, including addresses built across instructions (e.g. `adrp`+`add`).
    fn block_refs(&self, _bin: &Binary, insns: &[Insn]) -> Vec<(u64, u64)> {
        insns
            .iter()
            .filter_map(|i| i.mem_ref.map(|r| (i.addr, r)))
            .collect()
    }
    /// Byte patterns that typically start a function (16-byte aligned scan).
    fn prologues(&self, _arch: Arch) -> &'static [&'static [u8]] {
        &[]
    }
}

/// Linear sweep using a decoder; undecodable bytes become `.byte` pseudo-instructions.
pub fn decode_linear(
    dec: &dyn CodeDecoder,
    bin: &Binary,
    code: &[u8],
    addr: u64,
    max: usize,
) -> Vec<Insn> {
    use crate::disasm::Flow;
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < code.len() && out.len() < max {
        let a = addr + off as u64;
        match dec.decode(bin, &code[off..], a) {
            Some(i) => {
                off += i.size as usize;
                out.push(i);
            }
            None => {
                let step = (dec.align(bin, a) as usize).min(code.len() - off);
                out.push(Insn {
                    addr: a,
                    size: step as u32,
                    bytes: code[off..off + step].to_vec(),
                    mnemonic: ".byte".into(),
                    op_str: code[off..off + step]
                        .iter()
                        .map(|b| format!("0x{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    flow: Flow::Halt,
                    target: None,
                    mem_ref: None,
                });
                off += step;
            }
        }
    }
    out
}

// ------------------------------------------------------------------ analysis passes

/// One step of auto-analysis. Passes run in registration order over the same [`Program`].
pub trait AnalysisPass: Send + Sync {
    fn info(&self) -> PluginInfo;
    fn run(&self, program: &mut Program) -> Result<(), String>;
}

// ------------------------------------------------------------------ registry

#[derive(Clone, Default)]
pub struct PluginRegistry {
    loaders: Vec<Arc<dyn LoaderPlugin>>,
    arches: Vec<Arc<dyn ArchPlugin>>,
    passes: Vec<Arc<dyn AnalysisPass>>,
}

impl PluginRegistry {
    /// A registry with nothing registered.
    pub fn empty() -> PluginRegistry {
        PluginRegistry::default()
    }

    /// All built-in loaders, architectures and passes.
    pub fn builtin() -> PluginRegistry {
        let mut r = PluginRegistry::empty();
        crate::loaders::register(&mut r);
        crate::arch::register(&mut r);
        crate::passes::register(&mut r);
        r
    }

    /// Shared built-in registry.
    pub fn global() -> &'static PluginRegistry {
        static G: OnceLock<PluginRegistry> = OnceLock::new();
        G.get_or_init(PluginRegistry::builtin)
    }

    pub fn add_loader(&mut self, p: impl LoaderPlugin + 'static) -> &mut Self {
        self.loaders.push(Arc::new(p));
        self
    }
    pub fn add_arch(&mut self, p: impl ArchPlugin + 'static) -> &mut Self {
        self.arches.push(Arc::new(p));
        self
    }
    /// Append a pass to the end of the pipeline.
    pub fn add_pass(&mut self, p: impl AnalysisPass + 'static) -> &mut Self {
        self.passes.push(Arc::new(p));
        self
    }
    /// Insert a pass right after the pass named `after` (or at the end).
    pub fn insert_pass_after(&mut self, after: &str, p: impl AnalysisPass + 'static) -> &mut Self {
        let i = self
            .passes
            .iter()
            .position(|x| x.info().name == after)
            .map(|i| i + 1)
            .unwrap_or(self.passes.len());
        self.passes.insert(i, Arc::new(p));
        self
    }

    pub fn plugins(&self) -> Vec<PluginInfo> {
        self.loaders
            .iter()
            .map(|p| p.info())
            .chain(self.arches.iter().map(|p| p.info()))
            .chain(self.passes.iter().map(|p| p.info()))
            .collect()
    }

    pub fn passes(&self) -> &[Arc<dyn AnalysisPass>] {
        &self.passes
    }

    pub fn arch_plugin(&self, arch: Arch) -> Option<Arc<dyn ArchPlugin>> {
        self.arches.iter().find(|p| p.supports(arch)).cloned()
    }

    /// Parse a file with the first loader whose `probe` accepts it, or as raw code
    /// when `opts.raw_arch` is set.
    pub fn load(&self, path: &str, data: Vec<u8>, opts: &LoadOptions) -> Result<Binary, LoadError> {
        let mut bin = if let Some(arch) = opts.raw_arch {
            crate::loaders::raw::load_raw(path, &data, arch, opts.raw_base, opts.raw_big_endian)
        } else {
            let loader = self
                .loaders
                .iter()
                .find(|l| l.probe(&data))
                .ok_or_else(|| LoadError("unsupported file format (try --raw <arch>)".into()))?;
            loader.load(path, &data)?
        };
        bin.info.file_size = data.len() as u64;
        bin.data = data;
        bin.symbols.sort_by_key(|s| s.addr);
        bin.symbols
            .dedup_by(|a, b| a.addr == b.addr && a.name == b.name);
        Ok(bin)
    }
}
