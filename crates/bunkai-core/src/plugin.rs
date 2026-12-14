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
    /// Parse `data`. The registry fills in `Binary::data` (unless the loader made its own
    /// image) and normalises symbols afterwards.
    fn load(&self, path: &str, data: &[u8]) -> Result<Binary, LoadError>;
}

// ------------------------------------------------------------------ architectures

/// Decodes instructions. Created once per analysis thread (decoder engines such as
/// Capstone are not thread-safe), so it does not need to be `Send`.
pub trait CodeDecoder {
    /// Decode one instruction at `addr`, with control flow classified
    /// ([`crate::Flow`], direct target, single-instruction memory reference).
    fn decode(&self, bin: &Binary, code: &[u8], addr: u64) -> Option<Insn>;
    /// Decode with an error channel for fallible plugin backends.
    fn try_decode(&self, bin: &Binary, code: &[u8], addr: u64) -> Result<Option<Insn>, String> {
        Ok(self.decode(bin, code, addr))
    }
    /// Step used to skip bytes that cannot be decoded.
    fn align(&self, bin: &Binary, addr: u64) -> u64;
    /// Branches execute the following instruction before transferring control (MIPS).
    fn has_delay_slot(&self) -> bool {
        false
    }
    /// The jump table an indirect jump indexes, when the instructions before it (those
    /// already decoded of the function, by address) show that it is one and the table can
    /// be read.
    fn jump_table(
        &self,
        _bin: &Binary,
        _before: &std::collections::BTreeMap<u64, Insn>,
        _jump: &Insn,
    ) -> Option<crate::disasm::JumpTable> {
        None
    }
}

/// Everything that is specific to an instruction set.
pub trait ArchPlugin: Send + Sync {
    fn info(&self) -> PluginInfo;
    fn supports(&self, arch: Arch) -> bool;
    /// Address width for a plugin architecture when opening a headerless image.
    fn raw_address_bits(&self, _arch: Arch) -> Option<u32> {
        None
    }
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String>;
    /// Integer register layout and calling convention for the instruction semantics.
    fn lift_registers(&self, _arch: Arch) -> Option<crate::lift::Registers> {
        None
    }
    /// Lower one basic block to integer effects. A missing entry denotes an unsupported instruction.
    fn lift_block(&self, _arch: Arch, insns: &[Insn]) -> Vec<Option<crate::lift::Semantics>> {
        insns.iter().map(|_| None).collect()
    }
    /// Data references of one basic block, as `(instruction, referenced address)`
    /// pairs, including addresses built across instructions (e.g. `adrp`+`add`).
    fn block_refs(&self, _bin: &Binary, insns: &[Insn]) -> Vec<(u64, u64)> {
        insns
            .iter()
            .filter_map(|i| i.mem_ref.map(|r| (i.addr, r)))
            .collect()
    }
    /// Statically known candidates for an indirect call. An empty slice means
    /// no candidates were recovered.
    fn indirect_call_targets<'a>(&self, _bin: &'a Binary, _addr: u64) -> &'a [u64] {
        &[]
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
) -> Result<Vec<Insn>, String> {
    use crate::disasm::Flow;
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < code.len() && out.len() < max {
        let a = addr + off as u64;
        match dec.try_decode(bin, &code[off..], a)? {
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
                    targets: vec![],
                });
                off += step;
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------ analysis passes

/// One step of auto-analysis.
///
/// Passes declare the named results ("artifacts") they need and produce; the
/// registry orders them so that every pass runs after all providers of what it
/// requires. A new pass (e.g. an LLVM lifter) therefore only states
/// `requires: ["cfg"]` instead of naming the pass it must follow.
///
/// Built-in artifact names: `labels`, `functions`, `cfg`, `thunks`, `xrefs`.
/// Larger results can be stored in [`Program::artifacts`](crate::Program::artifacts).
pub trait AnalysisPass: Send + Sync {
    fn info(&self) -> PluginInfo;
    fn requires(&self) -> &[&str] {
        &[]
    }
    fn provides(&self) -> &[&str] {
        &[]
    }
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
    /// Register a pass. Its position in the pipeline follows from `requires` / `provides`.
    pub fn add_pass(&mut self, p: impl AnalysisPass + 'static) -> &mut Self {
        self.passes.push(Arc::new(p));
        self
    }
    /// Unregister a pass by name (e.g. to replace a built-in one).
    pub fn remove_pass(&mut self, name: &str) -> &mut Self {
        self.passes.retain(|p| p.info().name != name);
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

    /// Registered passes, in registration order (see [`Self::pipeline`] for run order).
    pub fn passes(&self) -> &[Arc<dyn AnalysisPass>] {
        &self.passes
    }

    /// Run order of the passes needed for `goals` (artifact names), or of all
    /// passes when `goals` is `None`.
    ///
    /// A pass runs after every provider of each artifact it requires; ties keep
    /// registration order. Fails on a requirement nobody provides or a cycle.
    pub fn pipeline(&self, goals: Option<&[&str]>) -> Result<Vec<Arc<dyn AnalysisPass>>, String> {
        let n = self.passes.len();
        let providers = |a: &str| -> Vec<usize> {
            (0..n)
                .filter(|&j| self.passes[j].provides().contains(&a))
                .collect()
        };
        // selection: everything, or the transitive providers of the goals
        let mut selected = vec![goals.is_none(); n];
        if let Some(goals) = goals {
            let mut stack: Vec<String> = goals.iter().map(|g| g.to_string()).collect();
            let mut seen = std::collections::HashSet::new();
            while let Some(a) = stack.pop() {
                if !seen.insert(a.clone()) {
                    continue;
                }
                let ps = providers(&a);
                if ps.is_empty() {
                    return Err(format!("no pass provides `{a}`"));
                }
                for j in ps {
                    selected[j] = true;
                    stack.extend(self.passes[j].requires().iter().map(|r| r.to_string()));
                }
            }
        }
        // edges provider -> requirer
        let mut deps: Vec<Vec<usize>> = vec![vec![]; n];
        for i in (0..n).filter(|&i| selected[i]) {
            for r in self.passes[i].requires() {
                let ps = providers(r);
                if ps.is_empty() {
                    return Err(format!(
                        "pass `{}` requires `{r}`, which no pass provides",
                        self.passes[i].info().name
                    ));
                }
                deps[i].extend(ps.into_iter().filter(|&j| j != i));
            }
        }
        // Kahn's algorithm, lowest registration index first
        let mut done = vec![false; n];
        let mut order = Vec::new();
        let total = selected.iter().filter(|s| **s).count();
        while order.len() < total {
            let next =
                (0..n).find(|&i| selected[i] && !done[i] && deps[i].iter().all(|&j| done[j]));
            let Some(i) = next else {
                let stuck: Vec<String> = (0..n)
                    .filter(|&i| selected[i] && !done[i])
                    .map(|i| self.passes[i].info().name)
                    .collect();
                return Err(format!(
                    "dependency cycle between passes: {}",
                    stuck.join(", ")
                ));
            };
            done[i] = true;
            order.push(self.passes[i].clone());
        }
        Ok(order)
    }

    pub fn passes_mut(&mut self) -> &mut Vec<Arc<dyn AnalysisPass>> {
        &mut self.passes
    }
    pub fn arches(&self) -> &[Arc<dyn ArchPlugin>] {
        &self.arches
    }
    pub fn arches_mut(&mut self) -> &mut Vec<Arc<dyn ArchPlugin>> {
        &mut self.arches
    }
    pub fn loaders(&self) -> &[Arc<dyn LoaderPlugin>] {
        &self.loaders
    }

    pub fn arch_plugin(&self, arch: Arch) -> Option<Arc<dyn ArchPlugin>> {
        self.arches.iter().find(|p| p.supports(arch)).cloned()
    }

    /// Parse a file with the first loader whose `probe` accepts it, or as raw code
    /// when `opts.raw_arch` is set.
    pub fn load(&self, path: &str, data: Vec<u8>, opts: &LoadOptions) -> Result<Binary, LoadError> {
        let mut bin = if let Some(arch) = opts.raw_arch {
            let bits = if let Some(bits) = arch.default_bits() {
                bits
            } else {
                let plugin = self
                    .arch_plugin(arch)
                    .ok_or_else(|| LoadError(format!("no architecture plugin for {arch}")))?;
                plugin
                    .raw_address_bits(arch)
                    .filter(|bits| (1..=64).contains(bits))
                    .ok_or_else(|| LoadError(format!("no valid raw address width for {arch}")))?
            };
            crate::loaders::raw::load_raw(
                path,
                &data,
                arch,
                bits,
                opts.raw_base,
                opts.raw_big_endian,
            )
        } else {
            let loader = self
                .loaders
                .iter()
                .find(|l| l.probe(&data))
                .ok_or_else(|| LoadError("unsupported file format (try --raw <arch>)".into()))?;
            loader.load(path, &data)?
        };
        bin.info.file_size = data.len() as u64;
        if bin.data.is_empty() {
            bin.data = data;
        }
        bin.symbols.sort_by_key(|s| s.addr);
        bin.symbols
            .dedup_by(|a, b| a.addr == b.addr && a.name == b.name);
        Ok(bin)
    }
}
