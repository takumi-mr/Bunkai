//! Binary loader: parses ELF / PE / Mach-O (incl. fat) / raw images into a
//! format-independent [`Binary`] model.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Elf,
    Pe,
    MachO,
    Raw,
    /// a Java class file
    Class,
    /// a Java archive
    Jar,
    /// a Dalvik executable
    Dex,
    /// an Android package
    Apk,
    Wasm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    X86,
    X86_64,
    Arm,
    Thumb,
    Arm64,
    Mips,
    Mips64,
    Ppc,
    Ppc64,
    RiscV32,
    RiscV64,
    /// Java bytecode
    Jvm,
    /// Dalvik bytecode
    Dalvik,
    Wasm,
    Unknown,
    #[serde(untagged)]
    External(ExternalArch),
}

/// A namespaced architecture identifier supplied by a plugin, such as `acme:vm8`.
///
/// The inline ASCII representation keeps `Arch` copyable without interning plugin names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct ExternalArch([u8; 32]);

impl ExternalArch {
    pub fn as_str(&self) -> &str {
        let len = self.0.iter().position(|&b| b == 0).unwrap_or(self.0.len());
        std::str::from_utf8(&self.0[..len]).expect("validated ASCII architecture identifier")
    }
}

impl TryFrom<String> for ExternalArch {
    type Error = &'static str;

    fn try_from(id: String) -> Result<Self, Self::Error> {
        Self::try_from(id.as_str())
    }
}

impl TryFrom<&str> for ExternalArch {
    type Error = &'static str;

    fn try_from(id: &str) -> Result<Self, Self::Error> {
        let valid_part = |part: &str| {
            part.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && part.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
        };
        let mut bytes = [0; 32];
        if id.len() > bytes.len()
            || !id
                .split_once(':')
                .is_some_and(|(namespace, name)| valid_part(namespace) && valid_part(name))
        {
            return Err(
                "expected a lowercase namespace:name architecture identifier of at most 32 bytes",
            );
        }
        bytes[..id.len()].copy_from_slice(id.as_bytes());
        Ok(Self(bytes))
    }
}

impl Serialize for ExternalArch {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl Arch {
    pub fn parse(s: &str) -> Option<Arch> {
        Some(match s.to_ascii_lowercase().as_str() {
            "x86" | "i386" | "i686" => Arch::X86,
            "x86_64" | "x64" | "amd64" => Arch::X86_64,
            "arm" | "arm32" => Arch::Arm,
            "thumb" => Arch::Thumb,
            "arm64" | "aarch64" => Arch::Arm64,
            "mips" | "mips32" => Arch::Mips,
            "mips64" => Arch::Mips64,
            "ppc" | "powerpc" => Arch::Ppc,
            "ppc64" | "powerpc64" => Arch::Ppc64,
            "riscv32" | "rv32" => Arch::RiscV32,
            "riscv64" | "rv64" => Arch::RiscV64,
            _ => Arch::External(ExternalArch::try_from(s).ok()?),
        })
    }

    /// Built-in default address width. External architectures supply it through their plugin.
    pub fn default_bits(self) -> Option<u32> {
        match self {
            Arch::X86_64 | Arch::Arm64 | Arch::Mips64 | Arch::Ppc64 | Arch::RiscV64 => Some(64),
            Arch::External(_) => None,
            _ => Some(32),
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Arch::External(id) = self {
            return f.write_str(id.as_str());
        }
        let s = serde_json::to_value(self).unwrap();
        write!(f, "{}", s.as_str().unwrap_or("?"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Endian {
    Little,
    Big,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub file_offset: u64,
    /// bytes actually backed by the file (0 for .bss-like sections)
    pub file_size: u64,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl Section {
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.addr && addr < self.addr.saturating_add(self.size)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SymbolKind {
    Function,
    Object,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub kind: SymbolKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Import {
    pub name: String,
    pub library: String,
    /// Address of the pointer slot (GOT / IAT / lazy pointer)
    pub slot: u64,
    /// Address of a call stub (PLT entry) if known
    pub stub: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Export {
    pub name: String,
    pub addr: u64,
    /// A PE forwarder string at `addr` naming the target in another DLL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryInfo {
    pub path: String,
    pub format: Format,
    pub arch: Arch,
    pub endian: Endian,
    pub bits: u32,
    pub entry: u64,
    pub base: u64,
    pub file_size: u64,
    pub libraries: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Binary {
    pub info: BinaryInfo,
    /// The symbol versions the binary needs from its libraries, sorted and without
    /// repeats (`GLIBC_2.33`, `GCC_3.0`). Empty for formats that have none.
    pub symbol_versions: Vec<String>,
    /// ARM/Thumb interworking: sorted (address, is_thumb) mode switches
    pub arm_modes: Vec<(u64, bool)>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<Import>,
    /// GOT slots that the dynamic loader fills with an address of this binary:
    /// slot address -> that address (PIE calls its own functions through them)
    pub got: std::collections::BTreeMap<u64, u64>,
    /// On-disk chained pointers resolved to their unslid addresses.
    pub rebases: std::collections::BTreeMap<u64, u64>,
    pub exports: Vec<Export>,
    /// what the compiler recorded about the functions
    pub debug: crate::debuginfo::DebugInfo,
    /// the bytes sections point into: the file, or the image a loader built from it
    pub data: Vec<u8>,
    /// exception handlers, sorted by `start`
    pub handlers: Vec<Handler>,
    /// what the JVM decoder needs besides the bytes
    pub jvm: Option<std::sync::Arc<crate::arch::jvm::JvmImage>>,
    /// what a Dalvik program refers to (see [`crate::arch::dalvik`])
    pub dex: Option<std::sync::Arc<crate::arch::dalvik::DexImage>>,
    /// Validated WebAssembly index spaces and decoded instructions.
    pub wasm: Option<std::sync::Arc<crate::arch::wasm::WasmImage>>,
}

/// An exception raised in `start..end` continues at `target`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Handler {
    pub start: u64,
    pub end: u64,
    pub target: u64,
    /// the caught class; `None` catches everything (`finally`)
    pub catch: Option<String>,
}

#[derive(Debug)]
pub struct LoadError(pub String);

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for LoadError {}

impl From<goblin::error::Error> for LoadError {
    fn from(e: goblin::error::Error) -> Self {
        LoadError(format!("parse error: {e}"))
    }
}

/// Options for loading files that carry no header (firmware, shellcode, ...).
#[derive(Debug, Clone, Default)]
pub struct LoadOptions {
    /// Force raw loading with this architecture.
    pub raw_arch: Option<Arch>,
    pub raw_base: u64,
    pub raw_big_endian: bool,
}

impl Binary {
    /// For ARM binaries: is the code at `addr` Thumb?
    pub fn is_thumb_at(&self, addr: u64) -> bool {
        match self.arm_modes.partition_point(|(a, _)| *a <= addr) {
            0 => self.info.arch == Arch::Thumb,
            i => self.arm_modes[i - 1].1,
        }
    }

    /// Parse a file with the built-in loaders ([`PluginRegistry::global`]).
    ///
    /// [`PluginRegistry::global`]: crate::plugin::PluginRegistry::global
    pub fn load(path: &str, data: Vec<u8>, opts: &LoadOptions) -> Result<Binary, LoadError> {
        crate::plugin::PluginRegistry::global().load(path, data, opts)
    }

    /// Attach compiler metadata from a companion file before running analysis.
    pub fn attach_debug_file(&mut self, data: &[u8]) -> Result<(), LoadError> {
        let debug = crate::debuginfo::read_companion(self, data)?;
        self.apply_debug_info(debug);
        Ok(())
    }

    pub(crate) fn apply_debug_info(&mut self, mut debug: crate::debuginfo::DebugInfo) {
        let known: std::collections::HashSet<_> = self.symbols.iter().map(|s| s.addr).collect();
        for (&addr, function) in &debug.functions {
            if !known.contains(&addr) && self.is_exec(addr) {
                self.symbols.push(Symbol {
                    name: function.name.clone(),
                    addr,
                    size: 0,
                    kind: SymbolKind::Function,
                });
            }
        }
        for function in debug.functions.values_mut() {
            if let Some(table) = &mut function.type_table {
                *table += self.debug.type_tables.len();
            }
        }
        self.debug.type_tables.extend(debug.type_tables);
        self.debug.functions.extend(debug.functions);
        self.debug.zig_signatures.extend(debug.zig_signatures);
        self.debug.lines.extend(debug.lines);
        self.debug.lines.sort_by_key(|line| line.start);
    }

    pub fn section_at(&self, addr: u64) -> Option<&Section> {
        if self.wasm.is_some() {
            // WebAssembly sections can number in the thousands and never overlap.
            let i = self.sections.partition_point(|s| s.addr <= addr);
            return i
                .checked_sub(1)
                .map(|i| &self.sections[i])
                .filter(|s| s.contains(addr));
        }
        // prefer file-backed, smallest containing section
        self.sections
            .iter()
            .filter(|s| s.contains(addr))
            .min_by_key(|s| (s.file_size == 0, s.size))
    }

    pub fn is_exec(&self, addr: u64) -> bool {
        self.section_at(addr).map(|s| s.exec).unwrap_or(false)
    }

    pub fn is_mapped(&self, addr: u64) -> bool {
        self.section_at(addr).is_some()
    }

    /// Bytes starting at a virtual address, up to the end of the containing section.
    pub fn bytes_at(&self, addr: u64) -> Option<&[u8]> {
        let s = self.section_at(addr)?;
        let delta = addr - s.addr;
        if delta >= s.file_size {
            return None;
        }
        let start = (s.file_offset + delta) as usize;
        let end = (s.file_offset + s.file_size).min(self.data.len() as u64) as usize;
        self.data.get(start..end)
    }

    pub fn read(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let b = self.bytes_at(addr)?;
        b.get(..len.min(b.len()))
    }

    pub fn read_ptr(&self, addr: u64) -> Option<u64> {
        if let Some(&target) = self.rebases.get(&addr) {
            return Some(target);
        }
        let n = (self.info.bits / 8) as usize;
        let b = self.read(addr, n)?;
        if b.len() < n {
            return None;
        }
        let mut v: u64 = 0;
        for i in 0..n {
            let byte = if self.info.endian == Endian::Little {
                b[n - 1 - i]
            } else {
                b[i]
            };
            v = (v << 8) | byte as u64;
        }
        Some(v)
    }

    pub fn offset_to_addr(&self, off: u64) -> Option<u64> {
        self.sections
            .iter()
            .find(|s| s.file_size > 0 && off >= s.file_offset && off < s.file_offset + s.file_size)
            .map(|s| s.addr + (off - s.file_offset))
    }
}
