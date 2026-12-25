//! Binary loader: parses ELF / PE / Mach-O (incl. fat) / raw images into a
//! format-independent [`Binary`] model.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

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
        id.parse()
    }
}

impl FromStr for ExternalArch {
    type Err = &'static str;

    fn from_str(id: &str) -> Result<Self, Self::Err> {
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
            _ => Arch::External(s.parse().ok()?),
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
    /// Where the export is really defined: a PE forwarder string (`DLL.name`, with the
    /// string at `addr`), or for a Mach-O re-export the install name of the dylib and
    /// the symbol joined by `!` (`/usr/lib/libfoo.dylib!_bar`).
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
    /// The directories the file names to look for its libraries in, as written: ELF
    /// `DT_RPATH` and `DT_RUNPATH` (may start with `$ORIGIN`), Mach-O `LC_RPATH` (may
    /// start with `@loader_path` or `@executable_path`).
    #[serde(default)]
    pub search_paths: Vec<String>,
    /// The Mach-O dylibs (of `libraries`) whose exports this one re-exports as its own
    /// (`LC_REEXPORT_DYLIB`).
    #[serde(default)]
    pub reexports: Vec<String>,
}

/// What a file says about the system and the tools that made it. These are evidence
/// for choices that the code alone does not settle: the C data model, the layouts of a
/// system's structures.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Toolchain {
    /// `e_ident[EI_OSABI]` of an ELF file (0 System V, 3 GNU/Linux, 9 FreeBSD, ...); for a System
    /// V file whose note names a BSD (OpenBSD and NetBSD leave it at 0), that BSD's
    pub os_abi: Option<u8>,
    /// the compilers that the `.comment` section of an ELF file names, one string each
    /// (`GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0`)
    pub compilers: Vec<String>,
    /// the version of the linker that a PE file records: (major, minor)
    pub linker: Option<(u8, u8)>,
}

/// The environment that a PE file was built for. It decides the C data model of a 64-bit
/// file: Windows is LLP64, Cygwin is LP64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeEnvironment {
    /// the Windows ABI (MSVC, `lld-link`, and others)
    Msvc,
    /// GNU tools for Windows: the Windows ABI, linked by GNU ld
    MinGw,
    /// Cygwin or MSYS2: a POSIX layer (`cygwin1.dll`, `msys-2.0.dll`) with 64-bit `long`
    Cygwin,
}

impl Toolchain {
    /// Which environment a PE file with these imported libraries was built for. The
    /// POSIX layer decides first; otherwise GNU ld (it writes its own release, `2.x`,
    /// where MSVC's linker has 5 to 14) says MinGW.
    pub fn pe_environment(&self, libraries: &[String]) -> PeEnvironment {
        let posix = ["cygwin1.dll", "msys-2.0.dll"];
        if libraries
            .iter()
            .any(|l| posix.iter().any(|p| l.eq_ignore_ascii_case(p)))
        {
            PeEnvironment::Cygwin
        } else if self.linker.is_some_and(|(major, _)| major == 2) {
            PeEnvironment::MinGw
        } else {
            PeEnvironment::Msvc
        }
    }

    /// Is the ELF file for Linux? Its OS ABI is System V (what Linux binaries mostly
    /// say) or GNU/Linux; a file that does not say is taken to be.
    pub fn is_linux_elf(&self) -> bool {
        matches!(self.os_abi, None | Some(0) | Some(3))
    }
}

/// The name of an ELF OS ABI (`e_ident[EI_OSABI]`).
pub fn os_abi_name(abi: u8) -> String {
    match abi {
        0 => "System V",
        1 => "HP-UX",
        2 => "NetBSD",
        3 => "GNU/Linux",
        6 => "Solaris",
        7 => "AIX",
        8 => "IRIX",
        9 => "FreeBSD",
        10 => "Tru64",
        12 => "OpenBSD",
        13 => "OpenVMS",
        97 => "ARM",
        255 => "standalone",
        n => return format!("OS ABI {n}"),
    }
    .into()
}

/// What a slot of the GOT is for (see [`Binary::got_imports`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GotImport {
    pub name: String,
    /// a function, and not a variable
    pub function: bool,
    /// a variable that each thread has its own of: the slot holds how far it is from the thread
    /// pointer
    pub thread: bool,
}

/// The variables of the binary that each thread has its own of.
#[derive(Debug, Clone, Default)]
pub struct ThreadData {
    /// how far they start from the thread pointer. Only an executable knows that: the data of a
    /// library goes where there is room
    pub from_pointer: Option<i64>,
    /// in bytes
    pub size: u64,
    /// sorted by where they start
    pub variables: Vec<ThreadVariable>,
    /// what the slots given to `__tls_get_addr`, or to the function of a TLS descriptor, ask for:
    /// a name, or `None` for the start of the data of the binary
    pub slots: std::collections::BTreeMap<u64, Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadVariable {
    pub name: String,
    pub start: u64,
    /// 0 if the binary does not say
    pub size: u64,
}

impl ThreadData {
    /// The variable at `at` bytes from the start, and how far into it that is.
    pub fn at(&self, at: u64) -> Option<(String, u64)> {
        let i = self.variables.partition_point(|v| v.start <= at);
        if let Some(v) = i.checked_sub(1).map(|i| &self.variables[i])
            && at < v.start + v.size.max(1)
        {
            return Some((v.name.clone(), at - v.start));
        }
        (at < self.size).then(|| (format!("tls_{at:x}"), 0))
    }

    /// The same for a distance from the thread pointer.
    pub fn from_pointer(&self, off: i64) -> Option<(String, u64)> {
        let at = off.checked_sub(self.from_pointer?)?;
        self.at(u64::try_from(at).ok()?)
    }

    /// How many bytes the variable `name` has at most.
    pub fn extent(&self, name: &str) -> Option<u64> {
        let after = |at: u64| {
            let next = self.variables.iter().map(|v| v.start).find(|&s| s > at);
            next.unwrap_or(self.size).checked_sub(at).filter(|&n| n > 0)
        };
        match self.variables.iter().find(|v| v.name == name) {
            Some(v) if v.size > 0 => Some(v.size),
            Some(v) => after(v.start),
            None => after(u64::from_str_radix(name.strip_prefix("tls_")?, 16).ok()?),
        }
    }

    /// The width of the variable `name`, in bits, if it can be a number.
    pub fn width(&self, name: &str) -> Option<u32> {
        let v = self.variables.iter().find(|v| v.name == name)?;
        matches!(v.size, 1 | 2 | 4 | 8).then_some(v.size as u32 * 8)
    }
}

#[derive(Debug, Clone)]
pub struct Binary {
    pub info: BinaryInfo,
    /// OS, compiler and linker, as far as the file says
    pub toolchain: Toolchain,
    /// The symbol versions the binary needs from its libraries and those it defines
    /// itself, sorted and without repeats (`GLIBC_2.33`, `GCC_3.0`). Empty for formats that have none.
    pub symbol_versions: Vec<String>,
    /// ARM/Thumb interworking: sorted (address, is_thumb) mode switches
    pub arm_modes: Vec<(u64, bool)>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<Import>,
    /// GOT slots that the dynamic loader fills with an address of this binary:
    /// slot address -> that address (PIE calls its own functions through them)
    pub got: std::collections::BTreeMap<u64, u64>,
    /// GOT slots that the dynamic loader fills with an address in another file
    pub got_imports: std::collections::BTreeMap<u64, GotImport>,
    pub thread_data: ThreadData,
    /// Functions of a symbol that stands for what they return (ELF `STT_GNU_IFUNC`): the dynamic
    /// loader calls them, and a call of the symbol reaches the implementation they chose
    pub resolvers: std::collections::BTreeSet<u64>,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_local_variable_is_found_by_its_distance() {
        let of = |name: &str, start, size| ThreadVariable {
            name: name.into(),
            start,
            size,
        };
        let mut data = ThreadData {
            from_pointer: Some(-0x20),
            size: 0x20,
            variables: vec![of("count", 0, 4), of("text", 8, 16)],
            ..Default::default()
        };
        assert_eq!(data.from_pointer(-0x20), Some(("count".into(), 0)));
        assert_eq!(data.from_pointer(-0x10), Some(("text".into(), 8)));
        assert_eq!(data.from_pointer(-8), Some(("tls_18".into(), 0)));
        assert_eq!(data.from_pointer(0x28), None);
        assert_eq!((data.width("count"), data.width("text")), (Some(32), None));
        assert_eq!(
            (data.extent("text"), data.extent("tls_18")),
            (Some(16), Some(8))
        );
        // a library does not know
        data.from_pointer = None;
        assert_eq!(data.from_pointer(-8), None);
    }
}
