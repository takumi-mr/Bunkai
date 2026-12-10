//! Binary loader: parses ELF / PE / Mach-O (incl. fat) / raw images into a
//! format-independent [`Binary`] model.

use goblin::{Object, elf, mach, pe};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Elf,
    Pe,
    MachO,
    Raw,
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
    Unknown,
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
            _ => return None,
        })
    }

    pub fn bits(self) -> u32 {
        match self {
            Arch::X86_64 | Arch::Arm64 | Arch::Mips64 | Arch::Ppc64 | Arch::RiscV64 => 64,
            _ => 32,
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
    /// ARM/Thumb interworking: sorted (address, is_thumb) mode switches
    pub arm_modes: Vec<(u64, bool)>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub data: Vec<u8>,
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

    pub fn load(path: &str, data: Vec<u8>, opts: &LoadOptions) -> Result<Binary, LoadError> {
        if let Some(arch) = opts.raw_arch {
            return Ok(load_raw(
                path,
                data,
                arch,
                opts.raw_base,
                opts.raw_big_endian,
            ));
        }
        let obj = Object::parse(&data)?;
        let mut bin = match obj {
            Object::Elf(e) => load_elf(path, &e, &data),
            Object::PE(p) => load_pe(path, &p),
            Object::Mach(mach::Mach::Binary(m)) => load_macho(path, &m),
            Object::Mach(mach::Mach::Fat(fat)) => {
                // Prefer a 64-bit slice (arm64 / x86_64), else the first Mach-O slice.
                let mut chosen: Option<(u64, mach::MachO)> = None;
                for (i, a) in fat.iter_arches().enumerate() {
                    let Ok(a) = a else { continue };
                    if let Ok(mach::SingleArch::MachO(m)) = fat.get(i) {
                        let better =
                            chosen.is_none() || m.is_64 && !chosen.as_ref().unwrap().1.is_64;
                        if better {
                            chosen = Some((a.offset as u64, m));
                        }
                    }
                }
                let (off, m) =
                    chosen.ok_or_else(|| LoadError("fat binary has no Mach-O slice".into()))?;
                let mut b = load_macho(path, &m);
                for s in &mut b.sections {
                    if s.file_size > 0 {
                        s.file_offset += off;
                    }
                }
                b
            }
            _ => {
                return Err(LoadError(
                    "unsupported file format (try --raw <arch>)".into(),
                ));
            }
        };
        bin.info.file_size = data.len() as u64;
        bin.data = data;
        bin.symbols.sort_by_key(|s| s.addr);
        bin.symbols
            .dedup_by(|a, b| a.addr == b.addr && a.name == b.name);
        Ok(bin)
    }

    pub fn section_at(&self, addr: u64) -> Option<&Section> {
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

fn load_raw(path: &str, data: Vec<u8>, arch: Arch, base: u64, big: bool) -> Binary {
    let len = data.len() as u64;
    Binary {
        info: BinaryInfo {
            path: path.into(),
            format: Format::Raw,
            arch,
            endian: if big { Endian::Big } else { Endian::Little },
            bits: arch.bits(),
            entry: base,
            base,
            file_size: len,
            libraries: vec![],
        },
        sections: vec![Section {
            name: "raw".into(),
            addr: base,
            size: len,
            file_offset: 0,
            file_size: len,
            read: true,
            write: true,
            exec: true,
        }],
        symbols: vec![],
        imports: vec![],
        exports: vec![],
        data,
        arm_modes: vec![],
    }
}

fn empty(path: &str, format: Format, arch: Arch, endian: Endian, bits: u32, entry: u64) -> Binary {
    Binary {
        info: BinaryInfo {
            path: path.into(),
            format,
            arch,
            endian,
            bits,
            entry,
            base: 0,
            file_size: 0,
            libraries: vec![],
        },
        sections: vec![],
        symbols: vec![],
        imports: vec![],
        exports: vec![],
        data: vec![],
        arm_modes: vec![],
    }
}

// ---------------------------------------------------------------- ELF

fn load_elf(path: &str, e: &elf::Elf, data: &[u8]) -> Binary {
    use elf::header::*;
    use elf::section_header::*;
    let endian = if e.little_endian {
        Endian::Little
    } else {
        Endian::Big
    };
    let arch = match e.header.e_machine {
        EM_386 => Arch::X86,
        EM_X86_64 => Arch::X86_64,
        EM_ARM => Arch::Arm,
        EM_AARCH64 => Arch::Arm64,
        EM_MIPS if e.is_64 => Arch::Mips64,
        EM_MIPS => Arch::Mips,
        EM_PPC => Arch::Ppc,
        EM_PPC64 => Arch::Ppc64,
        EM_RISCV if e.is_64 => Arch::RiscV64,
        EM_RISCV => Arch::RiscV32,
        _ => Arch::Unknown,
    };
    let bits = if e.is_64 { 64 } else { 32 };
    // ARM: odd entry point means Thumb code
    let (arch, entry) = if arch == Arch::Arm && e.entry & 1 == 1 {
        (Arch::Thumb, e.entry & !1)
    } else {
        (arch, e.entry)
    };
    let mut b = empty(path, Format::Elf, arch, endian, bits, entry);
    b.info.libraries = e.libraries.iter().map(|s| s.to_string()).collect();
    // ET_REL objects have all sections at address 0; lay them out sequentially.
    let relocatable = e.header.e_type == ET_REL;
    let mut next_rel_addr: u64 = 0x10000;

    for sh in &e.section_headers {
        if sh.sh_flags & SHF_ALLOC as u64 == 0 && !relocatable {
            continue;
        }
        if sh.sh_type == SHT_NULL
            || (relocatable
                && (sh.sh_type == SHT_RELA
                    || sh.sh_type == SHT_REL
                    || sh.sh_type == SHT_SYMTAB
                    || sh.sh_type == SHT_STRTAB))
        {
            continue;
        }
        let name = e.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
        let nobits = sh.sh_type == SHT_NOBITS;
        let mut addr = sh.sh_addr;
        if relocatable {
            if sh.sh_flags & SHF_ALLOC as u64 == 0 || sh.sh_size == 0 {
                continue;
            }
            let align = sh.sh_addralign.max(1);
            addr = next_rel_addr.div_ceil(align) * align;
            next_rel_addr = addr + sh.sh_size;
        }
        b.sections.push(Section {
            name,
            addr,
            size: sh.sh_size,
            file_offset: sh.sh_offset,
            file_size: if nobits {
                0
            } else {
                sh.sh_size
                    .min(data.len() as u64 - sh.sh_offset.min(data.len() as u64))
            },
            read: true,
            write: sh.sh_flags & SHF_WRITE as u64 != 0,
            exec: sh.sh_flags & SHF_EXECINSTR as u64 != 0,
        });
    }
    // Stripped of section headers: fall back to PT_LOAD segments.
    if b.sections.is_empty() {
        use elf::program_header::*;
        for (i, ph) in e
            .program_headers
            .iter()
            .filter(|p| p.p_type == PT_LOAD)
            .enumerate()
        {
            b.sections.push(Section {
                name: format!("LOAD{i}"),
                addr: ph.p_vaddr,
                size: ph.p_memsz,
                file_offset: ph.p_offset,
                file_size: ph.p_filesz,
                read: ph.p_flags & PF_R != 0,
                write: ph.p_flags & PF_W != 0,
                exec: ph.p_flags & PF_X != 0,
            });
        }
    }
    b.info.base = b
        .sections
        .iter()
        .filter(|s| s.addr != 0)
        .map(|s| s.addr)
        .min()
        .unwrap_or(0)
        & !0xfff;

    // In relocatable objects, symbol values are section-relative.
    let shndx_addr = |idx: usize| -> Option<u64> {
        if !relocatable {
            return Some(0);
        }
        let sh = e.section_headers.get(idx)?;
        let name = e.shdr_strtab.get_at(sh.sh_name)?;
        b.sections
            .iter()
            .find(|s| s.name == name && s.file_offset == sh.sh_offset)
            .map(|s| s.addr)
    };

    let modes = std::cell::RefCell::new(Vec::<(u64, bool)>::new());
    let push_syms = |syms: &elf::Symtab, strtab: &goblin::strtab::Strtab, out: &mut Vec<Symbol>| {
        for s in syms.iter() {
            if s.st_shndx == 0 || s.st_shndx >= 0xff00 {
                continue;
            }
            let name = strtab.get_at(s.st_name).unwrap_or("");
            if matches!(arch, Arch::Arm | Arch::Thumb)
                && (name == "$a"
                    || name.starts_with("$a.")
                    || name == "$t"
                    || name.starts_with("$t."))
            {
                if let Some(base) = shndx_addr(s.st_shndx) {
                    modes
                        .borrow_mut()
                        .push((base + s.st_value, name.starts_with("$t")));
                }
                continue;
            }
            if name.is_empty() || name.starts_with('$') {
                continue;
            }
            let kind = match s.st_type() {
                elf::sym::STT_FUNC | elf::sym::STT_GNU_IFUNC => SymbolKind::Function,
                elf::sym::STT_OBJECT | elf::sym::STT_TLS => SymbolKind::Object,
                elf::sym::STT_SECTION | elf::sym::STT_FILE => continue,
                _ => SymbolKind::Other,
            };
            let Some(base) = shndx_addr(s.st_shndx) else {
                continue;
            };
            let mut addr = base + s.st_value;
            // ARM: odd address == Thumb function
            if matches!(arch, Arch::Arm | Arch::Thumb) && kind == SymbolKind::Function {
                modes.borrow_mut().push((addr & !1, addr & 1 == 1));
                addr &= !1;
            }
            out.push(Symbol {
                name: name.to_string(),
                addr,
                size: s.st_size,
                kind,
            });
        }
    };
    let mut syms = Vec::new();
    push_syms(&e.syms, &e.strtab, &mut syms);
    push_syms(&e.dynsyms, &e.dynstrtab, &mut syms);
    // exported = defined, non-local dynamic function symbols
    let mut seen = std::collections::HashSet::new();
    for d in e.dynsyms.iter() {
        if d.st_shndx == 0
            || d.st_bind() == elf::sym::STB_LOCAL
            || !matches!(d.st_type(), elf::sym::STT_FUNC | elf::sym::STT_GNU_IFUNC)
        {
            continue;
        }
        let Some(name) = e.dynstrtab.get_at(d.st_name).filter(|n| !n.is_empty()) else {
            continue;
        };
        let addr = if matches!(arch, Arch::Arm | Arch::Thumb) {
            d.st_value & !1
        } else {
            d.st_value
        };
        if seen.insert((addr, name)) {
            b.exports.push(Export {
                name: name.to_string(),
                addr,
            });
        }
    }
    b.symbols = syms;
    let mut modes = modes.into_inner();
    if matches!(arch, Arch::Arm | Arch::Thumb) {
        // PLT stubs are always ARM code; the code after them returns to the default mode
        for s in b
            .sections
            .iter()
            .filter(|s| s.name.starts_with(".plt") || s.name == ".iplt")
        {
            if !modes.iter().any(|(a, _)| s.contains(*a)) {
                modes.push((s.addr, false));
                modes.push((s.addr + s.size, arch == Arch::Thumb));
            }
        }
        modes.sort();
        modes.dedup_by_key(|m| m.0);
    }
    b.arm_modes = modes;

    // Imports through PLT relocations
    let plt_sec = b.sections.iter().find(|s| s.name == ".plt.sec").cloned();
    let plt = b.sections.iter().find(|s| s.name == ".plt").cloned();
    let (stub_base, stub_size) = match (arch, &plt_sec, &plt) {
        (Arch::X86 | Arch::X86_64, Some(ps), _) => (Some(ps.addr), 16),
        (Arch::X86 | Arch::X86_64, None, Some(p)) => (Some(p.addr + 16), 16),
        (Arch::Arm64, _, Some(p)) => (Some(p.addr + 32), 16),
        _ => (None, 0),
    };
    for (i, r) in e.pltrelocs.iter().enumerate() {
        let Some(sym) = e.dynsyms.get(r.r_sym) else {
            continue;
        };
        let name = e.dynstrtab.get_at(sym.st_name).unwrap_or("").to_string();
        if name.is_empty() {
            continue;
        }
        b.imports.push(Import {
            name,
            library: String::new(),
            slot: r.r_offset,
            stub: stub_base.map(|base| base + i as u64 * stub_size),
        });
    }
    // Other undefined dynamic symbols (GOT-only references, data imports)
    for r in e.dynrelas.iter().chain(e.dynrels.iter()) {
        let Some(sym) = e.dynsyms.get(r.r_sym) else {
            continue;
        };
        if sym.st_shndx != 0 || r.r_sym == 0 {
            continue;
        }
        let name = e.dynstrtab.get_at(sym.st_name).unwrap_or("").to_string();
        if name.is_empty() || b.imports.iter().any(|i| i.name == name) {
            continue;
        }
        b.imports.push(Import {
            name,
            library: String::new(),
            slot: r.r_offset,
            stub: None,
        });
    }
    // Relocatable objects: call targets are resolved through relocations
    if relocatable {
        for (shidx, rs) in &e.shdr_relocs {
            let Some(target_sh) = e
                .section_headers
                .get(*shidx)
                .and_then(|sh| e.section_headers.get(sh.sh_info as usize))
            else {
                continue;
            };
            let Some(tname) = e.shdr_strtab.get_at(target_sh.sh_name) else {
                continue;
            };
            let Some(tsec) = b
                .sections
                .iter()
                .find(|s| s.name == tname && s.file_offset == target_sh.sh_offset)
                .cloned()
            else {
                continue;
            };
            for r in rs.iter() {
                let Some(sym) = e.syms.get(r.r_sym) else {
                    continue;
                };
                if sym.st_shndx != 0 {
                    continue;
                }
                let name = e.strtab.get_at(sym.st_name).unwrap_or("").to_string();
                if name.is_empty() {
                    continue;
                }
                b.imports.push(Import {
                    name,
                    library: "(reloc)".into(),
                    slot: tsec.addr + r.r_offset,
                    stub: None,
                });
            }
        }
    }
    b
}

// ---------------------------------------------------------------- PE

fn load_pe(path: &str, p: &pe::PE) -> Binary {
    use pe::header::*;
    use pe::section_table::*;
    let arch = match p.header.coff_header.machine {
        COFF_MACHINE_X86 => Arch::X86,
        COFF_MACHINE_X86_64 => Arch::X86_64,
        COFF_MACHINE_ARM64 => Arch::Arm64,
        COFF_MACHINE_ARMNT => Arch::Thumb,
        COFF_MACHINE_ARM => Arch::Arm,
        COFF_MACHINE_RISCV32 => Arch::RiscV32,
        COFF_MACHINE_RISCV64 => Arch::RiscV64,
        _ => Arch::Unknown,
    };
    let base = p.image_base;
    let bits = if p.is_64 { 64 } else { 32 };
    let mut b = empty(
        path,
        Format::Pe,
        arch,
        Endian::Little,
        bits,
        base + p.entry as u64,
    );
    b.info.base = base;
    b.info.libraries = p.libraries.iter().map(|s| s.to_string()).collect();
    for s in &p.sections {
        let name = s.name().unwrap_or("?").to_string();
        let vsize = if s.virtual_size == 0 {
            s.size_of_raw_data
        } else {
            s.virtual_size
        } as u64;
        b.sections.push(Section {
            name,
            addr: base + s.virtual_address as u64,
            size: vsize,
            file_offset: s.pointer_to_raw_data as u64,
            file_size: (s.size_of_raw_data as u64).min(vsize),
            read: s.characteristics & IMAGE_SCN_MEM_READ != 0,
            write: s.characteristics & IMAGE_SCN_MEM_WRITE != 0,
            exec: s.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE) != 0,
        });
    }
    // IAT slots: walk the import directory (goblin's Import::rva is the hint/name RVA)
    let ptr = if p.is_64 { 8 } else { 4 };
    if let Some(idata) = &p.import_data {
        for dll in &idata.import_data {
            let iat = dll.import_directory_entry.import_address_table_rva as u64;
            for (k, ent) in dll.import_lookup_table.iter().flatten().enumerate() {
                let name = match ent {
                    pe::import::SyntheticImportLookupTableEntry::OrdinalNumber(o) => format!(
                        "{}_ord{}",
                        dll.name.trim_end_matches(".dll").trim_end_matches(".DLL"),
                        o
                    ),
                    pe::import::SyntheticImportLookupTableEntry::HintNameTableRVA((_, h)) => {
                        h.name.to_string()
                    }
                };
                b.imports.push(Import {
                    name,
                    library: dll.name.to_string(),
                    slot: base + iat + k as u64 * ptr,
                    stub: None,
                });
            }
        }
    }
    for ex in &p.exports {
        if ex.reexport.is_some() {
            continue;
        }
        let name = ex
            .name
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("export_{:x}", ex.rva));
        let addr = base + ex.rva as u64;
        b.exports.push(Export {
            name: name.clone(),
            addr,
        });
        b.symbols.push(Symbol {
            name,
            addr,
            size: 0,
            kind: SymbolKind::Function,
        });
    }
    if p.entry != 0 {
        b.symbols.push(Symbol {
            name: "entry".into(),
            addr: base + p.entry as u64,
            size: 0,
            kind: SymbolKind::Function,
        });
    }
    b
}

// ---------------------------------------------------------------- Mach-O

fn load_macho(path: &str, m: &mach::MachO) -> Binary {
    use mach::constants::cputype::*;
    let arch = match m.header.cputype() {
        CPU_TYPE_X86 => Arch::X86,
        CPU_TYPE_X86_64 => Arch::X86_64,
        CPU_TYPE_ARM => Arch::Arm,
        CPU_TYPE_ARM64 | CPU_TYPE_ARM64_32 => Arch::Arm64,
        CPU_TYPE_POWERPC => Arch::Ppc,
        CPU_TYPE_POWERPC64 => Arch::Ppc64,
        _ => Arch::Unknown,
    };
    let endian = if m.little_endian {
        Endian::Little
    } else {
        Endian::Big
    };
    let bits = if m.is_64 { 64 } else { 32 };
    let mut b = empty(path, Format::MachO, arch, endian, bits, m.entry);
    b.info.libraries = m
        .libs
        .iter()
        .filter(|l| **l != "self")
        .map(|s| s.to_string())
        .collect();
    for seg in &m.segments {
        let segname = seg.name().unwrap_or("?").to_string();
        if segname == "__PAGEZERO" {
            continue;
        }
        if segname == "__TEXT" {
            b.info.base = seg.vmaddr;
        }
        let Ok(secs) = seg.sections() else { continue };
        for (s, _) in secs {
            let sname = s.name().unwrap_or("?");
            let zerofill = matches!(s.flags & 0xff, 0x1 | 0xc | 0x12);
            let exec = s.flags & 0x8000_0400 != 0 || (seg.initprot & 4 != 0 && sname == "__text");
            b.sections.push(Section {
                name: format!("{segname}.{sname}"),
                addr: s.addr,
                size: s.size,
                file_offset: s.offset as u64,
                file_size: if zerofill { 0 } else { s.size },
                read: seg.initprot & 1 != 0,
                write: seg.initprot & 2 != 0,
                exec,
            });
        }
    }
    for sym in m.symbols() {
        let Ok((name, nl)) = sym else { continue };
        if nl.is_undefined() || nl.is_stab() || name.is_empty() || nl.n_value == 0 {
            continue;
        }
        let addr = nl.n_value;
        let exec = b.sections.iter().any(|s| s.exec && s.contains(addr));
        b.symbols.push(Symbol {
            name: name.to_string(),
            addr,
            size: 0,
            kind: if exec {
                SymbolKind::Function
            } else {
                SymbolKind::Object
            },
        });
    }
    if let Ok(imps) = m.imports() {
        for i in imps {
            b.imports.push(Import {
                name: i.name.to_string(),
                library: i.dylib.to_string(),
                slot: i.address,
                stub: None,
            });
        }
    }
    if let Ok(exps) = m.exports() {
        for e in exps {
            b.exports.push(Export {
                name: e.name.clone(),
                addr: b.info.base + e.offset,
            });
        }
    }
    // __stubs: each stub jumps through a lazy/non-lazy pointer; resolve them in analysis.
    if m.entry != 0 {
        b.symbols.push(Symbol {
            name: "entry".into(),
            addr: m.entry,
            size: 0,
            kind: SymbolKind::Function,
        });
    }
    b
}
