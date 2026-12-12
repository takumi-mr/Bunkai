//! ELF loader.

use super::empty;
use crate::loader::*;
use crate::plugin::{LoaderPlugin, PluginInfo, PluginKind};
use goblin::elf;

pub struct ElfLoader;

impl LoaderPlugin for ElfLoader {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(
            PluginKind::Loader,
            "elf",
            "ELF executables, shared objects and relocatable objects",
        )
    }
    fn probe(&self, data: &[u8]) -> bool {
        data.starts_with(b"\x7fELF")
    }
    fn load(&self, path: &str, data: &[u8]) -> Result<Binary, LoadError> {
        let e = elf::Elf::parse(data)?;
        Ok(load_elf(path, &e, data))
    }
}

// ---------------------------------------------------------------- ELF

/// `SHF_COMPRESSED`: the section starts with a compression header
const SHF_COMPRESSED: u64 = 0x800;

/// DWARF of the file (compressed sections are not read yet). Functions that have
/// no symbol take the name the debug information gives them.
fn read_debug_info(b: &mut Binary, e: &elf::Elf, data: &[u8]) {
    let section = |name: &str| {
        let sh = e
            .section_headers
            .iter()
            .find(|sh| e.shdr_strtab.get_at(sh.sh_name) == Some(name))?;
        if sh.sh_type == elf::section_header::SHT_NOBITS || sh.sh_flags & SHF_COMPRESSED != 0 {
            return None;
        }
        let start = usize::try_from(sh.sh_offset).ok()?;
        data.get(start..start.checked_add(usize::try_from(sh.sh_size).ok()?)?)
    };
    let debug = crate::debuginfo::read_dwarf(section, e.little_endian);
    let known: std::collections::HashSet<u64> = b.symbols.iter().map(|s| s.addr).collect();
    for (&addr, f) in &debug.functions {
        if !known.contains(&addr) && b.is_exec(addr) {
            b.symbols.push(Symbol {
                name: f.name.clone(),
                addr,
                size: 0,
                kind: SymbolKind::Function,
            });
        }
    }
    b.symbols.sort_by_key(|s| s.addr);
    b.debug = debug;
}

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
    read_debug_info(&mut b, e, data);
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
    // GOT slots that lead to this binary itself. Only `.got`: a pointer in
    // `.data` can change while the program runs.
    if arch == Arch::X86_64
        && let Some(got) = b.sections.iter().find(|s| s.name == ".got")
    {
        use elf::reloc::{R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_RELATIVE};
        for r in e.dynrelas.iter().filter(|r| got.contains(r.r_offset)) {
            let addend = r.r_addend.unwrap_or(0);
            let target = match r.r_type {
                R_X86_64_RELATIVE => Some(addend as u64),
                R_X86_64_GLOB_DAT | R_X86_64_64 => e
                    .dynsyms
                    .get(r.r_sym)
                    .filter(|sym| r.r_sym != 0 && sym.st_shndx != 0)
                    .map(|sym| sym.st_value.wrapping_add_signed(addend)),
                _ => None,
            };
            if let Some(target) = target {
                b.got.insert(r.r_offset, target);
            }
        }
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
