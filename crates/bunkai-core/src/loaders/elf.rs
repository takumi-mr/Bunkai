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

pub(crate) fn dwarf(e: &elf::Elf, data: &[u8]) -> crate::debuginfo::DebugInfo {
    use std::borrow::Cow;
    use std::io::Read;

    let section = |name: &str| {
        let sh = e.section_headers.iter().find(|sh| {
            sh.sh_type != elf::section_header::SHT_NOBITS
                && e.shdr_strtab.get_at(sh.sh_name) == Some(name)
        })?;
        let start = usize::try_from(sh.sh_offset).ok()?;
        let bytes = data.get(start..start.checked_add(usize::try_from(sh.sh_size).ok()?)?)?;
        if sh.sh_flags & 0x800 == 0 {
            return Some(Cow::Borrowed(bytes));
        }
        let u32_at = |offset| {
            let word = bytes.get(offset..offset + 4)?.try_into().ok()?;
            Some(if e.little_endian {
                u32::from_le_bytes(word)
            } else {
                u32::from_be_bytes(word)
            })
        };
        // ELF64 has four reserved bytes before its size.
        let compression = u32_at(0)?;
        let (header, size) = if e.is_64 {
            let word = bytes.get(8..16)?.try_into().ok()?;
            (
                24,
                if e.little_endian {
                    u64::from_le_bytes(word)
                } else {
                    u64::from_be_bytes(word)
                },
            )
        } else {
            (12, u64::from(u32_at(4)?))
        };
        // Bound allocations driven by untrusted compression headers.
        if size > 256 * 1024 * 1024 {
            return None;
        }
        let mut output = Vec::new();
        let compressed = bytes.get(header..)?;
        match compression {
            1 => flate2::read::ZlibDecoder::new(compressed)
                .take(size + 1)
                .read_to_end(&mut output),
            2 => ruzstd::decoding::StreamingDecoder::new(compressed)
                .ok()?
                .take(size + 1)
                .read_to_end(&mut output),
            _ => return None,
        }
        .ok()?;
        (output.len() as u64 == size).then_some(Cow::Owned(output))
    };
    crate::debuginfo::read_dwarf(section, e.little_endian)
}

/// The strings of the `.comment` section: one for each compiler (and linker) that
/// wrote into the file, without repeats.
fn comment_compilers(e: &elf::Elf, data: &[u8]) -> Vec<String> {
    let Some(section) = e
        .section_headers
        .iter()
        .find(|s| e.shdr_strtab.get_at(s.sh_name) == Some(".comment"))
    else {
        return vec![];
    };
    let start = section.sh_offset as usize;
    let Some(bytes) = data.get(start..start.saturating_add(section.sh_size as usize)) else {
        return vec![];
    };
    let mut out: Vec<String> = vec![];
    for s in bytes.split(|&b| b == 0) {
        let s = String::from_utf8_lossy(s).trim().to_string();
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// The OS ABI that the owners of an ELF file's notes stand for: the BSDs name themselves in a note
/// (`.note.openbsd.ident`, `.note.netbsd.ident`, `.note.tag`).
fn os_abi_of_notes<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<u8> {
    names.into_iter().find_map(|n| match n {
        "NetBSD" => Some(2),
        "FreeBSD" => Some(9),
        "OpenBSD" => Some(12),
        _ => None,
    })
}

/// The relocation types that put an address of the binary itself, and that of a symbol, in a slot.
fn slot_relocations(arch: Arch) -> Option<(u32, [u32; 2])> {
    use elf::reloc::*;
    Some(match arch {
        Arch::X86_64 => (R_X86_64_RELATIVE, [R_X86_64_GLOB_DAT, R_X86_64_64]),
        Arch::Arm64 => (R_AARCH64_RELATIVE, [R_AARCH64_GLOB_DAT, R_AARCH64_ABS64]),
        // there is no type of its own for the GOT
        Arch::RiscV64 => (R_RISCV_RELATIVE, [R_RISCV_64, R_RISCV_64]),
        _ => return None,
    })
}

/// The relocation type that puts the distance of a thread-local variable from the thread
/// pointer in a slot.
fn thread_relocation(arch: Arch) -> Option<u32> {
    use elf::reloc::*;
    Some(match arch {
        Arch::X86_64 => R_X86_64_TPOFF64,
        Arch::Arm64 => R_AARCH64_TLS_TPREL,
        Arch::RiscV64 => R_RISCV_TLS_TPREL64,
        _ => return None,
    })
}

/// The name of the thread-local variable at `symbol + addend`. The variables of the binary itself
/// need no symbol: they are found from the start of its thread-local data.
fn thread_variable(e: &elf::Elf, symbol: usize, addend: i64) -> String {
    let mut at = addend;
    if symbol != 0
        && let Some(s) = e.dynsyms.get(symbol)
    {
        if s.st_shndx == 0 || addend == 0 {
            let name = e.dynstrtab.get_at(s.st_name).unwrap_or("");
            if !name.is_empty() {
                return name.to_string();
            }
        }
        at += s.st_value as i64;
    }
    (thread_variables(e)
        .into_iter()
        .find(|v| v.start as i64 == at))
    .map_or_else(|| format!("tls_{at:x}"), |v| v.name)
}

/// The thread-local variables that the symbol tables name, sorted by where they start.
fn thread_variables(e: &elf::Elf) -> Vec<ThreadVariable> {
    let of = |syms: &elf::Symtab, strtab: &goblin::strtab::Strtab| {
        syms.iter()
            .filter(|s| s.st_type() == elf::sym::STT_TLS && s.st_shndx != 0)
            .filter_map(|s| {
                let name = strtab.get_at(s.st_name)?;
                let known = !name.is_empty() && !name.starts_with('$');
                (known && name != "_TLS_MODULE_BASE_").then(|| ThreadVariable {
                    name: name.to_string(),
                    start: s.st_value,
                    size: s.st_size,
                })
            })
            .collect::<Vec<_>>()
    };
    let mut all = of(&e.dynsyms, &e.dynstrtab);
    all.extend(of(&e.syms, &e.strtab));
    all.sort_by_key(|v| v.start);
    all.dedup_by_key(|v| v.start);
    all
}

/// The relocation types for the slots of `__tls_get_addr`: one says which file, the next how far
/// into its data. Then that of a TLS descriptor.
fn asked_relocations(arch: Arch) -> Option<[u32; 3]> {
    use elf::reloc::*;
    const R_RISCV_TLSDESC: u32 = 12;
    Some(match arch {
        Arch::X86_64 => [R_X86_64_DTPMOD64, R_X86_64_DTPOFF64, R_X86_64_TLSDESC],
        Arch::Arm64 => [
            R_AARCH64_TLS_DTPMOD,
            R_AARCH64_TLS_DTPREL,
            R_AARCH64_TLSDESC,
        ],
        Arch::RiscV64 => [R_RISCV_TLS_DTPMOD64, R_RISCV_TLS_DTPREL64, R_RISCV_TLSDESC],
        _ => return None,
    })
}

/// Where the thread-local variables of the binary are, and which its slots ask for.
fn load_threads(b: &mut Binary, e: &elf::Elf, data: &[u8]) {
    let arch = b.info.arch;
    let Some([file, distance, descriptor]) = asked_relocations(arch) else {
        return;
    };
    let relocations = || e.dynrelas.iter().chain(e.pltrelocs.iter());
    for r in relocations() {
        let (symbol, addend) = (r.r_sym, r.r_addend.unwrap_or(0));
        let asked = if r.r_type == descriptor {
            (symbol != 0 || addend != 0).then(|| thread_variable(e, symbol, addend))
        } else if r.r_type != file {
            continue;
        } else if symbol != 0 {
            Some(thread_variable(e, symbol, 0))
        } else {
            // one of the binary's own, which is in the next slot
            let slot = r.r_offset + 8;
            let off = match relocations().find(|r| r.r_offset == slot && r.r_type == distance) {
                Some(r) => r.r_addend.unwrap_or(0),
                None => words(b, data, slot, 8).map_or(0, |w| w[0] as i64),
            };
            // the distances of RISC-V are from the middle of what 12 bits reach
            let off = off
                + if arch == Arch::RiscV64 && off != 0 {
                    0x800
                } else {
                    0
                };
            (off != 0).then(|| thread_variable(e, 0, off))
        };
        b.thread_data.slots.insert(r.r_offset, asked);
    }
    b.thread_data.variables = thread_variables(e);
    let segment = e
        .program_headers
        .iter()
        .find(|p| p.p_type == elf::program_header::PT_TLS);
    let Some(segment) = segment else { return };
    b.thread_data.size = segment.p_memsz;
    let has = |tag: u64| {
        let of = |d: &elf::Dynamic| d.dyns.iter().any(|d| d.d_tag == tag);
        e.dynamic.as_ref().is_some_and(of)
    };
    // a library has a name for others to ask for, even one that can be started
    let program = e.header.e_type == elf::header::ET_EXEC
        || e.header.e_type == elf::header::ET_DYN
            && !has(elf::dynamic::DT_SONAME)
            && (e.interpreter.is_some()
                || e.dynamic
                    .as_ref()
                    .is_some_and(|d| d.info.flags_1 & elf::dynamic::DF_1_PIE != 0));
    if program {
        let align = segment.p_align.max(1);
        let up = |n: u64| n.next_multiple_of(align) as i64;
        b.thread_data.from_pointer = Some(match arch {
            // the data ends at the thread pointer
            Arch::X86_64 => -up(segment.p_memsz),
            // it starts after two words of the C library
            Arch::Arm64 => up(16),
            _ => 0,
        });
    }
}

/// What the slots of the GOT hold once the program runs. Only `.got`: a pointer in `.data` can
/// change while it does.
fn load_got(b: &mut Binary, e: &elf::Elf, data: &[u8]) {
    let Some((relative, symbolic)) = slot_relocations(b.info.arch) else {
        return;
    };
    let Some(got) = b.sections.iter().find(|s| s.name == ".got").cloned() else {
        return;
    };
    for r in e.dynrelas.iter().filter(|r| got.contains(r.r_offset)) {
        let addend = r.r_addend.unwrap_or(0);
        if Some(r.r_type) == thread_relocation(b.info.arch) {
            let import = GotImport {
                name: thread_variable(e, r.r_sym, addend),
                function: false,
                thread: true,
            };
            b.got_imports.insert(r.r_offset, import);
        } else if r.r_type == relative {
            b.got.insert(r.r_offset, addend as u64);
        } else if symbolic.contains(&r.r_type)
            && r.r_sym != 0
            && let Some(sym) = e.dynsyms.get(r.r_sym)
        {
            if sym.st_shndx != 0 {
                b.got
                    .insert(r.r_offset, sym.st_value.wrapping_add_signed(addend));
                continue;
            }
            // a weak one may stay without a definition: the slot is then null
            let kind = sym.st_type();
            let name = e.dynstrtab.get_at(sym.st_name).unwrap_or("");
            if addend == 0
                && !name.is_empty()
                && sym.st_bind() == elf::sym::STB_GLOBAL
                && matches!(kind, elf::sym::STT_FUNC | elf::sym::STT_OBJECT)
            {
                let import = GotImport {
                    name: name.to_string(),
                    function: kind == elf::sym::STT_FUNC,
                    thread: false,
                };
                b.got_imports.insert(r.r_offset, import);
            }
        }
    }
    for slot in packed_relocations(b, data, e) {
        if got.contains(slot)
            && let Some(&[target]) = words(b, data, slot, 8).as_deref()
        {
            b.got.entry(slot).or_insert(target);
        }
    }
}

/// The 64-bit words in the `size` bytes at `a`. `Binary::read` has nothing to read from yet:
/// the binary gets its data once the loader is done.
fn words(b: &Binary, data: &[u8], a: u64, size: u64) -> Option<Vec<u64>> {
    let s = b.sections.iter().find(|s| s.contains(a))?;
    let from = s.file_offset.checked_add(a - s.addr)?;
    let bytes = data.get(from.try_into().ok()?..from.checked_add(size)?.try_into().ok()?)?;
    let word = |w: &[u8; 8]| match b.info.endian {
        Endian::Little => u64::from_le_bytes(*w),
        Endian::Big => u64::from_be_bytes(*w),
    };
    Some(bytes.as_chunks().0.iter().map(word).collect())
}

/// The places `DT_RELR` lists: each holds an address of the binary itself, which the loader
/// moves to where it put the binary. An even word is such a place, and an odd one has a bit for
/// each of the 63 words that follow the last one.
fn packed_relocations(b: &Binary, data: &[u8], e: &elf::Elf) -> Vec<u64> {
    const DT_RELRSZ: u64 = 35;
    const DT_RELR: u64 = 36;
    let find = |tag: u64| {
        let d = e.dynamic.as_ref()?;
        d.dyns.iter().find(|x| x.d_tag == tag).map(|x| x.d_val)
    };
    let (Some(at), Some(size)) = (find(DT_RELR), find(DT_RELRSZ)) else {
        return vec![];
    };
    if !e.is_64 {
        return vec![];
    }
    unpack(words(b, data, at, size).unwrap_or_default().into_iter())
}

fn unpack(table: impl Iterator<Item = u64>) -> Vec<u64> {
    let mut out = vec![];
    let mut next = 0u64;
    for word in table {
        if word & 1 == 0 {
            out.push(word);
            next = word.wrapping_add(8);
        } else {
            let set = (0..63).filter(|k| word >> (k + 1) & 1 == 1);
            out.extend(set.map(|k| next.wrapping_add(8 * k)));
            next = next.wrapping_add(8 * 63);
        }
    }
    out
}

#[test]
fn packed_relocations_are_places_and_bitmaps() {
    // 0x1000, then the 1st, the 3rd and the last of the 63 words after it, then the word that
    // follows those, and another place
    let table = [0x1000, 1 | 1 << 1 | 1 << 3 | 1 << 63, 0b11, 0x4000];
    assert_eq!(
        unpack(table.into_iter()),
        [0x1000, 0x1008, 0x1018, 0x11f8, 0x1200, 0x4000]
    );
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
    // DT_RPATH and DT_RUNPATH are lists of directories joined by ':'
    b.info.search_paths = e
        .rpaths
        .iter()
        .chain(&e.runpaths)
        .flat_map(|p| p.split(':'))
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    b.toolchain.os_abi = Some(e.header.e_ident[EI_OSABI]);
    if b.toolchain.os_abi == Some(ELFOSABI_NONE) {
        // OpenBSD and NetBSD leave the OS ABI at System V, like Linux, and say who they are in a
        // note instead
        let notes = e
            .iter_note_headers(data)
            .into_iter()
            .chain(e.iter_note_sections(data, None))
            .flatten()
            .filter_map(Result::ok);
        if let Some(abi) = os_abi_of_notes(notes.map(|n| n.name)) {
            b.toolchain.os_abi = Some(abi);
        }
    }
    b.toolchain.compilers = comment_compilers(e, data);
    let mut versions = vec![];
    for need in e.verneed.iter().flat_map(|needs| needs.iter()) {
        versions.extend(need.iter().map(|aux| aux.vna_name));
    }
    // a library is of the release that its newest version is from
    for def in e.verdef.iter().flat_map(|defs| defs.iter()) {
        versions.extend(def.iter().take(1).map(|aux| aux.vda_name));
    }
    b.symbol_versions = versions
        .into_iter()
        .filter_map(|name| Some(e.dynstrtab.get_at(name)?.to_string()))
        .collect();
    b.symbol_versions.sort();
    b.symbol_versions.dedup();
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
        for s in syms {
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
                elf::sym::STT_OBJECT => SymbolKind::Object,
                // the value of a thread-local one is no address
                elf::sym::STT_SECTION | elf::sym::STT_FILE | elf::sym::STT_TLS => continue,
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
    // Defined dynamic functions and objects with public visibility.
    let mut seen = std::collections::HashSet::new();
    for d in &e.dynsyms {
        let function = matches!(d.st_type(), elf::sym::STT_FUNC | elf::sym::STT_GNU_IFUNC);
        let object = d.st_type() == elf::sym::STT_OBJECT;
        if d.st_type() == elf::sym::STT_GNU_IFUNC {
            b.resolvers.insert(d.st_value);
        }
        if d.st_shndx == 0
            || d.st_bind() == elf::sym::STB_LOCAL
            || !matches!(
                d.st_visibility(),
                elf::sym::STV_DEFAULT | elf::sym::STV_PROTECTED
            )
            || !(function || object)
        {
            continue;
        }
        let Some(name) = e.dynstrtab.get_at(d.st_name).filter(|n| !n.is_empty()) else {
            continue;
        };
        let addr = if function && matches!(arch, Arch::Arm | Arch::Thumb) {
            d.st_value & !1
        } else {
            d.st_value
        };
        if seen.insert((addr, name)) {
            b.exports.push(Export {
                name: name.to_string(),
                addr,
                forwarder: None,
            });
        }
    }
    b.symbols = syms;
    b.apply_debug_info(dwarf(e, data));
    b.symbols.sort_by_key(|s| s.addr);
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
        // the function of a TLS descriptor has no stub
        let descriptor = asked_relocations(arch).is_some_and(|t| t[2] == r.r_type);
        if name.is_empty() || descriptor {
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
    load_got(&mut b, e, data);
    load_threads(&mut b, e, data);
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
            for r in rs {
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

#[cfg(test)]
mod tests {
    #[test]
    fn a_bsd_names_itself_in_a_note() {
        use super::os_abi_of_notes;
        assert_eq!(os_abi_of_notes(["GNU", "OpenBSD"]), Some(12));
        assert_eq!(os_abi_of_notes(["NetBSD"]), Some(2));
        assert_eq!(os_abi_of_notes(["FreeBSD"]), Some(9));
        assert_eq!(os_abi_of_notes(["GNU", "Go"]), None);
    }
}
