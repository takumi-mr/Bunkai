//! PE / COFF loader.

use super::empty;
use crate::loader::*;
use crate::plugin::{LoaderPlugin, PluginInfo, PluginKind};
use goblin::pe;

pub struct PeLoader;

impl LoaderPlugin for PeLoader {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Loader, "pe", "Windows PE executables and DLLs")
    }
    fn probe(&self, data: &[u8]) -> bool {
        data.starts_with(b"MZ")
    }
    fn load(&self, path: &str, data: &[u8]) -> Result<Binary, LoadError> {
        let p = pe::PE::parse(data)?;
        Ok(load_pe(path, &p, data))
    }
}

// ---------------------------------------------------------------- PE

fn load_pe(path: &str, p: &pe::PE, data: &[u8]) -> Binary {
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
    if let Some(oh) = p.header.optional_header {
        let f = oh.standard_fields;
        b.toolchain.linker = Some((f.major_linker_version, f.minor_linker_version));
    }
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
    delay_imports(&mut b, p, data);
    for ex in &p.exports {
        let name = ex
            .name
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("export_{:x}", ex.rva));
        let addr = base + ex.rva as u64;
        let forwarder = ex.reexport.as_ref().map(format_forwarder);
        if forwarder.is_some() {
            b.exports.push(Export {
                name,
                addr,
                forwarder,
            });
            continue;
        }
        let kind = if b.is_exec(addr) {
            SymbolKind::Function
        } else {
            SymbolKind::Object
        };
        b.exports.push(Export {
            name: name.clone(),
            addr,
            forwarder: None,
        });
        b.symbols.push(Symbol {
            name,
            addr,
            size: 0,
            kind,
        });
    }
    if let Some(exports) = &p.export_data {
        use pe::export::{ExportAddressTableEntry::ForwarderRVA, Reexport};
        let named: std::collections::HashSet<_> =
            exports.export_ordinal_table.iter().copied().collect();
        for (index, entry) in exports.export_address_table.iter().enumerate() {
            let &ForwarderRVA(rva) = entry else { continue };
            if let Ok(index) = u16::try_from(index)
                && named.contains(&index)
            {
                continue;
            }
            if let Some(offset) = image_bytes(&b, data, base + u64::from(rva))
                && let Ok(forwarder) = Reexport::parse(offset, 0)
            {
                let ordinal = u64::from(exports.export_directory_table.ordinal_base) + index as u64;
                b.exports.push(Export {
                    name: format!("#{ordinal}"),
                    addr: base + u64::from(rva),
                    forwarder: Some(format_forwarder(&forwarder)),
                });
            }
        }
    }
    add_coff_symbols(&mut b, &p.header.coff_header, data);
    if p.entry != 0 {
        b.symbols.push(Symbol {
            name: "entry".into(),
            addr: base + p.entry as u64,
            size: 0,
            kind: SymbolKind::Function,
        });
    }
    let debug = crate::debuginfo::read_dwarf(
        |name| {
            let s = p.sections.iter().find(|s| s.name().ok() == Some(name))?;
            let start = s.pointer_to_raw_data as usize;
            let size = if s.virtual_size == 0 {
                s.size_of_raw_data
            } else {
                s.virtual_size.min(s.size_of_raw_data)
            };
            data.get(start..start.checked_add(size as usize)?)
                .map(std::borrow::Cow::Borrowed)
        },
        true,
    );
    b.apply_debug_info(debug);
    b
}

fn format_forwarder(target: &pe::export::Reexport<'_>) -> String {
    match target {
        pe::export::Reexport::DLLName { export, lib } => format!("{lib}.{export}"),
        pe::export::Reexport::DLLOrdinal { ordinal, lib } => format!("{lib}.#{ordinal}"),
    }
}

fn image_bytes<'a>(b: &Binary, data: &'a [u8], addr: u64) -> Option<&'a [u8]> {
    let section = b.section_at(addr)?;
    let start = usize::try_from(section.file_offset).ok()?;
    let end = start.checked_add(usize::try_from(section.file_size).ok()?)?;
    let delta = usize::try_from(addr - section.addr).ok()?;
    data.get(start..end)?.get(delta..)
}

fn delay_imports(b: &mut Binary, p: &pe::PE, data: &[u8]) {
    let Some(dir) = p
        .header
        .optional_header
        .as_ref()
        .and_then(|header| header.data_directories.get_delay_import_descriptor())
    else {
        return;
    };
    let Some(table) = image_bytes(b, data, p.image_base + u64::from(dir.virtual_address)) else {
        return;
    };
    let word = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap());
    let string = |bytes: &[u8]| {
        let end = bytes.iter().position(|&byte| byte == 0)?;
        std::str::from_utf8(bytes.get(..end)?)
            .ok()
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
    };
    let width = if p.is_64 { 8 } else { 4 };
    let ordinal_flag = 1 << (width * 8 - 1);
    let (descriptors, _) = table[..table.len().min(dir.size as usize)].as_chunks::<32>();
    for descriptor in descriptors {
        let attrs = word(&descriptor[..4]);
        let name = word(&descriptor[4..8]);
        let iat = word(&descriptor[12..16]);
        let lookup = word(&descriptor[16..20]);
        if name == 0 && iat == 0 && lookup == 0 {
            break;
        }
        if attrs > 1 || name == 0 || iat == 0 || lookup == 0 {
            continue;
        }
        let address = |value: u64| {
            if attrs == 1 {
                p.image_base.checked_add(value)
            } else {
                Some(value)
            }
        };
        let (Some(name), Some(iat), Some(lookup)) = (
            address(name.into()),
            address(iat.into()),
            address(lookup.into()),
        ) else {
            continue;
        };
        let (Some(library), Some(slots), Some(thunks)) = (
            image_bytes(b, data, name).and_then(string),
            image_bytes(b, data, iat),
            image_bytes(b, data, lookup),
        ) else {
            continue;
        };
        let mut imports = Vec::new();
        for (index, thunk) in thunks
            .chunks_exact(width)
            .take(slots.len() / width)
            .enumerate()
        {
            let value = if p.is_64 {
                u64::from_le_bytes(thunk.try_into().unwrap())
            } else {
                u64::from(word(thunk))
            };
            if value == 0 {
                break;
            }
            let name = if value & ordinal_flag != 0 {
                let dll = library.trim_end_matches(".dll").trim_end_matches(".DLL");
                format!("{dll}_ord{}", value & 0xffff)
            } else {
                let Some(name) = address(value)
                    .and_then(|addr| image_bytes(b, data, addr))
                    .and_then(|bytes| bytes.get(2..))
                    .and_then(string)
                else {
                    continue;
                };
                name
            };
            imports.push(Import {
                name,
                library: library.clone(),
                slot: iat + (index * width) as u64,
                stub: None,
            });
        }
        if !b
            .info
            .libraries
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&library))
        {
            b.info.libraries.push(library);
        }
        b.imports.extend(imports);
    }
}

fn is_ignored_coff_section(name: &str) -> bool {
    matches!(name, ".idata" | ".reloc" | ".symtab") || name.starts_with(".debug")
}

fn is_coff_boundary_symbol(name: &str) -> bool {
    matches!(
        name,
        "runtime.text"
            | "runtime.etext"
            | "etext"
            | "_etext"
            | "__RUNTIME_PSEUDO_RELOC_LIST__"
            | "___RUNTIME_PSEUDO_RELOC_LIST__"
            | "__RUNTIME_PSEUDO_RELOC_LIST_END__"
            | "___RUNTIME_PSEUDO_RELOC_LIST_END__"
            | "__rt_psrelocs_start"
            | "__rt_psrelocs_end"
            | "__ImageBase"
            | "___ImageBase"
    ) || (name.starts_with("__") && (name.ends_with("_start__") || name.ends_with("_end__")))
        || (name.starts_with("___") && (name.ends_with("_BEGIN__") || name.ends_with("_END__")))
}

fn is_coff_text_data_symbol(name: &str) -> bool {
    matches!(
        name,
        "go:buildid"
            | "_go:buildid"
            | "go.buildid"
            | "_go.buildid"
            | "__CTOR_LIST__"
            | "___CTOR_LIST__"
            | "__DTOR_LIST__"
            | "___DTOR_LIST__"
    )
}

/// Read function and data symbols from the PE's COFF symbol table (present in unstripped MinGW,
/// Cygwin/MSYS, Clang-MinGW, and Go Windows binaries).
fn add_coff_symbols(bin: &mut Binary, coff: &pe::header::CoffHeader, data: &[u8]) {
    use pe::symbol::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC};
    use std::collections::HashSet;

    let Ok(Some(symbols)) = coff.symbols(data) else {
        return;
    };
    let strings = coff.strings(data).ok().flatten();
    let import_slots: HashSet<u64> = bin.imports.iter().map(|i| i.slot).collect();
    let mut entries = Vec::new();
    for (_, inline, symbol) in symbols.iter() {
        if !matches!(
            symbol.storage_class,
            IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_STATIC
        ) {
            continue;
        }
        let Ok(section_index) = usize::try_from(i32::from(symbol.section_number) - 1) else {
            continue;
        };
        let Some(section) = bin.sections.get(section_index) else {
            continue;
        };
        if is_ignored_coff_section(&section.name) {
            continue;
        }
        let Some(name) = inline
            .or_else(|| {
                if symbol.name[..4] != [0; 4] {
                    return None;
                }
                let offset = u32::from_le_bytes(symbol.name[4..].try_into().ok()?);
                // A COFF name offset includes the four-byte string table length.
                strings.as_ref()?.get_at(offset.checked_sub(4)? as usize)
            })
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        // Skip per-object section definitions (`.text`, `.rdata$zzz`, `.idata$5`) and local labels.
        if (symbol.storage_class == IMAGE_SYM_CLASS_STATIC && name.starts_with('.'))
            || name.starts_with(".weak.")
        {
            continue;
        }
        entries.push((name, section_index, u64::from(symbol.value)));
    }

    // Early Go PE linkers wrote the old `pclntab` / `epclntab` pair as file positions. Use the
    // table header to distinguish that encoding from ordinary COFF section offsets.
    let file_position_section = entries.iter().find_map(|&(name, i, value)| {
        if name != "pclntab" {
            return None;
        }
        let section = &bin.sections[i];
        let raw_offset = value.checked_sub(section.file_offset)?;
        let legacy_header = |at: u64| {
            usize::try_from(at)
                .ok()
                .and_then(|at| data.get(at..))
                .is_some_and(|bytes| bytes.starts_with(&[0xfb, 0xff, 0xff, 0xff, 0, 0]))
        };
        (raw_offset < section.file_size
            && legacy_header(value)
            && !section
                .file_offset
                .checked_add(value)
                .is_some_and(legacy_header))
        .then_some(i)
    });

    let mut primary = Vec::new();
    let mut boundaries = Vec::new();
    for (name, i, value) in entries {
        let section = &bin.sections[i];
        let offset = if Some(i) == file_position_section && matches!(name, "pclntab" | "epclntab") {
            let Some(offset) = value.checked_sub(section.file_offset) else {
                continue;
            };
            offset
        } else {
            value
        };
        let limit = section.size.max(section.file_size);
        if offset > limit {
            continue;
        }
        let Some(mut addr) = section.addr.checked_add(offset) else {
            continue;
        };
        if import_slots.contains(&addr) {
            continue;
        }
        let kind = if is_coff_boundary_symbol(name) {
            SymbolKind::Other
        } else if is_coff_text_data_symbol(name) || !section.exec {
            SymbolKind::Object
        } else if offset < section.size && (section.file_size == 0 || offset < section.file_size) {
            if bin.info.arch == Arch::Thumb {
                addr &= !1;
            }
            SymbolKind::Function
        } else {
            SymbolKind::Other
        };
        let sym = Symbol {
            name: name.to_string(),
            addr,
            size: 0,
            kind,
        };
        if kind == SymbolKind::Other {
            boundaries.push(sym);
        } else {
            primary.push(sym);
        }
    }
    bin.symbols.extend(primary);
    bin.symbols.extend(boundaries);
}

#[cfg(test)]
mod tests {
    use crate::analysis::Program;
    use crate::loader::{Binary, LoadOptions, SymbolKind};

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn lists_delay_thunks_and_named_and_ordinal_forwarders() {
        let mut image = include_bytes!("../../../../samples/hello.exe").to_vec();
        let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
        let optional = pe + 24;
        let rdata_header = optional + 240 + 40;
        let rdata = 0x600;
        let rva = |offset| 0x2000 + offset as u32;
        put_u32(&mut image, rdata_header + 8, 0x200);
        let directories = optional + 112;
        put_u32(&mut image, directories + 13 * 8, rva(0x100));
        put_u32(&mut image, directories + 13 * 8 + 4, 64);
        put_u32(&mut image, rdata + 0x100, 1);
        put_u32(&mut image, rdata + 0x104, rva(0x170));
        put_u32(&mut image, rdata + 0x10c, rva(0x140));
        put_u32(&mut image, rdata + 0x110, rva(0x158));
        put_u32(&mut image, rdata + 0x158, rva(0x17a));
        image[rdata + 0x160..rdata + 0x168].copy_from_slice(&((1u64 << 63) | 7).to_le_bytes());
        image[rdata + 0x170..rdata + 0x17a].copy_from_slice(b"delay.dll\0");
        image[rdata + 0x17c..rdata + 0x180].copy_from_slice(b"run\0");

        put_u32(&mut image, directories, rva(0x180));
        put_u32(&mut image, directories + 4, 0x80);
        put_u32(&mut image, rdata + 0x18c, rva(0x1c0));
        put_u32(&mut image, rdata + 0x190, 10);
        put_u32(&mut image, rdata + 0x194, 2);
        put_u32(&mut image, rdata + 0x198, 1);
        put_u32(&mut image, rdata + 0x19c, rva(0x1a8));
        put_u32(&mut image, rdata + 0x1a0, rva(0x1b0));
        put_u32(&mut image, rdata + 0x1a4, rva(0x1b4));
        put_u32(&mut image, rdata + 0x1a8, rva(0x1d0));
        put_u32(&mut image, rdata + 0x1ac, rva(0x1e0));
        put_u32(&mut image, rdata + 0x1b0, rva(0x1c8));
        image[rdata + 0x1c0..rdata + 0x1c8].copy_from_slice(b"own.dll\0");
        image[rdata + 0x1c8..rdata + 0x1cc].copy_from_slice(b"old\0");
        image[rdata + 0x1d0..rdata + 0x1db].copy_from_slice(b"other.name\0");
        image[rdata + 0x1e0..rdata + 0x1e9].copy_from_slice(b"other.#8\0");

        let binary = Binary::load("tables.exe", image, &LoadOptions::default()).unwrap();
        let imports: Vec<_> = binary
            .imports
            .iter()
            .filter(|import| import.library == "delay.dll")
            .map(|import| (import.name.as_str(), import.slot - binary.info.base))
            .collect();
        assert_eq!(imports, [("run", 0x2140), ("delay_ord7", 0x2148)]);
        let exports: Vec<_> = binary
            .exports
            .iter()
            .map(|ex| (ex.name.as_str(), ex.forwarder.as_deref()))
            .collect();
        assert_eq!(
            exports,
            [("old", Some("other.name")), ("#11", Some("other.#8"))]
        );
        let program = Program::analyze(binary).unwrap();
        assert!(program.bin.exports.iter().all(|ex| {
            program.labels.get(&ex.addr) != Some(&ex.name)
                && !program.functions.contains_key(&ex.addr)
        }));
    }

    #[test]
    fn reads_mingw_and_coff_function_and_data_symbols() {
        let sample = include_bytes!("../../../../samples/hello.exe");
        let base_bin = Binary::load("hello.exe", sample.to_vec(), &LoadOptions::default()).unwrap();
        let text = &base_bin.sections[0];
        let rdata = &base_bin.sections[1];
        let iat_slot = base_bin.imports[0].slot;
        let iat_name = &base_bin.imports[0].name;

        let mut image = sample.to_vec();
        let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
        let opt_size = u16::from_le_bytes(image[pe + 20..pe + 22].try_into().unwrap()) as usize;
        let text_hdr = pe + 24 + opt_size;
        let rdata_hdr = text_hdr + 40;

        // Extend .text virtual_size to 0x40 and place an unreferenced static function at +0x30.
        put_u32(&mut image, text_hdr + 8, 0x40);
        let helper_file = text.file_offset as usize + 0x30;
        image[helper_file..helper_file + 6].copy_from_slice(&[0xb8, 0x2a, 0, 0, 0, 0xc3]);

        // Extend .rdata virtual_size past size_of_raw_data (0x200) to test zero-filled/BSS offsets.
        put_u32(&mut image, rdata_hdr + 8, 0x300);

        let mut records: Vec<[u8; 18]> = Vec::new();
        let mut strtab: Vec<u8> = vec![0; 4];
        // Malformed long-name offset (< 4) with 1 aux record at index 0:
        let mut bad = [0u8; 18];
        put_u16(&mut bad, 12, 1);
        bad[16] = 2;
        bad[17] = 1;
        records.push(bad);
        records.push([0; 18]);

        let mut push_sym =
            |name: &[u8], val: u32, sec: i16, typ: u16, cls: u8, aux: u8, use_strtab: bool| {
                let mut rec = [0u8; 18];
                if !use_strtab && name.len() <= 8 {
                    rec[..name.len()].copy_from_slice(name);
                } else {
                    let off = strtab.len() as u32;
                    strtab.extend_from_slice(name);
                    strtab.push(0);
                    put_u32(&mut rec, 4, off);
                }
                put_u32(&mut rec, 8, val);
                put_u16(&mut rec, 12, sec as u16);
                put_u16(&mut rec, 14, typ);
                rec[16] = cls;
                rec[17] = aux;
                records.push(rec);
                for _ in 0..aux {
                    records.push([0xaa; 18]);
                }
            };

        // Noise / filtered records:
        push_sym(b".file", 0, -2, 0, 103, 1, false); // debug file record + aux
        push_sym(b".text", 0, 1, 0, 3, 1, false); // section contribution symbol
        push_sym(b".rdata$zzz", 0x100, 2, 0, 3, 0, true); // static dot section symbol
        push_sym(b".weak.foo", 0x10, 1, 0, 2, 0, true); // weak linker alias
        push_sym(b"undef_fn", 0, 0, 0x20, 2, 0, false); // undefined external
        // Out-of-bounds offset in .text:
        push_sym(b"oob_func", 0x5000, 1, 0x20, 2, 0, false);
        // IAT slot duplicate / boundary at an existing import slot:
        let iat_off = (iat_slot - rdata.addr) as u32;
        push_sym(b"__IAT_start__", iat_off, 2, 0, 2, 0, true);

        // Boundary markers placed BEFORE real symbols at offset 0 (must not steal labels or seed code):
        push_sym(b"runtime.text", 0, 1, 0x20, 3, 0, true);
        push_sym(b"runtime.etext", 0x40, 1, 0x20, 3, 0, true);
        push_sym(b"__data_start__", 0x120, 2, 0, 2, 0, true);

        // Real function & data symbols:
        push_sym(b"mainCRTStartup", 0, 1, 0x20, 2, 1, true); // entry point + aux
        push_sym(b"static_helper_fn", 0x30, 1, 0x20, 3, 1, true); // static function + aux
        push_sym(b"global_cfg", 0x120, 2, 0, 2, 0, true); // file-backed object at same addr as __data_start__
        push_sym(b".refptr.ext_var", 0x128, 2, 0, 2, 0, true); // MinGW external refptr slot
        push_sym(b"eightchr", 0x240, 2, 0, 3, 0, false); // exact 8-byte inline name in zero-filled BSS tail

        let str_len = strtab.len() as u32;
        put_u32(&mut strtab, 0, str_len);

        let sym_ptr = image.len() as u32;
        let sym_count = records.len() as u32;
        put_u32(&mut image, pe + 12, sym_ptr);
        put_u32(&mut image, pe + 16, sym_count);
        for r in &records {
            image.extend_from_slice(r);
        }
        image.extend_from_slice(&strtab);

        let bin = Binary::load("mingw_test.exe", image, &LoadOptions::default()).unwrap();
        let find = |n: &str| bin.symbols.iter().find(|s| s.name == n);

        assert_eq!(
            find("mainCRTStartup").map(|s| (s.addr, s.kind)),
            Some((text.addr, SymbolKind::Function))
        );
        assert_eq!(
            find("static_helper_fn").map(|s| (s.addr, s.kind)),
            Some((text.addr + 0x30, SymbolKind::Function))
        );
        assert_eq!(
            find("global_cfg").map(|s| (s.addr, s.kind)),
            Some((rdata.addr + 0x120, SymbolKind::Object))
        );
        assert_eq!(
            find(".refptr.ext_var").map(|s| (s.addr, s.kind)),
            Some((rdata.addr + 0x128, SymbolKind::Object))
        );
        assert_eq!(
            find("eightchr").map(|s| (s.addr, s.kind)),
            Some((rdata.addr + 0x240, SymbolKind::Object))
        );
        assert_eq!(
            find("runtime.text").map(|s| s.kind),
            Some(SymbolKind::Other)
        );
        assert_eq!(
            find("runtime.etext").map(|s| s.kind),
            Some(SymbolKind::Other)
        );
        assert_eq!(
            find("__data_start__").map(|s| s.kind),
            Some(SymbolKind::Other)
        );

        for filtered in [
            ".file",
            ".text",
            ".rdata$zzz",
            ".weak.foo",
            "undef_fn",
            "oob_func",
            "__IAT_start__",
        ] {
            assert!(find(filtered).is_none(), "unexpected symbol `{filtered}`");
        }

        let prog = Program::analyze(bin).unwrap();
        // Real COFF function names win over synthetic `entry` and boundary `runtime.text`.
        assert_eq!(prog.functions[&text.addr].name, "mainCRTStartup");
        assert_eq!(prog.functions[&(text.addr + 0x30)].name, "static_helper_fn");
        // `runtime.etext` is not disassembled as a function.
        assert!(!prog.functions.contains_key(&(text.addr + 0x40)));
        // Real data symbol wins over `__data_start__` at the same address, and IAT keeps `__imp_`.
        assert_eq!(
            prog.labels.get(&(rdata.addr + 0x120)).map(String::as_str),
            Some("global_cfg")
        );
        assert_eq!(
            prog.labels.get(&(rdata.addr + 0x240)).map(String::as_str),
            Some("eightchr")
        );
        let expected_imp = format!("__imp_{iat_name}");
        assert_eq!(
            prog.labels.get(&iat_slot).map(String::as_str),
            Some(expected_imp.as_str())
        );
    }
}
