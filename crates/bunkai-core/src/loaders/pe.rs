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
        Ok(load_pe(path, &p))
    }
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
