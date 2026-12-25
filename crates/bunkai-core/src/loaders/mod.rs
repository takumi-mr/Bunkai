//! Built-in file format loaders.

pub mod dex;
pub mod elf;
pub mod java;
pub mod macho;
pub mod pe;
pub mod raw;
pub mod wasm;

use crate::loader::*;
use crate::plugin::PluginRegistry;

pub(crate) fn register(r: &mut PluginRegistry) {
    r.add_loader(elf::ElfLoader);
    r.add_loader(pe::PeLoader);
    r.add_loader(java::ClassLoader);
    r.add_loader(dex::DexLoader);
    r.add_loader(dex::ApkLoader);
    r.add_loader(java::JarLoader);
    r.add_loader(macho::MachOLoader);
    r.add_loader(wasm::WasmLoader);
}

pub(crate) fn empty(
    path: &str,
    format: Format,
    arch: Arch,
    endian: Endian,
    bits: u32,
    entry: u64,
) -> Binary {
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
            search_paths: vec![],
            reexports: vec![],
        },
        symbol_versions: vec![],
        toolchain: Default::default(),
        sections: vec![],
        symbols: vec![],
        imports: vec![],
        got: Default::default(),
        got_imports: Default::default(),
        thread_data: Default::default(),
        resolvers: Default::default(),
        rebases: Default::default(),
        exports: vec![],
        debug: Default::default(),
        data: vec![],
        arm_modes: vec![],
        handlers: vec![],
        jvm: None,
        dex: None,
        wasm: None,
    }
}
