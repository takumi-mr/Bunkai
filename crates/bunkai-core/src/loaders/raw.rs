//! Raw code images (no container format).

use crate::loader::*;

/// Map `data` at `base` as one RWX section. `data` itself is attached by the registry.
pub fn load_raw(path: &str, data: &[u8], arch: Arch, bits: u32, base: u64, big: bool) -> Binary {
    let len = data.len() as u64;
    Binary {
        info: BinaryInfo {
            path: path.into(),
            format: Format::Raw,
            arch,
            endian: if big { Endian::Big } else { Endian::Little },
            bits,
            entry: base,
            base,
            file_size: len,
            libraries: vec![],
            search_paths: vec![],
            reexports: vec![],
        },
        symbol_versions: vec![],
        toolchain: Default::default(),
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
