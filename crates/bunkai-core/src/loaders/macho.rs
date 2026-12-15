//! Mach-O loader (thin and fat/universal).

mod chained;

use super::empty;
use crate::loader::*;
use crate::plugin::{LoaderPlugin, PluginInfo, PluginKind};
use goblin::mach;

pub struct MachOLoader;

impl LoaderPlugin for MachOLoader {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(
            PluginKind::Loader,
            "macho",
            "Mach-O executables and universal (fat) binaries",
        )
    }
    fn probe(&self, data: &[u8]) -> bool {
        let Some(m) = data.get(..4) else { return false };
        let m = u32::from_be_bytes([m[0], m[1], m[2], m[3]]);
        // class files share the magic of universal binaries
        matches!(
            m,
            0xfeedface | 0xfeedfacf | 0xcefaedfe | 0xcffaedfe | 0xcafebabe | 0xbebafeca
        ) && !super::java::is_class(data)
    }
    fn load(&self, path: &str, data: &[u8]) -> Result<Binary, LoadError> {
        match mach::Mach::parse(data)? {
            mach::Mach::Binary(m) => Ok(load_macho(path, &m, data)),
            mach::Mach::Fat(fat) => {
                // Prefer a 64-bit slice (arm64 / x86_64), else the first Mach-O slice.
                let mut chosen: Option<(mach::fat::FatArch, mach::MachO)> = None;
                for (i, a) in fat.iter_arches().enumerate() {
                    let Ok(a) = a else { continue };
                    if let Ok(mach::SingleArch::MachO(m)) = fat.get(i) {
                        let better =
                            chosen.is_none() || m.is_64 && !chosen.as_ref().unwrap().1.is_64;
                        if better {
                            chosen = Some((a, m));
                        }
                    }
                }
                let (arch, m) =
                    chosen.ok_or_else(|| LoadError("fat binary has no Mach-O slice".into()))?;
                let mut b = load_macho(path, &m, arch.slice(data));
                for s in &mut b.sections {
                    if s.file_size > 0 {
                        s.file_offset += u64::from(arch.offset);
                    }
                }
                Ok(b)
            }
        }
    }
}

// ---------------------------------------------------------------- Mach-O

pub(crate) fn dwarf(m: &mach::MachO, data: &[u8]) -> crate::debuginfo::DebugInfo {
    let sections: Vec<_> = m
        .segments
        .iter()
        .filter(|s| s.name().ok() == Some("__DWARF"))
        .flat_map(|s| s.sections().unwrap_or_default())
        .map(|(section, _)| section)
        .collect();
    crate::debuginfo::read_dwarf(
        |name| {
            let name = name.strip_prefix('.')?;
            let s = sections.iter().find(|s| {
                s.name().ok().and_then(|n| n.strip_prefix("__")) == Some(name)
                    || (name == "debug_str_offsets" && s.name().ok() == Some("__debug_str_offs"))
            })?;
            let start = s.offset as usize;
            let end = start.checked_add(usize::try_from(s.size).ok()?)?;
            data.get(start..end).map(std::borrow::Cow::Borrowed)
        },
        m.little_endian,
    )
}

/// The install names that `LC_REEXPORT_DYLIB` commands name.
fn reexported_dylibs(m: &mach::MachO, data: &[u8]) -> Vec<String> {
    use mach::load_command::CommandVariant;
    m.load_commands
        .iter()
        .filter_map(|lc| {
            let CommandVariant::ReexportDylib(c) = &lc.command else {
                return None;
            };
            let start = lc.offset.checked_add(c.dylib.name as usize)?;
            let tail = data.get(start..)?;
            let end = tail.iter().position(|&b| b == 0)?;
            std::str::from_utf8(&tail[..end]).ok().map(str::to_string)
        })
        .collect()
}

fn load_macho(path: &str, m: &mach::MachO, data: &[u8]) -> Binary {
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
    b.info.search_paths = m.rpaths.iter().map(|s| s.to_string()).collect();
    b.info.reexports = reexported_dylibs(m, data);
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
    chained::apply(&mut b, m, data);
    if let Ok(exps) = m.exports() {
        for e in exps {
            let (addr, forwarder) = match &e.info {
                mach::exports::ExportInfo::Reexport {
                    lib,
                    lib_symbol_name,
                    ..
                } => {
                    let sym = lib_symbol_name.filter(|s| !s.is_empty()).unwrap_or(&e.name);
                    (0, Some(format!("{lib}!{sym}")))
                }
                _ => (b.info.base + e.offset, None),
            };
            b.exports.push(Export {
                name: e.name.clone(),
                addr,
                forwarder,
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
    b.apply_debug_info(dwarf(m, data));
    b
}
