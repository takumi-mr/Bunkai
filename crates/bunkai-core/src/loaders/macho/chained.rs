//! LC_DYLD_CHAINED_FIXUPS for little-endian Mach-O with 64-bit generic pointers.

use crate::loader::{Binary, Import};
use goblin::mach::{MachO, load_command::CommandVariant};
use std::collections::HashSet;

const PTR_64: u16 = 2;
const PTR_64_OFFSET: u16 = 6;

pub(super) fn apply(binary: &mut Binary, macho: &MachO, data: &[u8]) {
    if !macho.is_64 || !macho.little_endian {
        return;
    }
    let Some(payload) = macho.load_commands.iter().find_map(|command| {
        let CommandVariant::DyldChainedFixups(command) = command.command else {
            return None;
        };
        region(data, command.dataoff as usize, command.datasize as usize)
    }) else {
        return;
    };
    if u32_at(payload, 0) != Some(0) {
        return;
    }
    let Some(starts) = u32_at(payload, 4).and_then(|off| payload.get(off as usize..)) else {
        return;
    };
    let Some(segment_count) = u32_at(starts, 0) else {
        return;
    };
    let import = Imports::parse(payload, &macho.libs);
    let mut imported_slots: HashSet<_> = binary.imports.iter().map(|i| i.slot).collect();
    for (index, segment) in macho
        .segments
        .iter()
        .take(segment_count as usize)
        .enumerate()
    {
        let Some(offset) = u32_at(starts, 4 + index * 4).filter(|&offset| offset != 0) else {
            continue;
        };
        let offset = offset as usize;
        let Some(info) =
            u32_at(starts, offset).and_then(|size| region(starts, offset, size as usize))
        else {
            continue;
        };
        let Some(format @ (PTR_64 | PTR_64_OFFSET)) = u16_at(info, 6) else {
            continue;
        };
        if u64_at(info, 8) != segment.vmaddr.checked_sub(binary.info.base) {
            continue;
        }
        let Ok(file_offset) = usize::try_from(segment.fileoff) else {
            continue;
        };
        let Ok(file_size) = usize::try_from(segment.filesize) else {
            continue;
        };
        let Some(bytes) = region(data, file_offset, file_size) else {
            continue;
        };
        for_each_fixup(info, bytes, |offset, word| {
            let Some(slot) = segment.vmaddr.checked_add(offset as u64) else {
                return;
            };
            if word >> 63 == 1 {
                let ordinal = (word & 0xff_ffff) as usize;
                if let Some((name, library)) = import.as_ref().and_then(|table| table.get(ordinal))
                    && imported_slots.insert(slot)
                {
                    binary.imports.push(Import {
                        name: name.to_owned(),
                        library: library.to_owned(),
                        slot,
                        stub: None,
                    });
                }
            } else {
                let target = word & 0xf_ffff_ffff | ((word >> 36) & 0xff) << 56;
                let target = if format == PTR_64_OFFSET {
                    binary.info.base.checked_add(target)
                } else {
                    Some(target)
                };
                if let Some(target) = target {
                    binary.rebases.insert(slot, target);
                }
            }
        });
    }
}

fn for_each_fixup(info: &[u8], bytes: &[u8], mut visit: impl FnMut(usize, u64)) {
    let Some(page_size) = u16_at(info, 4).filter(|&size| size != 0).map(usize::from) else {
        return;
    };
    let Some(page_count) = u16_at(info, 20).map(usize::from) else {
        return;
    };
    let Some(starts) = region(info, 22, page_count * 2) else {
        return;
    };
    let (starts, _) = starts.as_chunks::<2>();
    for (index, (page, start)) in bytes
        .chunks(page_size)
        .zip(starts.iter().copied())
        .enumerate()
    {
        let start = u16::from_le_bytes(start);
        // Multi-start pages are used by formats with shorter chain distances.
        if start & 0x8000 != 0 {
            continue;
        }
        let mut offset = usize::from(start);
        while let Some(word) = u64_at(page, offset) {
            visit(index * page_size + offset, word);
            let next = ((word >> 51) & 0xfff) as usize;
            if next == 0 {
                break;
            }
            offset += next * 4;
        }
    }
}

struct Imports<'a> {
    entries: &'a [u8],
    symbols: &'a [u8],
    libraries: &'a [&'a str],
    stride: usize,
}

impl<'a> Imports<'a> {
    fn parse(payload: &'a [u8], libraries: &'a [&'a str]) -> Option<Self> {
        let imports = u32_at(payload, 8)? as usize;
        let symbols = u32_at(payload, 12)? as usize;
        let count = u32_at(payload, 16)? as usize;
        let stride = match u32_at(payload, 20)? {
            1 => 4,
            2 => 8,
            3 => 16,
            _ => return None,
        };
        if u32_at(payload, 24)? != 0 {
            return None; // Compressed symbol pools.
        }
        Some(Self {
            entries: region(payload, imports, count.checked_mul(stride)?)?,
            symbols: payload.get(symbols..)?,
            libraries,
            stride,
        })
    }

    fn get(&self, index: usize) -> Option<(&str, &str)> {
        let offset = index.checked_mul(self.stride)?;
        let (ordinal, name_offset) = if self.stride == 16 {
            let word = u64_at(self.entries, offset)?;
            (word as u16, (word >> 32) as usize)
        } else {
            let word = u32_at(self.entries, offset)?;
            let ordinal = (word & 0xff) as u16;
            let ordinal = if ordinal > 0xf0 {
                ordinal | 0xff00
            } else {
                ordinal
            };
            (ordinal, (word >> 9) as usize)
        };
        let library = match ordinal {
            0xffff => "main executable",
            0xfffe => "flat lookup",
            0xfffd => "weak lookup",
            _ => *self.libraries.get(usize::from(ordinal))?,
        };
        let name = std::ffi::CStr::from_bytes_until_nul(self.symbols.get(name_offset..)?).ok()?;
        Some((name.to_str().ok()?, library))
    }
}

fn region(bytes: &[u8], start: usize, size: usize) -> Option<&[u8]> {
    bytes.get(start..start.checked_add(size)?)
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        region(bytes, offset, 2)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        region(bytes, offset, 4)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        region(bytes, offset, 8)?.try_into().ok()?,
    ))
}
