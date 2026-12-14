//! LC_DYLD_CHAINED_FIXUPS for little-endian Mach-O user-space images.

use crate::loader::{Binary, Import};
use goblin::mach::{MachO, load_command::CommandVariant};
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Eq)]
enum PointerFormat {
    Arm64e,
    Generic64,
    Generic32,
    Generic64Offset,
    Arm64eUserland,
    Arm64eUserland24,
}

enum Fixup {
    Bind(usize),
    Rebase(u64),
}

impl PointerFormat {
    fn parse(format: u16, is_64: bool) -> Option<Self> {
        match (format, is_64) {
            (1, true) => Some(Self::Arm64e),
            (2, true) => Some(Self::Generic64),
            (3, false) => Some(Self::Generic32),
            (6, true) => Some(Self::Generic64Offset),
            (9, true) => Some(Self::Arm64eUserland),
            (12, true) => Some(Self::Arm64eUserland24),
            _ => None,
        }
    }

    fn next(self, word: u64) -> usize {
        match self {
            Self::Generic32 => ((word >> 26) & 0x1f) as usize * 4,
            Self::Generic64 | Self::Generic64Offset => ((word >> 51) & 0xfff) as usize * 4,
            _ => ((word >> 51) & 0x7ff) as usize * 8,
        }
    }

    fn decode(self, word: u64, base: u64, max_valid_pointer: u32) -> Option<Fixup> {
        let target = match self {
            Self::Generic32 => {
                if word >> 31 != 0 {
                    return Some(Fixup::Bind((word & 0xf_ffff) as usize));
                }
                let target = word & 0x3ff_ffff;
                // A chain can pass through encoded non-pointer data.
                (max_valid_pointer == 0 || target <= u64::from(max_valid_pointer))
                    .then_some(target)?
            }
            Self::Generic64 | Self::Generic64Offset => {
                if word >> 63 != 0 {
                    return Some(Fixup::Bind((word & 0xff_ffff) as usize));
                }
                let target = word & 0xf_ffff_ffff;
                let high = ((word >> 36) & 0xff) << 56;
                if self == Self::Generic64Offset {
                    base.checked_add(target)? | high
                } else {
                    target | high
                }
            }
            _ => {
                if word & (1 << 62) != 0 {
                    let mask = if self == Self::Arm64eUserland24 {
                        0xff_ffff
                    } else {
                        0xffff
                    };
                    return Some(Fixup::Bind((word & mask) as usize));
                }
                if word >> 63 != 0 {
                    // An authenticated rebase records a runtime offset and PAC metadata.
                    base.checked_add(word & 0xffff_ffff)?
                } else {
                    let target = word & 0x7ff_ffff_ffff;
                    let high = ((word >> 43) & 0xff) << 56;
                    if self == Self::Arm64e {
                        target | high
                    } else {
                        base.checked_add(target)? | high
                    }
                }
            }
        };
        Some(Fixup::Rebase(target))
    }
}

pub(super) fn apply(binary: &mut Binary, macho: &MachO, data: &[u8]) {
    if !macho.little_endian {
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
        let Some(format) = u16_at(info, 6).and_then(|f| PointerFormat::parse(f, macho.is_64))
        else {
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
        let max_valid_pointer = u32_at(info, 16).unwrap_or_default();
        for_each_fixup(info, bytes, format, |offset, word| {
            let Some(slot) = segment.vmaddr.checked_add(offset as u64) else {
                return;
            };
            match format.decode(word, binary.info.base, max_valid_pointer) {
                Some(Fixup::Bind(ordinal)) => {
                    if let Some((name, library)) =
                        import.as_ref().and_then(|table| table.get(ordinal))
                        && imported_slots.insert(slot)
                    {
                        binary.imports.push(Import {
                            name: name.to_owned(),
                            library: library.to_owned(),
                            slot,
                            stub: None,
                        });
                    }
                }
                Some(Fixup::Rebase(target)) => {
                    binary.rebases.insert(slot, target);
                }
                None => {}
            }
        });
    }
}

fn for_each_fixup(
    info: &[u8],
    bytes: &[u8],
    format: PointerFormat,
    mut visit: impl FnMut(usize, u64),
) {
    let Some(page_size) = u16_at(info, 4).filter(|&size| size != 0).map(usize::from) else {
        return;
    };
    let Some(page_count) = u16_at(info, 20).map(usize::from) else {
        return;
    };
    let (starts, _) = info[22..].as_chunks::<2>();
    if starts.len() < page_count {
        return;
    }
    for (index, page) in bytes.chunks(page_size).take(page_count).enumerate() {
        let start = u16::from_le_bytes(starts[index]);
        let mut walk = |offset: u16| {
            let mut offset = usize::from(offset);
            while let Some(word) = if format == PointerFormat::Generic32 {
                u32_at(page, offset).map(u64::from)
            } else {
                u64_at(page, offset)
            } {
                visit(index * page_size + offset, word);
                let next = format.next(word);
                if next == 0 {
                    break;
                }
                offset += next;
            }
        };
        if start & 0x8000 == 0 {
            walk(start);
        } else if format == PointerFormat::Generic32 && start != 0xffff {
            let overflow = usize::from(start & 0x7fff);
            if let Some(extra) = starts.get(overflow..).filter(|_| overflow >= page_count) {
                let mut previous = None;
                for &start in extra {
                    let start = u16::from_le_bytes(start);
                    let offset = start & 0x7fff;
                    if previous.is_some_and(|prior| prior >= offset)
                        || usize::from(offset) >= page.len()
                    {
                        break;
                    }
                    walk(offset);
                    previous = Some(offset);
                    if start & 0x8000 != 0 {
                        break;
                    }
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm64e_distinguishes_authenticated_rebases_from_binds() {
        let format = PointerFormat::Arm64eUserland24;
        let base = 0x1_0000_0000;
        let auth = 1 << 63;
        let bind = 1 << 62;
        let rebase = auth | (3 << 51) | (0xa5a5 << 32) | 0x1234;
        assert!(matches!(
            format.decode(rebase, base, 0),
            Some(Fixup::Rebase(0x1_0000_1234))
        ));
        assert_eq!(format.next(rebase), 24);
        assert!(matches!(
            format.decode(auth | bind | 0x90_abcd, base, 0),
            Some(Fixup::Bind(0x90_abcd))
        ));
        assert!(matches!(
            PointerFormat::Arm64e.decode(0x1_0000_1234, base, 0),
            Some(Fixup::Rebase(0x1_0000_1234))
        ));
        assert!(matches!(
            format.decode((0xa5 << 43) | 0x1234, base, 0),
            Some(Fixup::Rebase(0xa500_0001_0000_1234))
        ));
    }

    #[test]
    fn walks_32_bit_multi_start_pages_through_non_pointer_data() {
        let mut info = [0; 28];
        for (offset, value) in [(4, 32u16), (20, 1), (22, 0x8001), (24, 4), (26, 0x8010)] {
            info[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        let mut page = [0; 32];
        for (offset, value) in [(4, (1u32 << 26) | 0x3200), (8, 0x1234), (16, (1 << 31) | 5)] {
            page[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        let format = PointerFormat::Generic32;
        let mut fixups = Vec::new();
        for_each_fixup(&info, &page, format, |offset, word| {
            fixups.push((offset, format.decode(word, 0, 0x3000)));
        });
        assert!(matches!(
            fixups.as_slice(),
            [
                (4, None),
                (8, Some(Fixup::Rebase(0x1234))),
                (16, Some(Fixup::Bind(5)))
            ]
        ));
    }
}
