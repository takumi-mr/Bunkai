//! Match external debug metadata to the original image.

use super::{DebugInfo, pdb_reader::read_pdb};

pub(crate) fn read_companion(
    binary: &crate::loader::Binary,
    bytes: &[u8],
) -> Result<DebugInfo, crate::loader::LoadError> {
    use crate::loader::{Format, LoadError};
    use crate::loaders::{elf, macho};

    let mismatch = || LoadError("debug file does not match the binary".into());
    let debug = match binary.info.format {
        Format::Elf => {
            let image = goblin::elf::Elf::parse(&binary.data)?;
            let companion = goblin::elf::Elf::parse(bytes)?;
            if image.header.e_machine != companion.header.e_machine
                || image.is_64 != companion.is_64
                || image.little_endian != companion.little_endian
            {
                return Err(mismatch());
            }
            let same_id = elf_build_id(&image, &binary.data)
                .is_some_and(|id| elf_build_id(&companion, bytes) == Some(id));
            if !same_id && !elf_debuglink_matches(&image, &binary.data, bytes) {
                return Err(mismatch());
            }
            elf::dwarf(&companion, bytes)
        }
        Format::MachO => {
            let image = macho_images(&binary.data)?
                .into_iter()
                .min_by_key(|(m, _)| !m.is_64)
                .ok_or_else(mismatch)?
                .0;
            let uuid = mach_uuid(&image).ok_or_else(mismatch)?;
            let (companion, slice) = macho_images(bytes)?
                .into_iter()
                .find(|(m, _)| {
                    m.header.cputype() == image.header.cputype() && mach_uuid(m) == Some(uuid)
                })
                .ok_or_else(mismatch)?;
            macho::dwarf(&companion, slice)
        }
        Format::Pe => {
            let image = goblin::pe::PE::parse(&binary.data)?;
            let rsds = image
                .debug_data
                .as_ref()
                .and_then(|d| d.codeview_pdb70_debug_info.as_ref())
                .ok_or_else(mismatch)?;
            read_pdb(bytes, image.image_base, rsds)
                .map_err(|error| LoadError(format!("PDB: {error}")))?
                .ok_or_else(mismatch)?
        }
        _ => {
            return Err(LoadError(
                "this binary format does not support debug companions".into(),
            ));
        }
    };
    if debug.functions.is_empty() && debug.lines.is_empty() {
        return Err(LoadError(
            "debug companion has no readable functions or source locations".into(),
        ));
    }
    Ok(debug)
}

fn elf_build_id<'a>(elf: &goblin::elf::Elf<'a>, data: &'a [u8]) -> Option<&'a [u8]> {
    elf.iter_note_sections(data, Some(".note.gnu.build-id"))
        .into_iter()
        .flatten()
        .chain(elf.iter_note_headers(data).into_iter().flatten())
        .filter_map(Result::ok)
        .find(|note| note.name == "GNU" && note.n_type == 3)
        .map(|note| note.desc)
}

fn elf_debuglink_matches(elf: &goblin::elf::Elf<'_>, image: &[u8], companion: &[u8]) -> bool {
    let checksum = (|| {
        let sh = elf
            .section_headers
            .iter()
            .find(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".gnu_debuglink"))?;
        let start = usize::try_from(sh.sh_offset).ok()?;
        let section = image.get(start..start.checked_add(usize::try_from(sh.sh_size).ok()?)?)?;
        let end = section.iter().position(|&b| b == 0)?;
        let offset = (end + 1).next_multiple_of(4);
        let word = section.get(offset..)?.get(..4)?.try_into().ok()?;
        Some(if elf.little_endian {
            u32::from_le_bytes(word)
        } else {
            u32::from_be_bytes(word)
        })
    })();
    checksum.is_some_and(|expected| {
        let mut crc = flate2::Crc::new();
        crc.update(companion);
        crc.sum() == expected
    })
}

fn macho_images(
    data: &[u8],
) -> Result<Vec<(goblin::mach::MachO<'_>, &[u8])>, crate::loader::LoadError> {
    use goblin::mach::{Mach, SingleArch};
    match Mach::parse(data)? {
        Mach::Binary(image) => Ok(vec![(image, data)]),
        Mach::Fat(fat) => Ok(fat
            .iter_arches()
            .enumerate()
            .filter_map(|(index, arch)| {
                let arch = arch.ok()?;
                let SingleArch::MachO(image) = fat.get(index).ok()? else {
                    return None;
                };
                Some((image, arch.slice(data)))
            })
            .collect()),
    }
}

fn mach_uuid(image: &goblin::mach::MachO<'_>) -> Option<[u8; 16]> {
    use goblin::mach::load_command::CommandVariant;
    image
        .load_commands
        .iter()
        .find_map(|entry| match entry.command {
            CommandVariant::Uuid(command) => Some(command.uuid),
            _ => None,
        })
}
