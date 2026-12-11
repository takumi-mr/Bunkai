use crate::{CompilerMetadata, Version, VersionEvidence};
use bunkai_core::{Binary, Endian, Program};

pub(super) const TOOLCHAIN: &str = "go/gc";

pub(super) fn compiler_metadata(p: &Program) -> CompilerMetadata {
    *p.artifacts
        .get_or_init_shared("go.compiler-metadata", || CompilerMetadata {
            toolchain: TOOLCHAIN,
            version: build_version(&p.bin)
                .map(VersionEvidence::Exact)
                .or_else(|| {
                    let (first, before) = match super::pclntab::magic(&p.bin)? {
                        0xffff_fffb => (2, Some(16)),
                        0xffff_fffa => (16, Some(18)),
                        0xffff_fff0 => (18, Some(20)),
                        0xffff_fff1 => (20, None),
                        _ => return None,
                    };
                    Some(VersionEvidence::Range {
                        first: Version::new(1, first, 0),
                        before: before.map(|minor| Version::new(1, minor, 0)),
                    })
                }),
        })
}

fn parse_version(version: &str) -> Option<Version> {
    let version = version.strip_prefix("devel ").unwrap_or(version);
    let version = version.strip_prefix("go")?;
    let number = |text: &str| {
        let length = text.bytes().take_while(u8::is_ascii_digit).count();
        text.get(..length)?.parse::<u32>().ok()
    };
    let mut parts = version.splitn(3, '.');
    let major = parts.next()?.parse().ok()?;
    let minor = number(parts.next()?)?;
    let patch = parts.next().and_then(number).unwrap_or(0);
    Some(Version::new(major, minor, patch))
}

fn build_version(bin: &Binary) -> Option<Version> {
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    bin.sections
        .iter()
        .filter(|s| {
            !s.exec
                && (s.write
                    || s.name.ends_with("go.buildinfo")
                    || s.name.ends_with("__go_buildinfo"))
        })
        .find_map(|section| {
            let data = bin.bytes_at(section.addr)?;
            for offset in data
                .windows(MAGIC.len())
                .enumerate()
                .filter_map(|(offset, window)| (window == MAGIC).then_some(offset))
            {
                if let Some(version) = version_at(bin, section.addr.checked_add(offset as u64)?) {
                    return Some(version);
                }
            }
            None
        })
}

fn version_at(bin: &Binary, header: u64) -> Option<Version> {
    let flags = bin.read(header.checked_add(14)?, 2)?;
    let &[ptr_size, encoding] = flags else {
        return None;
    };
    if encoding & 2 != 0 {
        let data = bin.read(header.checked_add(32)?, 130)?;
        // A version string is at most 128 bytes (the varint needs at most two).
        let first = *data.first()?;
        let (prefix, len) = if first < 128 {
            (1, usize::from(first))
        } else {
            (
                2,
                (usize::from(*data.get(1)?) << 7) | usize::from(first & 127),
            )
        };
        if len > 128 {
            return None;
        }
        return parse_version(std::str::from_utf8(data.get(prefix..prefix + len)?).ok()?);
    }
    if u32::from(ptr_size) * 8 != bin.info.bits
        || encoding != u8::from(bin.info.endian == Endian::Big)
    {
        return None;
    }
    let go_string = bin.read_ptr(header.checked_add(16)?)?;
    let start = bin.read_ptr(go_string)?;
    let len = bin.read_ptr(go_string.checked_add(u64::from(ptr_size))?)?;
    let len = usize::try_from(len).ok().filter(|n| *n <= 128)?;
    let bytes = bin.read(start, len)?;
    if bytes.len() != len {
        return None;
    }
    let version = std::str::from_utf8(bytes).ok()?;
    parse_version(version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Lang;
    use bunkai_core::loader::Section;
    use bunkai_core::{Arch, LoadOptions};

    #[test]
    fn distinguishes_go_116_from_go_117_using_the_version_blob() {
        for (version, stack) in [(b"go1.16.15", true), (b"go1.17.13", false)] {
            let base = 0x1000u64;
            let mut data = vec![0; 96];
            data[..14].copy_from_slice(b"\xff Go buildinf:");
            data[14] = 8;
            data[16..24].copy_from_slice(&(base + 32).to_le_bytes());
            data[32..40].copy_from_slice(&(base + 48).to_le_bytes());
            data[40..48].copy_from_slice(&(version.len() as u64).to_le_bytes());
            data[48..48 + version.len()].copy_from_slice(version);
            data[64..68].copy_from_slice(&0xffff_fffau32.to_le_bytes());
            data[70] = 1;
            data[71] = 8;
            let mut bin = Binary::load(
                "go.raw",
                data,
                &LoadOptions {
                    raw_arch: Some(Arch::X86_64),
                    raw_base: base,
                    ..Default::default()
                },
            )
            .unwrap();
            bin.sections = vec![
                Section {
                    name: ".go.buildinfo".into(),
                    addr: base,
                    size: 64,
                    file_offset: 0,
                    file_size: 64,
                    read: true,
                    write: false,
                    exec: false,
                },
                Section {
                    name: ".gopclntab".into(),
                    addr: base + 64,
                    size: 32,
                    file_offset: 64,
                    file_size: 32,
                    read: true,
                    write: false,
                    exec: false,
                },
            ];
            assert_eq!(
                super::super::Go
                    .abi(&Program::analyze(bin).unwrap())
                    .uses_go_stack(),
                stack
            );
        }
    }
}
