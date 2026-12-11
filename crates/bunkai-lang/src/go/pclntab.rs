use bunkai_core::{Binary, Format};

pub(super) fn is_pclntab_section(name: &str) -> bool {
    matches!(name, ".gopclntab" | "__gopclntab") || name.ends_with(".__gopclntab")
}

/// One function in Go's runtime table.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PcFunc {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    /// Argument and result area in bytes. Negative values mean the size is unknown.
    pub args: i32,
}

fn tables(bin: &Binary) -> impl Iterator<Item = &[u8]> {
    let sections = bin
        .sections
        .iter()
        .filter(|s| is_pclntab_section(&s.name))
        .filter_map(|s| bin.bytes_at(s.addr));
    let pe = [
        ("runtime.pclntab", "runtime.epclntab"),
        ("pclntab", "epclntab"),
    ]
    .into_iter()
    .filter(move |_| bin.info.format == Format::Pe)
    .filter_map(|(start, end)| pe_table(bin, start, end));
    sections.chain(pe)
}

pub(super) fn read(bin: &Binary) -> Vec<PcFunc> {
    tables(bin).find_map(parse).unwrap_or_default()
}

pub(super) fn magic(bin: &Binary) -> Option<u64> {
    tables(bin).find_map(|data| header(data).map(|(magic, ..)| magic))
}

fn pe_table<'a>(bin: &'a Binary, start: &str, end: &str) -> Option<&'a [u8]> {
    let start = bin.symbols.iter().find(|s| s.name == start)?.addr;
    let data = bin.bytes_at(start)?;
    match bin.symbols.iter().find(|s| s.name == end) {
        Some(end) => {
            let size = usize::try_from(end.addr.checked_sub(start)?).ok()?;
            data.get(..size)
        }
        None => Some(data),
    }
}

fn uint_at(data: &[u8], offset: usize, size: usize, big: bool) -> Option<u64> {
    let src = data.get(offset..)?.get(..size)?;
    let mut word = [0; 8];
    if big {
        word[8 - size..].copy_from_slice(src);
        Some(u64::from_be_bytes(word))
    } else {
        word[..size].copy_from_slice(src);
        Some(u64::from_le_bytes(word))
    }
}

fn header(data: &[u8]) -> Option<(u64, usize, bool)> {
    let big = *data.first()? == 0xff;
    let magic = uint_at(data, 0, 4, big)?;
    if data.get(4..6)? != [0, 0] || !matches!(data.get(6)?, 1 | 2 | 4) {
        return None;
    }
    let ptr = *data.get(7)? as usize;
    if !matches!(ptr, 4 | 8)
        || !matches!(magic, 0xffff_fffb | 0xffff_fffa | 0xffff_fff0 | 0xffff_fff1)
    {
        return None;
    }
    Some((magic, ptr, big))
}

fn parse(data: &[u8]) -> Option<Vec<PcFunc>> {
    let (magic, ptr, big) = header(data)?;
    let word = |i: usize| uint_at(data, 8 + i * ptr, ptr, big);
    let offset = |i| usize::try_from(word(i)?).ok();
    let count = offset(0)?;

    // In 1.2-1.15, the index follows nfunc and both kinds of offsets are relative
    // to the header. Newer tables have separate name and function data offsets.
    let (text_start, names, records, index, field) = match magic {
        0xffff_fffb => (0, data, data, data.get(8 + ptr..)?, ptr),
        0xffff_fffa => {
            let records = data.get(offset(6)?..)?;
            (0, data.get(offset(2)?..)?, records, records, ptr)
        }
        0xffff_fff0 | 0xffff_fff1 => {
            let records = data.get(offset(7)?..)?;
            (word(2)?, data.get(offset(3)?..)?, records, records, 4)
        }
        _ => return None,
    };

    // Each (PC, function offset) pair is followed by the next PC, including
    // the terminal PC that bounds the last function.
    let stride = 2 * field;
    let end_pc = count.checked_mul(stride)?;
    let index = index.get(..end_pc.checked_add(field)?)?;
    let mut funcs = Vec::new();
    for row in (0..end_pc).step_by(stride) {
        let pc = uint_at(index, row, field, big)?;
        let next_pc = uint_at(index, row + stride, field, big)?;
        let record = uint_at(index, row + field, field, big)?;
        // Go's pre-1.18 linker can put an all-ones offset in a gap between code sections.
        if record == u64::MAX || (field == 4 && record == u64::from(u32::MAX)) {
            continue;
        }
        let record = records.get(usize::try_from(record).ok()?..)?;
        let name_offset = usize::try_from(uint_at(record, field, 4, big)?).ok()?;
        let args = uint_at(record, field + 4, 4, big)? as i32;
        let name = names.get(name_offset..)?;
        let len = name.iter().position(|&byte| byte == 0)?;
        let Ok(name) = std::str::from_utf8(&name[..len]) else {
            continue;
        };
        if !name.is_empty() {
            funcs.push(PcFunc {
                name: name.to_owned(),
                addr: text_start.checked_add(pc)?,
                size: next_pc.checked_sub(pc)?,
                args,
            });
        }
    }
    Some(funcs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bunkai_core::LoadOptions;
    use bunkai_core::loader::SymbolKind;

    fn put(data: &mut [u8], offset: usize, size: usize, value: u64, big: bool) {
        if big {
            data[offset..offset + size].copy_from_slice(&value.to_be_bytes()[8 - size..]);
        } else {
            data[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
        }
    }

    fn table(magic: u64, ptr: usize, big: bool, text: u64, gap: bool) -> Vec<u8> {
        let legacy = magic == 0xffff_fffb;
        let relative = matches!(magic, 0xffff_fff0 | 0xffff_fff1);
        let field = if relative { 4 } else { ptr };
        let header = 8 + ptr
            * if legacy {
                1
            } else if relative {
                8
            } else {
                7
            };
        let names = if legacy { 128 } else { header };
        let index = if legacy { header } else { names + 32 };
        let first = index + 7 * field + 4;
        let second = first + field + 8;
        let mut data = vec![0; 192.max(second + field + 8)];
        put(&mut data, 0, 4, magic, big);
        data[6] = 1;
        data[7] = ptr as u8;
        put(&mut data, 8, ptr, if gap { 3 } else { 2 }, big);
        if relative {
            put(&mut data, 8 + 2 * ptr, ptr, text, big);
            put(&mut data, 8 + 3 * ptr, ptr, names as u64, big);
            put(&mut data, 8 + 7 * ptr, ptr, index as u64, big);
        } else if !legacy {
            put(&mut data, 8 + 2 * ptr, ptr, names as u64, big);
            put(&mut data, 8 + 6 * ptr, ptr, index as u64, big);
        }
        let base = if relative { 0 } else { text };
        let record_base = if legacy { 0 } else { index };
        let offset = |n| (n - record_base) as u64;
        let fields = if gap {
            vec![
                base,
                offset(first),
                base + 16,
                u64::MAX,
                base + 32,
                offset(second),
                base + 48,
            ]
        } else {
            vec![base, offset(first), base + 32, offset(second), base + 48]
        };
        for (i, value) in fields.into_iter().enumerate() {
            put(&mut data, index + i * field, field, value, big);
        }
        let labels = b"main.main\0main.run\0";
        data[names..names + labels.len()].copy_from_slice(labels);
        let name_base = if legacy { 0 } else { names };
        put(&mut data, first, field, base, big);
        put(&mut data, first + field, 4, (names - name_base) as u64, big);
        put(&mut data, first + field + 4, 4, ptr as u64, big);
        put(&mut data, second, field, base + 32, big);
        put(
            &mut data,
            second + field,
            4,
            (names - name_base + 10) as u64,
            big,
        );
        put(&mut data, second + field + 4, 4, 0x8000_0000, big);
        data
    }

    #[test]
    fn reads_supported_layouts_in_both_byte_orders() {
        for magic in [0xffff_fffb, 0xffff_fffa, 0xffff_fff0, 0xffff_fff1] {
            for big in [false, true] {
                for ptr in [4, 8] {
                    let start = if big && ptr == 8 {
                        0x1_0040_1000
                    } else {
                        0x40_1000
                    };
                    let gap = magic == 0xffff_fffb;
                    let funcs = parse(&table(magic, ptr, big, start, gap)).unwrap();
                    assert_eq!(
                        funcs,
                        [
                            PcFunc {
                                name: "main.main".into(),
                                addr: start,
                                size: if gap { 16 } else { 32 },
                                args: ptr as i32,
                            },
                            PcFunc {
                                name: "main.run".into(),
                                addr: start + 32,
                                size: 16,
                                args: i32::MIN,
                            },
                        ],
                        "magic={magic:#x}, big={big}, ptr={ptr}",
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_truncated_or_overflowing_tables() {
        let table = table(0xffff_fff1, 8, false, 0x40_1000, false);
        for size in 0..80 {
            assert!(parse(&table[..size]).is_none());
        }
        for offset in [8, 8 + 3 * 8, 8 + 7 * 8] {
            let mut corrupt = table.clone();
            put(&mut corrupt, offset, 8, u64::MAX, false);
            assert!(parse(&corrupt).is_none());
        }
    }

    #[test]
    fn recovers_names_from_pe_coff_symbols() {
        let sample = include_bytes!("../../../../samples/hello.exe");
        let original = Binary::load("hello.exe", sample.to_vec(), &LoadOptions::default()).unwrap();
        let text = original
            .sections
            .iter()
            .find(|s| s.name == ".text")
            .unwrap();
        let rdata_index = original
            .sections
            .iter()
            .position(|s| s.name == ".rdata")
            .unwrap();
        let rdata = &original.sections[rdata_index];
        let pe = u32::from_le_bytes(sample[0x3c..0x40].try_into().unwrap()) as usize;
        let optional_size =
            u16::from_le_bytes(sample[pe + 20..pe + 22].try_into().unwrap()) as usize;
        let section_header = pe + 24 + optional_size + rdata_index * 40;
        let table_offset = 0x100;
        let contents = table(0xffff_fffb, 8, false, text.addr, false);
        let end = table_offset + contents.len();
        let start_file = rdata.file_offset as usize + table_offset;
        assert!(rdata.size <= table_offset as u64);
        assert!(end <= 0x200);

        for (start_name, end_name, file_positions) in [
            ("runtime.pclntab", "runtime.epclntab", false),
            ("pclntab", "epclntab", false),
            ("pclntab", "epclntab", true),
        ] {
            let mut image = sample.to_vec();
            put(&mut image, section_header + 8, 4, end as u64, false);
            image[start_file..start_file + contents.len()].copy_from_slice(&contents);
            let coff = image.len();
            put(&mut image, pe + 12, 4, coff as u64, false);
            // Malformed long-name offset followed by an auxiliary record, then both markers.
            put(&mut image, pe + 16, 4, 4, false);
            image.resize(coff + 4 * 18, 0);
            put(&mut image, coff + 12, 2, (rdata_index + 1) as u64, false);
            image[coff + 17] = 1;
            let mut strings = vec![0; 4];
            for (i, (name, value)) in [(start_name, table_offset), (end_name, end)]
                .into_iter()
                .enumerate()
            {
                let record = coff + (i + 2) * 18;
                if name.len() <= 8 {
                    image[record..record + name.len()].copy_from_slice(name.as_bytes());
                } else {
                    put(&mut image, record + 4, 4, strings.len() as u64, false);
                    strings.extend(name.bytes().chain([0]));
                }
                let value = value as u64 + if file_positions { rdata.file_offset } else { 0 };
                put(&mut image, record + 8, 4, value, false);
                put(&mut image, record + 12, 2, (rdata_index + 1) as u64, false);
                image[record + 16] = 3; // IMAGE_SYM_CLASS_STATIC
            }
            let string_size = strings.len() as u64;
            put(&mut strings, 0, 4, string_size, false);
            image.extend(strings);
            let mut bin = Binary::load("test.exe", image, &LoadOptions::default()).unwrap();
            assert_eq!(read(&bin).len(), 2);
            assert_eq!(crate::recover_symbols(&mut bin), 1); // The PE entry name wins.
            assert!(bin.symbols.iter().any(|s| {
                s.name == "main.run" && s.addr == text.addr + 32 && s.kind == SymbolKind::Function
            }));
            assert!(
                bin.symbols.iter().any(|s| {
                    s.name == start_name && s.addr == rdata.addr + table_offset as u64
                })
            );
        }
    }
}
