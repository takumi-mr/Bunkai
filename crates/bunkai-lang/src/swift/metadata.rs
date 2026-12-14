use bunkai_core::loader::{Arch, Binary, Endian, Format, Symbol, SymbolKind};
use std::collections::HashSet;
use std::ffi::CStr;

const MODULE: u32 = 0;
const PROTOCOL: u32 = 3;
const CLASS: u32 = 16;
const STRUCT: u32 = 17;
const ENUM: u32 = 18;

pub(crate) fn metadata_symbols(bin: &Binary) -> Vec<Symbol> {
    if bin.info.format != Format::MachO
        || bin.info.endian != Endian::Little
        || !matches!(bin.info.arch, Arch::Arm64 | Arch::X86_64)
    {
        return Vec::new();
    }
    let mut symbols = Vec::new();
    for section in &bin.sections {
        let recover = match section.name.rsplit_once('.') {
            Some(("__TEXT", "__swift5_types")) => recover_type,
            Some(("__TEXT", "__swift5_proto")) => recover_conformance,
            _ => continue,
        };
        let Some(bytes) = bin.bytes_at(section.addr) else {
            continue;
        };
        for index in 0..bytes.len() / 4 {
            if let Some(record) = section.addr.checked_add((index * 4) as u64) {
                recover(bin, record, &mut symbols);
            }
        }
    }
    symbols
}

fn recover_type(bin: &Binary, record: u64, symbols: &mut Vec<Symbol>) -> Option<()> {
    let descriptor = type_record(bin, record)?;
    let name = context_name(bin, descriptor, 0)?;
    symbols.push(symbol(
        descriptor,
        format!("type descriptor for {name}"),
        SymbolKind::Object,
    ));
    // On x86-64 and arm64 Mach-O the compact access-function pointer is relative.
    if let Some(accessor) = descriptor
        .checked_add(12)
        .and_then(|field| relative(bin, field, 0))
        && bin.is_exec(accessor)
    {
        symbols.push(symbol(
            accessor,
            format!("type metadata accessor for {name}"),
            SymbolKind::Function,
        ));
    }
    Some(())
}

fn type_record(bin: &Binary, record: u64) -> Option<u64> {
    type_ref(bin, relative(bin, record, 3)?, word(bin, record)? & 3)
}

pub(super) fn class_names(bin: &Binary) -> HashSet<String> {
    bin.sections
        .iter()
        .filter(|section| section.name == "__TEXT.__swift5_types")
        .filter_map(|section| Some((section.addr, bin.bytes_at(section.addr)?)))
        .flat_map(|(addr, bytes)| {
            (0..bytes.len() / 4).filter_map(move |index| {
                let descriptor = type_record(bin, addr.checked_add((index * 4) as u64)?)?;
                if context_kind(bin, descriptor)? != CLASS {
                    return None;
                }
                context_name(bin, descriptor, 0)
            })
        })
        .collect()
}

fn recover_conformance(bin: &Binary, record: u64, symbols: &mut Vec<Symbol>) -> Option<()> {
    let descriptor = relative(bin, record, 0)?;
    let protocol = context_pointer(bin, descriptor)?;
    if context_kind(bin, protocol)? != PROTOCOL {
        return None;
    }
    let protocol_name = context_name(bin, protocol, 0)?;
    let flags = word(bin, descriptor.checked_add(12)?)?;
    let kind = (flags >> 3) & 7;
    let ty = type_ref(bin, relative(bin, descriptor.checked_add(4)?, 0)?, kind)?;
    let ty = context_name(bin, ty, 0)?;
    let name = format!("{ty} : {protocol_name}");
    symbols.push(symbol(
        descriptor,
        format!("protocol conformance descriptor for {name}"),
        SymbolKind::Object,
    ));
    if let Some(table) = relative(bin, descriptor.checked_add(8)?, 0)
        && bin.read_ptr(table) == Some(descriptor)
    {
        symbols.push(symbol(
            table,
            format!("protocol witness table pattern for {name}"),
            SymbolKind::Object,
        ));
        if flags & 0x3_ff00 == 0 {
            let _ = recover_witness_functions(bin, protocol, table, &name, symbols);
        }
    }
    Some(())
}

fn recover_witness_functions(
    bin: &Binary,
    protocol: u64,
    table: u64,
    name: &str,
    symbols: &mut Vec<Symbol>,
) -> Option<()> {
    // Handle ordinary protocols whose requirements start immediately after the header.
    // The first kind-specific flag is the class constraint, which does not change the layout.
    if (word(bin, protocol)? >> 16) & !1 != 0 || word(bin, protocol.checked_add(12)?)? != 0 {
        return None;
    }
    let count = word(bin, protocol.checked_add(16)?)? as usize;
    let (requirements, _) = bin.bytes_at(protocol.checked_add(24)?)?.as_chunks::<8>();
    let available_slots = bin.bytes_at(table.checked_add(8)?)?.len() / 8;
    for (index, requirement) in requirements
        .iter()
        .take(count.min(available_slots))
        .enumerate()
    {
        let flags = u32::from_le_bytes(requirement[..4].try_into().ok()?);
        // Method, initializer, getter, or setter with an ordinary function pointer.
        if flags & 0x20 == 0
            && matches!(flags & 0xf, 1..=4)
            && let Some(function) = bin.read_ptr(table.checked_add(((index + 1) * 8) as u64)?)
            && bin.is_exec(function)
        {
            symbols.push(symbol(
                function,
                format!("protocol witness #{index} for {name}"),
                SymbolKind::Function,
            ));
        }
    }
    Some(())
}

fn symbol(addr: u64, name: String, kind: SymbolKind) -> Symbol {
    Symbol {
        addr,
        name,
        size: 0,
        kind,
    }
}

fn word(bin: &Binary, address: u64) -> Option<u32> {
    Some(u32::from_le_bytes(bin.read(address, 4)?.try_into().ok()?))
}

fn relative(bin: &Binary, field: u64, tag_mask: u32) -> Option<u64> {
    let offset = (word(bin, field)? & !tag_mask) as i32;
    (offset != 0).then_some(())?;
    field.checked_add_signed(i64::from(offset))
}

fn context_pointer(bin: &Binary, field: u64) -> Option<u64> {
    let address = relative(bin, field, 1)?;
    if word(bin, field)? & 1 == 0 {
        Some(address)
    } else {
        bin.read_ptr(address)
    }
}

fn context_kind(bin: &Binary, descriptor: u64) -> Option<u32> {
    Some(word(bin, descriptor)? & 0x1f)
}

fn type_ref(bin: &Binary, address: u64, kind: u32) -> Option<u64> {
    let address = match kind {
        0 => address,
        1 => bin.read_ptr(address)?,
        _ => return None,
    };
    matches!(context_kind(bin, address)?, CLASS | STRUCT | ENUM).then_some(address)
}

fn context_name(bin: &Binary, descriptor: u64, depth: usize) -> Option<String> {
    if depth == 32 {
        return None;
    }
    let kind = context_kind(bin, descriptor)?;
    if !matches!(kind, MODULE | CLASS | STRUCT | ENUM | PROTOCOL) {
        return None;
    }
    let name = relative(bin, descriptor.checked_add(8)?, 0)?;
    let name = CStr::from_bytes_until_nul(bin.bytes_at(name)?)
        .ok()?
        .to_str()
        .ok()?;
    if name.is_empty() || name.chars().any(char::is_control) {
        return None;
    }
    if kind == MODULE {
        return Some(name.to_owned());
    }
    let parent = context_pointer(bin, descriptor.checked_add(4)?)?;
    Some(format!("{}.{name}", context_name(bin, parent, depth + 1)?))
}
