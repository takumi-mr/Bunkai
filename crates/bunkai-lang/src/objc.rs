use crate::{Evidence, Lang};
use bunkai_core::loader::{Binary, Endian, Format, Symbol, SymbolKind};
use std::{collections::HashSet, ffi::CStr};

mod stubs;
pub(crate) use stubs::selector_stubs;

pub struct ObjC;

impl Lang for ObjC {
    fn id(&self) -> &'static str {
        "objc"
    }

    fn name(&self) -> &'static str {
        "Objective-C"
    }

    fn detect(&self, evidence: &Evidence) -> u8 {
        if evidence
            .sections
            .iter()
            .any(|s| s.ends_with(".__objc_classlist") || s.ends_with(".__objc_methname"))
        {
            85
        } else {
            0
        }
    }
}

pub(crate) fn method_symbols(bin: &Binary) -> Vec<Symbol> {
    let mut symbols = Vec::new();
    if bin.info.format != Format::MachO || bin.info.bits != 64 || bin.info.endian != Endian::Little
    {
        return symbols;
    }
    let mut visited = HashSet::new();
    for list in bin
        .sections
        .iter()
        .filter(|s| s.name.ends_with(".__objc_classlist"))
    {
        let Some(bytes) = bin.bytes_at(list.addr) else {
            continue;
        };
        for index in 0..bytes.len() / 8 {
            let Some(class) = list
                .addr
                .checked_add(8 * index as u64)
                .and_then(|slot| bin.read_ptr(slot))
            else {
                continue;
            };
            if visited.insert(class) {
                read_methods(bin, class, '-', &mut symbols);
            }
            // A class's isa points to its metaclass, which holds the class methods.
            if let Some(meta) = bin.read_ptr(class)
                && visited.insert(meta)
            {
                read_methods(bin, meta, '+', &mut symbols);
            }
        }
    }
    symbols
}

fn read_methods(bin: &Binary, class: u64, kind: char, symbols: &mut Vec<Symbol>) {
    let Some((name, list)) = class_methods(bin, class) else {
        return;
    };
    let Some(bytes) = bin.bytes_at(list) else {
        return;
    };
    let Some((flags, count)) = word(bytes, 0).zip(word(bytes, 4)) else {
        return;
    };
    let relative = flags & 0x8000_0000 != 0;
    let direct_selector = flags & 0x4000_0000 != 0;
    let stride = (flags & 0xfffc) as usize;
    if stride < if relative { 12 } else { 24 } {
        return;
    }
    for (index, _) in bytes[8..]
        .chunks_exact(stride)
        .take(count as usize)
        .enumerate()
    {
        let Some(entry) = list.checked_add((8 + index * stride) as u64) else {
            break;
        };
        let Some((selector, imp)) = method(bin, entry, relative, direct_selector) else {
            continue;
        };
        if bin.is_exec(imp)
            && let Some(selector) = string(bin, selector)
        {
            symbols.push(Symbol {
                name: format!("{kind}[{name} {selector}]"),
                addr: imp,
                size: 0,
                kind: SymbolKind::Function,
            });
        }
    }
}

fn class_methods(bin: &Binary, class: u64) -> Option<(&str, u64)> {
    // objc_class has four pointers before the tagged class_ro_t pointer.
    let ro = bin.read_ptr(class.checked_add(32)?)? & !7;
    // class_ro_t starts with four u32 fields and an ivar layout pointer.
    let name = string(bin, bin.read_ptr(ro.checked_add(24)?)?)?;
    let methods = bin.read_ptr(ro.checked_add(32)?)?;
    Some((name, methods))
}

fn method(bin: &Binary, entry: u64, relative: bool, direct_selector: bool) -> Option<(u64, u64)> {
    if relative {
        let selector = relative_ptr(bin, entry)?;
        let selector = if direct_selector {
            selector
        } else {
            bin.read_ptr(selector)?
        };
        Some((selector, relative_ptr(bin, entry.checked_add(8)?)?))
    } else {
        Some((bin.read_ptr(entry)?, bin.read_ptr(entry.checked_add(16)?)?))
    }
}

fn relative_ptr(bin: &Binary, field: u64) -> Option<u64> {
    let delta = word(bin.bytes_at(field)?, 0)? as i32;
    field.checked_add_signed(i64::from(delta))
}

fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn string(bin: &Binary, addr: u64) -> Option<&str> {
    let value = CStr::from_bytes_until_nul(bin.bytes_at(addr)?)
        .ok()?
        .to_str()
        .ok()?;
    (!value.is_empty()).then_some(value)
}
