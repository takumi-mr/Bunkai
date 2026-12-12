//! Selector stubs emitted by the arm64 Mach-O linker.

use super::string;
use bunkai_core::arch::arm64::Arm64Plugin;
use bunkai_core::disasm::hex_or_dec;
use bunkai_core::loader::{Arch, Binary, Endian, Format, Symbol, SymbolKind};
use bunkai_core::{ArchPlugin, CodeDecoder, Insn};

const MSG_SEND: &str = "_objc_msgSend";

pub(crate) fn selector_stubs(bin: &Binary) -> Vec<Symbol> {
    let mut symbols = Vec::new();
    if bin.info.format != Format::MachO
        || bin.info.arch != Arch::Arm64
        || bin.info.bits != 64
        || bin.info.endian != Endian::Little
    {
        return symbols;
    }
    let mut sections = bin
        .sections
        .iter()
        .filter(|s| s.exec && s.name.ends_with(".__objc_stubs"))
        .peekable();
    if sections.peek().is_none() {
        return symbols;
    }
    let dispatch_slots: Vec<_> = bin
        .imports
        .iter()
        .filter(|import| import.name == MSG_SEND)
        .map(|import| import.slot)
        .collect();
    if dispatch_slots.is_empty() {
        return symbols;
    }
    let Ok(decoder) = Arm64Plugin.decoder(bin) else {
        return symbols;
    };
    for section in sections {
        let Some(bytes) = bin.bytes_at(section.addr) else {
            continue;
        };
        // The linker uses one layout per section. Fast stubs include padding.
        let stride = match insn(bin, decoder.as_ref(), bytes, section.addr, 8)
            .as_ref()
            .map(|i| i.mnemonic.as_str())
        {
            Some("b") => 12,
            Some("adrp") => 32,
            _ => continue,
        };
        for (index, code) in bytes.chunks_exact(stride).enumerate() {
            let Some(addr) = section.addr.checked_add((index * stride) as u64) else {
                break;
            };
            let Some(selector) = selector_at(bin, decoder.as_ref(), &dispatch_slots, code, addr)
            else {
                continue;
            };
            symbols.push(Symbol {
                name: format!("{MSG_SEND}${selector}"),
                addr,
                size: 0,
                kind: SymbolKind::Function,
            });
        }
    }
    symbols
}

fn selector_at<'a>(
    bin: &'a Binary,
    decoder: &dyn CodeDecoder,
    dispatch_slots: &[u64],
    code: &[u8],
    addr: u64,
) -> Option<&'a str> {
    let decode = |offset| insn(bin, decoder, code, addr, offset);
    let slot = load_slot(&decode(0)?, &decode(4)?, "x1")?;
    let section = bin.section_at(slot)?;
    if !section.name.ends_with(".__objc_selrefs") || !(slot - section.addr).is_multiple_of(8) {
        return None;
    }

    let dispatch = decode(8)?;
    let (dispatch_code, dispatch_addr) = if dispatch.mnemonic == "b" {
        // The small stub branches to the ordinary symbol stub.
        let target = dispatch.target?;
        let section = bin.section_at(target)?;
        if !section.exec || !section.name.ends_with(".__stubs") {
            return None;
        }
        (bin.read(target, 12)?, target)
    } else {
        (code.get(8..)?, addr.checked_add(8)?)
    };
    if !dispatches_to_msg_send(bin, decoder, dispatch_slots, dispatch_code, dispatch_addr) {
        return None;
    }

    let name = bin.read_ptr(slot)?;
    if !bin.section_at(name)?.name.ends_with(".__objc_methname") {
        return None;
    }
    string(bin, name)
}

fn dispatches_to_msg_send(
    bin: &Binary,
    decoder: &dyn CodeDecoder,
    slots: &[u64],
    code: &[u8],
    addr: u64,
) -> bool {
    let decode = |offset| insn(bin, decoder, code, addr, offset);
    let (Some(page), Some(load), Some(branch)) = (decode(0), decode(4), decode(8)) else {
        return false;
    };
    branch.mnemonic == "br"
        && branch.op_str == "x16"
        && load_slot(&page, &load, "x16").is_some_and(|slot| slots.contains(&slot))
}

fn load_slot(page: &Insn, load: &Insn, register: &str) -> Option<u64> {
    if page.mnemonic != "adrp"
        || page.op_str.split_once(',')?.0 != register
        || load.mnemonic != "ldr"
    {
        return None;
    }
    let (dest, address) = load.op_str.split_once(',')?;
    let address = address.trim().strip_prefix('[')?.strip_suffix(']')?;
    let (base, offset) = address.split_once(',').unwrap_or((address, "0"));
    if dest != register || base != register {
        return None;
    }
    let offset = u64::try_from(hex_or_dec(offset)?).ok()?;
    page.mem_ref?.checked_add(offset)
}

fn insn(
    bin: &Binary,
    decoder: &dyn CodeDecoder,
    code: &[u8],
    addr: u64,
    offset: usize,
) -> Option<Insn> {
    decoder.decode(
        bin,
        code.get(offset..offset + 4)?,
        addr.checked_add(offset as u64)?,
    )
}
