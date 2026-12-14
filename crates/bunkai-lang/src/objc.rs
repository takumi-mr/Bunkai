use crate::{Evidence, Lang};
use bunkai_core::Program;
use bunkai_core::loader::{Binary, Endian, Format, Symbol, SymbolKind};
use bunkai_decomp::{
    ast::{Expr, Function},
    structure::ast_name,
};
use std::{
    collections::{HashMap, HashSet},
    ffi::CStr,
};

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
        if evidence.sections.iter().any(|s| {
            s.ends_with(".__objc_classlist")
                || s.ends_with(".__objc_methname")
                || is_category_list(s)
        }) {
            85
        } else {
            0
        }
    }

    fn known_arity(&self, name: &str) -> Option<usize> {
        match name.strip_prefix('_').unwrap_or(name) {
            "objc_retain" | "objc_release" => Some(1),
            _ => None,
        }
    }

    fn rewrite(&self, p: &Program, f: &mut Function) {
        let selectors = p
            .artifacts
            .get_or_init_shared("lang.objc.selectors", || Selectors::new(p));
        for stmt in &mut f.body {
            stmt.each_expr_mut(&mut |e| e.walk_mut(&mut |e| selectors.rewrite(&p.bin, e)));
        }
        crate::arc::fold_pairs(&mut f.body, "objc_retain", "objc_release");
    }
}

struct Selectors {
    stubs: HashMap<String, Option<String>>,
    slots: HashMap<String, Option<u64>>,
}

impl Selectors {
    fn new(p: &Program) -> Self {
        let mut stubs = HashMap::new();
        let mut slots = HashMap::new();
        for (&addr, name) in &p.labels {
            if name.starts_with("_objc_msgSend") {
                let value = p
                    .functions
                    .get(&addr)
                    .filter(|f| f.thunk_of.as_deref() == Some("_objc_msgSend"))
                    .and_then(|_| name.strip_prefix("_objc_msgSend$"))
                    .map(str::to_owned);
                stubs
                    .entry(ast_name(name))
                    .and_modify(|prior| *prior = None)
                    .or_insert(value);
            } else if let Some(section) = p.bin.section_at(addr)
                && section.name.ends_with(".__objc_selrefs")
            {
                slots
                    .entry(ast_name(name))
                    .and_modify(|prior| *prior = None)
                    .or_insert(Some(addr));
            }
        }
        Self { stubs, slots }
    }

    fn rewrite(&self, bin: &Binary, expr: &mut Expr) {
        let Expr::Call { callee, args } = expr else {
            return;
        };
        let Expr::Global(name) = callee.as_ref() else {
            return;
        };
        let selector = if matches!(name.as_str(), "_objc_msgSend" | "objc_msgSend") {
            let Some(selector) = args.get(1).and_then(|arg| self.loaded_selector(bin, arg)) else {
                return;
            };
            selector
        } else if let Some(Some(selector)) = self.stubs.get(name) {
            selector.as_str()
        } else {
            return;
        };
        let keywords = selector.bytes().filter(|b| *b == b':').count();
        // The stub writes x1 itself, but declared method arguments still start at x2.
        // When there are none, the structurer may already have trimmed the unused x1.
        let first_arg = if keywords == 0 && args.len() == 1 {
            1
        } else {
            2
        };
        if (keywords != 0 && !selector.ends_with(':'))
            || !selector
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
            || args.len() != first_arg + keywords
            || args.get(1).is_some_and(Expr::has_effect)
        {
            return;
        }
        let mut args = std::mem::take(args).into_iter();
        let receiver = args.next().expect("a message has a receiver");
        *expr = Expr::ObjcMessage {
            receiver: Box::new(receiver),
            selector: selector.to_owned(),
            args: args.skip(first_arg - 1).collect(),
        };
    }

    fn loaded_selector<'a>(&self, bin: &'a Binary, arg: &Expr) -> Option<&'a str> {
        let Expr::Deref { ptr, .. } = arg else {
            return None;
        };
        let address = match ptr.as_ref() {
            Expr::Int(value) => u64::try_from(*value).ok()?,
            Expr::Global(name) => {
                if let Some(address) = self.slots.get(name) {
                    (*address)?
                } else {
                    u64::from_str_radix(name.strip_prefix("g_")?, 16).ok()?
                }
            }
            _ => return None,
        };
        let section = bin.section_at(address)?;
        if !section.name.ends_with(".__objc_selrefs") || !(address - section.addr).is_multiple_of(8)
        {
            return None;
        }
        string(bin, bin.read_ptr(address)?)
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
    read_categories(bin, &mut symbols);
    symbols
}

fn read_methods(bin: &Binary, class: u64, kind: char, symbols: &mut Vec<Symbol>) {
    let Some((name, list)) = class_methods(bin, class) else {
        return;
    };
    read_method_list(bin, name, list, kind, symbols);
}

fn is_category_list(name: &str) -> bool {
    [".__objc_catlist", ".__objc_nlcatlist"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

fn read_categories(bin: &Binary, symbols: &mut Vec<Symbol>) {
    let mut lists = bin
        .sections
        .iter()
        .filter(|s| is_category_list(&s.name))
        .peekable();
    if lists.peek().is_none() {
        return;
    }
    let imported_classes: HashMap<_, _> = bin
        .imports
        .iter()
        .filter_map(|import| Some((import.slot, import.name.strip_prefix("_OBJC_CLASS_$_")?)))
        .collect();
    let mut visited = HashSet::new();
    for list in lists {
        let Some(bytes) = bin.bytes_at(list.addr) else {
            continue;
        };
        for index in 0..bytes.len() / 8 {
            if let Some(category) = list
                .addr
                .checked_add(8 * index as u64)
                .and_then(|slot| bin.read_ptr(slot))
                .filter(|&category| category != 0 && visited.insert(category))
            {
                read_category(bin, category, &imported_classes, symbols);
            }
        }
    }
}

fn read_category(
    bin: &Binary,
    category: u64,
    imported_classes: &HashMap<u64, &str>,
    symbols: &mut Vec<Symbol>,
) {
    // category_t begins with the name, target class, and the two method lists.
    let Some(name) = bin.read_ptr(category).and_then(|ptr| string(bin, ptr)) else {
        return;
    };
    let Some(class_slot) = category.checked_add(8) else {
        return;
    };
    let class = imported_classes
        .get(&class_slot)
        .copied()
        .or_else(|| class_name(bin, class_ro(bin, bin.read_ptr(class_slot)?)?));
    let Some(class) = class else { return };
    let name = format!("{class}({name})");
    for (offset, kind) in [(16, '-'), (24, '+')] {
        if let Some(list) = category
            .checked_add(offset)
            .and_then(|slot| bin.read_ptr(slot))
        {
            read_method_list(bin, &name, list, kind, symbols);
        }
    }
}

fn read_method_list(bin: &Binary, name: &str, list: u64, kind: char, symbols: &mut Vec<Symbol>) {
    if list == 0 {
        return;
    }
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
    let ro = class_ro(bin, class)?;
    Some((class_name(bin, ro)?, bin.read_ptr(ro.checked_add(32)?)?))
}

fn class_ro(bin: &Binary, class: u64) -> Option<u64> {
    // objc_class has four pointers before the tagged class_ro_t pointer.
    Some(bin.read_ptr(class.checked_add(32)?)? & !7)
}

fn class_name(bin: &Binary, ro: u64) -> Option<&str> {
    // class_ro_t starts with four u32 fields and an ivar layout pointer.
    string(bin, bin.read_ptr(ro.checked_add(24)?)?)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_stubs_keep_x2_and_later_arguments() {
        let bin = Binary::load(
            "objc_arm64.macho",
            include_bytes!("../../../samples/objc_arm64.macho").to_vec(),
            &Default::default(),
        )
        .unwrap();
        let selectors = Selectors {
            stubs: HashMap::from([("_objc_msgSend_put_at_".into(), Some("put:at:".into()))]),
            slots: HashMap::new(),
        };
        let callee = Box::new(Expr::Global("_objc_msgSend_put_at_".into()));
        let args = vec![
            Expr::Var("obj".into()),
            Expr::Undef,
            Expr::Var("value".into()),
            Expr::Int(2),
        ];
        let mut call = Expr::Call {
            callee: callee.clone(),
            args: args.clone(),
        };
        selectors.rewrite(&bin, &mut call);
        assert_eq!(bunkai_decomp::ast::expr(&call, 0), "[obj put:value at:2]");

        let mut args = args;
        args.push(Expr::Int(3));
        let original = Expr::Call { callee, args };
        let mut call = original.clone();
        selectors.rewrite(&bin, &mut call);
        assert_eq!(call, original);
    }
}
