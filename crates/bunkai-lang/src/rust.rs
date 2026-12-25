use crate::{Evidence, Lang};
use bunkai_core::debuginfo::{self, DebugType};
use bunkai_core::{Arch, Format, Program};
use bunkai_decomp::ast::{BinOp, Expr, Field, Function, Stmt, Ty};
use bunkai_decomp::sret::Aggregate;
use bunkai_llvm::Abi;
use std::collections::BTreeMap;

/// Rust: legacy (`_ZN…17h<hash>E`) and v0 (`_R…`) symbol mangling, SysV/Win64 calls.
pub struct Rust;

impl Lang for Rust {
    fn id(&self) -> &'static str {
        "rust"
    }
    fn name(&self) -> &'static str {
        "Rust"
    }
    fn detect(&self, e: &Evidence) -> u8 {
        let hashed = e
            .symbols
            .iter()
            .filter(|s| demangle(s).is_some_and(|_| has_hash(s)))
            .count();
        if hashed >= 1 {
            return 90;
        }
        if e.symbols
            .iter()
            .any(|s| s.starts_with("_R") && s.contains("Cs"))
        {
            return 80;
        }
        if e.symbols
            .iter()
            .any(|s| s == "rust_begin_unwind" || s == "rust_eh_personality")
            || e.sections.iter().any(|s| s == ".rustc")
        {
            return 85;
        }
        if e.strings.iter().any(|s| s.contains("/rustc/")) {
            return 70;
        }
        0
    }
    fn demangle(&self, symbol: &str) -> Option<String> {
        demangle(symbol)
    }
    fn qualified_symbols(&self) -> bool {
        true
    }
    fn abi(&self, p: &Program) -> Abi {
        Abi {
            never_returns,
            ..crate::default_abi(p)
        }
    }
    fn aggregate_result(&self, p: &Program, addr: u64) -> Option<Aggregate> {
        if p.bin.info.arch != Arch::X86_64 {
            return None;
        }
        let f = p.bin.debug.functions.get(&addr)?;
        aggregate(&p.bin.debug.type_tables, f.type_table?, f.return_type?)
    }
    fn rewrite(&self, p: &Program, f: &mut Function) {
        if p.bin.info.arch == Arch::X86_64 {
            let (register, direct_limit) = if p.bin.info.format == Format::Pe {
                ("rcx", 8)
            } else {
                ("rdi", 16)
            };
            if let Some(bytes) = result_slot(f, register, direct_limit) {
                f.params[0].1 = Ty::Other(format!("/* possible sret: {bytes} bytes */ void *"));
            }
        }
        for stmt in &mut f.body {
            stmt.each_expr_mut(&mut |e| e.walk_mut(&mut fold_runtime_call));
        }
    }
}

/// Results up to this many bytes can come back in registers; larger ones are always written
/// through a hidden first argument.
const REGISTER_RESULT_LIMIT: u64 = 16;

/// The structure type `id` of `table`, when it is too large for registers.
fn aggregate(tables: &[BTreeMap<usize, DebugType>], table: usize, id: usize) -> Option<Aggregate> {
    let types = tables.get(table)?;
    let ty = types.get(&id)?;
    let size = ty.byte_size?;
    if ty.tag != debuginfo::DW_TAG_structure_type || size <= REGISTER_RESULT_LIMIT {
        return None;
    }
    let mut fields = vec![];
    members(types, ty, 0, "", 0, &mut fields);
    fields.sort_by_key(|f| f.offset);
    Some(Aggregate {
        name: bunkai_decomp::structure::ast_name(ty.name.as_deref()?),
        size,
        fields,
    })
}

/// The scalar members of a structure, those of nested ones named after the path to them.
/// A structure around a single member (`Unique`, `NonNull`) adds nothing to the name.
fn members(
    types: &BTreeMap<usize, DebugType>,
    ty: &DebugType,
    start: u64,
    prefix: &str,
    depth: u32,
    out: &mut Vec<Field>,
) {
    if depth > 16 {
        return;
    }
    let sized: Vec<_> = ty
        .fields
        .iter()
        .filter_map(|m| {
            let t = types.get(&m.ty?)?;
            (t.byte_size != Some(0)).then_some((m, t))
        })
        .collect();
    for (m, t) in &sized {
        let (Some(name), Some(offset)) = (&m.name, m.byte_offset) else {
            continue;
        };
        let name = bunkai_decomp::structure::ast_name(name);
        let path = match prefix {
            "" => name,
            _ if sized.len() == 1 => prefix.to_string(),
            _ => format!("{prefix}_{name}"),
        };
        let offset = start + offset;
        if t.tag == debuginfo::DW_TAG_structure_type {
            members(types, t, offset, &path, depth + 1, out);
            continue;
        }
        // rustc gives pointer types no size (only x86-64 is looked at)
        let size = t
            .byte_size
            .or_else(|| (t.tag == debuginfo::DW_TAG_pointer_type).then_some(8));
        let Some(bytes @ (1 | 2 | 4 | 8)) = size else {
            continue;
        };
        let bits = bytes as u32 * 8;
        let scalar = match (t.tag, t.name.as_deref().unwrap_or_default()) {
            (debuginfo::DW_TAG_pointer_type, _) => Ty::Ptr,
            (debuginfo::DW_TAG_base_type, "bool") => Ty::Bool,
            (debuginfo::DW_TAG_base_type, "f32") => Ty::Other("float".into()),
            (debuginfo::DW_TAG_base_type, "f64") => Ty::Other("double".into()),
            (debuginfo::DW_TAG_base_type, n) if n.starts_with('u') => Ty::UInt(bits),
            (debuginfo::DW_TAG_base_type | debuginfo::DW_TAG_enumeration_type, _) => Ty::Int(bits),
            _ => continue,
        };
        out.push(Field {
            offset,
            bits,
            name: path,
            ty: scalar,
        });
    }
}

fn panic_display(name: &str) -> Option<&str> {
    let routine = name.strip_prefix("core::panicking::")?;
    match routine {
        "panic" | "panic_fmt" => Some("panic!"),
        "panic_bounds_check"
        | "panic_nounwind"
        | "panic_nounwind_fmt"
        | "panic_cannot_unwind"
        | "panic_in_cleanup" => Some(routine),
        _ => routine
            .strip_prefix("panic_const::")
            .filter(|n| n.starts_with("panic_const_")),
    }
}

fn never_returns(symbol: &str) -> bool {
    let readable = demangle(symbol);
    let name = readable.as_deref().unwrap_or(symbol);
    name == "rust_begin_unwind" || panic_display(name).is_some()
}

fn fold_runtime_call(e: &mut Expr) {
    let Expr::Call { callee, .. } = e else { return };
    let Expr::Global(name) = callee.as_mut() else {
        return;
    };
    let shown = panic_display(name).or_else(|| {
        // Keep the instantiation of the drop glue and its pointer argument.
        name.strip_prefix("core::mem::")
            .filter(|n| *n == "drop" || n.starts_with("drop::"))
            .or_else(|| {
                name.strip_prefix("core::ptr::")
                    .filter(|n| *n == "drop_in_place" || n.starts_with("drop_in_place::"))
            })
    });
    if let Some(shown) = shown {
        *name = shown.to_string();
    }
}

/// Evidence for a hidden aggregate result on x86-64. An ordinary output
/// parameter can have the same machine representation, so keep its ABI intact.
fn result_slot(f: &Function, register: &str, direct_limit: u64) -> Option<u64> {
    let (param, _) = f.params.first()?;
    if param != register {
        return None;
    }
    let mut body = f
        .body
        .iter()
        .filter(|stmt| !matches!(stmt, Stmt::Loc(_) | Stmt::Comment(_)));
    let Some(Stmt::Return(Some(value))) = body.next_back() else {
        return None;
    };
    if result_offset(value, param) != Some(0) {
        return None;
    }
    let mut writes = Vec::new();
    for stmt in body {
        match stmt {
            Stmt::Store {
                ty: Ty::Int(bits),
                ptr,
                val,
            } if matches!(*bits, 8 | 16 | 32 | 64 | 128)
                && !val.reads(param)
                && !val.has_call() =>
            {
                let start = result_offset(ptr, param)?;
                writes.push((start, start.checked_add(u64::from(*bits / 8))?));
            }
            Stmt::Assign(name, val) if name != param && !val.reads(param) && !val.has_call() => {}
            _ => return None,
        }
    }
    writes.sort_unstable();
    let mut end = 0;
    for (start, next) in writes {
        if start != end {
            return None;
        }
        end = next;
    }
    (end > direct_limit).then_some(end)
}

fn result_offset(e: &Expr, param: &str) -> Option<u64> {
    match e {
        Expr::Var(v) if v == param => Some(0),
        Expr::Cast {
            ty: Ty::Ptr | Ty::Int(64),
            e,
            ..
        } => result_offset(e, param),
        Expr::PtrAdd(base, offset) | Expr::Bin(BinOp::Add, base, offset) => {
            let Expr::Int(offset) = **offset else {
                return None;
            };
            result_offset(base, param)?.checked_add(offset.try_into().ok()?)
        }
        _ => None,
    }
}

fn has_hash(sym: &str) -> bool {
    let Some(parts) = segments(sym) else {
        return false;
    };
    parts.last().is_some_and(|h| is_hash(h))
}

/// Whether only Rust writes such a symbol: v0, or a legacy path with its hash.
pub(crate) fn is_mangled(sym: &str) -> bool {
    has_hash(sym) || sym.starts_with("_R") && demangle(sym).is_some()
}

pub(crate) fn is_hash(s: &str) -> bool {
    s.len() == 17 && s.starts_with('h') && s[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// The length-prefixed path segments of `_ZN<len><name>…E`.
fn segments(sym: &str) -> Option<Vec<&str>> {
    let mut rest = sym.strip_prefix("_ZN").or_else(|| sym.strip_prefix("ZN"))?;
    let mut out = vec![];
    loop {
        if rest == "E" {
            return (!out.is_empty()).then_some(out);
        }
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        let n: usize = rest[..digits].parse().ok()?;
        let body = rest.get(digits..digits + n)?;
        out.push(body);
        rest = &rest[digits + n..];
    }
}

fn unescape(seg: &str) -> String {
    let seg = seg
        .strip_prefix("_$")
        .map(|r| format!("${r}"))
        .unwrap_or_else(|| seg.to_string());
    let mut out = String::new();
    let mut s = seg.as_str();
    while !s.is_empty() {
        if s.starts_with("..") {
            out.push_str("::");
            s = &s[2..];
        } else if let Some(r) = s.strip_prefix('$') {
            let Some(end) = r.find('$') else {
                out.push('$');
                s = r;
                continue;
            };
            let code = &r[..end];
            let c = match code {
                "LT" => "<".to_string(),
                "GT" => ">".to_string(),
                "RF" => "&".to_string(),
                "BP" => "*".to_string(),
                "SP" => "@".to_string(),
                "C" => ",".to_string(),
                "LP" => "(".to_string(),
                "RP" => ")".to_string(),
                c if c.starts_with('u') => u32::from_str_radix(&c[1..], 16)
                    .ok()
                    .and_then(char::from_u32)
                    .map(String::from)
                    .unwrap_or_else(|| format!("${c}$")),
                c => format!("${c}$"),
            };
            out.push_str(&c);
            s = &r[end + 1..];
        } else {
            let c = s.chars().next().unwrap();
            out.push(c);
            s = &s[c.len_utf8()..];
        }
    }
    out
}

/// `_ZN4core9panicking5panic17h0123456789abcdefE` → `core::panicking::panic`
/// (the trailing hash is dropped). `None` when it is not a legacy Rust symbol.
pub fn demangle(sym: &str) -> Option<String> {
    if sym.starts_with("_R") {
        return crate::v0::demangle(sym);
    }
    let mut parts = segments(sym)?;
    if parts.last().is_some_and(|h| is_hash(h)) {
        parts.pop();
    }
    if parts.is_empty() {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|p| unescape(p))
            .collect::<Vec<_>>()
            .join("::"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_names() {
        assert_eq!(
            demangle("_ZN4core9panicking5panic17h0123456789abcdefE").as_deref(),
            Some("core::panicking::panic")
        );
        assert_eq!(
            demangle("_ZN3std2io5stdio6_print17h0123456789abcdefE").as_deref(),
            Some("std::io::stdio::_print")
        );
        // generic and trait impls
        assert_eq!(
            demangle("_ZN60_$LT$alloc..string..String$u20$as$u20$core..fmt..Display$GT$3fmt17h0123456789abcdefE")
                .as_deref(),
            Some("<alloc::string::String as core::fmt::Display>::fmt")
        );
        assert!(demangle("main").is_none());
        assert!(demangle("_ZN4core5panic").is_none());
    }

    #[test]
    fn rust_runtime_calls_keep_their_operands() {
        let arg = Expr::Var("ptr".into());
        for (name, shown) in [
            ("core::panicking::panic_fmt", "panic!"),
            ("core::panicking::panic_bounds_check", "panic_bounds_check"),
            ("core::ptr::drop_in_place::_Box_", "drop_in_place::_Box_"),
            ("core::mem::drop::_Box_", "drop::_Box_"),
            ("app::drop", "app::drop"),
        ] {
            let mut call = Expr::Call {
                callee: Box::new(Expr::Global(name.into())),
                args: vec![arg.clone()],
            };
            fold_runtime_call(&mut call);
            assert_eq!(
                call,
                Expr::Call {
                    callee: Box::new(Expr::Global(shown.into())),
                    args: vec![arg.clone()],
                }
            );
        }
        assert!(never_returns(
            "_ZN4core9panicking5panic17h0123456789abcdefE"
        ));
        assert!(!never_returns("app::panic"));
    }

    #[test]
    fn result_slot_requires_complete_writes_and_returned_pointer() {
        let dst = Expr::Var("rdi".into());
        let mut f = Function {
            name: "make_big".into(),
            ret: Ty::Int(64),
            params: vec![("rdi".into(), Ty::Int(64))],
            variadic: false,
            locals: vec![],
            slots: vec![],
            body: [16, 0, 8]
                .into_iter()
                .map(|offset| Stmt::Store {
                    ty: Ty::Int(64),
                    ptr: Expr::bin(BinOp::Add, dst.clone(), Expr::Int(offset)),
                    val: Expr::Int(42),
                })
                .chain([Stmt::Loc(5), Stmt::Return(Some(dst.clone()))])
                .collect(),
            structs: vec![],
            reaches: Default::default(),
        };
        assert_eq!(result_slot(&f, "rdi", 16), Some(24));
        assert_eq!(result_slot(&f, "rcx", 8), None);
        let last = f.body.len() - 1;
        f.body[last] = Stmt::Return(Some(Expr::Int(0)));
        assert_eq!(result_slot(&f, "rdi", 16), None);
        f.body[last] = Stmt::Return(Some(dst));
        f.body.remove(2);
        assert_eq!(result_slot(&f, "rdi", 16), None);
    }
}
