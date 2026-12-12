//! Prototypes of well-known C library and Windows API functions.
//!
//! A call to `strlen` tells more than the machine code does: its argument is a
//! `const char *`, it takes one argument, and it returns a `size_t`. The table
//! comes from the [`catalog`] as plain C declarations; integer types are resolved with the target's
//! [`DataModel`] (`int` is 32 bits nearly everywhere, `long` is not).

use crate::ast::Ty;
use crate::catalog::{self, Decl};
use crate::datamodel::DataModel;
use std::collections::HashMap;
use std::sync::OnceLock;

/// A function's argument and result types.
#[derive(Debug, Clone, PartialEq)]
pub struct Proto {
    pub ret: Ty,
    pub params: Vec<Ty>,
    /// takes more arguments than listed (`printf`, `open`)
    pub variadic: bool,
}

fn table() -> &'static HashMap<&'static str, &'static Decl> {
    static T: OnceLock<HashMap<&'static str, &'static Decl>> = OnceLock::new();
    T.get_or_init(|| {
        let mut m = HashMap::new();
        for d in catalog::libraries().iter().flat_map(|l| &l.protos) {
            m.insert(d.name, d);
        }
        m
    })
}

/// A type written in C, as the table spells it.
fn resolve(t: &str, m: &DataModel) -> Ty {
    let t = t.trim();
    if t.ends_with('*') {
        let norm = t.replace("* *", "**");
        return if norm == "void *" || norm == "const void *" {
            Ty::Ptr
        } else {
            Ty::Other(norm)
        };
    }
    match t {
        "void" => Ty::Void,
        "char" => Ty::Int(8),
        "short" => Ty::Int(m.short),
        "int" => Ty::Int(m.int),
        "long" => Ty::Int(m.long),
        "long long" => Ty::Int(m.long_long),
        "unsigned" | "unsigned int" => Ty::UInt(m.int),
        "unsigned long" => Ty::UInt(m.long),
        "unsigned long long" => Ty::UInt(m.long_long),
        // Windows type names (`DWORD`, `HANDLE`) say more than their widths, and are kept
        other => Ty::Other(other.to_string()),
    }
}

/// The prototype of a library function, with integer types of the given data model.
pub fn lookup(name: &str, m: &DataModel) -> Option<Proto> {
    // the Universal CRT exports `free` to applications as `_o_free`
    let name = name.strip_prefix("_o_").unwrap_or(name);
    let d = table().get(name)?;
    Some(Proto {
        ret: resolve(d.ret, m),
        params: d.params.iter().map(|p| resolve(p, m)).collect(),
        variadic: d.variadic,
    })
}

/// Windows handles: pointers whose spelling does not say so.
const HANDLES: [&str; 12] = [
    "HANDLE",
    "HWND",
    "HDC",
    "HKEY",
    "HMENU",
    "HMODULE",
    "HINSTANCE",
    "HGDIOBJ",
    "HCURSOR",
    "HICON",
    "HGLOBAL",
    "HLOCAL",
];

/// Is this a pointer type (`char *`, `FILE *`, `void *`, `HANDLE`)?
pub fn is_pointer(t: &Ty) -> bool {
    matches!(t, Ty::Ptr)
        || matches!(t, Ty::Other(s) if s.ends_with('*') || HANDLES.contains(&s.as_str()))
}

/// Size in bytes of what a pointer type points to, when it is known (`char *` → 1,
/// `char **` → pointer size); `None` for `void *` and opaque types.
pub fn pointee_size(t: &Ty, m: &DataModel) -> Option<u64> {
    let Ty::Other(s) = t else { return None };
    let s = s.strip_suffix('*')?.trim_end();
    if s.ends_with('*') {
        return Some(m.pointer as u64 / 8);
    }
    match s.trim_start_matches("const ") {
        "char" | "unsigned char" | "signed char" => Some(1),
        "short" | "unsigned short" => Some(m.short as u64 / 8),
        "int" | "unsigned" | "unsigned int" => Some(m.int as u64 / 8),
        "long" | "unsigned long" => Some(m.long as u64 / 8),
        "wchar_t" => Some(m.wchar as u64),
        "DWORD" | "UINT" | "LONG" | "BOOL" => Some(4),
        "size_t" | "ssize_t" | "off_t" | "time_t" => Some(m.pointer as u64 / 8),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_declarations() {
        let m = DataModel::LP64;
        let p = lookup("strlen", &m).unwrap();
        assert_eq!(p.ret, Ty::Other("size_t".into()));
        assert_eq!(p.params, vec![Ty::Other("const char *".into())]);
        let p = lookup("strtol", &m).unwrap();
        assert_eq!(p.ret, Ty::Int(64));
        assert_eq!(p.params[1], Ty::Other("char **".into()));
        assert_eq!(lookup("free", &m).unwrap().params, vec![Ty::Ptr]);
        assert!(lookup("open", &m).unwrap().variadic);
        assert_eq!(lookup("abort", &m).unwrap().params.len(), 0);
        assert!(lookup("not_a_libc_function", &m).is_none());
    }

    #[test]
    fn long_follows_the_model() {
        assert_eq!(lookup("atol", &DataModel::LP64).unwrap().ret, Ty::Int(64));
        assert_eq!(lookup("atol", &DataModel::LLP64).unwrap().ret, Ty::Int(32));
    }

    #[test]
    fn every_declaration_parses() {
        for (name, d) in table() {
            assert!(!d.ret.is_empty(), "{name}");
            assert!(
                d.params.iter().all(|p| !p.is_empty() && *p != "..."),
                "{name}"
            );
        }
        assert!(table().len() > 350);
    }

    #[test]
    fn windows_api() {
        let m = DataModel::LLP64;
        let p = lookup("CreateFileW", &m).unwrap();
        assert_eq!(p.ret, Ty::Other("HANDLE".into()));
        assert_eq!(p.params.len(), 7);
        assert!(is_pointer(&p.ret));
        assert!(!is_pointer(&lookup("GetLastError", &m).unwrap().ret));
        assert_eq!(lookup("_o_free", &m), lookup("free", &m));
        assert!(lookup("_o__wcsicmp", &m).is_some());
        assert_eq!(
            pointee_size(&Ty::Other("const wchar_t *".into()), &m),
            Some(2)
        );
    }

    #[test]
    fn pointee() {
        let m = DataModel::LP64;
        let t = |s: &str| Ty::Other(s.into());
        assert_eq!(pointee_size(&t("const char *"), &m), Some(1));
        assert_eq!(pointee_size(&t("char **"), &m), Some(8));
        assert_eq!(pointee_size(&t("int *"), &m), Some(4));
        assert_eq!(pointee_size(&Ty::Ptr, &m), None);
        assert_eq!(pointee_size(&t("FILE *"), &m), None);
    }
}
