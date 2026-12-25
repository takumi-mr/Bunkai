//! Prototypes of well-known C library and Windows API functions.
//!
//! A call to `strlen` tells more than the machine code does: its argument is a
//! `const char *`, it takes one argument, and it returns a `size_t`. The table
//! comes from the [`catalog`] as plain C declarations; integer types are resolved with the target's
//! [`DataModel`] (`int` is 32 bits nearly everywhere, `long` is not).

use crate::ast::Ty;
use crate::catalog::{self, Decl};
use crate::datamodel::DataModel;
use crate::votes::Held;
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

impl Proto {
    /// How many of the parameters are not floating-point ones: the ones that travel in the
    /// integer argument registers, which the decompiler counts a function's arity in.
    pub fn int_params(&self) -> usize {
        self.params
            .iter()
            .filter(|t| !matches!(t, Ty::Other(s) if s == "double" || s == "float"))
            .count()
    }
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
    if let Some(ty) = pointer_type(t) {
        return ty;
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
        // as the IR spells it
        "long double" => Ty::Other("x86_fp80".into()),
        // Windows type names (`DWORD`, `HANDLE`) say more than their widths, and are kept
        other => Ty::Other(other.to_string()),
    }
}

fn pointer_type(t: &str) -> Option<Ty> {
    let spelling = t.ends_with('*').then(|| t.replace("* *", "**"))?;
    Some(match spelling.as_str() {
        "void *" | "const void *" => Ty::Ptr,
        _ => Ty::Other(spelling),
    })
}

fn declaration(name: &str) -> Option<&'static Decl> {
    // The Universal CRT exports `free` to applications as `_o_free`.
    table()
        .get(name.strip_prefix("_o_").unwrap_or(name))
        .copied()
}

// Mach-O adds one underscore. The printer may have sanitized '$' to '_'.
pub(crate) fn darwin_stat(name: &str) -> Option<(&'static str, &'static str)> {
    let n = name.strip_prefix('_')?;
    let (base, arch) = match n
        .strip_suffix("$INODE64")
        .or_else(|| n.strip_suffix("_INODE64"))
    {
        Some(base) => (base, "x86_64"),
        None => (n, "arm64"),
    };
    let base = match base {
        "stat" => "stat",
        "fstat" => "fstat",
        "lstat" => "lstat",
        _ => return None,
    };
    Some((base, arch))
}

/// The prototype of a library function, with integer types of the given data model.
pub fn lookup(name: &str, m: &DataModel) -> Option<Proto> {
    let name = if let Some(layouts) = m.layouts.filter(|l| l.library == "darwin") {
        match darwin_stat(name) {
            Some((base, arch)) if arch == layouts.arch => base,
            // The legacy Intel stat ABI uses a different buffer.
            Some(_) => return None,
            None => name.strip_prefix('_').unwrap_or(name),
        }
    } else {
        name
    };
    if let Some(p) = crate::vector::prototype(name) {
        return Some(p);
    }
    let d = declaration(name)?;
    Some(Proto {
        ret: resolve(d.ret, m),
        params: d.params.iter().map(|p| resolve(p, m)).collect(),
        variadic: d.variadic,
    })
}

/// The parameters of a function, which of them are floating-point ones, and its floating-point
/// result, as `double` / `float`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FloatTypes {
    /// by the position of the argument, `None` for one that is not floating-point (`ldexp`:
    /// `[Some("double"), None]`)
    pub params: Vec<Option<&'static str>>,
    pub result: Option<&'static str>,
    /// returns nothing at all
    pub void: bool,
    /// takes more arguments than listed, which may be floating-point ones (`printf`)
    pub variadic: bool,
}

/// The floating-point parameters and result of a library function, for the lifter (see
/// `bunkai_llvm::Abi::import_floats`): `sqrt` takes a `double` and returns one, `strcpy` two
/// parameters that are not floating-point ones. `None` for a function the catalog does not know,
/// and for one with a `long double`, which travels on the x87 stack.
pub fn float_types(name: &str) -> Option<FloatTypes> {
    let d = declaration(name)?;
    let class = |t: &str| match t.trim() {
        "double" => Some("double"),
        "float" => Some("float"),
        _ => None,
    };
    if d.ret.contains("long double") || d.params.iter().any(|p| p.contains("long double")) {
        return None;
    }
    let params: Vec<Option<&'static str>> = d
        .params
        .iter()
        .filter(|p| p.trim() != "void")
        .map(|p| class(p))
        .collect();
    Some(FloatTypes {
        params,
        result: class(d.ret),
        void: d.ret.trim() == "void",
        variadic: d.variadic,
    })
}

/// How many `long double` parameters a library function has, and whether it returns one; `None`
/// for one that has neither.
pub fn long_doubles(name: &str) -> Option<(usize, bool)> {
    let d = declaration(name)?;
    let long = |t: &str| t.trim() == "long double";
    let params = d.params.iter().filter(|p| long(p)).count();
    (params > 0 || long(d.ret)).then(|| (params, long(d.ret)))
}

/// The structure a library function takes a pointer to at `index` (`stat` takes a
/// `struct stat *` as its second argument), as the tag `stat`.
pub fn struct_param(name: &str, index: usize) -> Option<&'static str> {
    struct_tag(declaration(name)?.params.get(index)?)
}

/// The structure a library function returns a pointer to (`localtime`: `tm`).
pub fn struct_result(name: &str) -> Option<&'static str> {
    struct_tag(declaration(name)?.ret)
}

/// `tm` of `const struct tm *`.
fn struct_tag(p: &'static str) -> Option<&'static str> {
    let p = p.trim();
    let tag = p.strip_suffix('*')?.trim_end();
    let tag = tag.strip_prefix("const ").unwrap_or(tag).trim_end();
    tag.strip_prefix("struct ")
        .map(str::trim)
        .filter(|t| !t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// A catalog result with a specific pointee type, independent of the data model.
pub(crate) fn typed_pointer_result(name: &str) -> Option<Ty> {
    let ret = declaration(name)?.ret.replace("const ", "");
    pointer_type(ret.trim()).filter(|ty| *ty != Ty::Ptr)
}

/// What a library function takes at `index`, for [`crate::votes`].
pub(crate) fn parameter(name: &str, index: usize) -> Option<Held> {
    let t = declaration(name)?.params.get(index)?.replace("const ", "");
    Some(match pointer_type(t.trim()) {
        // those are found as structures
        Some(Ty::Other(t)) if t.starts_with("struct ") => Held::Address,
        Some(t) => Held::To(t),
        None if HANDLES.contains(&t.trim()) => Held::Address,
        None => Held::Number,
    })
}

/// Does a library function give back memory that any type fits (`malloc`)?
pub(crate) fn gives_memory(name: &str) -> bool {
    declaration(name).is_some_and(|d| pointer_type(d.ret.trim()) == Some(Ty::Ptr))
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

/// The type of a variable of the C library that holds an address.
pub fn variable(name: &str) -> Option<Ty> {
    let t = match name {
        // the thread's own variable, which only the C library itself names
        "errno" | "__h_errno" => return Some(Ty::Int(32)),
        "stdin" | "stdout" | "stderr" => "FILE *",
        "environ" | "__environ" => "char **",
        "optarg"
        | "program_invocation_name"
        | "program_invocation_short_name"
        | "__progname"
        | "__progname_full" => "char *",
        _ => return None,
    };
    Some(Ty::Other(t.into()))
}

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
        "int8_t" | "uint8_t" => Some(1),
        "int16_t" | "uint16_t" => Some(2),
        "int32_t" | "uint32_t" | "float" => Some(4),
        "int64_t" | "uint64_t" | "double" => Some(8),
        "long long" | "unsigned long long" => Some(m.long_long as u64 / 8),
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
    fn darwin_imports_keep_c_underscores_and_distinguish_inode_widths() {
        let model = DataModel {
            layouts: Some(crate::datamodel::Layouts::new("darwin", "x86_64")),
            ..DataModel::LP64
        };
        let darwin = catalog::libraries()
            .iter()
            .find(|l| l.name == "darwin")
            .unwrap();
        for d in &darwin.protos {
            let name = d.name;
            let p = lookup(&format!("_{name}"), &model).unwrap();
            assert_eq!(p.params.len(), d.params.len(), "{name}");
        }
        for name in ["_stat$INODE64", "_lstat_INODE64", "_fstat$INODE64"] {
            assert_eq!(lookup(name, &model).unwrap().params.len(), 2);
            assert!(lookup(name, &DataModel::LP64).is_none());
        }
        assert!(lookup("_stat", &model).is_none());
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
        assert!(table().len() > 800);
    }

    #[test]
    fn names_are_declared_once() {
        // the table keeps the last of two declarations, so a repeat would silently change one
        let mut seen = std::collections::HashSet::new();
        for d in catalog::libraries().iter().flat_map(|l| &l.protos) {
            assert!(seen.insert(d.name), "{} is declared twice", d.name);
        }
    }

    #[test]
    fn va_list_and_wide_functions() {
        let m = DataModel::LP64;
        let v = lookup("vsnprintf", &m).unwrap();
        assert!(!v.variadic);
        assert_eq!(v.params.len(), 4);
        assert!(lookup("snprintf", &m).unwrap().variadic);
        assert_eq!(
            lookup("wcscpy", &m).unwrap().params[0],
            Ty::Other("wchar_t *".into())
        );
        assert_eq!(struct_param("__xstat", 2), Some("stat"));
        assert!(lookup("epoll_wait", &m).is_some());
        assert!(lookup("arc4random_buf", &m).is_some());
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
    fn floating_point_types() {
        let sqrt = float_types("sqrt").unwrap();
        assert_eq!(
            (sqrt.params, sqrt.result),
            (vec![Some("double")], Some("double"))
        );
        let ldexp = float_types("ldexpf").unwrap();
        assert_eq!(
            (ldexp.params, ldexp.result),
            (vec![Some("float"), None], Some("float"))
        );
        // variadic: the fortified versions too, which -O1 and up call in place of `printf`
        for name in ["printf", "__printf_chk", "__snprintf_chk"] {
            assert!(float_types(name).unwrap().variadic, "{name}");
        }
        // the integer parameters count too, for the registers a call reads
        assert_eq!(
            float_types("strcpy"),
            Some(FloatTypes {
                params: vec![None, None],
                ..Default::default()
            })
        );
        assert_eq!(float_types("abort").map(|t| t.params), Some(vec![]));
        assert_eq!(float_types("no_such_function"), None);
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
