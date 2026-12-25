//! C++: Itanium symbol mangling (`_Z…`).

use crate::{Evidence, Lang, rust};
use bunkai_decomp::structure::ast_name;
use demangler::cpp::{Ast, Kind, Node};

/// C++ names on top of the default profile. Only WebAssembly modules are detected as C++: the
/// output for native code is C, which has no qualified names.
pub struct Cpp;

impl Lang for Cpp {
    fn id(&self) -> &'static str {
        "cpp"
    }
    fn name(&self) -> &'static str {
        "C++"
    }
    fn detect(&self, e: &Evidence) -> u8 {
        let cpp = |s: &String| !rust::is_mangled(s) && (parse(s).is_some() || is_signature(s));
        if e.wasm && e.symbols.iter().any(cpp) {
            60
        } else {
            0
        }
    }
    /// With the parameters and the template arguments, which tell overloads apart.
    fn demangle(&self, symbol: &str) -> Option<String> {
        if rust::is_mangled(symbol) {
            return rust::demangle(symbol);
        }
        Some(parse(symbol)?.to_string())
    }
    /// The path only: a call shows its arguments anyway.
    fn code_name(&self, symbol: &str) -> Option<String> {
        if rust::is_mangled(symbol) {
            return rust::demangle(symbol);
        }
        match parse(symbol) {
            Some(ast) => path(&ast.root()),
            None => readable_path(symbol),
        }
    }
    fn overloaded_names(&self) -> bool {
        true
    }
    fn qualified_symbols(&self) -> bool {
        true
    }
}

/// `ns::f(int) const`, which no identifier looks like.
fn is_signature(name: &str) -> bool {
    name.contains("::") && (name.ends_with(')') || name.ends_with(") const"))
}

/// The path of a name that was demangled before we saw it (`wasm-ld` writes such names into
/// WebAssembly modules): without the parameters, the template arguments and the return type, and
/// with every segment an identifier, as [`Lang::code_name`] writes a mangled symbol. `None` for
/// a name that needs no change.
pub fn readable_path(name: &str) -> Option<String> {
    if !(name.contains("::") || name.contains('(') || name.contains('<')) {
        return None;
    }
    // Rust writes `<Type as Trait>::method`, which is printed like a demangled symbol.
    if name.starts_with('<') {
        return Some(name.to_string());
    }
    let text = name.replace("(anonymous namespace)", "anonymous");
    let mut segments: Vec<String> = Vec::new();
    let mut segment = String::new();
    let mut rest = text.as_str();
    while let Some(c) = rest.chars().next() {
        if segment.is_empty()
            && let Some((word, after)) = leading_operator(rest)
        {
            segment = word;
            rest = after;
        } else if let Some(after) = rest.strip_prefix("::") {
            segments.push(std::mem::take(&mut segment));
            rest = after;
        } else if c == '<' {
            rest = after_brackets(rest)?;
        } else if c == '(' {
            // the parameters; only an entity inside the function goes on after them
            let after = after_brackets(rest)?;
            let after = after.strip_prefix(" const").unwrap_or(after);
            if !after.starts_with("::") {
                break;
            }
            rest = after;
        } else if c == ' ' {
            // what came before was the return type
            segments.clear();
            segment.clear();
            rest = &rest[1..];
        } else {
            segment.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    segments.push(segment);
    if segments.last().is_some_and(|s| rust::is_hash(s)) {
        segments.pop();
    }
    let segments: Vec<String> = segments
        .iter()
        .map(|s| match s.strip_prefix('~') {
            Some(_) => "dtor".into(),
            None => ast_name(s),
        })
        .collect();
    let path = segments.join("::");
    (!path.is_empty() && path != name).then_some(path)
}

/// `operator<<` at the start of `text`, as an identifier, and what follows it.
fn leading_operator(text: &str) -> Option<(String, &str)> {
    let after = text.strip_prefix("operator")?;
    // the longer spellings first
    const SPELLINGS: &[&str] = &[
        "<=>", "<<=", ">>=", "->*", "()", "[]", "->", "<<", ">>", "<=", ">=", "==", "!=", "&&",
        "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<", ">", "+", "-", "*",
        "/", "%", "&", "|", "^", "~", "!", "=", ",",
    ];
    if let Some(s) = SPELLINGS.iter().find(|s| after.starts_with(**s)) {
        return Some((operator(s), &after[s.len()..]));
    }
    // `operator new`, or a conversion to a type
    let named = after.strip_prefix(' ')?;
    let rest = &named[named.find('(').unwrap_or(named.len())..];
    let word = match &named[..named.len() - rest.len()] {
        kind @ ("new" | "new[]" | "delete" | "delete[]") => operator(kind),
        _ => operator(""),
    };
    Some((word, rest))
}

/// What follows the brackets that `text` starts with.
fn after_brackets(text: &str) -> Option<&str> {
    let mut depth = 0;
    let mut previous = ' ';
    for (at, c) in text.char_indices() {
        match c {
            '<' | '(' => depth += 1,
            // not the arrow of `->`
            '>' if previous == '-' => {}
            '>' | ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return Some(&text[at + c.len_utf8()..]);
        }
        previous = c;
    }
    None
}

fn parse(symbol: &str) -> Option<Ast<'_>> {
    if !symbol.starts_with("_Z") {
        return None;
    }
    demangler::cpp::parse(symbol.as_bytes(), demangler::Budget::default()).ok()
}

/// The qualified name of an entity, without parameters and template arguments. `None` for a type
/// that has no name of its own (a pointer) and for what the names of functions do not contain.
fn path(n: &Node) -> Option<String> {
    let children = n.children();
    let of = |k: usize| path(children.get(k)?);
    let part = |name: &str| Some(format!("{}::{name}", of(0)?));
    match n.kind() {
        Kind::Encoding
        | Kind::Function
        | Kind::Data
        | Kind::Name
        | Kind::AbiTag
        | Kind::UnqualifiedName
        | Kind::DotSuffix => of(0),
        Kind::NestedName if children.len() == 1 => of(0),
        Kind::NestedName => {
            let scope = of(0)?;
            let name = match structor(&children[1]) {
                Some(code) if code.starts_with('C') => scope.rsplit("::").next()?.to_string(),
                Some("D0") => "deleting_dtor".into(),
                Some(_) => "dtor".into(),
                None => of(1)?,
            };
            Some(format!("{scope}::{name}"))
        }
        Kind::LocalName => Some(format!("{}::{}", of(0)?, of(1)?)),
        Kind::Identifier => Some(ast_name(n.text()?)),
        Kind::Substitution => Some(n.text()?.to_string()),
        Kind::BuiltinType => Some(ast_name(n.text()?)),
        Kind::OperatorName => Some(operator(n.text()?)),
        Kind::Lambda => Some(format!("lambda_{}", ast_name(n.text()?))),
        Kind::UnnamedType => Some(format!("unnamed_{}", ast_name(n.text()?))),
        Kind::VTable => part("vtable"),
        Kind::Vtt => part("vtt"),
        Kind::CtorVtable => part("construction_vtable"),
        Kind::TypeInfo => part("typeinfo"),
        Kind::TypeInfoName => part("typeinfo_name"),
        Kind::GuardVariable => part("guard"),
        Kind::ReferenceTemporary => part("temporary"),
        Kind::TlsInit => part("tls_init"),
        Kind::TlsWrapper => part("tls_wrapper"),
        Kind::Thunk => part("thunk"),
        _ => None,
    }
}

/// The ABI code (`C1`, `D0`, ...) when `n` names a constructor or a destructor.
fn structor<'n>(n: &'n Node) -> Option<&'n str> {
    match n.kind() {
        Kind::CtorDtorName => n.text(),
        Kind::UnqualifiedName | Kind::AbiTag | Kind::Name => structor(n.children().first()?),
        _ => None,
    }
}

/// `operator==` as an identifier, `operator_eq`.
fn operator(text: &str) -> String {
    let spelling = text.strip_prefix("operator").unwrap_or(text).trim();
    let word = match spelling {
        "" => "convert",
        "==" => "eq",
        "!=" => "ne",
        "<" => "lt",
        ">" => "gt",
        "<=" => "le",
        ">=" => "ge",
        "<=>" => "compare",
        "+" => "add",
        "-" => "sub",
        "*" => "mul",
        "/" => "div",
        "%" => "rem",
        "&" => "and",
        "|" => "or",
        "^" => "xor",
        "~" => "not",
        "!" => "lnot",
        "&&" => "land",
        "||" => "lor",
        "<<" => "shl",
        ">>" => "shr",
        "=" => "assign",
        "+=" => "add_assign",
        "-=" => "sub_assign",
        "*=" => "mul_assign",
        "/=" => "div_assign",
        "%=" => "rem_assign",
        "&=" => "and_assign",
        "|=" => "or_assign",
        "^=" => "xor_assign",
        "<<=" => "shl_assign",
        ">>=" => "shr_assign",
        "++" => "inc",
        "--" => "dec",
        "->" => "arrow",
        "->*" => "arrow_star",
        "," => "comma",
        "()" => "call",
        "[]" => "index",
        "new[]" => "new_array",
        "delete[]" => "delete_array",
        other => {
            return format!(
                "operator_{}",
                ast_name(other.trim_start_matches(['"', ' ']))
            );
        }
    };
    format!("operator_{word}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_shows_the_signature_and_code_the_path() {
        for (symbol, shown, code) in [
            ("_Z3addii", "add(int, int)", "add"),
            (
                "_ZNSt3__26locale5__impC2Em",
                "std::__2::locale::__imp::__imp(unsigned long)",
                "std::__2::locale::__imp::__imp",
            ),
            (
                "_ZNSt3__26vectorIiNS_9allocatorIiEEE9push_backEOi",
                "std::__2::vector<int, std::__2::allocator<int>>::push_back(int&&)",
                "std::__2::vector::push_back",
            ),
            ("_ZN1AD0Ev", "A::~A()", "A::deleting_dtor"),
            ("_ZN1AD2Ev", "A::~A()", "A::dtor"),
            ("_ZN1AeqERKS_", "A::operator==(A const&)", "A::operator_eq"),
            ("_ZN1AcvbEv", "A::operator bool()", "A::operator_convert"),
            ("_ZTV1A", "vtable for A", "A::vtable"),
            // Rust next to C++ in one module
            (
                "_ZN4core9panicking5panic17h0123456789abcdefE",
                "core::panicking::panic",
                "core::panicking::panic",
            ),
        ] {
            assert_eq!(Cpp.demangle(symbol).as_deref(), Some(shown), "{symbol}");
            assert_eq!(Cpp.code_name(symbol).as_deref(), Some(code), "{symbol}");
        }
        for plain in ["main", "_Zebra", "_RegisterClass", "_ZN3foo"] {
            assert_eq!(Cpp.demangle(plain), None, "{plain}");
            assert_eq!(Cpp.code_name(plain), None, "{plain}");
        }
        // the typeinfo of a pointer has no path
        assert_eq!(Cpp.code_name("_ZTIPKc"), None);
    }

    #[test]
    fn a_demangled_name_is_cut_to_its_path() {
        for (name, path) in [
            ("app::put(long)", "app::put"),
            ("app::Box<int>::get(int) const", "app::Box::get"),
            (
                "app::Box<int>::operator==(app::Box<int> const&) const",
                "app::Box::operator_eq",
            ),
            ("app::Box<int>::~Box()", "app::Box::dtor"),
            (
                "app::(anonymous namespace)::hidden(int (*)(int), unsigned long long)",
                "app::anonymous::hidden",
            ),
            ("run::$_0::operator()(int) const", "run::__0::operator_call"),
            ("f(int)::local(char)", "f::local"),
            ("void std::__2::sort<int*>(int*, int*)", "std::__2::sort"),
            ("A::operator<<(int)", "A::operator_shl"),
            ("A::operator bool() const", "A::operator_convert"),
            ("A::operator new(unsigned long)", "A::operator_new"),
            ("ns::operator<<<char>(ns::Os&, char)", "ns::operator_shl"),
            (
                "core::panicking::panic_fmt::h0123456789abcdef",
                "core::panicking::panic_fmt",
            ),
        ] {
            assert_eq!(readable_path(name).as_deref(), Some(path), "{name}");
        }
        for plain in ["main", "_Z3addii", "core::fmt::write", "f(unclosed"] {
            assert_ne!(readable_path(plain).as_deref(), Some("f"), "{plain}");
        }
        assert_eq!(readable_path("main"), None);
        assert_eq!(readable_path("core::fmt::write"), None);
        assert_eq!(Cpp.code_name("app::put(long)").as_deref(), Some("app::put"));
    }

    #[test]
    fn only_webassembly_is_detected() {
        let of = |wasm, symbols: &[&str]| {
            Cpp.detect(&Evidence {
                symbols: symbols.iter().map(|s| s.to_string()).collect(),
                wasm,
                ..Evidence::default()
            })
        };
        assert_eq!(of(true, &["main", "_Z3addii"]), 60);
        assert_eq!(of(false, &["main", "_Z3addii"]), 0);
        assert_eq!(of(true, &["main"]), 0);
        assert_eq!(of(true, &["app::put(long)"]), 60);
        assert_eq!(of(true, &["core::fmt::write"]), 0);
        assert_eq!(
            of(true, &["_ZN4core9panicking5panic17h0123456789abcdefE"]),
            0
        );
    }
}
