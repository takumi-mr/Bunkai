//! Decompiled functions as one C file that compiles on its own: the types, the
//! structures, and a declaration of everything the code names but does not define.

use crate::ast::{BinOp, Expr, Field, Function, Stmt, Struct, Ty, UnOp};
use crate::datamodel::{DataModel, TypeStyle, with_style};
use crate::proto::{self, Proto};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;

/// Names the library headers would define, as far as the prototypes use them.
const TYPEDEFS: &[(&str, &str)] = &[
    // without `math.h`, whose functions the program may define or declare otherwise
    ("NAN", "#define NAN __builtin_nanf(\"\")"),
    ("INFINITY", "#define INFINITY __builtin_inff()"),
    (
        "int128_u",
        "typedef __int128 __attribute__((aligned(1))) int128_u;",
    ),
    (
        "uint128_u",
        "typedef unsigned __int128 __attribute__((aligned(1))) uint128_u;",
    ),
    ("ssize_t", "typedef intptr_t ssize_t;"),
    ("off_t", "typedef int64_t off_t;"),
    ("time_t", "typedef int64_t time_t;"),
    ("clock_t", "typedef int64_t clock_t;"),
    ("FILE", "typedef struct FILE FILE;"),
    ("DIR", "typedef struct DIR DIR;"),
    ("BOOL", "typedef int32_t BOOL;"),
    ("DWORD", "typedef uint32_t DWORD;"),
    ("UINT", "typedef uint32_t UINT;"),
    ("LONG", "typedef int32_t LONG;"),
    ("HRESULT", "typedef int32_t HRESULT;"),
    ("WPARAM", "typedef uintptr_t WPARAM;"),
    ("LPARAM", "typedef intptr_t LPARAM;"),
    ("LRESULT", "typedef intptr_t LRESULT;"),
    ("HANDLE", "typedef void *HANDLE;"),
    ("HWND", "typedef void *HWND;"),
    ("HDC", "typedef void *HDC;"),
    ("HKEY", "typedef void *HKEY;"),
    ("HMENU", "typedef void *HMENU;"),
    ("HMODULE", "typedef void *HMODULE;"),
    ("HINSTANCE", "typedef void *HINSTANCE;"),
    ("HGDIOBJ", "typedef void *HGDIOBJ;"),
    ("HCURSOR", "typedef void *HCURSOR;"),
    ("HICON", "typedef void *HICON;"),
    ("HGLOBAL", "typedef void *HGLOBAL;"),
    ("HLOCAL", "typedef void *HLOCAL;"),
];

/// The definition of an operation of LLVM the output writes as a call (`smin_i32`).
fn intrinsic(name: &str) -> Option<String> {
    if name == "raw_syscall" {
        // what the kernel returns: an error as `-errno`, where `syscall` returns -1
        return Some(
            [
                "#include <sys/syscall.h>",
                // under names of their own: the program may define `syscall` itself
                "#ifdef __linux__",
                "extern long unit_syscall(long, ...) __asm__(\"syscall\");",
                "extern int *unit_errno(void) __asm__(\"__errno_location\");",
                "#else",
                "#include <errno.h>",
                "#include <unistd.h>",
                "#define unit_syscall syscall",
                "#define unit_errno() (&errno)",
                "#endif",
                "static inline long raw_syscall7(long n, long a, long b, long c, long d, long e, long f, ...) { long r = unit_syscall(n, a, b, c, d, e, f); return r == -1 ? -*unit_errno() : r; }",
                "#define raw_syscall(...) raw_syscall7(__VA_ARGS__, 0, 0, 0, 0, 0, 0)",
            ]
            .join("\n"),
        );
    }
    if name == "raw_syscall_second" {
        // `syscall` does not give the second result register (rdx of `pipe` on FreeBSD)
        return Some("#define raw_syscall_second(r) 0L".into());
    }
    if let Some(d) = crate::vector::definition(name) {
        return Some(d);
    }
    let (op, width) = name.rsplit_once("_i")?;
    let bits: u32 = width
        .parse()
        .ok()
        .filter(|b| matches!(b, 8 | 16 | 32 | 64 | 128))?;
    let (s, u) = if bits == 128 {
        ("__int128".to_string(), "unsigned __int128".to_string())
    } else {
        (format!("int{bits}_t"), format!("uint{bits}_t"))
    };
    let two = |t: &str, body: &str| format!("static inline {t} {name}({t} a, {t} b) {{ {body} }}");
    let one = |body: String| format!("static inline {u} {name}({u} a) {{ {body} }}");
    let low = bits - 1;
    let float = if bits == 64 { "double" } else { "float" };
    let n = bits / 8;
    Some(match op {
        "bits_to_f64" | "bits_to_f32" => format!(
            "static inline {float} {name}({u} a) {{ {float} r; __builtin_memcpy(&r, &a, {n}); return r; }}"
        ),
        "f64_to_bits" | "f32_to_bits" => format!(
            "static inline {u} {name}({float} a) {{ {u} r; __builtin_memcpy(&r, &a, {n}); return r; }}"
        ),
        "smin" => two(&s, "return a < b ? a : b;"),
        "smax" => two(&s, "return a > b ? a : b;"),
        "umin" => two(&u, "return a < b ? a : b;"),
        "umax" => two(&u, "return a > b ? a : b;"),
        "uadd_sat" => two(&u, &format!("{u} r = a + b; return r < a ? ({u})-1 : r;")),
        "usub_sat" => two(&u, "return a > b ? a - b : 0;"),
        "sadd_sat" | "ssub_sat" => {
            let (f, up) = if op == "sadd_sat" {
                ("add", "b > 0")
            } else {
                ("sub", "b < 0")
            };
            let max = format!("({s})(({u})-1 >> 1)");
            two(
                &s,
                &format!(
                    "{s} r; return __builtin_{f}_overflow(a, b, &r) ? ({up} ? {max} : -{max} - 1) : r;"
                ),
            )
        }
        "abs" => one(format!("return ({s})a < 0 ? ({u})(0 - a) : a;")),
        "ctpop" => one("return __builtin_popcountll(a);".to_string()),
        "ctlz" => one(format!(
            "return a ? __builtin_clzll(a) - (64 - {bits}) : {bits};"
        )),
        "cttz" => one(format!("return a ? __builtin_ctzll(a) : {bits};")),
        "bitreverse" => one(format!(
            "{u} r = 0; for (unsigned i = 0; i < {bits}; i++) r = r << 1 | (a >> i & 1); return r;"
        )),
        "fshl" => format!(
            "static inline {u} {name}({u} a, {u} b, {u} n) {{ n &= {low}; return n ? ({u})(a << n | b >> ({bits} - n)) : a; }}"
        ),
        "fshr" => format!(
            "static inline {u} {name}({u} a, {u} b, {u} n) {{ n &= {low}; return n ? ({u})(a << ({bits} - n) | b >> n) : b; }}"
        ),
        _ => return None,
    })
}

fn declaration(ty: &Ty, name: &str) -> String {
    let t = ty.c(true);
    let space = if t.ends_with('*') { "" } else { " " };
    format!("{t}{space}{name}")
}

/// The declaration of a global variable: a byte is unsigned.
fn variable(ty: &Ty, name: &str) -> String {
    let t = ty.c(ty.bits() > 8);
    match t.split_once(" [") {
        Some((element, len)) => format!("{element} {name}[{len}"),
        None if t.ends_with('*') => format!("{t}{name}"),
        None => format!("{t} {name}"),
    }
}

fn prototype(name: &str, p: &Proto) -> String {
    let mut params: Vec<String> = p.params.iter().map(|t| t.c(true)).collect();
    if p.variadic {
        params.push("...".into());
    }
    if params.is_empty() {
        params.push("void".into());
    }
    format!("{}({});", declaration(&p.ret, name), params.join(", "))
}

/// Add the fields of `s` that `into` does not have and that overlap none of its own.
fn merge(into: &mut Struct, s: Struct) {
    into.packed |= s.packed;
    let end = |f: &Field| f.offset + u64::from(f.bits / 8).max(1);
    for f in s.fields {
        let apart = into
            .fields
            .iter()
            .all(|g| g.name != f.name && (end(g) <= f.offset || g.offset >= end(&f)));
        if apart {
            into.fields.push(f);
        }
    }
    into.fields.sort_by_key(|f| f.offset);
}

/// Does `text` use `word` as a whole identifier?
fn mentions(text: &str, word: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word)
        .any(|(i, _)| !text[..i].ends_with(part) && !text[i + word.len()..].starts_with(part))
}

/// Characters read through a `char *`, with the sign they have in the binary: the `char` of
/// another compiler may have the other one.
struct PlainChar {
    /// the variables that are a `char *`
    texts: HashSet<String>,
    /// the variables that point to a structure with a `char *`, with its field
    fields: HashSet<(String, String)>,
    signed: bool,
}

impl PlainChar {
    fn is_read(&self, e: &Expr) -> bool {
        let (Expr::Pointee(p) | Expr::Index(p, _)) = e else {
            return false;
        };
        match &**p {
            Expr::Var(v) => self.texts.contains(v),
            Expr::Deref { ptr, .. } => matches!(&**ptr, Expr::Field(base, name)
                if matches!(&**base, Expr::Var(v)
                    if self.fields.contains(&(v.clone(), name.clone())))),
            _ => false,
        }
    }

    fn expr(&self, e: &mut Expr) {
        // whether it is zero or ASCII, and its low bits, do not depend on the sign
        match e {
            Expr::AddrOf(x) => return self.place(x),
            Expr::Un(UnOp::LNot, x) => return self.either(x),
            Expr::Cast { ty, e: x, .. } if ty.bits() == 8 => return self.either(x),
            Expr::Bin(BinOp::Eq | BinOp::Ne, a, b)
                if matches!(**b, Expr::Int(0..=0x7f)) || self.is_read(a) && self.is_read(b) =>
            {
                self.either(a);
                return self.either(b);
            }
            _ => {}
        }
        e.children_mut(&mut |x| self.expr(x));
        if self.is_read(e) {
            let read = std::mem::replace(e, Expr::Undef);
            *e = Expr::Cast {
                ty: match self.signed {
                    true => Ty::Int(8),
                    false => Ty::UInt(8),
                },
                signed: self.signed,
                e: Box::new(read),
            };
        }
    }

    /// `e`, whose sign does not matter if it is a character that is read.
    fn either(&self, e: &mut Expr) {
        match self.is_read(e) {
            true => self.place(e),
            false => self.expr(e),
        }
    }

    /// `e` as something whose address is taken or that is written.
    fn place(&self, e: &mut Expr) {
        match e {
            Expr::Index(p, i) => {
                self.place(p);
                self.expr(i);
            }
            Expr::Member(p, _) => self.place(p),
            e => e.children_mut(&mut |x| self.expr(x)),
        }
    }

    fn stmts(&self, body: &mut [Stmt]) {
        for s in body {
            for b in s.blocks_mut() {
                self.stmts(b);
            }
            let condition = matches!(
                s,
                Stmt::If { .. } | Stmt::While { .. } | Stmt::DoWhile { .. }
            );
            s.each_expr_shallow_mut(&mut |e| match condition {
                true => self.either(e),
                false => self.expr(e),
            });
        }
    }

    fn write(f: &mut Function, signed: bool) {
        let text =
            |t: &Ty| matches!(t, Ty::Other(s) if matches!(s.as_str(), "char *" | "const char *"));
        let texts: HashSet<String> = (f.params.iter().chain(&f.locals))
            .filter(|v| text(&v.1))
            .map(|v| v.0.clone())
            .collect();
        let mut fields = HashSet::new();
        for (v, t) in f.params.iter().chain(&f.locals) {
            if let Ty::Other(t) = t
                && let Some(tag) = t.strip_prefix("struct ").and_then(|t| t.strip_suffix('*'))
                && let Some(s) = f.structs.iter().find(|s| s.name == tag.trim_end())
            {
                let own = s.fields.iter().filter(|f| text(&f.ty));
                fields.extend(own.map(|f| (v.clone(), f.name.clone())));
            }
        }
        if !texts.is_empty() || !fields.is_empty() {
            PlainChar {
                texts,
                fields,
                signed,
            }
            .stmts(&mut f.body);
        }
    }
}

/// The C file of `functions`, with the structures they use. `signature` gives the
/// types of functions that are named but not among them, and `global` those of the global
/// variables that are only named.
///
/// The file compiles; it links only as far as the code does not read data of the
/// binary or reach what could not be lifted (`__bunkai_unlifted`, an unresolved
/// `__bunkai_indirect_jump`).
pub fn emit(
    mut functions: Vec<Function>,
    signature: &dyn Fn(&str) -> Option<Proto>,
    is_function: &dyn Fn(&str) -> bool,
    global: &dyn Fn(&str) -> Option<Ty>,
    thread: &dyn Fn(&str) -> bool,
    model: &DataModel,
    style: TypeStyle,
) -> String {
    // Functions of one name (static ones of different files) get apart. A call
    // does not say which it means, so the name itself stays declared on its own.
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    for f in &functions {
        *count.entry(f.name.clone()).or_default() += 1;
    }
    for (i, f) in functions.iter_mut().enumerate() {
        if count[&f.name] > 1 {
            f.name = format!("{}_{i}", f.name);
        }
    }
    for f in &mut functions {
        PlainChar::write(f, model.char_signed);
    }
    let defined: HashSet<String> = functions.iter().map(|f| f.name.clone()).collect();
    // Each function has the fields it uses; the file has them all, one definition for
    // each name (a structure of the table and one of the catalog can both be `stat`).
    let mut structs: Vec<Struct> = vec![];
    let mut by_name: HashMap<String, usize> = HashMap::new();
    for f in &mut functions {
        for s in &f.structs {
            match by_name.get(&s.name) {
                Some(&i) => merge(&mut structs[i], s.clone()),
                None => {
                    by_name.insert(s.name.clone(), structs.len());
                    structs.push(s.clone());
                }
            }
        }
    }
    // what is on the stack frame has to know how large they are
    for f in &mut functions {
        for s in &mut f.structs {
            *s = structs[by_name[&s.name]].clone();
        }
    }
    structs.sort_by_key(|s| s.id);
    let mut called: BTreeSet<String> = BTreeSet::new();
    let mut named: BTreeSet<String> = BTreeSet::new();
    // global variables read or written as the type they have (`Expr::AddrOf`)
    let mut typed: BTreeMap<String, Ty> = BTreeMap::new();
    let mut note = |ty: &Ty, ptr: &Expr| {
        if let Expr::AddrOf(x) = ptr
            && let Expr::Name(n) = &**x
        {
            typed.insert(n.clone(), ty.clone());
        }
    };
    for f in &functions {
        for s in &f.body {
            s.walk(&mut |x: &Stmt| {
                if let Stmt::Store { ty, ptr, .. } = x {
                    note(ty, ptr);
                }
                x.each_expr_shallow(&mut |e| {
                    e.walk(&mut |y| {
                        if let Expr::Deref { ty, ptr, .. } = y {
                            note(ty, ptr);
                        }
                    });
                    // `g.field_8`, `g[i]`
                    e.walk(&mut |y| {
                        let mut x = y;
                        while let Expr::Index(p, _) | Expr::Member(p, _) = x {
                            x = p;
                        }
                        if let (Expr::Index(..) | Expr::Member(..), Expr::Name(n)) = (y, x) {
                            named.insert(n.clone());
                        }
                    });
                    e.walk(&mut |y| match y {
                        Expr::Call { callee, .. } => {
                            if let Expr::Global(g) = &**callee {
                                called.insert(g.clone());
                            }
                        }
                        Expr::Global(g) => {
                            named.insert(crate::ast::global_name(g));
                        }
                        _ => {}
                    });
                });
            });
        }
    }

    // the file may be built for a target whose plain `char` has the other signedness
    let style = match style {
        TypeStyle::Native(m) => TypeStyle::Native(m.with_explicit_char()),
        fixed => fixed,
    };
    with_style(style, || {
        let mut body = String::new();
        for s in &structs {
            let _ = writeln!(body, "{}", crate::ast::struct_declaration(s));
        }
        // declarations of what is defined below
        for f in &functions {
            let params = f.params.iter().map(|p| p.1.clone()).collect();
            let own = Proto {
                ret: f.ret.clone(),
                params,
                variadic: f.variadic,
            };
            let _ = writeln!(body, "{}", prototype(&f.name, &own));
        }
        body.push('\n');
        // and of the rest
        let storage = |name: &str| match thread(name) {
            true => "extern _Thread_local",
            false => "extern",
        };
        let functions_named = named.iter().filter(|n| is_function(n)).cloned();
        let external: BTreeSet<String> = called
            .iter()
            .cloned()
            .chain(functions_named)
            .filter(|n| !defined.contains(n) && !n.starts_with("__builtin_"))
            .filter(|n| !matches!(n.as_str(), "va_start" | "va_copy"))
            .collect();
        for name in &external {
            if let Some(definition) = intrinsic(name) {
                let _ = writeln!(body, "{definition}");
                continue;
            }
            let several = count.get(name).is_some_and(|&n| n > 1);
            match signature(name).or_else(|| proto::lookup(name, model)) {
                // the calls take the result as what the name says, whichever they mean
                Some(p) if several => {
                    let any = variable(&p.ret, &format!("{name}()"));
                    let _ = writeln!(body, "{any};");
                }
                Some(p) => {
                    let _ = writeln!(body, "{}", prototype(name, &p));
                }
                // nothing is known: any arguments
                None => {
                    let _ = writeln!(body, "{} {name}();", Ty::Int(64).c(true));
                }
            }
        }
        for name in named
            .iter()
            .filter(|n| !defined.contains(*n) && !external.contains(*n) && !called.contains(*n))
            .filter(|n| !typed.contains_key(*n))
        {
            let ty = global(name).unwrap_or_else(|| Ty::Other("char".into()));
            let _ = writeln!(body, "{} {};", storage(name), variable(&ty, name));
        }
        // as `Stmt::Store` writes them: signed, a byte unsigned
        for (name, ty) in &typed {
            if let Some(ty) = global(name) {
                let _ = writeln!(body, "{} {};", storage(name), variable(&ty, name));
                continue;
            }
            let signed = ty.bits() > 8;
            let _ = writeln!(body, "{} {} {name};", storage(name), ty.c(signed));
        }
        body.push('\n');
        for f in &functions {
            let _ = writeln!(body, "{}", f.definition());
        }

        let mut out = String::new();
        if mentions(&body, crate::varargs::LIST) {
            out.push_str("#include <stdarg.h>\n");
        }
        out.push_str("#include <stdbool.h>\n#include <stddef.h>\n#include <stdint.h>\n\n");
        for (name, line) in TYPEDEFS {
            if mentions(&body, name) {
                let _ = writeln!(out, "{line}");
            }
        }
        // a wide character as `getwc` returns it: 16 bits on Windows
        if mentions(&body, "wint_t") {
            let bits = if *model == DataModel::LLP64 { 16 } else { 32 };
            let _ = writeln!(out, "typedef uint{bits}_t wint_t;");
        }
        // structures point to each other, also to ones that are not defined here
        let tags: BTreeSet<&str> = body
            .match_indices("struct ")
            .filter_map(|(i, _)| {
                body[i + 7..]
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .next()
            })
            .filter(|t| !t.is_empty() && *t != "__attribute__")
            .collect();
        for t in tags {
            let _ = writeln!(out, "struct {t};");
        }
        out.push('\n');
        out.push_str(&body);
        out
    })
}
