use crate::{Evidence, Lang};
use bunkai_core::Program;
use bunkai_core::loader::Section;
use bunkai_decomp::ast;
use bunkai_llvm::Abi;
use std::collections::{HashMap, HashSet};

/// Go (gc toolchain): register-based calling convention since 1.17.
pub struct Go;

impl Lang for Go {
    fn id(&self) -> &'static str {
        "go"
    }
    fn name(&self) -> &'static str {
        "Go"
    }
    fn detect(&self, e: &Evidence) -> u8 {
        let has = |n: &str| e.sections.iter().any(|s| s == n);
        if has(".gopclntab") || has(".go.buildinfo") || has("__gopclntab") {
            return 95;
        }
        let rt = e
            .symbols
            .iter()
            .filter(|s| s.starts_with("runtime.") || s.starts_with("main."))
            .count();
        if e.symbols.iter().any(|s| s == "runtime.main") || rt >= 8 {
            return 90;
        }
        if e.strings.iter().any(|s| s.starts_with("Go build ID")) {
            return 80;
        }
        0
    }
    fn ignore_indirect_args(&self) -> bool {
        true
    }
    fn c_strings(&self) -> bool {
        false
    }
    fn rewrite(&self, p: &Program, f: &mut ast::Function) {
        // the identifiers the output uses for labelled addresses
        let named: HashMap<String, u64> = p
            .labels
            .iter()
            .map(|(a, l)| {
                let id = l
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                (id, *a)
            })
            .collect();
        let mut string_types = HashSet::new();
        rewrite_stmts(p, &named, &mut string_types, &mut f.body);
    }
    fn max_params(&self, p: &Program) -> std::collections::HashMap<u64, usize> {
        // a word of arguments per register at most: the table says how many bytes there are
        let word = (p.bin.info.bits / 8).max(1) as usize;
        pclntab(&p.bin)
            .into_iter()
            .map(|f| (f.addr, f.args as usize / word))
            .collect()
    }
    fn abi(&self, p: &Program) -> Abi {
        // the register ABI only exists on amd64
        if p.bin.info.arch == bunkai_core::Arch::X86_64 {
            Abi::go()
        } else {
            crate::default_abi(p)
        }
    }
}

/// The address an expression holds, when it is a constant (including pointer-width casts).
fn const_addr(e: &ast::Expr, named: &HashMap<String, u64>, bits: u32) -> Option<u64> {
    match e {
        ast::Expr::Int(v) => u64::try_from(*v).ok(),
        ast::Expr::Global(g) => match g.strip_prefix("g_") {
            Some(h) => u64::from_str_radix(h, 16).ok(),
            None => named.get(g).copied(),
        },
        ast::Expr::Cast { ty, e, .. } if ty.bits() == bits => const_addr(e, named, bits),
        _ => None,
    }
}

/// Read-only sections where Go places immutable data and static `string` headers (`.rodata`,
/// `.rdata`, PIE `.data.rel.ro`, Mach-O `__DATA_CONST.__rodata`).
fn is_ro_header_section(sec: &Section) -> bool {
    !sec.exec
        && (!sec.write
            || sec.name.contains("rodata")
            || sec.name.contains("rel.ro")
            || sec.name.contains("__DATA_CONST"))
}

/// The text at `addr` if `len` bytes there read as a string literal.
fn go_text(p: &Program, addr: u64, len: usize) -> Option<String> {
    if len == 0 || len > 4096 {
        return None;
    }
    if p.bin.section_at(addr).is_some_and(|s| s.exec) {
        return None;
    }
    let b = p.bin.read(addr, len).filter(|b| b.len() == len)?;
    let t = std::str::from_utf8(b).ok()?;
    t.chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
        .then(|| t.to_string())
}

/// A static Go `string` header (`{ ptr, len }` in read-only data), as pointed to by the data word
/// of an interface (`fmt.Println("hello")`, `panic("boom")`, ...).
fn static_string(p: &Program, addr: u64) -> Option<String> {
    if p.functions.contains_key(&addr) {
        return None;
    }
    let word = (p.bin.info.bits / 8).max(1) as u64;
    if !addr.is_multiple_of(word) {
        return None;
    }
    let sec = p.bin.section_at(addr)?;
    if !is_ro_header_section(sec)
        || addr.checked_add(2 * word)? > sec.addr.saturating_add(sec.file_size)
    {
        return None;
    }
    let ptr = p.bin.read_ptr(addr)?;
    let len = usize::try_from(p.bin.read_ptr(addr + word)?).ok()?;
    let str_sec = p.bin.section_at(ptr)?;
    if str_sec.exec || str_sec.write {
        return None;
    }
    go_text(p, ptr, len)
}

/// Whether `addr` is a Go `abi.Type` descriptor of kind `string` (`Kind == 24`).
fn is_string_type(p: &Program, addr: u64) -> bool {
    let word = (p.bin.info.bits / 8).max(1) as u64;
    if !addr.is_multiple_of(word) || p.functions.contains_key(&addr) {
        return false;
    }
    let Some(sec) = p.bin.section_at(addr) else {
        return false;
    };
    if !is_ro_header_section(sec) {
        return false;
    }
    let Some(meta) = p.bin.read(addr + 2 * word, 8).filter(|b| b.len() == 8) else {
        return false;
    };
    p.bin.read_ptr(addr) == Some(2 * word)
        && p.bin.read_ptr(addr + word) == Some(word)
        && u64::from(meta[5]) == word
        && u64::from(meta[6]) == word
        && (meta[7] & 0x1f) == 24
}

/// Whether `addr` holds a zero-length static `string` header (`{ 0, 0 }` or `{ ro_ptr, 0 }`).
fn is_empty_string_header(p: &Program, addr: u64) -> bool {
    let word = (p.bin.info.bits / 8).max(1) as u64;
    if !addr.is_multiple_of(word) || p.functions.contains_key(&addr) {
        return false;
    }
    let Some(sec) = p.bin.section_at(addr) else {
        return false;
    };
    if !is_ro_header_section(sec)
        || addr
            .checked_add(2 * word)
            .is_none_or(|end| end > sec.addr.saturating_add(sec.file_size))
    {
        return false;
    }
    let Some(ptr) = p.bin.read_ptr(addr) else {
        return false;
    };
    p.bin.read_ptr(addr + word) == Some(0)
        && (ptr == 0 || p.bin.section_at(ptr).is_some_and(|s| !s.exec && !s.write))
}

fn is_string_type_expr(
    p: &Program,
    named: &HashMap<String, u64>,
    string_types: &HashSet<String>,
    e: &ast::Expr,
) -> bool {
    match e {
        ast::Expr::Var(v) => string_types.contains(v),
        ast::Expr::Cast { ty, e, .. } if ty.bits() == p.bin.info.bits => {
            is_string_type_expr(p, named, string_types, e)
        }
        _ => const_addr(e, named, p.bin.info.bits).is_some_and(|a| is_string_type(p, a)),
    }
}

fn is_next_word(
    a: &ast::Expr,
    b: &ast::Expr,
    word: u64,
    named: &HashMap<String, u64>,
    bits: u32,
) -> bool {
    let w = i128::from(word);
    match (a, b) {
        (ast::Expr::PtrAdd(ba, oa), ast::Expr::PtrAdd(bb, ob)) if ba == bb => {
            matches!((&**oa, &**ob), (ast::Expr::Int(x), ast::Expr::Int(y)) if *y - *x == w)
        }
        (_, ast::Expr::PtrAdd(bb, ob)) if **bb == *a => **ob == ast::Expr::Int(w),
        _ => const_addr(a, named, bits)
            .zip(const_addr(b, named, bits))
            .is_some_and(|(xa, xb)| xb == xa.wrapping_add(word)),
    }
}

fn rewrite_stmts(
    p: &Program,
    named: &HashMap<String, u64>,
    string_types: &mut HashSet<String>,
    stmts: &mut [ast::Stmt],
) {
    let bits = p.bin.info.bits;
    let word = u64::from((bits / 8).max(1));

    // Empty `string` boxed in an `eface`: `*(slot) = &type:string; *(slot + word) = &zero_hdr;`.
    let mut scan_types = string_types.clone();
    let mut prev_type_slot: Option<ast::Expr> = None;
    for st in stmts.iter_mut() {
        match st {
            ast::Stmt::Loc(_) => {}
            ast::Stmt::Store { ptr, val, .. } => {
                if let Some(prev) = &prev_type_slot
                    && is_next_word(prev, ptr, word, named, bits)
                    && const_addr(val, named, bits).is_some_and(|a| is_empty_string_header(p, a))
                {
                    *val = ast::Expr::Str(String::new());
                }
                prev_type_slot =
                    is_string_type_expr(p, named, &scan_types, val).then(|| ptr.clone());
            }
            _ => {
                prev_type_slot = None;
                if let ast::Stmt::Assign(v, e) = st {
                    if is_string_type_expr(p, named, &scan_types, e) {
                        scan_types.insert(v.clone());
                    } else {
                        scan_types.remove(v);
                    }
                } else {
                    for v in st.defines() {
                        scan_types.remove(v);
                    }
                }
            }
        }
    }

    for st in stmts.iter_mut() {
        match st {
            ast::Stmt::Assign(v, e) => {
                if is_string_type_expr(p, named, string_types, e) {
                    string_types.insert(v.clone());
                } else {
                    string_types.remove(v);
                }
                rewrite_value(p, named, string_types, e);
            }
            ast::Stmt::Results(names, e) => {
                for v in names {
                    string_types.remove(v);
                }
                rewrite_value(p, named, string_types, e);
            }
            ast::Stmt::Store { ptr, val, .. } => {
                rewrite_addr_subexprs(p, named, string_types, ptr);
                rewrite_value(p, named, string_types, val);
            }
            ast::Stmt::Expr(e) | ast::Stmt::Return(Some(e)) => {
                rewrite_value(p, named, string_types, e);
            }
            ast::Stmt::If { cond, then, els } => {
                rewrite_value(p, named, string_types, cond);
                let mut then_types = string_types.clone();
                rewrite_stmts(p, named, &mut then_types, then);
                let mut else_types = string_types.clone();
                rewrite_stmts(p, named, &mut else_types, els);
                drop_assigned(string_types, then);
                drop_assigned(string_types, els);
            }
            ast::Stmt::While { cond, body } | ast::Stmt::DoWhile { body, cond } => {
                drop_assigned(string_types, body);
                rewrite_value(p, named, string_types, cond);
                let mut loop_types = string_types.clone();
                rewrite_stmts(p, named, &mut loop_types, body);
            }
            ast::Stmt::Loop(body) => {
                drop_assigned(string_types, body);
                let mut loop_types = string_types.clone();
                rewrite_stmts(p, named, &mut loop_types, body);
            }
            ast::Stmt::Switch { value, cases } => {
                rewrite_value(p, named, string_types, value);
                for c in cases {
                    let mut case_types = string_types.clone();
                    rewrite_stmts(p, named, &mut case_types, &mut c.body);
                    drop_assigned(string_types, &c.body);
                }
            }
            _ => {}
        }
    }
}

fn drop_assigned(string_types: &mut HashSet<String>, stmts: &[ast::Stmt]) {
    for st in stmts {
        st.walk(&mut |s| {
            for v in s.defines() {
                string_types.remove(v);
            }
        });
    }
}

/// Rewrite an expression in value position (not a dereference/store target or callee).
fn rewrite_value(
    p: &Program,
    named: &HashMap<String, u64>,
    string_types: &HashSet<String>,
    e: &mut ast::Expr,
) {
    let bits = p.bin.info.bits;
    if let Some(a) = const_addr(e, named, bits)
        && let Some(s) = static_string(p, a)
    {
        *e = ast::Expr::Str(s);
        return;
    }
    match e {
        ast::Expr::Call { callee, args } => {
            if !matches!(&**callee, ast::Expr::Global(_) | ast::Expr::Int(_)) {
                rewrite_addr_subexprs(p, named, string_types, callee);
            }
            let mut k = 0;
            while k + 1 < args.len() {
                if is_string_type_expr(p, named, string_types, &args[k])
                    && const_addr(&args[k + 1], named, bits)
                        .is_some_and(|a| is_empty_string_header(p, a))
                {
                    args[k + 1] = ast::Expr::Str(String::new());
                }
                k += 1;
            }
            for a in args.iter_mut() {
                rewrite_value(p, named, string_types, a);
            }
            string_args(p, named, args);
        }
        ast::Expr::Deref { ptr, .. } => rewrite_addr_subexprs(p, named, string_types, ptr),
        ast::Expr::PtrAdd(base, off) => {
            rewrite_addr_subexprs(p, named, string_types, base);
            rewrite_addr_subexprs(p, named, string_types, off);
        }
        ast::Expr::Index(base, idx) => {
            rewrite_addr_subexprs(p, named, string_types, base);
            rewrite_addr_subexprs(p, named, string_types, idx);
        }
        ast::Expr::Cond(c, a, b) => {
            rewrite_value(p, named, string_types, c);
            rewrite_value(p, named, string_types, a);
            rewrite_value(p, named, string_types, b);
        }
        ast::Expr::Cast { e: inner, .. } | ast::Expr::Un(_, inner) => {
            rewrite_value(p, named, string_types, inner);
        }
        ast::Expr::Bin(
            ast::BinOp::Eq | ast::BinOp::Ne | ast::BinOp::LAnd | ast::BinOp::LOr,
            a,
            b,
        ) => {
            rewrite_value(p, named, string_types, a);
            rewrite_value(p, named, string_types, b);
        }
        ast::Expr::Bin(_, a, b) => {
            rewrite_addr_subexprs(p, named, string_types, a);
            rewrite_addr_subexprs(p, named, string_types, b);
        }
        _ => {}
    }
    rewrite_string_call(e);
}

/// Visit nested calls inside address or arithmetic expressions without turning base pointers or
/// arithmetic constants into string literals.
fn rewrite_addr_subexprs(
    p: &Program,
    named: &HashMap<String, u64>,
    string_types: &HashSet<String>,
    e: &mut ast::Expr,
) {
    match e {
        ast::Expr::Call { .. } => rewrite_value(p, named, string_types, e),
        ast::Expr::Un(_, a) | ast::Expr::Cast { e: a, .. } | ast::Expr::Deref { ptr: a, .. } => {
            rewrite_addr_subexprs(p, named, string_types, a);
        }
        ast::Expr::Bin(_, a, b) | ast::Expr::PtrAdd(a, b) | ast::Expr::Index(a, b) => {
            rewrite_addr_subexprs(p, named, string_types, a);
            rewrite_addr_subexprs(p, named, string_types, b);
        }
        ast::Expr::Cond(a, b, c) => {
            rewrite_addr_subexprs(p, named, string_types, a);
            rewrite_addr_subexprs(p, named, string_types, b);
            rewrite_addr_subexprs(p, named, string_types, c);
        }
        _ => {}
    }
}

/// A Go string is two words, pointer and length; passed as arguments they are two neighbouring
/// ones. `f(&data, 5)` where `data` holds `world` becomes `f("world")`.
fn string_args(p: &Program, named: &HashMap<String, u64>, args: &mut Vec<ast::Expr>) {
    let bits = p.bin.info.bits;
    let mut k = 0;
    while k + 1 < args.len() {
        let text = const_addr(&args[k], named, bits)
            .zip(match &args[k + 1] {
                ast::Expr::Int(n) => usize::try_from(*n).ok(),
                _ => None,
            })
            .and_then(|(a, n)| go_text(p, a, n));
        if let Some(t) = text {
            args.splice(k..k + 2, [ast::Expr::Str(t)]);
        }
        k += 1;
    }
}

/// The `n` strings at the start of `args`: a literal is one argument (see [`string_args`]), any
/// other string is its pointer and length.
fn go_strings(args: &[ast::Expr], n: usize) -> Option<Vec<ast::Expr>> {
    let mut out = vec![];
    let mut k = 0;
    while out.len() < n {
        match args.get(k)? {
            e @ ast::Expr::Str(_) => {
                out.push(e.clone());
                k += 1;
            }
            ast::Expr::Undef => return None,
            ptr => {
                let len = args.get(k + 1).filter(|l| **l != ast::Expr::Undef)?;
                out.push(ast::Expr::Call {
                    callee: Box::new(ast::Expr::Global("string".into())),
                    args: vec![ptr.clone(), len.clone()],
                });
                k += 2;
            }
        }
    }
    Some(out)
}

/// Go's string runtime calls in the terms of the source:
/// - `runtime.concatstringN(buf, a, b, ..)` (2 to 4 operands) is `a + b + ..`
/// - `runtime.memequal(p, q, n)` is `memcmp(p, q, n) == 0`
/// - `runtime.cmpstring(a, b)` takes its operands as strings
///
/// Argument registers beyond what the callee takes are stale values: they are dropped.
fn rewrite_string_call(e: &mut ast::Expr) {
    let ast::Expr::Call { callee, args } = e else {
        return;
    };
    let ast::Expr::Global(g) = &**callee else {
        return;
    };
    let new = match g.as_str() {
        "runtime_memequal" if args.len() >= 3 => Some(ast::Expr::bin(
            ast::BinOp::Eq,
            ast::Expr::Call {
                callee: Box::new(ast::Expr::Global("memcmp".into())),
                args: args[..3].to_vec(),
            },
            ast::Expr::Int(0),
        )),
        "runtime_cmpstring" => go_strings(args, 2).map(|s| ast::Expr::Call {
            callee: callee.clone(),
            args: s,
        }),
        n => n
            .strip_prefix("runtime_concatstring")
            .and_then(|c| c.parse::<usize>().ok())
            .filter(|c| (2..=4).contains(c))
            .and_then(|c| go_strings(args.get(1..)?, c))
            .and_then(|s| {
                s.into_iter()
                    .reduce(|a, b| ast::Expr::bin(ast::BinOp::Add, a, b))
            }),
    };
    if let Some(n) = new {
        *e = n;
    }
}

// ---------------------------------------------------------------- .gopclntab

use bunkai_core::loader::{Binary, Symbol, SymbolKind};

fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
}

fn uint_at(d: &[u8], o: usize, size: usize) -> Option<u64> {
    let b = d.get(o..o + size)?;
    Some(match size {
        4 => u32::from_le_bytes(b.try_into().ok()?) as u64,
        8 => u64::from_le_bytes(b.try_into().ok()?),
        _ => return None,
    })
}

/// The functions Go's runtime table (`.gopclntab`) lists, with their names. Handles the formats
/// of Go 1.16 and later (little endian); a binary stripped of its symbol table keeps this table.
pub fn pclntab_symbols(bin: &Binary) -> Vec<Symbol> {
    pclntab(bin)
        .into_iter()
        .map(|f| Symbol {
            name: f.name,
            addr: f.addr,
            size: f.size,
            kind: SymbolKind::Function,
        })
        .collect()
}

/// One entry of the runtime function table.
pub struct PcFunc {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    /// size in bytes of the function's arguments and results (the `args` of its `_func`)
    pub args: u32,
}

pub fn pclntab(bin: &Binary) -> Vec<PcFunc> {
    let Some(sec) = bin
        .sections
        .iter()
        .find(|s| s.name == ".gopclntab" || s.name == "__gopclntab")
    else {
        return vec![];
    };
    let Some(d) = bin.read(sec.addr, sec.file_size as usize) else {
        return vec![];
    };
    parse_pclntab(d).unwrap_or_default()
}

fn parse_pclntab(d: &[u8]) -> Option<Vec<PcFunc>> {
    let magic = u32_at(d, 0)?;
    // 0xfffffffa: Go 1.16-1.17; 0xfffffff0: 1.18-1.19; 0xfffffff1: 1.20+
    let (has_text_start, modern) = match magic {
        0xffff_fffa => (false, false),
        0xffff_fff0 | 0xffff_fff1 => (true, true),
        _ => return None,
    };
    let ptr = *d.get(7)? as usize;
    if ptr != 4 && ptr != 8 {
        return None;
    }
    let nfunc = uint_at(d, 8, ptr)? as usize;
    // 1.16: nfunc nfiles funcnameOff cuOff filetabOff pctabOff pclnOff
    // 1.18+: nfunc nfiles textStart funcnameOff cuOff filetabOff pctabOff pclnOff
    let word = |k: usize| uint_at(d, 8 + k * ptr, ptr);
    let (text_start, names, pcln) = if has_text_start {
        (word(2)?, word(3)? as usize, word(7)? as usize)
    } else {
        (0, word(2)? as usize, word(6)? as usize)
    };
    let mut entries: Vec<(u64, String, u32)> = vec![];
    for k in 0..nfunc {
        // 1.18+: (entryoff u32, funcoff u32); 1.16: (entry uintptr, funcoff uintptr)
        let (entry, funcoff) = if modern {
            let o = pcln + k * 8;
            (
                text_start + u32_at(d, o)? as u64,
                u32_at(d, o + 4)? as usize,
            )
        } else {
            let o = pcln + k * 2 * ptr;
            (uint_at(d, o, ptr)?, uint_at(d, o + ptr, ptr)? as usize)
        };
        // _func: entry (u32 offset or uintptr), nameoff int32
        let name_at = pcln + funcoff + if modern { 4 } else { ptr };
        let nameoff = u32_at(d, name_at)? as usize;
        let s = d.get(names + nameoff..)?;
        let end = s.iter().position(|b| *b == 0)?;
        let Ok(name) = std::str::from_utf8(&s[..end]) else {
            continue;
        };
        // _func: entry (4 or ptr bytes), nameoff int32, args int32
        let args = u32_at(d, name_at + 4).unwrap_or(0);
        if !name.is_empty() {
            entries.push((entry, name.to_string(), args));
        }
    }
    entries.sort();
    let mut out: Vec<PcFunc> = Vec::with_capacity(entries.len());
    for (k, (addr, name, args)) in entries.iter().enumerate() {
        let size = entries
            .get(k + 1)
            .map_or(0, |(next, ..)| next.saturating_sub(*addr));
        out.push(PcFunc {
            name: name.clone(),
            addr: *addr,
            size,
            args: *args,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_and_length_become_a_literal() {
        use bunkai_core::{Binary, LoadOptions};
        let path = format!("{}/../../samples/hello_x64.elf", env!("CARGO_MANIFEST_DIR"));
        let bin = Binary::load(
            &path,
            std::fs::read(&path).unwrap(),
            &LoadOptions::default(),
        )
        .unwrap();
        let p = Program::analyze(bin).unwrap();
        let st = p
            .strings
            .iter()
            .find(|s| s.value.len() >= 4 && s.value.is_ascii())
            .unwrap();
        let named = HashMap::new();
        let mut args = vec![
            ast::Expr::Int(7),
            ast::Expr::Int(st.addr as i128),
            ast::Expr::Int(4),
            ast::Expr::Int(9),
        ];
        string_args(&p, &named, &mut args);
        assert_eq!(
            args,
            vec![
                ast::Expr::Int(7),
                ast::Expr::Str(st.value[..4].to_string()),
                ast::Expr::Int(9)
            ]
        );
        // not text, or not a length: left alone
        let mut args = vec![ast::Expr::Int(st.addr as i128), ast::Expr::Int(0)];
        string_args(&p, &named, &mut args);
        assert_eq!(args.len(), 2);
    }

    fn synthetic_go_program(bits: u32) -> Program {
        use bunkai_core::loader::{Arch, BinaryInfo, Endian, Format};
        let word = (bits / 8) as usize;
        let put = |buf: &mut [u8], off: usize, v: u64| {
            if word == 8 {
                buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
            } else {
                buf[off..off + 4].copy_from_slice(&(v as u32).to_le_bytes());
            }
        };

        // Layout inside file `data` (0x400 bytes total):
        // 0x000..0x040 -> .text   @ 0x1000 (r-x)
        // 0x100..0x200 -> .rodata @ 0x2000 (r--)
        // 0x200..0x280 -> .data.rel.ro @ 0x3000 (rw-, PIE relro)
        // 0x280..0x300 -> .data   @ 0x4000 (rw-, mutable)
        let mut data = vec![0u8; 0x300];
        // Printable bytes in .text ("UH\x89\xe5...") must never be treated as string data.
        data[0x000..0x005].copy_from_slice(b"HELLO");

        // String bytes in .rodata:
        // 0x2010: "hello" (5), 0x2020: "pie\n" (4), 0x2030: "mutable" (7)
        data[0x110..0x115].copy_from_slice(b"hello");
        data[0x120..0x124].copy_from_slice(b"pie\n");
        data[0x130..0x137].copy_from_slice(b"mutable");

        // 0x2040: `abi.Type` for `string` (Size_ = 2*word, PtrBytes = word, Kind = 24)
        put(&mut data, 0x140, (2 * word) as u64);
        put(&mut data, 0x140 + word, word as u64);
        data[0x140 + 2 * word + 5] = word as u8;
        data[0x140 + 2 * word + 6] = word as u8;
        data[0x140 + 2 * word + 7] = 24;

        // 0x2080: `abi.Type` for `int` (Size_ = word, PtrBytes = 0, Kind = 2)
        put(&mut data, 0x180, word as u64);
        put(&mut data, 0x180 + word, 0);
        data[0x180 + 2 * word + 5] = word as u8;
        data[0x180 + 2 * word + 6] = word as u8;
        data[0x180 + 2 * word + 7] = 2;

        // 0x20c0: static string header for "hello" -> { 0x2010, 5 }
        put(&mut data, 0x1c0, 0x2010);
        put(&mut data, 0x1c0 + word, 5);
        // 0x20d0: empty static string header -> { 0, 0 }
        put(&mut data, 0x1d0, 0);
        put(&mut data, 0x1d0 + word, 0);
        // 0x20e0: bogus header pointing into executable .text -> { 0x1000, 5 }
        put(&mut data, 0x1e0, 0x1000);
        put(&mut data, 0x1e0 + word, 5);

        // 0x3010 (.data.rel.ro): static string header for "pie\n" -> { 0x2020, 4 }
        put(&mut data, 0x210, 0x2020);
        put(&mut data, 0x210 + word, 4);

        // 0x4010 (.data, mutable): global string variable -> { 0x2030, 7 }
        put(&mut data, 0x290, 0x2030);
        put(&mut data, 0x290 + word, 7);

        let bin = Binary {
            info: BinaryInfo {
                path: "test.elf".into(),
                format: Format::Elf,
                arch: if bits == 64 { Arch::X86_64 } else { Arch::X86 },
                endian: Endian::Little,
                bits,
                entry: 0x1000,
                base: 0x1000,
                file_size: data.len() as u64,
                libraries: vec![],
            },
            arm_modes: vec![],
            handlers: vec![],
            jvm: None,
            sections: vec![
                Section {
                    name: ".text".into(),
                    addr: 0x1000,
                    size: 0x40,
                    file_offset: 0x000,
                    file_size: 0x40,
                    read: true,
                    write: false,
                    exec: true,
                },
                Section {
                    name: ".rodata".into(),
                    addr: 0x2000,
                    size: 0x100,
                    file_offset: 0x100,
                    file_size: 0x100,
                    read: true,
                    write: false,
                    exec: false,
                },
                Section {
                    name: ".data.rel.ro".into(),
                    addr: 0x3000,
                    size: 0x80,
                    file_offset: 0x200,
                    file_size: 0x80,
                    read: true,
                    write: true,
                    exec: false,
                },
                Section {
                    name: ".data".into(),
                    addr: 0x4000,
                    size: 0x80,
                    file_offset: 0x280,
                    file_size: 0x80,
                    read: true,
                    write: true,
                    exec: false,
                },
            ],
            symbols: vec![],
            imports: vec![],
            exports: vec![],
            data,
        };
        Program::analyze(bin).unwrap()
    }

    #[test]
    fn static_string_headers_in_interfaces_become_literals() {
        use ast::{BinOp, Expr as E, Function, Stmt as S, Ty};
        let p = synthetic_go_program(64);
        let slot = |off: i128| E::PtrAdd(Box::new(E::Var("frame".into())), Box::new(E::Int(off)));
        let mut f = Function {
            name: "main_main".into(),
            ret: Ty::Void,
            params: vec![],
            locals: vec![],
            slots: vec![],
            body: vec![
                // fmt.Println("hello"): eface on stack via Global("g_20c0")
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x10),
                    val: E::Global("g_2040".into()),
                },
                S::Loc(4),
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x18),
                    val: E::Global("g_20c0".into()),
                },
                // PIE .data.rel.ro header as plain integer address (AArch64 / RISC-V style)
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x28),
                    val: E::Int(0x3010),
                },
                // Empty string "" paired with type:string
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x30),
                    val: E::Global("g_2040".into()),
                },
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x38),
                    val: E::Global("g_20d0".into()),
                },
                // Zero value paired with type:int must NOT become ""
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x40),
                    val: E::Global("g_2080".into()),
                },
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x48),
                    val: E::Global("g_20d0".into()),
                },
                // Register-passed eface: takeAny("hello") and takeAny("") via hoisted type var
                S::Assign("ty".into(), E::Global("g_2040".into())),
                S::Expr(E::Call {
                    callee: Box::new(E::Global("main_takeAny".into())),
                    args: vec![E::Var("ty".into()), E::Global("g_20c0".into())],
                }),
                S::Expr(E::Call {
                    callee: Box::new(E::Global("main_takeAny".into())),
                    args: vec![E::Var("ty".into()), E::Global("g_20d0".into())],
                }),
                // Negative cases: mutable .data, pointer into .text, dereference/offset/math
                S::Assign("mut_s".into(), E::Global("g_4010".into())),
                S::Assign("code_s".into(), E::Global("g_20e0".into())),
                S::Assign(
                    "deref".into(),
                    E::Deref {
                        ty: Ty::Int(64),
                        signed: true,
                        ptr: Box::new(E::Global("g_20c0".into())),
                    },
                ),
                S::Assign(
                    "math".into(),
                    E::bin(BinOp::Xor, E::Var("x".into()), E::Int(0x20c0)),
                ),
            ],
            structs: vec![],
        };

        Go.rewrite(&p, &mut f);

        assert_eq!(
            f.body[2],
            S::Store {
                ty: Ty::Int(64),
                ptr: slot(0x18),
                val: E::Str("hello".into()),
            }
        );
        assert_eq!(
            f.body[3],
            S::Store {
                ty: Ty::Int(64),
                ptr: slot(0x28),
                val: E::Str("pie\n".into()),
            }
        );
        assert_eq!(
            f.body[5],
            S::Store {
                ty: Ty::Int(64),
                ptr: slot(0x38),
                val: E::Str(String::new()),
            }
        );
        assert_eq!(
            f.body[7],
            S::Store {
                ty: Ty::Int(64),
                ptr: slot(0x48),
                val: E::Global("g_20d0".into()),
            }
        );
        assert_eq!(
            f.body[9],
            S::Expr(E::Call {
                callee: Box::new(E::Global("main_takeAny".into())),
                args: vec![E::Var("ty".into()), E::Str("hello".into())],
            })
        );
        assert_eq!(
            f.body[10],
            S::Expr(E::Call {
                callee: Box::new(E::Global("main_takeAny".into())),
                args: vec![E::Var("ty".into()), E::Str(String::new())],
            })
        );
        assert_eq!(
            f.body[11],
            S::Assign("mut_s".into(), E::Global("g_4010".into()))
        );
        assert_eq!(
            f.body[12],
            S::Assign("code_s".into(), E::Global("g_20e0".into()))
        );
        assert_eq!(
            f.body[13],
            S::Assign(
                "deref".into(),
                E::Deref {
                    ty: Ty::Int(64),
                    signed: true,
                    ptr: Box::new(E::Global("g_20c0".into())),
                },
            )
        );
        assert_eq!(
            f.body[14],
            S::Assign(
                "math".into(),
                E::bin(BinOp::Xor, E::Var("x".into()), E::Int(0x20c0)),
            )
        );
    }

    #[test]
    fn calls_with_several_results_are_rewritten_too() {
        let p = synthetic_go_program(64);
        let mut stmts = [ast::Stmt::Results(
            vec!["v1".into(), "v2".into()],
            ast::Expr::Call {
                callee: Box::new(ast::Expr::Global("f".into())),
                args: vec![ast::Expr::Int(0x20c0)],
            },
        )];
        let mut types = HashSet::from(["v2".to_string()]);
        rewrite_stmts(&p, &HashMap::new(), &mut types, &mut stmts);
        let ast::Stmt::Results(_, ast::Expr::Call { args, .. }) = &stmts[0] else {
            panic!("{stmts:?}");
        };
        assert_eq!(args, &[ast::Expr::Str("hello".into())]);
        // the call overwrites v2: it is no longer known to hold the string type
        assert!(types.is_empty(), "{types:?}");
    }

    #[test]
    fn static_string_header_32bit() {
        use ast::{Expr as E, Function, Stmt as S, Ty};
        let p = synthetic_go_program(32);
        let mut f = Function {
            name: "main_main".into(),
            ret: Ty::Void,
            params: vec![],
            locals: vec![],
            slots: vec![],
            body: vec![S::Return(Some(E::Int(0x20c0)))],
            structs: vec![],
        };
        Go.rewrite(&p, &mut f);
        assert_eq!(f.body[0], S::Return(Some(E::Str("hello".into()))));
    }

    fn call(name: &str, args: Vec<ast::Expr>) -> ast::Expr {
        ast::Expr::Call {
            callee: Box::new(ast::Expr::Global(name.into())),
            args,
        }
    }

    fn var(n: &str) -> ast::Expr {
        ast::Expr::Var(n.into())
    }

    fn str_of(p: &str, l: &str) -> ast::Expr {
        call("string", vec![var(p), var(l)])
    }

    #[test]
    fn string_runtime_calls_become_operators() {
        use ast::{BinOp, Expr as E};
        let mut e = call(
            "runtime_concatstring2",
            vec![var("buf"), var("p"), var("n"), E::Str("!".into())],
        );
        rewrite_string_call(&mut e);
        assert_eq!(e, E::bin(BinOp::Add, str_of("p", "n"), E::Str("!".into())));

        // three operands, a literal in the middle; registers past the operands are stale
        let mut e = call(
            "runtime_concatstring3",
            vec![
                var("buf"),
                var("p"),
                var("n"),
                E::Str(":".into()),
                var("q"),
                var("m"),
                var("stale"),
            ],
        );
        rewrite_string_call(&mut e);
        assert_eq!(
            e,
            E::bin(
                BinOp::Add,
                E::bin(BinOp::Add, str_of("p", "n"), E::Str(":".into())),
                str_of("q", "m")
            )
        );

        // too few arguments, five operands (they spill to the stack): left alone
        let short = call(
            "runtime_concatstring2",
            vec![var("buf"), var("p"), var("n")],
        );
        let mut e = short.clone();
        rewrite_string_call(&mut e);
        assert_eq!(e, short);
        let five = call("runtime_concatstring5", vec![var("a"); 9]);
        let mut e = five.clone();
        rewrite_string_call(&mut e);
        assert_eq!(e, five);

        let mut e = call(
            "runtime_memequal",
            vec![var("p"), var("q"), var("n"), var("x")],
        );
        rewrite_string_call(&mut e);
        assert_eq!(
            e,
            E::bin(
                BinOp::Eq,
                call("memcmp", vec![var("p"), var("q"), var("n")]),
                E::Int(0)
            )
        );

        let mut e = call(
            "runtime_cmpstring",
            vec![var("p"), var("n"), E::Str("zz".into()), var("x")],
        );
        rewrite_string_call(&mut e);
        assert_eq!(
            e,
            call(
                "runtime_cmpstring",
                vec![str_of("p", "n"), E::Str("zz".into())]
            )
        );

        // other calls are none of its business
        let other = call("main_f", vec![var("a")]);
        let mut e = other.clone();
        rewrite_string_call(&mut e);
        assert_eq!(e, other);
    }

    /// A hand-made 1.20 table with two functions.
    fn table() -> Vec<u8> {
        let p = 8usize;
        let mut d = vec![0u8; 8 + 8 * p];
        d[..4].copy_from_slice(&0xffff_fff1u32.to_le_bytes());
        d[6] = 1;
        d[7] = p as u8;
        let names = d.len();
        let put = |d: &mut Vec<u8>, k: usize, v: u64| {
            d[8 + k * p..8 + k * p + 8].copy_from_slice(&v.to_le_bytes())
        };
        put(&mut d, 0, 2); // nfunc
        put(&mut d, 2, 0x401000); // textStart
        put(&mut d, 3, names as u64); // funcnameOffset
        d.extend(b"main.main\0runtime.morestack\0");
        let pcln = d.len();
        put(&mut d, 7, pcln as u64);
        // ftab: (entryoff, funcoff) x2 + end marker, then the two _func records
        let f0 = 3 * 8;
        let f1 = f0 + 8;
        for (e, f) in [(0u32, f0 as u32), (0x40, f1 as u32), (0x80, 0)] {
            d.extend(e.to_le_bytes());
            d.extend(f.to_le_bytes());
        }
        d.extend([0, 0, 0, 0]);
        d.extend(0u32.to_le_bytes()); // main.main at funcnametab+0
        d.extend([0, 0, 0, 0]);
        d.extend(10u32.to_le_bytes()); // runtime.morestack
        d
    }

    #[test]
    fn reads_function_names() {
        let s = parse_pclntab(&table()).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(
            (s[0].name.as_str(), s[0].addr, s[0].size),
            ("main.main", 0x401000, 0x40)
        );
        assert_eq!(
            (s[1].name.as_str(), s[1].addr),
            ("runtime.morestack", 0x401040)
        );
        assert!(parse_pclntab(b"not a table").is_none());
    }
}
