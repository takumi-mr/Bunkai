use crate::catalog::{self, AbiRule};
use crate::{CompilerMetadata, Evidence, Lang, Version};
use bunkai_core::loader::{Binary, Section, Symbol, SymbolKind};
use bunkai_core::{Arch, Program};
use bunkai_decomp::{ast, ir};
use bunkai_llvm::Abi;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

mod pclntab;
mod version;

const ABI_CATALOG: &[AbiRule] = &[
    AbiRule {
        arch: Arch::X86_64,
        toolchain: version::TOOLCHAIN,
        from: None,
        before: Some(Version::new(1, 17, 0)),
        abi: Abi::go_stack,
    },
    AbiRule {
        arch: Arch::X86_64,
        toolchain: version::TOOLCHAIN,
        from: None,
        before: None,
        abi: Abi::go,
    },
    AbiRule {
        arch: Arch::Arm64,
        toolchain: version::TOOLCHAIN,
        from: None,
        before: None,
        abi: Abi::go_arm64,
    },
    AbiRule {
        arch: Arch::RiscV64,
        toolchain: version::TOOLCHAIN,
        from: None,
        before: None,
        abi: Abi::go_riscv64,
    },
];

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
        if e.sections
            .iter()
            .any(|s| pclntab::is_pclntab_section(s) || s == ".go.buildinfo")
            || e.symbols.iter().any(|s| s == "runtime.pclntab")
        {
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
    fn typed_globals(&self) -> bool {
        // the rewriting of the runtime's idioms reads the write-barrier flag and static headers
        // as they are loaded
        false
    }
    fn known_arity(&self, name: &str) -> Option<usize> {
        go_runtime_arity(name)
    }
    fn rewrite(&self, p: &Program, f: &mut ast::Function) {
        // the identifiers the output uses for labelled addresses (both raw/LLVM and sanitized C)
        let mut named: HashMap<String, u64> = HashMap::new();
        for (a, l) in &p.labels {
            named.insert(l.clone(), *a);
            named.insert(bunkai_llvm::ident(l), *a);
            named.insert(c_ident(l), *a);
        }
        for func in p.functions.values() {
            named.entry(func.name.clone()).or_insert(func.addr);
            named
                .entry(bunkai_llvm::ident(&func.name))
                .or_insert(func.addr);
            named.entry(c_ident(&func.name)).or_insert(func.addr);
        }
        fold_concatstrings(&mut f.body);
        let mut string_types = HashSet::new();
        rewrite_stmts(p, &named, &mut string_types, &mut f.body);
        rewrite_defers(p, &named, f);
    }
    fn max_params(&self, p: &Program) -> std::collections::HashMap<u64, usize> {
        if self.abi(p).uses_go_stack() {
            // ABI0 can pack multiple scalar arguments into one word, and its
            // lifted signature already contains only the inferred argument slots.
            return HashMap::new();
        }
        // a word of arguments per register at most: the table says how many bytes there are
        let word = (p.bin.info.bits / 8).max(1) as usize;
        pclntab::read(&p.bin)
            .into_iter()
            .filter_map(|f| Some((f.addr, usize::try_from(f.args).ok()? / word)))
            .collect()
    }
    fn compiler_metadata(&self, p: &Program) -> Option<CompilerMetadata> {
        Some(version::compiler_metadata(p))
    }

    fn abi(&self, p: &Program) -> Abi {
        catalog::select_abi(ABI_CATALOG, p.bin.info.arch, version::compiler_metadata(p))
            .unwrap_or_else(|| crate::default_abi(p))
    }
}

/// The parameters of the runtime's panic functions and of its string concatenations.
///
/// The compiler hands the panic functions the failed values in registers and they build the
/// error from them on the stack, which the lifter does not see being read, so the bodies seem
/// to take nothing. `concatstringN(buf, a, b, ..)` takes the buffer and N strings (with five
/// or more some of the strings are on the stack).
fn go_runtime_arity(name: &str) -> Option<usize> {
    let n = name.strip_prefix("runtime.")?;
    let n = n
        .strip_suffix(".abi0")
        .or_else(|| n.strip_suffix(".abiinternal"))
        .unwrap_or(n);
    // `panicIndex` is the assembly stub of `goPanicIndex`: (index, length), (low, high)...
    let bounds = n
        .strip_prefix("goPanic")
        .or_else(|| n.strip_prefix("panic"))
        .is_some_and(|r| r.starts_with("Index") || r.starts_with("Slice"));
    // `concatstrings` (the slice form) does not parse
    if let Some(k) = n
        .strip_prefix("concatstring")
        .and_then(|k| k.parse::<usize>().ok())
        .filter(|k| *k >= 2)
    {
        return Some(1 + 2 * k);
    }
    Some(match n {
        _ if bounds => 2,
        "panicdivide" | "panicshift" | "panicoverflow" | "panicfloat" | "panicmem"
        | "panicwrap" => 0,
        "panicnildottype" => 1,
        "panicdottypeE" | "panicdottypeI" => 3,
        _ => return None,
    })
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

/// A place in the frame or behind a pointer: a base variable and a byte offset.
type Place = (String, i128);

fn place_of(e: &ast::Expr, env: &HashMap<String, Place>) -> Option<Place> {
    match e {
        ast::Expr::Var(v) => Some(env.get(v).cloned().unwrap_or((v.clone(), 0))),
        ast::Expr::PtrAdd(b, o) => {
            let (base, off) = place_of(b, env)?;
            match &**o {
                ast::Expr::Int(k) => Some((base, off.checked_add(*k)?)),
                _ => None,
            }
        }
        ast::Expr::Cast { e, .. } => place_of(e, env),
        _ => None,
    }
}

/// `runtime.concatstrings(buf, &parts, n, n)` takes the operands as a slice of strings that the
/// caller builds in its frame: the stores that fill it are the operands of
/// `runtime.concatstringN(buf, a, b, ..)`, which reads as `a + b + ..`.
fn fold_concatstrings(body: &mut Vec<ast::Stmt>) {
    fold_concatstrings_in(body, HashMap::new());
}

fn fold_concatstrings_in(body: &mut Vec<ast::Stmt>, mut env: HashMap<String, Place>) {
    // the last store to each place before the statement: (index, value)
    let mut stores: HashMap<Place, (usize, ast::Expr)> = HashMap::new();
    let mut remove = vec![];
    for (i, stmt) in body.iter_mut().enumerate() {
        let call = match &mut *stmt {
            ast::Stmt::Assign(_, e)
            | ast::Stmt::Results(_, e)
            | ast::Stmt::Expr(e)
            | ast::Stmt::Return(Some(e)) => Some(e),
            _ => None,
        };
        if let Some(e) = call
            && let ast::Expr::Call { callee, args } = e
            && matches!(&**callee, ast::Expr::Global(g) if g == "runtime_concatstrings")
            && let [buf, base, ast::Expr::Int(n), _] = args.as_slice()
            && let Ok(n) = usize::try_from(*n)
            && (2..=64).contains(&n)
            && let Some((b, off)) = place_of(base, &env)
        {
            let mut parts = vec![];
            let mut used = vec![];
            for k in 0..n as i128 {
                let (pp, lp) = ((b.clone(), off + 16 * k), (b.clone(), off + 16 * k + 8));
                let (Some((pi, pv)), Some((li, lv))) = (stores.get(&pp), stores.get(&lp)) else {
                    break;
                };
                parts.push(pv.clone());
                parts.push(lv.clone());
                used.extend([*pi, *li]);
            }
            if parts.len() == 2 * n {
                let mut new_args = vec![buf.clone()];
                new_args.extend(parts);
                *e = ast::Expr::Call {
                    callee: Box::new(ast::Expr::Global(format!("runtime_concatstring{n}"))),
                    args: new_args,
                };
                remove.extend(used);
            }
        }
        // a nested block starts from what is known here (a place named before the branch)
        match &mut *stmt {
            ast::Stmt::If { then, els, .. } => {
                fold_concatstrings_in(then, env.clone());
                fold_concatstrings_in(els, env.clone());
            }
            ast::Stmt::While { body: b, .. }
            | ast::Stmt::DoWhile { body: b, .. }
            | ast::Stmt::Loop(b) => fold_concatstrings_in(b, env.clone()),
            ast::Stmt::Switch { cases, .. } => {
                for c in cases {
                    fold_concatstrings_in(&mut c.body, env.clone());
                }
            }
            _ => {}
        }
        match &*stmt {
            ast::Stmt::Assign(v, e) => match place_of(e, &env) {
                Some(pl) if matches!(e, ast::Expr::PtrAdd(..) | ast::Expr::Var(_)) => {
                    env.insert(v.clone(), pl);
                }
                _ => {
                    env.remove(v);
                }
            },
            ast::Stmt::Store { ptr, val, .. } => {
                if let Some(pl) = place_of(ptr, &env) {
                    stores.insert(pl, (i, val.clone()));
                }
            }
            st => {
                // what a nested block or a call defines is no longer a known place
                st.walk(&mut |s| {
                    for v in s.defines() {
                        env.remove(v);
                    }
                });
            }
        }
    }
    remove.sort_unstable();
    remove.dedup();
    for i in remove.into_iter().rev() {
        body.remove(i);
    }
}

/// Go's string runtime calls in the terms of the source:
/// - `runtime.concatstringN(buf, a, b, ..)` (2 or more operands) is `a + b + ..`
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
            .filter(|c| *c >= 2)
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

// ---------------------------------------------------------------- defer recovery

fn c_ident(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn func_name(p: &Program, addr: u64) -> String {
    p.labels
        .get(&addr)
        .cloned()
        .or_else(|| p.functions.get(&addr).map(|f| f.name.clone()))
        .unwrap_or_else(|| format!("sub_{addr:x}"))
}

/// Target function address of a direct function symbol or a static read-only `funcval` record.
fn static_funcval(p: &Program, addr: u64) -> Option<u64> {
    if p.functions.contains_key(&addr) {
        return Some(addr);
    }
    let word = u64::from((p.bin.info.bits / 8).max(1));
    if !addr.is_multiple_of(word) {
        return None;
    }
    let sec = p.bin.section_at(addr)?;
    if !is_ro_header_section(sec)
        || addr.checked_add(word)? > sec.addr.saturating_add(sec.file_size)
    {
        return None;
    }
    let target = p.bin.read_ptr(addr)?;
    p.functions.contains_key(&target).then_some(target)
}

fn is_deferwrap_name(name: &str) -> bool {
    let name = name
        .strip_suffix(".abi0")
        .or_else(|| name.strip_suffix(".abiinternal"))
        .unwrap_or(name);
    name.rsplit_once(".deferwrap")
        .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WrapVal {
    Capture(u64),
    Const(i128),
    Global(String),
    GlobalOff(String, i64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WrapCallee {
    Direct(String),
    FuncVal(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeferWrap {
    callee: WrapCallee,
    args: Vec<WrapVal>,
}

fn is_bunkai_reg(g: &str) -> bool {
    g.starts_with("__bunkai_reg_")
}

/// Extract the target call and capture-slot argument mapping from an optimized `*.deferwrapN` IR
/// function. Returns `None` when the wrapper contains non-trivial logic (such as an inlined nil
/// check or method body) so callers fall back to `defer deferwrapN(captures...)`.
fn parse_deferwrap_ir(ir_fn: &ir::Func) -> Option<DeferWrap> {
    let ret_idx = ir_fn
        .blocks
        .iter()
        .position(|b| matches!(b.term, ir::Term::Ret(_)))?;
    if ir_fn
        .blocks
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != ret_idx)
        .any(|(_, b)| matches!(b.term, ir::Term::Ret(_)))
    {
        return None;
    }

    let mut r14_bases: HashSet<String> = HashSet::new();
    let mut panic_addrs: HashSet<String> = HashSet::new();
    let mut panic_ptrs: HashSet<String> = HashSet::new();
    let mut frame_ptrs: HashSet<String> = HashSet::new();

    let mut rdx_bases: HashSet<String> = HashSet::new();
    let mut rdx_ptrs: HashMap<String, u64> = HashMap::new();
    let mut captures: HashMap<String, u64> = HashMap::new();
    let mut funcval_code_ints: HashMap<String, u64> = HashMap::new();
    let mut funcval_code_ptrs: HashMap<String, (u64, String)> = HashMap::new();
    let mut vals: HashMap<String, WrapVal> = HashMap::new();

    for (bi, blk) in ir_fn.blocks.iter().enumerate() {
        let is_ret = bi == ret_idx;
        if !is_ret && matches!(blk.term, ir::Term::Unreachable) {
            continue;
        }
        let mut real_calls = 0usize;
        for inst in &blk.insts {
            if matches!(inst.op, ir::Op::Phi { .. }) {
                return None;
            }
            match &inst.op {
                ir::Op::Other(t) if t.trim_start().starts_with("alloca ") => {
                    if let Some(d) = &inst.dest {
                        frame_ptrs.insert(d.clone());
                    }
                }
                ir::Op::Gep { ptr, idx } => {
                    if let (Some(d), ir::Value::Local(p)) = (&inst.dest, ptr) {
                        if frame_ptrs.contains(p) {
                            frame_ptrs.insert(d.clone());
                        }
                        if rdx_bases.contains(p)
                            && let [ir::Value::Int(off)] = idx.as_slice()
                            && *off > 0
                            && inst.opty.bits() == 8
                        {
                            rdx_ptrs.insert(d.clone(), *off as u64);
                        }
                    }
                }
                ir::Op::Bin { op, a, b } if op == "add" => {
                    if let Some(d) = &inst.dest {
                        let pair = match (a, b) {
                            (ir::Value::Local(x), ir::Value::Int(k)) => Some((x, *k)),
                            (ir::Value::Int(k), ir::Value::Local(x)) => Some((x, *k)),
                            _ => None,
                        };
                        if let Some((x, k)) = pair
                            && k > 0
                        {
                            if rdx_bases.contains(x) {
                                rdx_ptrs.insert(d.clone(), k as u64);
                            }
                            if r14_bases.contains(x) {
                                panic_addrs.insert(d.clone());
                            }
                        }
                    }
                }
                ir::Op::Cast {
                    op,
                    v: ir::Value::Local(s),
                } => {
                    if let Some(d) = &inst.dest {
                        if frame_ptrs.contains(s) {
                            frame_ptrs.insert(d.clone());
                        }
                        if panic_addrs.contains(s) && op == "inttoptr" {
                            panic_addrs.insert(d.clone());
                        }
                        if panic_ptrs.contains(s) && op == "inttoptr" {
                            panic_ptrs.insert(d.clone());
                        }
                        if rdx_bases.contains(s) && matches!(op.as_str(), "inttoptr" | "bitcast") {
                            rdx_bases.insert(d.clone());
                        }
                        if let Some(off) = rdx_ptrs.get(s).copied()
                            && matches!(op.as_str(), "inttoptr" | "bitcast")
                        {
                            rdx_ptrs.insert(d.clone(), off);
                        }
                        if let Some(off) = captures.get(s).copied()
                            && matches!(op.as_str(), "inttoptr" | "bitcast")
                        {
                            captures.insert(d.clone(), off);
                        }
                        if let Some(off) = funcval_code_ints.get(s).copied()
                            && op == "inttoptr"
                        {
                            funcval_code_ptrs.insert(d.clone(), (off, s.clone()));
                        }
                        if let Some(wv) = vals.get(s).cloned()
                            && matches!(
                                op.as_str(),
                                "zext" | "sext" | "trunc" | "bitcast" | "inttoptr" | "ptrtoint"
                            )
                        {
                            vals.insert(d.clone(), wv);
                        }
                    }
                }
                ir::Op::Copy(ir::Value::Local(s)) => {
                    if let Some(d) = &inst.dest {
                        if let Some(wv) = vals.get(s).cloned() {
                            vals.insert(d.clone(), wv);
                        }
                        if let Some(off) = captures.get(s).copied() {
                            captures.insert(d.clone(), off);
                        }
                        if let Some(cp) = funcval_code_ptrs.get(s).cloned() {
                            funcval_code_ptrs.insert(d.clone(), cp);
                        }
                    }
                }
                ir::Op::Load {
                    ptr: ir::Value::Local(p),
                } => {
                    if let Some(d) = &inst.dest {
                        if panic_addrs.contains(p) {
                            panic_ptrs.insert(d.clone());
                        }
                        if let Some(off) = rdx_ptrs.get(p).copied() {
                            captures.insert(d.clone(), off);
                            vals.insert(d.clone(), WrapVal::Capture(off));
                        } else if let Some(off) = captures.get(p).copied() {
                            funcval_code_ints.insert(d.clone(), off);
                        }
                    }
                }
                ir::Op::Store { val, ptr } => {
                    if is_ret {
                        return None;
                    }
                    let (ir::Value::Local(p), ir::Value::Local(v)) = (ptr, val) else {
                        return None;
                    };
                    if !panic_ptrs.contains(p) || !frame_ptrs.contains(v) {
                        return None;
                    }
                }
                ir::Op::Call {
                    callee: ir::Value::Global(g),
                    ..
                } if is_bunkai_reg(g) => {
                    if let Some(d) = &inst.dest {
                        if matches!(
                            g.as_str(),
                            "__bunkai_reg_rdx" | "__bunkai_reg_x26" | "__bunkai_reg_s10"
                        ) {
                            rdx_bases.insert(d.clone());
                        } else if matches!(
                            g.as_str(),
                            "__bunkai_reg_r14" | "__bunkai_reg_x28" | "__bunkai_reg_s11"
                        ) {
                            r14_bases.insert(d.clone());
                        }
                    }
                }
                ir::Op::Call {
                    callee: ir::Value::Global(g),
                    ..
                } if g.starts_with("__bunkai_") || g.starts_with("llvm.") => {}
                ir::Op::Call { .. } => {
                    if !is_ret {
                        return None;
                    }
                    real_calls += 1;
                }
                _ => {}
            }
        }
        if is_ret && real_calls != 1 {
            return None;
        }
    }

    let ret_blk = &ir_fn.blocks[ret_idx];
    let ir::Op::Call { callee, args } = &ret_blk
        .insts
        .iter()
        .find(|i| {
            matches!(
                &i.op,
                ir::Op::Call { callee: ir::Value::Global(g), .. }
                    if !g.starts_with("__bunkai_") && !g.starts_with("llvm.")
            ) || matches!(
                &i.op,
                ir::Op::Call {
                    callee: ir::Value::Local(_),
                    ..
                }
            )
        })?
        .op
    else {
        return None;
    };

    let (wrap_callee, code_int_local) = match callee {
        ir::Value::Global(g) => (WrapCallee::Direct(g.clone()), None),
        ir::Value::Local(l) => {
            let (off, src) = funcval_code_ptrs.get(l.as_str())?.clone();
            (WrapCallee::FuncVal(off), Some(src))
        }
        _ => return None,
    };

    let mut out_args = Vec::new();
    for (idx, arg) in args.iter().enumerate() {
        match arg {
            ir::Value::Undef => break,
            ir::Value::Local(n)
                if ir_fn.params.get(idx).is_some_and(|(p, _)| p == n)
                    || code_int_local.as_deref() == Some(n.as_str()) =>
            {
                break;
            }
            ir::Value::Int(k) => out_args.push(WrapVal::Const(*k)),
            ir::Value::Null => out_args.push(WrapVal::Const(0)),
            ir::Value::Bool(b) => out_args.push(WrapVal::Const(i128::from(*b))),
            ir::Value::Global(g) => out_args.push(WrapVal::Global(g.clone())),
            ir::Value::GlobalOff(g, o) => out_args.push(WrapVal::GlobalOff(g.clone(), *o)),
            ir::Value::Local(n) => out_args.push(vals.get(n)?.clone()),
            ir::Value::Float(_) | ir::Value::Raw(_) => return None,
        }
    }

    Some(DeferWrap {
        callee: wrap_callee,
        args: out_args,
    })
}

fn analyze_deferwrap(p: &Program, addr: u64) -> Option<DeferWrap> {
    let f = p.functions.get(&addr)?;
    if !is_deferwrap_name(&f.name) {
        return None;
    }
    let cache = p.artifacts.get_or_init_shared("go.deferwraps", || {
        Mutex::new(HashMap::<u64, Option<DeferWrap>>::new())
    });
    if let Some(hit) = cache.lock().unwrap().get(&addr).cloned() {
        return hit;
    }
    bunkai_llvm::opt::backend()?;
    let parsed = (|| {
        let lifted = bunkai_llvm::lift_abi(p, f, false, &Go.abi(p)).ok()?;
        let optimized = bunkai_llvm::optimize(&lifted.ir).ok()?;
        let module = ir::parse_module(&optimized).ok()?;
        let ir_fn = module.first()?;
        parse_deferwrap_ir(ir_fn)
    })();
    cache.lock().unwrap().insert(addr, parsed.clone());
    parsed
}

fn build_defer_expr(
    p: &Program,
    named: &HashMap<String, u64>,
    fn_addr: u64,
    captures: &BTreeMap<u64, ast::Expr>,
) -> ast::Expr {
    let bits = p.bin.info.bits;
    if let Some(wrap) = analyze_deferwrap(p, fn_addr) {
        let ok_callee = match &wrap.callee {
            WrapCallee::Direct(_) => true,
            WrapCallee::FuncVal(off) => captures.contains_key(off),
        };
        let ok_args = wrap.args.iter().all(|a| match a {
            WrapVal::Capture(off) => captures.contains_key(off),
            _ => true,
        });
        if ok_callee && ok_args {
            let callee = match wrap.callee {
                WrapCallee::Direct(g) => ast::Expr::Global(c_ident(&g)),
                WrapCallee::FuncVal(off) => {
                    let cap = captures[&off].clone();
                    if let Some(target) =
                        const_addr(&cap, named, bits).and_then(|a| static_funcval(p, a))
                    {
                        ast::Expr::Global(c_ident(&func_name(p, target)))
                    } else {
                        ast::Expr::Deref {
                            ty: ast::Ty::Int(bits),
                            signed: false,
                            ptr: Box::new(cap),
                        }
                    }
                }
            };
            let args = wrap
                .args
                .into_iter()
                .map(|a| match a {
                    WrapVal::Capture(off) => captures[&off].clone(),
                    WrapVal::Const(k) => ast::Expr::Int(k),
                    WrapVal::Global(g) => ast::Expr::Global(g),
                    WrapVal::GlobalOff(g, o) => ast::Expr::PtrAdd(
                        Box::new(ast::Expr::Global(g)),
                        Box::new(ast::Expr::Int(i128::from(o))),
                    ),
                })
                .collect();
            let mut call = ast::Expr::Call {
                callee: Box::new(callee),
                args,
            };
            rewrite_value(p, named, &HashSet::new(), &mut call);
            return call;
        }
    }

    let mut call = ast::Expr::Call {
        callee: Box::new(ast::Expr::Global(c_ident(&func_name(p, fn_addr)))),
        args: captures.values().cloned().collect(),
    };
    rewrite_value(p, named, &HashSet::new(), &mut call);
    call
}

fn find_frame_var(f: &ast::Function) -> &str {
    f.locals
        .iter()
        .find_map(|(n, ty)| match ty {
            ast::Ty::Other(s) if s.starts_with("uint8_t [") => Some(n.as_str()),
            _ => None,
        })
        .unwrap_or("frame")
}

fn collect_single_assigns(stmts: &[ast::Stmt]) -> HashMap<String, ast::Expr> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut exprs: HashMap<String, ast::Expr> = HashMap::new();
    for st in stmts {
        st.walk(&mut |s| {
            for v in s.defines() {
                *counts.entry(v.clone()).or_default() += 1;
            }
            if let ast::Stmt::Assign(v, e) = s
                && !e.has_call()
            {
                exprs.insert(v.clone(), e.clone());
            }
        });
    }
    exprs.retain(|v, _| counts.get(v) == Some(&1));
    exprs
}

fn resolve_frame_offset(
    e: &ast::Expr,
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    bits: u32,
    depth: u8,
) -> Option<i64> {
    if depth > 8 {
        return None;
    }
    match e {
        ast::Expr::Var(v) if v == frame_var => Some(0),
        ast::Expr::Var(v) => single
            .get(v)
            .and_then(|x| resolve_frame_offset(x, frame_var, single, bits, depth + 1)),
        ast::Expr::Cast { ty, e, .. } if ty.bits() == bits => {
            resolve_frame_offset(e, frame_var, single, bits, depth + 1)
        }
        ast::Expr::PtrAdd(a, b) | ast::Expr::Bin(ast::BinOp::Add, a, b) => match (&**a, &**b) {
            (base, ast::Expr::Int(k)) | (ast::Expr::Int(k), base) => {
                let off = resolve_frame_offset(base, frame_var, single, bits, depth + 1)?;
                off.checked_add(i64::try_from(*k).ok()?)
            }
            _ => None,
        },
        ast::Expr::Bin(ast::BinOp::Sub, a, b) => match &**b {
            ast::Expr::Int(k) => {
                let off = resolve_frame_offset(a, frame_var, single, bits, depth + 1)?;
                off.checked_sub(i64::try_from(*k).ok()?)
            }
            _ => None,
        },
        _ => None,
    }
}

fn resolve_const_addr(
    e: &ast::Expr,
    named: &HashMap<String, u64>,
    single: &HashMap<String, ast::Expr>,
    bits: u32,
    depth: u8,
) -> Option<u64> {
    if depth > 8 {
        return None;
    }
    if let Some(a) = const_addr(e, named, bits) {
        return Some(a);
    }
    match e {
        ast::Expr::Var(v) => single
            .get(v)
            .and_then(|x| resolve_const_addr(x, named, single, bits, depth + 1)),
        ast::Expr::Cast { ty, e, .. } if ty.bits() == bits => {
            resolve_const_addr(e, named, single, bits, depth + 1)
        }
        _ => None,
    }
}

fn ptr_base_offset(
    ptr: &ast::Expr,
    base_var: &str,
    single: &HashMap<String, ast::Expr>,
    bits: u32,
    depth: u8,
) -> Option<u64> {
    if depth > 8 {
        return None;
    }
    match ptr {
        ast::Expr::Var(v) if v == base_var => Some(0),
        ast::Expr::Var(v) => single
            .get(v)
            .and_then(|x| ptr_base_offset(x, base_var, single, bits, depth + 1)),
        ast::Expr::Cast { ty, e, .. } if ty.bits() == bits => {
            ptr_base_offset(e, base_var, single, bits, depth + 1)
        }
        ast::Expr::PtrAdd(a, b) | ast::Expr::Bin(ast::BinOp::Add, a, b) => match (&**a, &**b) {
            (base, ast::Expr::Int(k)) | (ast::Expr::Int(k), base) => {
                let off = ptr_base_offset(base, base_var, single, bits, depth + 1)?;
                u64::try_from(i128::from(off) + *k).ok()
            }
            _ => None,
        },
        _ => None,
    }
}

fn unwrap_var(e: &ast::Expr) -> Option<&str> {
    match e {
        ast::Expr::Var(v) => Some(v.as_str()),
        ast::Expr::Cast { e, .. } => unwrap_var(e),
        _ => None,
    }
}

fn as_call_stmt(st: &ast::Stmt) -> Option<(&ast::Expr, &[ast::Expr], Option<&str>)> {
    let (expr, res) = match st {
        ast::Stmt::Expr(e) => (e, None),
        ast::Stmt::Assign(v, e) => (e, Some(v.as_str())),
        ast::Stmt::Results(vs, e) => (e, vs.first().map(String::as_str).filter(|v| *v != "_")),
        _ => return None,
    };
    let ast::Expr::Call { callee, args } = expr else {
        return None;
    };
    Some((callee, args, res))
}

fn count_var_reads_in(stmts: &[ast::Stmt], var: &str) -> usize {
    let mut n = 0usize;
    for st in stmts {
        st.walk(&mut |s| {
            s.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| {
                    if matches!(x, ast::Expr::Var(v) if v == var) {
                        n += 1;
                    }
                });
            });
        });
    }
    n
}

fn count_frame_slot_reads(
    stmts: &[ast::Stmt],
    target_off: i64,
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    bits: u32,
) -> usize {
    let mut n = 0usize;
    for st in stmts {
        st.walk(&mut |s| {
            let check = |e: &ast::Expr, n: &mut usize| {
                e.walk(&mut |x| {
                    if let ast::Expr::Deref { ptr, .. } = x
                        && resolve_frame_offset(ptr, frame_var, single, bits, 0) == Some(target_off)
                    {
                        *n += 1;
                    }
                });
            };
            match s {
                ast::Stmt::Store { ptr, val, .. } => {
                    if resolve_frame_offset(ptr, frame_var, single, bits, 0) != Some(target_off) {
                        check(ptr, &mut n);
                    }
                    check(val, &mut n);
                }
                _ => s.each_expr_shallow(&mut |e| check(e, &mut n)),
            }
        });
    }
    n
}

fn collect_stack_closure_captures(
    p: &Program,
    named: &HashMap<String, u64>,
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    stmts: &[ast::Stmt],
    clos_off: i64,
    end: usize,
) -> Option<(u64, BTreeMap<u64, ast::Expr>, Vec<usize>)> {
    let bits = p.bin.info.bits;
    let mut clos_fn_idx = None;
    let mut fn_addr = None;
    for k in (0..end).rev() {
        match &stmts[k] {
            ast::Stmt::Loc(_) => {}
            ast::Stmt::Store { ptr, val, .. } => {
                if resolve_frame_offset(ptr, frame_var, single, bits, 0) == Some(clos_off)
                    && let Some(a) = resolve_const_addr(val, named, single, bits, 0)
                    && p.functions.contains_key(&a)
                {
                    clos_fn_idx = Some(k);
                    fn_addr = Some(a);
                    break;
                }
            }
            ast::Stmt::Assign(_, e) if !e.has_call() => {}
            ast::Stmt::Expr(e) | ast::Stmt::Results(_, e) if !e.has_call() => {}
            _ => break,
        }
    }
    let (clos_fn_idx, fn_addr) = (clos_fn_idx?, fn_addr?);
    let mut captures = BTreeMap::new();
    let mut remove = vec![clos_fn_idx];
    for (k, st) in stmts.iter().enumerate().take(end).skip(clos_fn_idx + 1) {
        if let ast::Stmt::Store { ptr, val, .. } = st
            && let Some(off) = resolve_frame_offset(ptr, frame_var, single, bits, 0)
            && let Some(rel) = off.checked_sub(clos_off)
            && rel > 0
            && rel < 0x400
        {
            captures.insert(rel as u64, val.clone());
            remove.push(k);
        }
    }
    Some((fn_addr, captures, remove))
}

fn is_write_barrier_if(st: &ast::Stmt) -> Option<(&[ast::Stmt], &[ast::Stmt])> {
    let ast::Stmt::If { cond, then, els } = st else {
        return None;
    };
    let mut has_wb = false;
    cond.walk(&mut |e| {
        if let ast::Expr::Global(g) = e
            && (g == "runtime_writeBarrier" || g == "runtime.writeBarrier")
        {
            has_wb = true;
        }
    });
    if !has_wb {
        return None;
    }
    let has_gc = |arm: &[ast::Stmt]| {
        arm.iter().any(|s| {
            let mut found = false;
            s.walk(&mut |x| {
                if let Some((ast::Expr::Global(g), ..)) = as_call_stmt(x)
                    && g.starts_with("runtime_gcWriteBarrier")
                {
                    found = true;
                }
            });
            found
        })
    };
    match (has_gc(then), has_gc(els)) {
        (false, true) => Some((then.as_slice(), els.as_slice())),
        (true, false) => Some((els.as_slice(), then.as_slice())),
        _ => None,
    }
}

fn is_defer_recover_if(st: &ast::Stmt, res_var: &str) -> bool {
    let ast::Stmt::If { cond, then, els } = st else {
        return false;
    };
    if !els.is_empty() || !cond.reads(res_var) {
        return false;
    }
    then.iter().all(|s| match s {
        ast::Stmt::Loc(_) | ast::Stmt::Return(_) => true,
        _ => as_call_stmt(s)
            .is_some_and(|(c, ..)| matches!(c, ast::Expr::Global(g) if g == "runtime_deferreturn")),
    })
}

fn strip_trailing_loc(out: &mut Vec<ast::Stmt>) {
    if matches!(out.last(), Some(ast::Stmt::Loc(_))) {
        out.pop();
    }
}

fn rewrite_deferproc_list(
    p: &Program,
    named: &HashMap<String, u64>,
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    all_body: &[ast::Stmt],
    stmts: &mut Vec<ast::Stmt>,
    changed: &mut bool,
) {
    let bits = p.bin.info.bits;
    let word = u64::from((bits / 8).max(1));

    // Recurse first so nested blocks inside ifs/loops are handled cleanly.
    for st in stmts.iter_mut() {
        match st {
            ast::Stmt::If { then, els, .. } => {
                rewrite_deferproc_list(p, named, frame_var, single, all_body, then, changed);
                rewrite_deferproc_list(p, named, frame_var, single, all_body, els, changed);
            }
            ast::Stmt::While { body, .. }
            | ast::Stmt::DoWhile { body, .. }
            | ast::Stmt::Loop(body) => {
                rewrite_deferproc_list(p, named, frame_var, single, all_body, body, changed);
            }
            ast::Stmt::Switch { cases, .. } => {
                for c in cases {
                    rewrite_deferproc_list(
                        p,
                        named,
                        frame_var,
                        single,
                        all_body,
                        &mut c.body,
                        changed,
                    );
                }
            }
            _ => {}
        }
    }

    let mut i = 0usize;
    while i < stmts.len() {
        let Some((ast::Expr::Global(g), args, res_var)) = as_call_stmt(&stmts[i]) else {
            i += 1;
            continue;
        };
        let g = g.clone();
        let arg0 = args.first().cloned();
        let res_var = res_var.map(str::to_string);

        if g == "runtime_deferproc"
            && let Some(ref arg0) = arg0
        {
            if let Some(fn_addr) =
                resolve_const_addr(arg0, named, single, bits, 0).and_then(|a| static_funcval(p, a))
            {
                stmts[i] = ast::Stmt::Defer(build_defer_expr(p, named, fn_addr, &BTreeMap::new()));
                if let Some(rv) = res_var.as_deref()
                    && i + 1 < stmts.len()
                    && is_defer_recover_if(&stmts[i + 1], rv)
                {
                    stmts.remove(i + 1);
                }
                *changed = true;
                i += 1;
                continue;
            }
            if let Some(obj_var) = unwrap_var(arg0)
                .map(str::to_string)
                .or_else(|| {
                    unwrap_var(arg0)
                        .and_then(|v| single.get(v))
                        .and_then(unwrap_var)
                        .map(str::to_string)
                })
                && let Some(newobj_idx) = (0..i).rev().find(|&k| {
                    matches!(
                        as_call_stmt(&stmts[k]),
                        Some((ast::Expr::Global(cg), _, Some(rv))) if cg == "runtime_newobject" && rv == obj_var
                    )
                })
            {
                let total_reads = count_var_reads_in(all_body, &obj_var);
                let local_reads = count_var_reads_in(&stmts[newobj_idx..=i], &obj_var);
                if total_reads == local_reads {
                    let mut fn_addr = None;
                    let mut captures = BTreeMap::new();
                    let mut kept = Vec::new();
                    let mut ok = true;
                    let mut aliases: HashSet<String> = HashSet::from([obj_var.clone()]);
                    let record_store = |aliases: &HashSet<String>,
                                        fn_addr: &mut Option<u64>,
                                        captures: &mut BTreeMap<u64, ast::Expr>,
                                        ptr: &ast::Expr,
                                        val: &ast::Expr|
                     -> bool {
                        let matched = aliases
                            .iter()
                            .find_map(|al| ptr_base_offset(ptr, al, single, bits, 0));
                        let Some(off) = matched else {
                            return false;
                        };
                        if off == 0 {
                            if let Some(a) = resolve_const_addr(val, named, single, bits, 0)
                                && p.functions.contains_key(&a)
                            {
                                *fn_addr = Some(a);
                                return true;
                            }
                            return false;
                        }
                        captures.insert(off, val.clone());
                        true
                    };

                    for st in &stmts[newobj_idx + 1..i] {
                        match st {
                            ast::Stmt::Loc(_) => {}
                            ast::Stmt::Store { ptr, val, .. } => {
                                if !record_store(&aliases, &mut fn_addr, &mut captures, ptr, val) {
                                    ok = false;
                                    break;
                                }
                            }
                            ast::Stmt::Assign(v, e) if !e.has_call() => {
                                if unwrap_var(e).is_some_and(|s| aliases.contains(s)) {
                                    aliases.insert(v.clone());
                                } else {
                                    kept.push(st.clone());
                                }
                            }
                            st if is_write_barrier_if(st).is_some() => {
                                let (fast, _) = is_write_barrier_if(st).unwrap();
                                for fst in fast {
                                    match fst {
                                        ast::Stmt::Loc(_) => {}
                                        ast::Stmt::Assign(v, e) if !e.has_call() => {
                                            if unwrap_var(e).is_some_and(|s| aliases.contains(s)) {
                                                aliases.insert(v.clone());
                                            } else {
                                                kept.push(fst.clone());
                                            }
                                        }
                                        ast::Stmt::Store { ptr, val, .. } => {
                                            if !record_store(
                                                &aliases,
                                                &mut fn_addr,
                                                &mut captures,
                                                ptr,
                                                val,
                                            ) {
                                                ok = false;
                                                break;
                                            }
                                        }
                                        _ => {
                                            ok = false;
                                            break;
                                        }
                                    }
                                }
                                if !ok {
                                    break;
                                }
                            }
                            _ => {
                                ok = false;
                                break;
                            }
                        }
                    }

                    if ok && let Some(fa) = fn_addr {
                        let lead_loc = (0..=newobj_idx).rev().find_map(|k| match &stmts[k] {
                            ast::Stmt::Loc(l) if k + 1 == newobj_idx => Some(ast::Stmt::Loc(*l)),
                            _ => None,
                        });
                        let mut repl = kept;
                        if let Some(l) = lead_loc {
                            repl.push(l);
                        }
                        repl.push(ast::Stmt::Defer(build_defer_expr(p, named, fa, &captures)));
                        let tail_drop = usize::from(
                            res_var
                                .as_deref()
                                .is_some_and(|rv| i + 1 < stmts.len() && is_defer_recover_if(&stmts[i + 1], rv)),
                        );
                        let repl_len = repl.len();
                        stmts.splice(newobj_idx..=i + tail_drop, repl);
                        *changed = true;
                        i = newobj_idx + repl_len;
                        continue;
                    }
                }
            }
        }

        if g == "runtime_deferprocStack"
            && let Some(ref arg0) = arg0
            && let Some(rec_off) = resolve_frame_offset(arg0, frame_var, single, bits, 0)
        {
            let fn_field_off = rec_off + 3 * word as i64;
            let mut fn_field_idx = None;
            for k in (0..i).rev() {
                match &stmts[k] {
                    ast::Stmt::Loc(_) => {}
                    ast::Stmt::Store { ptr, .. }
                        if resolve_frame_offset(ptr, frame_var, single, bits, 0)
                            == Some(fn_field_off) =>
                    {
                        fn_field_idx = Some(k);
                        break;
                    }
                    ast::Stmt::Store { .. } => {}
                    ast::Stmt::Assign(_, e) if !e.has_call() => {}
                    _ => break,
                }
            }
            if let Some(fidx) = fn_field_idx {
                let val = match &stmts[fidx] {
                    ast::Stmt::Store { val, .. } => val.clone(),
                    _ => unreachable!(),
                };
                let resolved = if let Some(fa) = resolve_const_addr(&val, named, single, bits, 0)
                    .and_then(|a| static_funcval(p, a))
                {
                    Some((fa, BTreeMap::new(), vec![fidx], None))
                } else if let Some(clos_off) =
                    resolve_frame_offset(&val, frame_var, single, bits, 0)
                    && let Some((fa, caps, mut rem)) = collect_stack_closure_captures(
                        p, named, frame_var, single, stmts, clos_off, fidx,
                    )
                {
                    rem.push(fidx);
                    Some((fa, caps, rem, Some(clos_off)))
                } else {
                    None
                };

                if let Some((fa, caps, rem, clos_off)) = resolved {
                    let rec_reads =
                        count_frame_slot_reads(all_body, rec_off, frame_var, single, bits);
                    let fn_reads =
                        count_frame_slot_reads(all_body, fn_field_off, frame_var, single, bits);
                    let clos_reads = clos_off.map_or(0, |co| {
                        count_frame_slot_reads(all_body, co, frame_var, single, bits)
                    });
                    if rec_reads == 0 && fn_reads == 0 && clos_reads == 0 {
                        let rem_set: HashSet<usize> = rem.into_iter().collect();
                        let defer_stmt = ast::Stmt::Defer(build_defer_expr(p, named, fa, &caps));
                        let tail_drop = usize::from(res_var.as_deref().is_some_and(|rv| {
                            i + 1 < stmts.len() && is_defer_recover_if(&stmts[i + 1], rv)
                        }));
                        let mut new_stmts = Vec::with_capacity(stmts.len());
                        let mut next_i = 0usize;
                        for (k, st) in stmts.iter().enumerate() {
                            if rem_set.contains(&k) {
                                strip_trailing_loc(&mut new_stmts);
                                continue;
                            }
                            if k == i {
                                new_stmts.push(defer_stmt.clone());
                                next_i = new_stmts.len();
                                continue;
                            }
                            if tail_drop > 0 && k == i + 1 {
                                continue;
                            }
                            new_stmts.push(st.clone());
                        }
                        *stmts = new_stmts;
                        *changed = true;
                        i = next_i;
                        continue;
                    }
                }
            }
        }

        i += 1;
    }
}

fn remove_deferreturn(stmts: &mut Vec<ast::Stmt>) {
    let mut dead = HashSet::new();
    remove_deferreturn_in(stmts, &mut dead);
    if dead.is_empty() {
        return;
    }
    // The call's result is not a result of the function (it is whatever `rax` held). What is
    // left of it are variables assigned from it by copies (phis), and `return v`: when
    // nothing else assigns such a variable, it holds nothing, and the `return v` returns nothing.
    let mut other: HashSet<String> = HashSet::new();
    let mut copies: Vec<(String, String)> = vec![];
    for st in stmts.iter() {
        st.walk(&mut |s| match s {
            ast::Stmt::Assign(v, ast::Expr::Var(u)) => copies.push((v.clone(), u.clone())),
            ast::Stmt::Assign(v, _) => {
                other.insert(v.clone());
            }
            ast::Stmt::Results(vs, _) => other.extend(vs.iter().cloned()),
            _ => {}
        });
    }
    dead.retain(|v| !other.contains(v));
    loop {
        let before = dead.len();
        let blocked: HashSet<&String> = copies
            .iter()
            .filter(|(_, u)| !dead.contains(u))
            .map(|(v, _)| v)
            .collect();
        for (v, u) in &copies {
            if dead.contains(u) && !other.contains(v) && !blocked.contains(v) {
                dead.insert(v.clone());
            }
        }
        if dead.len() == before {
            break;
        }
    }
    prune_dead(stmts, &dead);
}

fn prune_dead(stmts: &mut Vec<ast::Stmt>, dead: &HashSet<String>) {
    stmts.retain(|st| {
        !matches!(st, ast::Stmt::Assign(v, ast::Expr::Var(u)) if dead.contains(v) && dead.contains(u))
    });
    for st in stmts.iter_mut() {
        match st {
            ast::Stmt::Return(Some(ast::Expr::Var(v))) if dead.contains(v) => {
                *st = ast::Stmt::Return(None);
            }
            ast::Stmt::If { then, els, .. } => {
                prune_dead(then, dead);
                prune_dead(els, dead);
            }
            ast::Stmt::While { body, .. }
            | ast::Stmt::DoWhile { body, .. }
            | ast::Stmt::Loop(body) => prune_dead(body, dead),
            ast::Stmt::Switch { cases, .. } => {
                for c in cases {
                    prune_dead(&mut c.body, dead);
                }
            }
            _ => {}
        }
    }
}

fn remove_deferreturn_in(stmts: &mut Vec<ast::Stmt>, removed: &mut HashSet<String>) {
    let mut out = Vec::with_capacity(stmts.len());
    for mut st in std::mem::take(stmts) {
        if let Some((ast::Expr::Global(g), _, res)) = as_call_stmt(&st)
            && g == "runtime_deferreturn"
        {
            removed.extend(res.map(String::from));
            strip_trailing_loc(&mut out);
            continue;
        }
        if let ast::Stmt::Return(Some(ast::Expr::Call { callee, .. })) = &st
            && matches!(&**callee, ast::Expr::Global(g) if g == "runtime_deferreturn")
        {
            out.push(ast::Stmt::Return(None));
            continue;
        }
        match &mut st {
            ast::Stmt::If { then, els, .. } => {
                remove_deferreturn_in(then, removed);
                remove_deferreturn_in(els, removed);
            }
            ast::Stmt::While { body, .. }
            | ast::Stmt::DoWhile { body, .. }
            | ast::Stmt::Loop(body) => {
                remove_deferreturn_in(body, removed);
            }
            ast::Stmt::Switch { cases, .. } => {
                for c in cases {
                    remove_deferreturn_in(&mut c.body, removed);
                }
            }
            _ => {}
        }
        out.push(st);
    }
    *stmts = out;
}

// ---- Form 1: open-coded defer

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct StmtPath {
    // Path through nested blocks is identified by sequential pre-order statement id on AST nodes
    // during a single pass, or simpler: we operate by statement index list inside recursive walkers.
    list_id: usize,
    idx: usize,
}

struct OpenSetup {
    loc: StmtPath,
    slot_off: i64,
    clos_off: Option<i64>,
    fn_addr: u64,
    captures: BTreeMap<u64, ast::Expr>,
    remove_indices: Vec<usize>,
    setup_bit_idx: Option<usize>,
}

struct OpenExit {
    loc: StmtPath,
    remove_indices: Vec<usize>,
    replace_with_return_void: bool,
}

fn all_stores_are_i8(
    stmts: &[ast::Stmt],
    off: i64,
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    bits: u32,
) -> bool {
    let mut ok = true;
    for st in stmts {
        st.walk(&mut |s| {
            if let ast::Stmt::Store { ty, ptr, .. } = s
                && resolve_frame_offset(ptr, frame_var, single, bits, 0) == Some(off)
                && *ty != ast::Ty::Int(8)
            {
                ok = false;
            }
        });
    }
    ok
}

fn is_stack_growth_dead(stmts: &[ast::Stmt]) -> bool {
    stmts
        .last()
        .is_some_and(|s| matches!(s, ast::Stmt::Unreachable))
        || stmts.iter().any(|s| {
            as_call_stmt(s).is_some_and(
                |(c, ..)| matches!(c, ast::Expr::Global(g) if g.starts_with("runtime_morestack")),
            )
        })
}

fn find_open_bits_offset(
    all_body: &[ast::Stmt],
    stmts: &[ast::Stmt],
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    bits: u32,
    lists_seen: &mut usize,
) -> Option<(i64, StmtPath)> {
    let list_id = *lists_seen;
    *lists_seen += 1;
    for (idx, st) in stmts.iter().enumerate() {
        match st {
            ast::Stmt::Loc(_) => {}
            ast::Stmt::Store {
                ty: ast::Ty::Int(8),
                ptr,
                val: ast::Expr::Int(0),
            } => {
                if let Some(off) = resolve_frame_offset(ptr, frame_var, single, bits, 0)
                    && all_stores_are_i8(all_body, off, frame_var, single, bits)
                {
                    return Some((off, StmtPath { list_id, idx }));
                }
            }
            ast::Stmt::Store { .. } => {}
            ast::Stmt::Assign(_, e) if !e.has_call() => {}
            ast::Stmt::If { then, els, .. } => {
                let then_list = *lists_seen;
                let els_dead = is_stack_growth_dead(els)
                    || (els.is_empty() && is_stack_growth_dead(&stmts[idx + 1..]));
                if !is_stack_growth_dead(then) && els_dead {
                    return find_open_bits_offset(
                        all_body, then, frame_var, single, bits, lists_seen,
                    );
                }
                let then_dead = is_stack_growth_dead(then)
                    || (then.is_empty() && is_stack_growth_dead(&stmts[idx + 1..]));
                if then_dead && !is_stack_growth_dead(els) {
                    // Advance past `then`'s pre-order list ids before visiting `els`.
                    fn count_lists(s: &[ast::Stmt]) -> usize {
                        1 + s
                            .iter()
                            .map(|st| match st {
                                ast::Stmt::If { then, els, .. } => {
                                    count_lists(then) + count_lists(els)
                                }
                                ast::Stmt::While { body, .. }
                                | ast::Stmt::DoWhile { body, .. }
                                | ast::Stmt::Loop(body) => count_lists(body),
                                ast::Stmt::Switch { cases, .. } => {
                                    cases.iter().map(|c| count_lists(&c.body)).sum()
                                }
                                _ => 0,
                            })
                            .sum::<usize>()
                    }
                    *lists_seen = then_list + count_lists(then);
                    return find_open_bits_offset(
                        all_body, els, frame_var, single, bits, lists_seen,
                    );
                }
                break;
            }
            _ => break,
        }
    }
    None
}

fn find_paired_scratch_offset(
    stmts: &[ast::Stmt],
    bits_off: i64,
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    bits: u32,
) -> Option<i64> {
    let mut candidates: HashSet<i64> = HashSet::new();
    let mut scan = |list: &[ast::Stmt]| {
        for (i, st) in list.iter().enumerate() {
            if let ast::Stmt::Store {
                ty: ast::Ty::Int(8),
                ptr,
                ..
            } = st
                && let Some(off) = resolve_frame_offset(ptr, frame_var, single, bits, 0)
                && off != bits_off
                && let Some(ast::Stmt::Store {
                    ty: ast::Ty::Int(8),
                    ptr: p2,
                    ..
                }) = list[i + 1..]
                    .iter()
                    .find(|s| !matches!(s, ast::Stmt::Loc(_)))
                && resolve_frame_offset(p2, frame_var, single, bits, 0) == Some(bits_off)
            {
                candidates.insert(off);
            }
        }
    };
    fn walk_lists(stmts: &[ast::Stmt], f: &mut dyn FnMut(&[ast::Stmt])) {
        f(stmts);
        for st in stmts {
            match st {
                ast::Stmt::If { then, els, .. } => {
                    walk_lists(then, f);
                    walk_lists(els, f);
                }
                ast::Stmt::While { body, .. }
                | ast::Stmt::DoWhile { body, .. }
                | ast::Stmt::Loop(body) => walk_lists(body, f),
                ast::Stmt::Switch { cases, .. } => {
                    for c in cases {
                        walk_lists(&c.body, f);
                    }
                }
                _ => {}
            }
        }
    }
    walk_lists(stmts, &mut scan);
    candidates
        .into_iter()
        .find(|&off| all_stores_are_i8(stmts, off, frame_var, single, bits))
}

enum ExitTarget {
    IndirectSlot(i64),
    IndirectClos(i64),
    Direct(u64),
}

fn match_exit_target(
    callee: &ast::Expr,
    named: &HashMap<String, u64>,
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    local_defs: &HashMap<String, ast::Expr>,
    bits: u32,
) -> Option<ExitTarget> {
    if let Some(a) = resolve_const_addr(callee, named, single, bits, 0) {
        return Some(ExitTarget::Direct(a));
    }
    let expr = match callee {
        ast::Expr::Var(v) => local_defs
            .get(v)
            .or_else(|| single.get(v))
            .unwrap_or(callee),
        other => other,
    };
    let mut cur = expr;
    while let ast::Expr::Cast { e, .. } = cur {
        cur = e;
    }
    let ast::Expr::Deref { ptr, .. } = cur else {
        return None;
    };
    let mut inner = &**ptr;
    while let ast::Expr::Cast { e, .. } = inner {
        inner = e;
    }
    if let Some(clos_off) = resolve_frame_offset(inner, frame_var, single, bits, 0) {
        return Some(ExitTarget::IndirectClos(clos_off));
    }
    if let ast::Expr::Deref { ptr: slot_ptr, .. } = inner
        && let Some(slot_off) = resolve_frame_offset(slot_ptr, frame_var, single, bits, 0)
    {
        return Some(ExitTarget::IndirectSlot(slot_off));
    }
    None
}

fn rewrite_open_coded_defers(
    p: &Program,
    named: &HashMap<String, u64>,
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    f: &mut ast::Function,
) -> bool {
    let bits = p.bin.info.bits;
    let mut lists_seen = 0usize;
    let Some((bits_off, entry_zero_loc)) =
        find_open_bits_offset(&f.body, &f.body, frame_var, single, bits, &mut lists_seen)
    else {
        return false;
    };
    let scratch_off = find_paired_scratch_offset(&f.body, bits_off, frame_var, single, bits);

    // Flatten references to every Vec<Stmt> in pre-order so each has a stable `list_id`.
    let mut setups: Vec<OpenSetup> = Vec::new();
    lists_seen = 0;

    #[allow(clippy::too_many_arguments)]
    fn collect_setups(
        p: &Program,
        named: &HashMap<String, u64>,
        frame_var: &str,
        single: &HashMap<String, ast::Expr>,
        bits_off: i64,
        scratch_off: Option<i64>,
        stmts: &[ast::Stmt],
        lists_seen: &mut usize,
        setups: &mut Vec<OpenSetup>,
    ) {
        let list_id = *lists_seen;
        *lists_seen += 1;
        let bits = p.bin.info.bits;

        for (idx, st) in stmts.iter().enumerate() {
            if let ast::Stmt::Store { ty, ptr, val } = st
                && ty.bits() == bits
                && let Some(slot_off) = resolve_frame_offset(ptr, frame_var, single, bits, 0)
                && slot_off != bits_off
                && Some(slot_off) != scratch_off
            {
                let resolved = if let Some(fa) = resolve_const_addr(val, named, single, bits, 0)
                    .and_then(|a| static_funcval(p, a))
                {
                    Some((fa, BTreeMap::new(), vec![idx], None))
                } else if let Some(clos_off) = resolve_frame_offset(val, frame_var, single, bits, 0)
                    && clos_off != slot_off
                    && clos_off != bits_off
                    && Some(clos_off) != scratch_off
                    && let Some((fa, caps, mut rem)) = collect_stack_closure_captures(
                        p, named, frame_var, single, stmts, clos_off, idx,
                    )
                {
                    rem.push(idx);
                    Some((fa, caps, rem, Some(clos_off)))
                } else {
                    None
                };

                if let Some((fn_addr, captures, remove_indices, clos_off)) = resolved {
                    // Check for a following setup bit-set store to `bits_off` (if not immediately
                    // an exit call).
                    let mut setup_bit_idx = None;
                    for (k, next_st) in stmts.iter().enumerate().skip(idx + 1) {
                        match next_st {
                            ast::Stmt::Loc(_) => {}
                            ast::Stmt::Assign(_, e) if !e.has_call() => {}
                            ast::Stmt::Store { ptr, .. } => {
                                let off = resolve_frame_offset(ptr, frame_var, single, bits, 0);
                                if off == Some(bits_off) {
                                    // Verify the statement after this store is not directly the
                                    // exit call for this slot/fn.
                                    let is_immediate_exit = stmts[k + 1..]
                                        .iter()
                                        .find(|s| !matches!(s, ast::Stmt::Loc(_)))
                                        .and_then(|s| match s {
                                            ast::Stmt::Return(Some(ast::Expr::Call {
                                                callee,
                                                ..
                                            })) => Some(callee.as_ref()),
                                            _ => as_call_stmt(s).map(|(c, ..)| c),
                                        })
                                        .is_some_and(|c| {
                                            resolve_const_addr(c, named, single, bits, 0)
                                                == Some(fn_addr)
                                        });
                                    if !is_immediate_exit {
                                        setup_bit_idx = Some(k);
                                    }
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }

                    setups.push(OpenSetup {
                        loc: StmtPath { list_id, idx },
                        slot_off,
                        clos_off,
                        fn_addr,
                        captures,
                        remove_indices,
                        setup_bit_idx,
                    });
                }
            }
            match st {
                ast::Stmt::If { then, els, .. } => {
                    collect_setups(
                        p,
                        named,
                        frame_var,
                        single,
                        bits_off,
                        scratch_off,
                        then,
                        lists_seen,
                        setups,
                    );
                    collect_setups(
                        p,
                        named,
                        frame_var,
                        single,
                        bits_off,
                        scratch_off,
                        els,
                        lists_seen,
                        setups,
                    );
                }
                ast::Stmt::While { body, .. }
                | ast::Stmt::DoWhile { body, .. }
                | ast::Stmt::Loop(body) => {
                    collect_setups(
                        p,
                        named,
                        frame_var,
                        single,
                        bits_off,
                        scratch_off,
                        body,
                        lists_seen,
                        setups,
                    );
                }
                ast::Stmt::Switch { cases, .. } => {
                    for c in cases {
                        collect_setups(
                            p,
                            named,
                            frame_var,
                            single,
                            bits_off,
                            scratch_off,
                            &c.body,
                            lists_seen,
                            setups,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    collect_setups(
        p,
        named,
        frame_var,
        single,
        bits_off,
        scratch_off,
        &f.body,
        &mut lists_seen,
        &mut setups,
    );
    // Drop `*(clos_off) = &fn` entries that were already claimed as the closure of a `slot_off`
    // setup so they are not treated as independent defer sites.
    let claimed_clos: HashSet<StmtPath> = setups
        .iter()
        .flat_map(|s| {
            s.remove_indices
                .iter()
                .filter(move |&&ri| ri != s.loc.idx)
                .map(move |&ri| StmtPath {
                    list_id: s.loc.list_id,
                    idx: ri,
                })
        })
        .collect();
    setups.retain(|s| !claimed_clos.contains(&s.loc));
    if setups.is_empty() {
        return false;
    }

    let setup_slots: HashSet<i64> = setups.iter().map(|s| s.slot_off).collect();
    let setup_clos: HashSet<i64> = setups.iter().filter_map(|s| s.clos_off).collect();
    let setup_fns: HashSet<u64> = setups.iter().map(|s| s.fn_addr).collect();
    let setup_bit_locs: HashSet<StmtPath> = setups
        .iter()
        .filter_map(|s| {
            s.setup_bit_idx.map(|bi| StmtPath {
                list_id: s.loc.list_id,
                idx: bi,
            })
        })
        .collect();

    let mut exits: Vec<OpenExit> = Vec::new();
    let mut exit_matched_slots: HashSet<i64> = HashSet::new();
    let mut exit_matched_clos: HashSet<i64> = HashSet::new();
    let mut exit_matched_fns: HashSet<u64> = HashSet::new();
    lists_seen = 0;

    #[allow(clippy::too_many_arguments)]
    fn collect_exits(
        named: &HashMap<String, u64>,
        frame_var: &str,
        single: &HashMap<String, ast::Expr>,
        bits: u32,
        bits_off: i64,
        scratch_off: Option<i64>,
        setup_slots: &HashSet<i64>,
        setup_clos: &HashSet<i64>,
        setup_fns: &HashSet<u64>,
        setup_bit_locs: &HashSet<StmtPath>,
        stmts: &[ast::Stmt],
        lists_seen: &mut usize,
        exits: &mut Vec<OpenExit>,
        matched_slots: &mut HashSet<i64>,
        matched_clos: &mut HashSet<i64>,
        matched_fns: &mut HashSet<u64>,
    ) {
        let list_id = *lists_seen;
        *lists_seen += 1;
        let mut local_defs: HashMap<String, ast::Expr> = HashMap::new();

        for (idx, st) in stmts.iter().enumerate() {
            if let ast::Stmt::Assign(v, e) = st
                && !e.has_call()
            {
                local_defs.insert(v.clone(), e.clone());
            }
            let exit_call = match st {
                ast::Stmt::Return(Some(ast::Expr::Call { callee, .. })) => {
                    Some((callee.as_ref(), true))
                }
                _ => as_call_stmt(st).map(|(c, ..)| (c, false)),
            };
            if let Some((callee, is_ret)) = exit_call
                && let Some(target) =
                    match_exit_target(callee, named, frame_var, single, &local_defs, bits)
            {
                let matches_setup = match target {
                    ExitTarget::IndirectSlot(so) => setup_slots.contains(&so),
                    ExitTarget::IndirectClos(co) => setup_clos.contains(&co),
                    ExitTarget::Direct(fa) => setup_fns.contains(&fa),
                };
                if matches_setup {
                    // Look backward for paired bit-clear `bits_off` / `scratch_off` stores and
                    // closure-pointer loads immediately preceding this call.
                    let mut remove = if is_ret { vec![] } else { vec![idx] };
                    let mut has_bit_clear = false;
                    for k in (0..idx).rev() {
                        match &stmts[k] {
                            ast::Stmt::Loc(_) => {}
                            ast::Stmt::Assign(v, e) if !e.has_call() && callee.reads(v) => {
                                remove.push(k);
                            }
                            ast::Stmt::Store { ptr, .. } => {
                                let off = resolve_frame_offset(ptr, frame_var, single, bits, 0);
                                let path = StmtPath { list_id, idx: k };
                                if off == Some(bits_off) && !setup_bit_locs.contains(&path) {
                                    has_bit_clear = true;
                                    remove.push(k);
                                } else if scratch_off.is_some()
                                    && off == scratch_off
                                    && has_bit_clear
                                {
                                    remove.push(k);
                                } else {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    let allowed = match target {
                        ExitTarget::IndirectSlot(_) | ExitTarget::IndirectClos(_) => true,
                        ExitTarget::Direct(fa) => {
                            has_bit_clear
                                || (is_deferwrap_name(&func_name_placeholder(named, fa)) && idx > 0)
                        }
                    };
                    if allowed {
                        match target {
                            ExitTarget::IndirectSlot(so) => {
                                matched_slots.insert(so);
                            }
                            ExitTarget::IndirectClos(co) => {
                                matched_clos.insert(co);
                            }
                            ExitTarget::Direct(fa) => {
                                matched_fns.insert(fa);
                            }
                        }
                        exits.push(OpenExit {
                            loc: StmtPath { list_id, idx },
                            remove_indices: remove,
                            replace_with_return_void: is_ret,
                        });
                    }
                }
            }

            match st {
                ast::Stmt::If { then, els, .. } => {
                    collect_exits(
                        named,
                        frame_var,
                        single,
                        bits,
                        bits_off,
                        scratch_off,
                        setup_slots,
                        setup_clos,
                        setup_fns,
                        setup_bit_locs,
                        then,
                        lists_seen,
                        exits,
                        matched_slots,
                        matched_clos,
                        matched_fns,
                    );
                    collect_exits(
                        named,
                        frame_var,
                        single,
                        bits,
                        bits_off,
                        scratch_off,
                        setup_slots,
                        setup_clos,
                        setup_fns,
                        setup_bit_locs,
                        els,
                        lists_seen,
                        exits,
                        matched_slots,
                        matched_clos,
                        matched_fns,
                    );
                }
                ast::Stmt::While { body, .. }
                | ast::Stmt::DoWhile { body, .. }
                | ast::Stmt::Loop(body) => {
                    collect_exits(
                        named,
                        frame_var,
                        single,
                        bits,
                        bits_off,
                        scratch_off,
                        setup_slots,
                        setup_clos,
                        setup_fns,
                        setup_bit_locs,
                        body,
                        lists_seen,
                        exits,
                        matched_slots,
                        matched_clos,
                        matched_fns,
                    );
                }
                ast::Stmt::Switch { cases, .. } => {
                    for c in cases {
                        collect_exits(
                            named,
                            frame_var,
                            single,
                            bits,
                            bits_off,
                            scratch_off,
                            setup_slots,
                            setup_clos,
                            setup_fns,
                            setup_bit_locs,
                            &c.body,
                            lists_seen,
                            exits,
                            matched_slots,
                            matched_clos,
                            matched_fns,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    collect_exits(
        named,
        frame_var,
        single,
        bits,
        bits_off,
        scratch_off,
        &setup_slots,
        &setup_clos,
        &setup_fns,
        &setup_bit_locs,
        &f.body,
        &mut lists_seen,
        &mut exits,
        &mut exit_matched_slots,
        &mut exit_matched_clos,
        &mut exit_matched_fns,
    );

    if exits.is_empty() {
        return false;
    }

    // Verify every setup has either an exit match or a setup bit store, and none of the defer
    // slots have unrelated reads elsewhere in the function.
    let all_verified = setups.iter().all(|s| {
        s.setup_bit_idx.is_some()
            || exit_matched_slots.contains(&s.slot_off)
            || s.clos_off.is_some_and(|co| exit_matched_clos.contains(&co))
            || exit_matched_fns.contains(&s.fn_addr)
    });
    if !all_verified {
        return false;
    }

    for &so in &setup_slots {
        let total_reads = count_frame_slot_reads(&f.body, so, frame_var, single, bits);
        let expected = exits.iter().filter(|e| e.remove_indices.len() > 1).count();
        if total_reads > expected {
            return false;
        }
    }
    for &co in &setup_clos {
        let total_reads = count_frame_slot_reads(&f.body, co, frame_var, single, bits);
        if total_reads > exits.len() {
            return false;
        }
    }

    // Build per-list rewrite maps and apply in pre-order.
    let mut setup_by_list: HashMap<usize, Vec<OpenSetup>> = HashMap::new();
    for s in setups {
        setup_by_list.entry(s.loc.list_id).or_default().push(s);
    }
    let mut exit_by_list: HashMap<usize, Vec<OpenExit>> = HashMap::new();
    for e in exits {
        exit_by_list.entry(e.loc.list_id).or_default().push(e);
    }

    lists_seen = 0;
    fn apply_open_edits(
        p: &Program,
        named: &HashMap<String, u64>,
        setup_by_list: &HashMap<usize, Vec<OpenSetup>>,
        exit_by_list: &HashMap<usize, Vec<OpenExit>>,
        entry_zero_loc: StmtPath,
        stmts: &mut Vec<ast::Stmt>,
        lists_seen: &mut usize,
    ) {
        let list_id = *lists_seen;
        *lists_seen += 1;

        for st in stmts.iter_mut() {
            match st {
                ast::Stmt::If { then, els, .. } => {
                    apply_open_edits(
                        p,
                        named,
                        setup_by_list,
                        exit_by_list,
                        entry_zero_loc,
                        then,
                        lists_seen,
                    );
                    apply_open_edits(
                        p,
                        named,
                        setup_by_list,
                        exit_by_list,
                        entry_zero_loc,
                        els,
                        lists_seen,
                    );
                }
                ast::Stmt::While { body, .. }
                | ast::Stmt::DoWhile { body, .. }
                | ast::Stmt::Loop(body) => {
                    apply_open_edits(
                        p,
                        named,
                        setup_by_list,
                        exit_by_list,
                        entry_zero_loc,
                        body,
                        lists_seen,
                    );
                }
                ast::Stmt::Switch { cases, .. } => {
                    for c in cases {
                        apply_open_edits(
                            p,
                            named,
                            setup_by_list,
                            exit_by_list,
                            entry_zero_loc,
                            &mut c.body,
                            lists_seen,
                        );
                    }
                }
                _ => {}
            }
        }

        let mut remove: HashSet<usize> = HashSet::new();
        let mut replace: HashMap<usize, ast::Stmt> = HashMap::new();
        if list_id == entry_zero_loc.list_id {
            remove.insert(entry_zero_loc.idx);
        }
        if let Some(ss) = setup_by_list.get(&list_id) {
            for s in ss {
                for &ri in &s.remove_indices {
                    if ri != s.loc.idx {
                        remove.insert(ri);
                    }
                }
                if let Some(bi) = s.setup_bit_idx {
                    remove.insert(bi);
                }
                replace.insert(
                    s.loc.idx,
                    ast::Stmt::Defer(build_defer_expr(p, named, s.fn_addr, &s.captures)),
                );
            }
        }
        let mut exit_call_locs: HashSet<usize> = HashSet::new();
        if let Some(es) = exit_by_list.get(&list_id) {
            for e in es {
                for &ri in &e.remove_indices {
                    remove.insert(ri);
                }
                if e.replace_with_return_void {
                    replace.insert(e.loc.idx, ast::Stmt::Return(None));
                } else {
                    exit_call_locs.insert(e.loc.idx);
                }
            }
        }
        if remove.is_empty() && replace.is_empty() {
            return;
        }
        let mut out = Vec::with_capacity(stmts.len());
        for (idx, st) in std::mem::take(stmts).into_iter().enumerate() {
            if let Some(new_st) = replace.get(&idx) {
                out.push(new_st.clone());
            } else if remove.contains(&idx) {
                strip_trailing_loc(&mut out);
                if exit_call_locs.contains(&idx) {
                    match &st {
                        ast::Stmt::Assign(v, _) => {
                            out.push(ast::Stmt::Assign(v.clone(), ast::Expr::Int(0)));
                        }
                        ast::Stmt::Results(vs, _) => {
                            for v in vs {
                                if v != "_" {
                                    out.push(ast::Stmt::Assign(v.clone(), ast::Expr::Int(0)));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            } else {
                out.push(st);
            }
        }
        *stmts = out;
    }

    apply_open_edits(
        p,
        named,
        &setup_by_list,
        &exit_by_list,
        entry_zero_loc,
        &mut f.body,
        &mut lists_seen,
    );
    true
}

fn func_name_placeholder(named: &HashMap<String, u64>, addr: u64) -> String {
    named
        .iter()
        .find_map(|(k, &a)| (a == addr && k.contains(".deferwrap")).then(|| k.clone()))
        .unwrap_or_default()
}

fn touches_frame(
    e: &ast::Expr,
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    bits: u32,
) -> bool {
    let mut found = false;
    e.walk(&mut |x| {
        if let ast::Expr::Deref { ptr, .. } = x {
            let mut cur = &**ptr;
            while let ast::Expr::Cast { e, .. } = cur {
                cur = e;
            }
            if resolve_frame_offset(cur, frame_var, single, bits, 0).is_some() {
                found = true;
            } else if let ast::Expr::Deref { ptr: inner, .. } = cur
                && resolve_frame_offset(inner, frame_var, single, bits, 0).is_some()
            {
                found = true;
            }
        }
    });
    found
}

fn post_defer_cleanup(f: &mut ast::Function, frame_var: &str, bits: u32) {
    loop {
        let single = collect_single_assigns(&f.body);
        let mut read: HashSet<String> = HashSet::new();
        for st in &f.body {
            st.walk(&mut |x| {
                x.each_expr_shallow(&mut |e| {
                    e.walk(&mut |y| {
                        if let ast::Expr::Var(v) = y {
                            read.insert(v.clone());
                        }
                    });
                });
            });
        }
        let mut changed = false;
        clean_stmts(&mut f.body, &read, frame_var, &single, bits, &mut changed);
        if !changed {
            break;
        }
    }

    let mut used: HashSet<String> = HashSet::new();
    for st in &f.body {
        st.walk(&mut |x| {
            used.extend(x.defines().cloned());
            x.each_expr_shallow(&mut |e| {
                e.walk(&mut |y| {
                    if let ast::Expr::Var(v) = y {
                        used.insert(v.clone());
                    }
                });
            });
        });
    }
    f.locals.retain(|(n, _)| used.contains(n));
    f.slots
        .retain(|(n, _)| used.contains(n) || f.params.iter().any(|(p, _)| p == n));
}

fn clean_stmts(
    stmts: &mut Vec<ast::Stmt>,
    read: &HashSet<String>,
    frame_var: &str,
    single: &HashMap<String, ast::Expr>,
    bits: u32,
    changed: &mut bool,
) {
    let old = std::mem::take(stmts);
    for st in old {
        match st {
            ast::Stmt::Assign(v, e)
                if !read.contains(&v)
                    && (!e.has_effect()
                        || (!e.has_call() && touches_frame(&e, frame_var, single, bits))) =>
            {
                *changed = true;
                strip_trailing_loc(stmts);
            }
            ast::Stmt::Results(mut vs, e) => {
                for n in vs.iter_mut().filter(|n| *n != "_" && !read.contains(*n)) {
                    *n = "_".into();
                    *changed = true;
                }
                while vs.len() > 1 && vs.last().is_some_and(|n| n == "_") {
                    vs.pop();
                    *changed = true;
                }
                if vs.len() > 1 {
                    stmts.push(ast::Stmt::Results(vs, e));
                } else if vs[0] != "_" {
                    stmts.push(ast::Stmt::Assign(vs.swap_remove(0), e));
                } else {
                    stmts.push(ast::Stmt::Expr(e));
                }
            }
            ast::Stmt::If {
                mut cond,
                mut then,
                mut els,
            } => {
                clean_stmts(&mut then, read, frame_var, single, bits, changed);
                clean_stmts(&mut els, read, frame_var, single, bits, changed);
                if then.is_empty() && !els.is_empty() {
                    std::mem::swap(&mut then, &mut els);
                    cond = negate_expr(cond);
                    *changed = true;
                }
                if then.is_empty() && els.is_empty() {
                    *changed = true;
                    if cond.has_call() {
                        stmts.push(ast::Stmt::Expr(cond));
                    } else {
                        strip_trailing_loc(stmts);
                    }
                } else {
                    stmts.push(ast::Stmt::If { cond, then, els });
                }
            }
            ast::Stmt::While { cond, mut body } => {
                clean_stmts(&mut body, read, frame_var, single, bits, changed);
                stmts.push(ast::Stmt::While { cond, body });
            }
            ast::Stmt::DoWhile { mut body, cond } => {
                clean_stmts(&mut body, read, frame_var, single, bits, changed);
                stmts.push(ast::Stmt::DoWhile { body, cond });
            }
            ast::Stmt::Loop(mut body) => {
                clean_stmts(&mut body, read, frame_var, single, bits, changed);
                stmts.push(ast::Stmt::Loop(body));
            }
            ast::Stmt::Switch { value, mut cases } => {
                for c in &mut cases {
                    clean_stmts(&mut c.body, read, frame_var, single, bits, changed);
                }
                stmts.push(ast::Stmt::Switch { value, cases });
            }
            other => stmts.push(other),
        }
    }
    // Collapse consecutive or trailing `Stmt::Loc`.
    let mut norm = Vec::with_capacity(stmts.len());
    for s in std::mem::take(stmts) {
        if matches!(s, ast::Stmt::Loc(_)) && matches!(norm.last(), Some(ast::Stmt::Loc(_))) {
            norm.pop();
            *changed = true;
        }
        norm.push(s);
    }
    while matches!(norm.last(), Some(ast::Stmt::Loc(_))) {
        norm.pop();
        *changed = true;
    }
    *stmts = norm;
}

fn negate_expr(e: ast::Expr) -> ast::Expr {
    match e {
        ast::Expr::Bin(op, a, b) if op.negated().is_some() => {
            ast::Expr::Bin(op.negated().unwrap(), a, b)
        }
        ast::Expr::Un(ast::UnOp::LNot, x) => *x,
        ast::Expr::Bool(b) => ast::Expr::Bool(!b),
        e => ast::Expr::Un(ast::UnOp::LNot, Box::new(e)),
    }
}

fn rewrite_defers(p: &Program, named: &HashMap<String, u64>, f: &mut ast::Function) {
    let frame_var = find_frame_var(f).to_string();
    let mut changed = false;

    let single = collect_single_assigns(&f.body);
    let body_snapshot = f.body.clone();
    // the further result registers `runtime_deferproc` leaves, read by what follows it
    let mut proc_results = Vec::new();
    for st in &f.body {
        st.walk(&mut |s| {
            if let ast::Stmt::Results(vs, ast::Expr::Call { callee, .. }) = s
                && matches!(&**callee, ast::Expr::Global(g) if g.starts_with("runtime_deferproc"))
            {
                proc_results.extend(vs.iter().skip(1).filter(|v| *v != "_").cloned());
            }
        });
    }
    let mut proc_changed = false;
    rewrite_deferproc_list(
        p,
        named,
        &frame_var,
        &single,
        &body_snapshot,
        &mut f.body,
        &mut proc_changed,
    );
    if proc_changed {
        remove_deferreturn(&mut f.body);
        changed = true;
        // `defer f(..)` replaced the call that set those registers: they hold nothing now
        let lost: Vec<String> = bunkai_decomp::undefined_vars(f)
            .into_iter()
            .filter(|v| proc_results.contains(v))
            .collect();
        for v in lost.into_iter().rev() {
            f.body.insert(0, ast::Stmt::Assign(v, ast::Expr::Undef));
        }
    }

    let single = collect_single_assigns(&f.body);
    if rewrite_open_coded_defers(p, named, &frame_var, &single, f) {
        changed = true;
    }

    if changed {
        post_defer_cleanup(f, &frame_var, p.bin.info.bits);
    }
}

// ---------------------------------------------------------------- .gopclntab

/// Recover function symbols from Go's runtime table.
pub fn pclntab_symbols(bin: &Binary) -> Vec<Symbol> {
    pclntab::read(bin)
        .into_iter()
        .map(|f| Symbol {
            name: f.name,
            addr: f.addr,
            size: f.size,
            kind: SymbolKind::Function,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_panic_functions_of_the_runtime_have_their_arguments() {
        let arity = super::go_runtime_arity;
        assert_eq!(arity("runtime.panicIndex"), Some(2));
        assert_eq!(arity("runtime.goPanicSlice3AlenU"), Some(2));
        assert_eq!(arity("runtime.panicdivide"), Some(0));
        assert_eq!(arity("runtime.panicdottypeE"), Some(3));
        assert_eq!(arity("runtime.panicking"), None);
        assert_eq!(arity("main.panicIndex"), None);
    }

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
                search_paths: vec![],
                reexports: vec![],
            },
            symbol_versions: vec![],
            toolchain: Default::default(),
            arm_modes: vec![],
            handlers: vec![],
            jvm: None,
            dex: None,
            wasm: None,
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
            got: Default::default(),
            got_imports: Default::default(),
            thread_data: Default::default(),
            resolvers: Default::default(),
            rebases: Default::default(),
            exports: vec![],
            debug: Default::default(),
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
            variadic: false,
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
            reaches: Default::default(),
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
            variadic: false,
            locals: vec![],
            slots: vec![],
            body: vec![S::Return(Some(E::Int(0x20c0)))],
            structs: vec![],
            reaches: Default::default(),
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

        // too few arguments: left alone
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

        // five operands: the last two strings come from the stack, but the call lists them all
        let mut args = vec![var("buf")];
        for i in 0..5 {
            args.push(var(&format!("p{i}")));
            args.push(var(&format!("n{i}")));
        }
        let mut e = call("runtime_concatstring5", args);
        rewrite_string_call(&mut e);
        let mut want = str_of("p0", "n0");
        for i in 1..5 {
            want = E::bin(BinOp::Add, want, str_of(&format!("p{i}"), &format!("n{i}")));
        }
        assert_eq!(e, want);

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

    #[test]
    fn parses_deferwrap_ir_patterns() {
        // 1) Direct 1-arg wrapper with g._panic prologue
        let ir1 = ir::parse_module(
            r#"
declare i64 @__bunkai_reg_r14()
declare i64 @__bunkai_reg_rdx()
declare i64 @main.one(i64, i64, i64, i64, i64, i64, i64, i64, i64)

define i64 @main.f.deferwrap1(i64 %arg_rax, i64 %arg_rbx, i64 %arg_rcx, i64 %arg_rdi, i64 %arg_rsi, i64 %arg_r8, i64 %arg_r9, i64 %arg_r10, i64 %arg_r11) {
entry:
  %frame = alloca [96 x i8], align 16
  %init_r14 = call i64 @__bunkai_reg_r14()
  %p1 = add i64 %init_r14, 32
  %p2 = inttoptr i64 %p1 to ptr
  %panic = load i64, ptr %p2, align 1
  %c = icmp eq i64 %panic, 0
  br i1 %c, label %body, label %upd
upd:
  %sp = getelementptr inbounds i8, ptr %frame, i64 16
  %spi = ptrtoint ptr %sp to i64
  %pp = inttoptr i64 %panic to ptr
  store i64 %spi, ptr %pp, align 1
  br label %body
body:
  %init_rdx = call i64 @__bunkai_reg_rdx()
  %a1 = add i64 %init_rdx, 8
  %q1 = inttoptr i64 %a1 to ptr
  %cap1 = load i64, ptr %q1, align 1
  %r = call i64 @main.one(i64 %cap1, i64 %arg_rbx, i64 %arg_rcx, i64 %arg_rdi, i64 %arg_rsi, i64 %arg_r8, i64 %arg_r9, i64 %arg_r10, i64 %arg_r11)
  ret i64 %r
}
"#,
        )
        .unwrap();
        assert_eq!(
            parse_deferwrap_ir(&ir1[0]),
            Some(DeferWrap {
                callee: WrapCallee::Direct("main.one".into()),
                args: vec![WrapVal::Capture(8)],
            })
        );

        // 2) Direct multi-arg wrapper with width conversion
        let ir2 = ir::parse_module(
            r#"
declare i64 @__bunkai_reg_rdx()
declare i64 @main.two(i64, i64, i64, i64, i64, i64, i64, i64, i64)

define i64 @main.f.deferwrap2(i64 %arg_rax, i64 %arg_rbx, i64 %arg_rcx, i64 %arg_rdi) {
entry:
  %d = call i64 @__bunkai_reg_rdx()
  %p1 = add i64 %d, 8
  %q1 = inttoptr i64 %p1 to ptr
  %c1 = load i32, ptr %q1, align 1
  %c1e = sext i32 %c1 to i64
  %p2 = add i64 %d, 16
  %q2 = inttoptr i64 %p2 to ptr
  %c2 = load i64, ptr %q2, align 1
  %p3 = add i64 %d, 24
  %q3 = inttoptr i64 %p3 to ptr
  %c3 = load i64, ptr %q3, align 1
  %r = call i64 @main.two(i64 %c1e, i64 %c2, i64 %c3, i64 %arg_rdi)
  ret i64 %r
}
"#,
        )
        .unwrap();
        assert_eq!(
            parse_deferwrap_ir(&ir2[0]),
            Some(DeferWrap {
                callee: WrapCallee::Direct("main.two".into()),
                args: vec![
                    WrapVal::Capture(8),
                    WrapVal::Capture(16),
                    WrapVal::Capture(24),
                ],
            })
        );

        // 3) 0-capture wrapper with constants and global
        let ir3 = ir::parse_module(
            r#"
@g_str = external global i8
declare i64 @main.two(i64, i64, i64, i64)

define i64 @main.f.deferwrap3(i64 %arg_rax, i64 %arg_rbx, i64 %arg_rcx, i64 %arg_rdi) {
entry:
  %r = call i64 @main.two(i64 42, i64 ptrtoint (ptr @g_str to i64), i64 3, i64 %arg_rdi)
  ret i64 %r
}
"#,
        )
        .unwrap();
        assert_eq!(
            parse_deferwrap_ir(&ir3[0]),
            Some(DeferWrap {
                callee: WrapCallee::Direct("main.two".into()),
                args: vec![
                    WrapVal::Const(42),
                    WrapVal::Global("g_str".into()),
                    WrapVal::Const(3),
                ],
            })
        );

        // 4) Indirect funcval wrapper (1-arg and 0-arg with scratch rax)
        let ir4 = ir::parse_module(
            r#"
declare i64 @__bunkai_reg_rdx()
define i64 @main.f.deferwrap4(i64 %arg_rax, i64 %arg_rbx, i64 %arg_rcx) {
entry:
  %d = call i64 @__bunkai_reg_rdx()
  %pa = add i64 %d, 16
  %qa = inttoptr i64 %pa to ptr
  %arg = load i64, ptr %qa, align 1
  %pf = add i64 %d, 8
  %qf = inttoptr i64 %pf to ptr
  %fv = load i64, ptr %qf, align 1
  %fvp = inttoptr i64 %fv to ptr
  %code = load i64, ptr %fvp, align 1
  %cp = inttoptr i64 %code to ptr
  %r = call i64 %cp(i64 %arg, i64 %arg_rbx, i64 %code)
  ret i64 %r
}
"#,
        )
        .unwrap();
        assert_eq!(
            parse_deferwrap_ir(&ir4[0]),
            Some(DeferWrap {
                callee: WrapCallee::FuncVal(8),
                args: vec![WrapVal::Capture(16)],
            })
        );

        let ir4_zero = ir::parse_module(
            r#"
declare i64 @__bunkai_reg_rdx()
define i64 @main.f.deferwrap5(i64 %arg_rax, i64 %arg_rbx) {
entry:
  %d = call i64 @__bunkai_reg_rdx()
  %pf = add i64 %d, 8
  %qf = inttoptr i64 %pf to ptr
  %fv = load i64, ptr %qf, align 1
  %fvp = inttoptr i64 %fv to ptr
  %code = load i64, ptr %fvp, align 1
  %cp = inttoptr i64 %code to ptr
  %r = call i64 %cp(i64 %code, i64 %arg_rbx)
  ret i64 %r
}
"#,
        )
        .unwrap();
        assert_eq!(
            parse_deferwrap_ir(&ir4_zero[0]),
            Some(DeferWrap {
                callee: WrapCallee::FuncVal(8),
                args: vec![],
            })
        );

        // 5) Inlined nil check / branching wrapper is rejected so caller falls back to calling wrapper
        let ir5 = ir::parse_module(
            r#"
declare i64 @__bunkai_reg_rdx()
declare i64 @os.close(i64)
define i64 @main.f.deferwrap6(i64 %arg_rax) {
entry:
  %d = call i64 @__bunkai_reg_rdx()
  %p = add i64 %d, 8
  %q = inttoptr i64 %p to ptr
  %v = load i64, ptr %q, align 1
  %z = icmp eq i64 %v, 0
  br i1 %z, label %done, label %close
close:
  %r = call i64 @os.close(i64 %v)
  br label %done
done:
  ret i64 0
}
"#,
        )
        .unwrap();
        assert_eq!(parse_deferwrap_ir(&ir5[0]), None);
    }

    fn seed_defer_program() -> Program {
        use bunkai_core::Function as CoreFunc;
        let mut p = synthetic_go_program(64);
        // Add synthetic Go functions & static funcval headers in .rodata:
        // 0x2000..0x2100 is .rodata in synthetic_go_program (file offset 0x100..0x200).
        // Put static funcvals at 0x2050 -> 0x1010 (main.bare), 0x2060 -> 0x1028 (main.f.deferwrap2)
        p.bin.data[0x150..0x158].copy_from_slice(&0x1010u64.to_le_bytes());
        p.bin.data[0x160..0x168].copy_from_slice(&0x1028u64.to_le_bytes());
        let funcs = [
            (0x1000, "main.caller"),
            (0x1010, "main.bare"),
            (0x1018, "main.one"),
            (0x1020, "main.f.deferwrap1"),
            (0x1028, "main.f.deferwrap2"),
            (0x1030, "main.f.deferwrap3"),
            (0x1038, "main.f.func1"),
        ];
        for (addr, name) in funcs {
            p.labels.insert(addr, name.into());
            p.functions.insert(
                addr,
                CoreFunc {
                    addr,
                    name: name.into(),
                    size: 0,
                    blocks: vec![],
                    calls: vec![],
                    thunk_of: None,
                    jump_tables: Default::default(),
                    observed: Default::default(),
                },
            );
        }
        // Seed go.deferwraps cache so unit tests run without needing external LLVM `opt`
        let cache = p.artifacts.get_or_init_shared("go.deferwraps", || {
            Mutex::new(HashMap::<u64, Option<DeferWrap>>::new())
        });
        let mut m = cache.lock().unwrap();
        m.insert(
            0x1020,
            Some(DeferWrap {
                callee: WrapCallee::Direct("main.one".into()),
                args: vec![WrapVal::Capture(8)],
            }),
        );
        m.insert(
            0x1028,
            Some(DeferWrap {
                callee: WrapCallee::Direct("main.two".into()),
                args: vec![
                    WrapVal::Const(42),
                    WrapVal::Global("g_2010".into()),
                    WrapVal::Const(5),
                ],
            }),
        );
        m.insert(
            0x1030,
            Some(DeferWrap {
                callee: WrapCallee::FuncVal(8),
                args: vec![WrapVal::Capture(16)],
            }),
        );
        drop(m);
        p
    }

    #[test]
    fn recovers_open_coded_defer_forms() {
        use ast::{BinOp, Expr as E, Function, Stmt as S, Ty};
        let p = seed_defer_program();
        let slot = |off: i128| E::PtrAdd(Box::new(E::Var("frame".into())), Box::new(E::Int(off)));

        // Unconditional open-coded: bare, deferwrap1, DSE'd deferwrap2, user closure, indirect funcval,
        // plus a normal non-deferred call to main_bare() that must be kept.
        let mut f = Function {
            name: "main_open".into(),
            ret: Ty::Int(64),
            params: vec![("rax".into(), Ty::Int(64)), ("rbx".into(), Ty::Int(64))],
            variadic: false,
            locals: vec![
                ("frame".into(), Ty::Other("uint8_t [192]".into())),
                ("v_bits".into(), Ty::Ptr),
                ("v_s0".into(), Ty::Ptr),
                ("v_s1".into(), Ty::Ptr),
                ("v_c1".into(), Ty::Ptr),
                ("v_c3".into(), Ty::Ptr),
                ("v_call".into(), Ty::Int(64)),
            ],
            slots: vec![],
            body: vec![
                S::Assign("v_bits".into(), slot(0x1f)),
                S::Store {
                    ty: Ty::Int(8),
                    ptr: E::Var("v_bits".into()),
                    val: E::Int(0),
                },
                // defer bare() via static funcval 0x2050
                S::Assign("v_s0".into(), slot(0x50)),
                S::Store {
                    ty: Ty::Int(64),
                    ptr: E::Var("v_s0".into()),
                    val: E::Global("g_2050".into()),
                },
                S::Store {
                    ty: Ty::Int(8),
                    ptr: E::Var("v_bits".into()),
                    val: E::Int(1),
                },
                // defer one(rax) via deferwrap1
                S::Assign("v_c1".into(), slot(0x28)),
                S::Store {
                    ty: Ty::Int(64),
                    ptr: E::Var("v_c1".into()),
                    val: E::Global("main.f.deferwrap1".into()),
                },
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x30),
                    val: E::Var("rax".into()),
                },
                S::Assign("v_s1".into(), slot(0x58)),
                S::Store {
                    ty: Ty::Int(64),
                    ptr: E::Var("v_s1".into()),
                    val: E::Var("v_c1".into()),
                },
                S::Store {
                    ty: Ty::Int(8),
                    ptr: E::Var("v_bits".into()),
                    val: E::Int(3),
                },
                // defer two(42, "hello") via static funcval 0x2060 -> deferwrap2 (DSE'd bit)
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x60),
                    val: E::Global("g_2060".into()),
                },
                // defer func1(rax) (user closure)
                S::Assign("v_c3".into(), slot(0x38)),
                S::Store {
                    ty: Ty::Int(64),
                    ptr: E::Var("v_c3".into()),
                    val: E::Global("main.f.func1".into()),
                },
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x40),
                    val: E::Var("rax".into()),
                },
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x68),
                    val: E::Var("v_c3".into()),
                },
                // normal call in body that must remain
                S::Expr(call("main_bare", vec![])),
                // exit sequence (reverse order)
                S::Expr(call("main_f_deferwrap2", vec![])),
                S::Assign(
                    "v_call".into(),
                    E::Deref {
                        ty: Ty::Int(64),
                        signed: true,
                        ptr: Box::new(E::Deref {
                            ty: Ty::Int(64),
                            signed: true,
                            ptr: Box::new(slot(0x68)),
                        }),
                    },
                ),
                S::Expr(E::Call {
                    callee: Box::new(E::Var("v_call".into())),
                    args: vec![E::Var("v_call".into())],
                }),
                S::Store {
                    ty: Ty::Int(8),
                    ptr: E::Var("v_bits".into()),
                    val: E::Int(1),
                },
                S::Assign(
                    "v_call".into(),
                    E::Deref {
                        ty: Ty::Int(64),
                        signed: true,
                        ptr: Box::new(E::Deref {
                            ty: Ty::Int(64),
                            signed: true,
                            ptr: Box::new(E::Var("v_s1".into())),
                        }),
                    },
                ),
                S::Expr(E::Call {
                    callee: Box::new(E::Var("v_call".into())),
                    args: vec![],
                }),
                S::Store {
                    ty: Ty::Int(8),
                    ptr: E::Var("v_bits".into()),
                    val: E::Int(0),
                },
                S::Expr(call("main_bare", vec![])),
                S::Return(Some(E::Var("rbx".into()))),
            ],
            structs: vec![],
            reaches: Default::default(),
        };
        Go.rewrite(&p, &mut f);
        let c = f.to_c();
        assert!(bunkai_decomp::undefined_vars(&f).is_empty(), "{c}");
        assert!(c.contains("defer main_bare();"), "{c}");
        assert!(c.contains("defer main_one(rax);"), "{c}");
        assert!(c.contains("defer main_two(0x2a, \"hello\");"), "{c}");
        assert!(c.contains("defer main_f_func1(rax);"), "{c}");
        // The normal non-deferred call to main_bare() stays.
        assert!(c.contains("    main_bare();"), "{c}");
        assert!(!c.contains("deferwrap"), "{c}");

        // Conditional open-coded with scratch byte + Return(Some(call)) tail exit
        let mut f2 = Function {
            name: "main_cond".into(),
            ret: Ty::Void,
            params: vec![("rax".into(), Ty::Int(64)), ("rbx".into(), Ty::Int(64))],
            variadic: false,
            locals: vec![
                ("frame".into(), Ty::Other("uint8_t [96]".into())),
                ("v_bits".into(), Ty::Ptr),
                ("v_scr".into(), Ty::Ptr),
                ("v_flag".into(), Ty::Int(64)),
                ("v_fn".into(), Ty::Int(64)),
            ],
            slots: vec![],
            body: vec![
                S::Assign("v_bits".into(), slot(0x16)),
                S::Store {
                    ty: Ty::Int(8),
                    ptr: E::Var("v_bits".into()),
                    val: E::Int(0),
                },
                S::If {
                    cond: E::bin(BinOp::Ne, E::Var("rax".into()), E::Int(0)),
                    then: vec![
                        S::Store {
                            ty: Ty::Int(64),
                            ptr: slot(0x30),
                            val: E::Global("main.f.deferwrap3".into()),
                        },
                        S::Store {
                            ty: Ty::Int(64),
                            ptr: slot(0x38),
                            val: E::Var("rbx".into()),
                        },
                        S::Store {
                            ty: Ty::Int(64),
                            ptr: slot(0x40),
                            val: E::Var("rax".into()),
                        },
                        S::Store {
                            ty: Ty::Int(64),
                            ptr: slot(0x48),
                            val: slot(0x30),
                        },
                        S::Store {
                            ty: Ty::Int(8),
                            ptr: E::Var("v_bits".into()),
                            val: E::Int(1),
                        },
                    ],
                    els: vec![],
                },
                S::Assign("v_scr".into(), slot(0x17)),
                S::Store {
                    ty: Ty::Int(8),
                    ptr: E::Var("v_scr".into()),
                    val: E::Var("rax".into()),
                },
                S::Loc(5),
                S::Store {
                    ty: Ty::Int(8),
                    ptr: E::Var("v_bits".into()),
                    val: E::Var("rax".into()),
                },
                S::Assign(
                    "v_flag".into(),
                    E::Deref {
                        ty: Ty::Int(8),
                        signed: false,
                        ptr: Box::new(E::Var("v_scr".into())),
                    },
                ),
                S::If {
                    cond: E::bin(
                        BinOp::Ne,
                        E::bin(BinOp::And, E::Var("v_flag".into()), E::Int(1)),
                        E::Int(0),
                    ),
                    then: vec![
                        S::Store {
                            ty: Ty::Int(8),
                            ptr: E::Var("v_bits".into()),
                            val: E::Int(0),
                        },
                        S::Assign(
                            "v_fn".into(),
                            E::Deref {
                                ty: Ty::Int(64),
                                signed: true,
                                ptr: Box::new(E::Deref {
                                    ty: Ty::Int(64),
                                    signed: true,
                                    ptr: Box::new(slot(0x48)),
                                }),
                            },
                        ),
                        S::Return(Some(E::Call {
                            callee: Box::new(E::Var("v_fn".into())),
                            args: vec![],
                        })),
                    ],
                    els: vec![],
                },
            ],
            structs: vec![],
            reaches: Default::default(),
        };
        Go.rewrite(&p, &mut f2);
        let c2 = f2.to_c();
        assert!(bunkai_decomp::undefined_vars(&f2).is_empty(), "{c2}");
        assert!(
            c2.contains("defer ((int64_t (*)())*(uint64_t *)rbx)(rax);"),
            "{c2}"
        );
        assert!(!c2.contains("v_fn") && !c2.contains("deferwrap"), "{c2}");
    }

    #[test]
    fn recovers_deferproc_stack_and_heap_forms() {
        use ast::{BinOp, Expr as E, Function, Stmt as S, Ty};
        let p = seed_defer_program();
        let slot = |off: i128| E::PtrAdd(Box::new(E::Var("frame".into())), Box::new(E::Int(off)));

        let mut f = Function {
            name: "main_mixed".into(),
            ret: Ty::Void,
            params: vec![("rax".into(), Ty::Int(64)), ("rbx".into(), Ty::Int(64))],
            variadic: false,
            locals: vec![
                ("frame".into(), Ty::Other("uint8_t [256]".into())),
                ("v_obj".into(), Ty::Int(64)),
                ("v_cap".into(), Ty::Int(64)),
                ("v_i".into(), Ty::Int(64)),
            ],
            slots: vec![],
            body: vec![
                // Form 2: deferprocStack with static funcval (rec_off = 0x50, fn at +0x18 = 0x68)
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x68),
                    val: E::Global("g_2050".into()),
                },
                S::Expr(call("runtime_deferprocStack", vec![slot(0x50)])),
                // Form 2: deferprocStack with stack closure -> deferwrap1 (rec_off = 0x20, fn at 0x38)
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0xa0),
                    val: E::Global("main.f.deferwrap1".into()),
                },
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0xa8),
                    val: E::Var("rax".into()),
                },
                S::Store {
                    ty: Ty::Int(64),
                    ptr: slot(0x38),
                    val: slot(0xa0),
                },
                S::Expr(call("runtime_deferprocStack", vec![slot(0x20)])),
                // Form 3: loop with static funcval deferproc and heap newobject + writeBarrier diamond
                S::Assign("v_i".into(), E::Int(0)),
                S::While {
                    cond: E::bin(BinOp::SLt, E::Var("v_i".into()), E::Var("rax".into())),
                    body: vec![
                        S::Expr(call("runtime_deferproc", vec![E::Global("g_2060".into())])),
                        S::Assign(
                            "v_obj".into(),
                            call("runtime_newobject", vec![E::Global("g_type".into())]),
                        ),
                        S::Store {
                            ty: Ty::Int(64),
                            ptr: E::Var("v_obj".into()),
                            val: E::Global("main.f.deferwrap3".into()),
                        },
                        S::Store {
                            ty: Ty::Int(64),
                            ptr: E::PtrAdd(
                                Box::new(E::Var("v_obj".into())),
                                Box::new(E::Int(0x10)),
                            ),
                            val: E::Var("v_i".into()),
                        },
                        S::If {
                            cond: E::bin(
                                BinOp::Eq,
                                E::Deref {
                                    ty: Ty::Int(32),
                                    signed: true,
                                    ptr: Box::new(E::Global("runtime.writeBarrier".into())),
                                },
                                E::Int(0),
                            ),
                            then: vec![S::Assign("v_cap".into(), E::Var("rbx".into()))],
                            els: vec![
                                S::Expr(call("runtime_gcWriteBarrier1", vec![])),
                                S::Assign("v_cap".into(), E::Var("rbx".into())),
                            ],
                        },
                        S::Store {
                            ty: Ty::Int(64),
                            ptr: E::PtrAdd(Box::new(E::Var("v_obj".into())), Box::new(E::Int(8))),
                            val: E::Var("v_cap".into()),
                        },
                        S::Expr(call("runtime_deferproc", vec![E::Var("v_obj".into())])),
                    ],
                },
                S::Expr(call("runtime_deferreturn", vec![])),
                S::Return(None),
            ],
            structs: vec![],
            reaches: Default::default(),
        };

        Go.rewrite(&p, &mut f);
        let c = f.to_c();
        assert!(bunkai_decomp::undefined_vars(&f).is_empty(), "{c}");
        assert!(c.contains("defer main_bare();"), "{c}");
        assert!(c.contains("defer main_one(rax);"), "{c}");
        assert!(c.contains("defer main_two(0x2a, \"hello\");"), "{c}");
        assert!(
            c.contains("defer ((int64_t (*)())*(uint64_t *)v_cap)(v_i);"),
            "{c}"
        );
        assert!(
            !c.contains("deferproc") && !c.contains("deferreturn"),
            "{c}"
        );
        assert!(
            !c.contains("newobject") && !c.contains("writeBarrier"),
            "{c}"
        );
    }

    #[test]
    fn end_to_end_lifts_optimizes_and_rewrites_go_defer() {
        if bunkai_llvm::opt::backend().is_none() {
            return;
        }
        use bunkai_core::loader::{Arch, BinaryInfo, Endian, Format, Section, Symbol, SymbolKind};

        // Synthetic Go ELF64:
        // .text @ 0x1000:
        //   0x1000: main.caller (open-coded: bare static funcval + deferwrap1(rax))
        //   0x1070: main.caller.deferwrap1 (g._panic check + mov rax, [rdx+8]; call main.one; ret)
        //   0x10b0: main.bare (ret)
        //   0x10c0: main.one (ret)
        // .rodata @ 0x2000:
        //   0x2000: static funcval for main.bare -> 0x10b0
        #[rustfmt::skip]
        let caller_code: Vec<u8> = vec![
            // push rbp; mov rbp, rsp; sub rsp, 0x30
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x30,
            // mov byte ptr [rsp + 0x0f], 0
            0xc6, 0x44, 0x24, 0x0f, 0x00,
            // lea rdx, [rip + disp -> 0x2000]  (rip after insn = 0x1014, disp = 0x0fec)
            0x48, 0x8d, 0x15, 0xec, 0x0f, 0x00, 0x00,
            // mov qword ptr [rsp + 0x20], rdx
            0x48, 0x89, 0x54, 0x24, 0x20,
            // mov byte ptr [rsp + 0x0f], 1
            0xc6, 0x44, 0x24, 0x0f, 0x01,
            // lea rdx, [rip + disp -> 0x1070]  (rip after insn = 0x1025, disp = 0x4b)
            0x48, 0x8d, 0x15, 0x4b, 0x00, 0x00, 0x00,
            // mov qword ptr [rsp + 0x10], rdx
            0x48, 0x89, 0x54, 0x24, 0x10,
            // mov qword ptr [rsp + 0x18], rax
            0x48, 0x89, 0x44, 0x24, 0x18,
            // lea rdx, [rsp + 0x10]
            0x48, 0x8d, 0x54, 0x24, 0x10,
            // mov qword ptr [rsp + 0x28], rdx
            0x48, 0x89, 0x54, 0x24, 0x28,
            // mov byte ptr [rsp + 0x0f], 3
            0xc6, 0x44, 0x24, 0x0f, 0x03,
            // mov byte ptr [rsp + 0x0f], 1
            0xc6, 0x44, 0x24, 0x0f, 0x01,
            // mov rdx, [rsp + 0x28]; mov rcx, [rdx]; call rcx
            0x48, 0x8b, 0x54, 0x24, 0x28,
            0x48, 0x8b, 0x0a,
            0xff, 0xd1,
            // mov byte ptr [rsp + 0x0f], 0
            0xc6, 0x44, 0x24, 0x0f, 0x00,
            // call 0x10b0 (main.bare)  (next = 0x1057, rel = 0x10b0 - 0x1057 = 0x59)
            0xe8, 0x59, 0x00, 0x00, 0x00,
            // add rsp, 0x30; pop rbp; ret
            0x48, 0x83, 0xc4, 0x30, 0x5d, 0xc3,
        ];
        #[rustfmt::skip]
        let wrap_code: Vec<u8> = vec![
            // push rbp; mov rbp, rsp; sub rsp, 8
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x08,
            // mov r12, [r14+0x20]; test r12, r12; jne +0x0f (body = 0x1081, skip = 0x1090)
            0x4d, 0x8b, 0x66, 0x20, 0x4d, 0x85, 0xe4, 0x75, 0x0f,
            // body (0x1081): mov rax, [rdx+8]; call 0x10c0 (next=0x108a, rel=0x36); add rsp, 8; pop rbp; ret
            0x48, 0x8b, 0x42, 0x08,
            0xe8, 0x36, 0x00, 0x00, 0x00,
            0x48, 0x83, 0xc4, 0x08, 0x5d, 0xc3,
            // skip (0x1090): lea r13, [rsp+0x18]; cmp [r12], r13; jne 0x1081; mov [r12], rsp; jmp 0x1081
            0x4c, 0x8d, 0x6c, 0x24, 0x18,
            0x4d, 0x39, 0x2c, 0x24,
            0x75, 0xe6,
            0x49, 0x89, 0x24, 0x24,
            0xeb, 0xe0,
        ];

        let mut data = vec![0x90u8; 0x200];
        data[..caller_code.len()].copy_from_slice(&caller_code);
        data[0x70..0x70 + wrap_code.len()].copy_from_slice(&wrap_code);
        data[0xb0] = 0xc3; // main.bare: ret
        data[0xc0] = 0xc3; // main.one: ret
        data.resize(0x220, 0);
        data[0x100..0x108].copy_from_slice(&0x10b0u64.to_le_bytes()); // @0x2000 -> main.bare

        let syms = vec![
            (0x1000, "main.caller", caller_code.len() as u64),
            (0x1070, "main.caller.deferwrap1", wrap_code.len() as u64),
            (0x10b0, "main.bare", 1),
            (0x10c0, "main.one", 1),
        ];
        let bin = Binary {
            info: BinaryInfo {
                path: "go_e2e.elf".into(),
                format: Format::Elf,
                arch: Arch::X86_64,
                endian: Endian::Little,
                bits: 64,
                entry: 0x1000,
                base: 0x1000,
                file_size: data.len() as u64,
                libraries: vec![],
                search_paths: vec![],
                reexports: vec![],
            },
            symbol_versions: vec![],
            toolchain: Default::default(),
            arm_modes: vec![],
            handlers: vec![],
            jvm: None,
            dex: None,
            wasm: None,
            sections: vec![
                Section {
                    name: ".text".into(),
                    addr: 0x1000,
                    size: 0x100,
                    file_offset: 0,
                    file_size: 0x100,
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
            ],
            symbols: syms
                .into_iter()
                .map(|(addr, name, size)| Symbol {
                    name: name.into(),
                    addr,
                    size,
                    kind: SymbolKind::Function,
                })
                .collect(),
            imports: vec![],
            got: Default::default(),
            got_imports: Default::default(),
            thread_data: Default::default(),
            resolvers: Default::default(),
            rebases: Default::default(),
            exports: vec![],
            debug: Default::default(),
            data,
        };
        let p = Program::analyze(bin).unwrap();
        let caller = &p.functions[&0x1000];
        let lifted = bunkai_llvm::lift_abi(&p, caller, false, &Go.abi(&p)).unwrap();
        let opt = bunkai_llvm::optimize(&lifted.ir).unwrap();
        let mut decomp = bunkai_decomp::decompile(&opt, &Default::default()).unwrap();
        Go.rewrite(&p, &mut decomp[0]);
        let c = decomp[0].to_c();
        assert!(bunkai_decomp::undefined_vars(&decomp[0]).is_empty(), "{c}");
        assert!(c.contains("defer main_bare();"), "{c}");
        assert!(c.contains("defer main_one(rax);"), "{c}");
    }

    #[test]
    fn selects_go_abis_for_arm64_and_riscv64_and_parses_deferwraps() {
        use bunkai_core::loader::{Arch, BinaryInfo, Endian, Format, Symbol, SymbolKind};
        let mk = |arch: Arch| {
            let bin = Binary {
                info: BinaryInfo {
                    path: "go.elf".into(),
                    format: Format::Elf,
                    arch,
                    endian: Endian::Little,
                    bits: 64,
                    entry: 0x1000,
                    base: 0x1000,
                    file_size: 4,
                    libraries: vec![],
                    search_paths: vec![],
                    reexports: vec![],
                },
                symbol_versions: vec![],
                toolchain: Default::default(),
                arm_modes: vec![],
                handlers: vec![],
                jvm: None,
                dex: None,
                wasm: None,
                sections: vec![],
                symbols: vec![Symbol {
                    name: "runtime.buildVersion".into(),
                    addr: 0x2000,
                    size: 8,
                    kind: SymbolKind::Object,
                }],
                imports: vec![],
                got: Default::default(),
                got_imports: Default::default(),
                thread_data: Default::default(),
                resolvers: Default::default(),
                rebases: Default::default(),
                exports: vec![],
                debug: Default::default(),
                data: vec![0; 4],
            };
            Program::analyze(bin).unwrap()
        };
        assert_eq!(Go.abi(&mk(Arch::Arm64)).name, "go-arm64");
        assert_eq!(Go.abi(&mk(Arch::RiscV64)).name, "go-riscv64");

        let arm_wrap = r#"
define i64 @"main.f.deferwrap1"(i64 %arg_x0) {
entry:
  %init_x26 = call i64 @__bunkai_reg_x26()
  %0 = inttoptr i64 %init_x26 to ptr
  %p = getelementptr i8, ptr %0, i64 8
  %v = load i64, ptr %p, align 8
  %r = call i64 @"main.one"(i64 %v)
  ret i64 %r
}
"#;
        let arm_funcs = ir::parse_module(arm_wrap).unwrap();
        let parsed = parse_deferwrap_ir(&arm_funcs[0]).expect("arm64 deferwrap");
        assert_eq!(parsed.callee, WrapCallee::Direct("main.one".into()));
        assert_eq!(parsed.args, vec![WrapVal::Capture(8)]);

        let rv_wrap = r#"
define i64 @"main.f.deferwrap1"(i64 %arg_a0) {
entry:
  %init_s10 = call i64 @__bunkai_reg_s10()
  %0 = inttoptr i64 %init_s10 to ptr
  %p = getelementptr i8, ptr %0, i64 16
  %v = load i64, ptr %p, align 8
  %r = call i64 @"main.one"(i64 %v)
  ret i64 %r
}
"#;
        let rv_funcs = ir::parse_module(rv_wrap).unwrap();
        let parsed = parse_deferwrap_ir(&rv_funcs[0]).expect("riscv64 deferwrap");
        assert_eq!(parsed.callee, WrapCallee::Direct("main.one".into()));
        assert_eq!(parsed.args, vec![WrapVal::Capture(16)]);
    }
}
