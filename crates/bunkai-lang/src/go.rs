use crate::{Evidence, Lang};
use bunkai_core::Program;
use bunkai_decomp::ast;
use bunkai_llvm::Abi;
use std::collections::HashMap;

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
        for st in &mut f.body {
            st.each_expr_mut(&mut |e| {
                e.walk_mut(&mut |x| {
                    if let ast::Expr::Call { args, .. } = x {
                        string_args(p, &named, args);
                    }
                })
            });
        }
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

/// The address an argument holds, when it is a constant.
fn const_addr(e: &ast::Expr, named: &HashMap<String, u64>) -> Option<u64> {
    match e {
        ast::Expr::Int(v) => u64::try_from(*v).ok(),
        ast::Expr::Global(g) => match g.strip_prefix("g_") {
            Some(h) => u64::from_str_radix(h, 16).ok(),
            None => named.get(g).copied(),
        },
        _ => None,
    }
}

/// The text at `addr` if `len` bytes there read as a string literal.
fn go_text(p: &Program, addr: u64, len: usize) -> Option<String> {
    if len == 0 || len > 4096 {
        return None;
    }
    let b = p.bin.read(addr, len).filter(|b| b.len() == len)?;
    let t = std::str::from_utf8(b).ok()?;
    t.chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
        .then(|| t.to_string())
}

/// A Go string is two words, pointer and length; passed as arguments they are two neighbouring
/// ones. `f(&data, 5)` where `data` holds `world` becomes `f("world")`.
fn string_args(p: &Program, named: &HashMap<String, u64>, args: &mut Vec<ast::Expr>) {
    let mut k = 0;
    while k + 1 < args.len() {
        let text = const_addr(&args[k], named)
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
