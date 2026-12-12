//! Name the library functions of a stripped binary by their code.
//!
//! The catalog holds, for a build of a library, the key of each function (see
//! [`bunkai_core::signature`]). A function without a name of its own whose key is in
//! the catalog gets the library's name for it.

use bunkai_core::loader::{Symbol, SymbolKind};
use bunkai_core::{Program, signature};
use bunkai_decomp::catalog::{self, SigLibrary};
use std::collections::HashMap;

/// Is this the placeholder the analysis gave a function that had no name?
fn unnamed(name: &str) -> bool {
    name.starts_with("sub_")
}

/// Give names to the unnamed functions of `p` that `libs` know. The first library that has
/// a function wins. Returns how many functions were named.
pub fn identify(p: &mut Program, libs: &[SigLibrary]) -> usize {
    let arch = p.bin.info.arch.to_string();
    let mut known: HashMap<(u64, u64), &str> = HashMap::new();
    for l in libs.iter().filter(|l| l.arch == arch) {
        for s in &l.sigs {
            known.entry((s.size, s.hash)).or_insert(&s.name);
        }
    }
    if known.is_empty() {
        return 0;
    }
    let mut found: Vec<(u64, u64, String)> = vec![];
    for f in p.functions.values().filter(|f| unnamed(&f.name)) {
        if let Some(k) = signature::key(f)
            && let Some(name) = known.get(&(k.size, k.hash))
        {
            found.push((f.addr, f.size, name.to_string()));
        }
    }
    for (addr, size, name) in &found {
        if let Some(f) = p.functions.get_mut(addr) {
            f.name = name.clone();
        }
        p.labels.insert(*addr, name.clone());
        p.bin.symbols.push(Symbol {
            name: name.clone(),
            addr: *addr,
            size: *size,
            kind: SymbolKind::Function,
        });
    }
    p.bin.symbols.sort_by_key(|s| s.addr);
    found.len()
}

/// [`identify`] with the libraries of the catalog.
pub fn identify_builtin(p: &mut Program) -> usize {
    identify(p, catalog::signatures())
}

/// The signature file of the named functions of `p`, to add to the catalog (`name`
/// and `description` are the library's).
pub fn make(p: &Program, name: &str, description: &str) -> String {
    let mut out = format!(
        "@name {name}\n@description {description}\n@arch {}\n",
        p.bin.info.arch
    );
    let mut seen = std::collections::HashSet::new();
    for f in p.functions.values().filter(|f| !unnamed(&f.name)) {
        if f.thunk_of.is_some() {
            continue;
        }
        if let Some(k) = signature::key(f)
            && seen.insert((f.name.clone(), k.size, k.hash))
        {
            out.push_str(&format!("{} {} {:x}\n", f.name, k.size, k.hash));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RawOptions, analyze_bytes};
    use bunkai_decomp::catalog::parse_sigs;

    /// push rbp; mov rbp,rsp; nop; nop; call <callee>; pop rbp; ret | padding | callee: ret
    fn code(padding: usize) -> Vec<u8> {
        let mut v = vec![0x55, 0x48, 0x89, 0xe5, 0x90, 0x90, 0xe8];
        v.extend((2 + padding as u32).to_le_bytes());
        v.extend([0x5d, 0xc3]);
        v.extend(vec![0xcc; padding]);
        v.push(0xc3);
        v
    }

    fn load(base: &str, code: Vec<u8>) -> Program {
        let raw = RawOptions {
            arch: Some("x86_64".into()),
            base: Some(base.into()),
            big_endian: false,
        };
        analyze_bytes("t.bin", code, &raw.to_load_options().unwrap()).unwrap()
    }

    #[test]
    fn a_function_is_named_from_another_build_of_it() {
        let mut known = load("0x1000", code(0));
        known.functions.get_mut(&0x1000).unwrap().name = "helper".into();
        let text = make(&known, "t", "test");
        assert!(text.contains("helper "), "{text}");
        let libs = [parse_sigs(&text)];

        // elsewhere, with the callee further away
        let mut p = load("0x8000", code(5));
        assert!(p.functions[&0x8000].name.starts_with("sub_"));
        assert_eq!(identify(&mut p, &libs), 1);
        assert_eq!(p.functions[&0x8000].name, "helper");
        assert_eq!(p.labels[&0x8000], "helper");
    }

    #[test]
    fn other_code_and_other_architectures_are_left_alone() {
        let mut known = load("0x1000", code(0));
        known.functions.get_mut(&0x1000).unwrap().name = "helper".into();
        let mut libs = [parse_sigs(&make(&known, "t", ""))];

        let mut other = code(0);
        other[4] = 0xcc;
        let mut p = load("0x1000", other);
        assert_eq!(identify(&mut p, &libs), 0);

        libs[0].arch = "arm64".into();
        let mut p = load("0x1000", code(0));
        assert_eq!(identify(&mut p, &libs), 0);
    }
}
