//! Seed labels from symbols, exports, imports and strings.

use crate::analysis::Program;
use crate::loader::{Format, Symbol, SymbolKind};
use crate::plugin::{AnalysisPass, PluginInfo, PluginKind};
use std::collections::HashMap;

pub struct LabelsPass;

/// `stderr@GLIBC_2.2.5`, a variable copied from a library, is `stderr`.
fn without_version(name: &str) -> &str {
    match name.split_once('@') {
        Some((plain, _)) if !plain.is_empty() => plain,
        _ => name,
    }
}

/// Is `name` one the linker gives to the start or the end of a section?
fn is_place(name: &str) -> bool {
    matches!(
        name,
        "__bss_start"
            | "__bss_start__"
            | "__bss_end__"
            | "_bss_end__"
            | "__data_start"
            | "data_start"
            | "_edata"
            | "edata"
            | "_end"
            | "end"
            | "__end__"
            | "__TMC_END__"
    )
}

/// Of the names a function has, the one it is known by: `free` rather than `__libc_free`.
fn best_known<'a>(names: &[&'a Symbol]) -> &'a Symbol {
    let first = names[0];
    if first.kind != SymbolKind::Function {
        return first;
    }
    names
        .iter()
        .filter(|s| s.kind == SymbolKind::Function)
        .min_by_key(|s| s.name.bytes().take_while(|c| *c == b'_').count())
        .unwrap_or(&first)
}

impl AnalysisPass for LabelsPass {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(
            PluginKind::Pass,
            "labels",
            "Names from symbols, exports, imports and strings",
        )
    }
    fn provides(&self) -> &[&str] {
        &["labels"]
    }
    fn run(&self, p: &mut Program) -> Result<(), String> {
        // two objects may share a name (a `static` of each file): the later one says where it is
        let mut objects = HashMap::new();
        // what stands at the start of a section has a better name than the place
        let (places, named): (Vec<_>, Vec<_>) =
            p.bin.symbols.iter().partition(|s| is_place(&s.name));
        // (elsewhere every C name starts with an underscore)
        let elf = p.bin.info.format == Format::Elf;
        let named = named
            .chunk_by(|a, b| a.addr == b.addr)
            .map(|names| if elf { best_known(names) } else { names[0] });
        for s in named.chain(places) {
            p.labels.entry(s.addr).or_insert_with(|| {
                if s.kind != SymbolKind::Object {
                    return s.name.clone();
                }
                let name = without_version(&s.name);
                if *objects.entry(name).or_insert(s.addr) == s.addr {
                    name.to_string()
                } else {
                    format!("{name}_{:x}", s.addr)
                }
            });
        }
        for e in &p.bin.exports {
            if e.forwarder.is_some() {
                continue;
            }
            p.labels.entry(e.addr).or_insert_with(|| e.name.clone());
        }
        for i in &p.bin.imports {
            if let Some(stub) = i.stub {
                p.labels.insert(stub, format!("{}@plt", i.name));
            }
            p.labels
                .entry(i.slot)
                .or_insert_with(|| format!("__imp_{}", i.name));
        }
        // many strings start alike, or are the same without their punctuation
        let mut strings = HashMap::new();
        for s in &p.strings {
            let name = format!("s_{}", sanitize(&s.value));
            let first = *strings.entry(name.clone()).or_insert(s.addr);
            p.labels.entry(s.addr).or_insert_with(|| {
                if first == s.addr {
                    name
                } else {
                    format!("{name}_{:x}", s.addr)
                }
            });
        }
        Ok(())
    }
}

fn sanitize(s: &str) -> String {
    s.chars()
        .take(24)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copied_variable_is_known_by_its_plain_name() {
        assert_eq!(without_version("stderr@GLIBC_2.2.5"), "stderr");
        assert_eq!(without_version("environ@@GLIBC_2.2.5"), "environ");
        assert_eq!(without_version("counter"), "counter");
        assert_eq!(without_version("@feat.00"), "@feat.00");
        assert!(is_place("__bss_start") && !is_place("stderr"));
    }

    #[test]
    fn a_function_goes_by_its_public_name() {
        let symbol = |name: &str, kind| Symbol {
            name: name.into(),
            addr: 0x1000,
            size: 0,
            kind,
        };
        let known = |names: &[Symbol]| best_known(&names.iter().collect::<Vec<_>>()).name.clone();
        let f = |name| symbol(name, SymbolKind::Function);
        assert_eq!(known(&[f("__libc_free"), f("free"), f("cfree")]), "free");
        assert_eq!(known(&[f("_ZN1AC2Ev"), f("_ZN1AC1Ev")]), "_ZN1AC2Ev");
        let object = symbol("__environ", SymbolKind::Object);
        assert_eq!(known(&[object, f("environ")]), "__environ");
    }
}
