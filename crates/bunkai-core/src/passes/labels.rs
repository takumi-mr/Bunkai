//! Seed labels from symbols, exports, imports and strings.

use crate::analysis::Program;
use crate::loader::SymbolKind;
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
        for s in named.into_iter().chain(places) {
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
}
