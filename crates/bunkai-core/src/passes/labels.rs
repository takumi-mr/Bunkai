//! Seed labels from symbols, exports, imports and strings.

use crate::analysis::Program;
use crate::loader::SymbolKind;
use crate::plugin::{AnalysisPass, PluginInfo, PluginKind};
use std::collections::HashMap;

pub struct LabelsPass;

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
        for s in &p.bin.symbols {
            p.labels.entry(s.addr).or_insert_with(|| {
                if s.kind == SymbolKind::Object
                    && *objects.entry(s.name.as_str()).or_insert(s.addr) != s.addr
                {
                    format!("{}_{:x}", s.name, s.addr)
                } else {
                    s.name.clone()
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
