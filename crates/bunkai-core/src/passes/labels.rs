//! Seed labels from symbols, exports, imports and strings.

use crate::analysis::Program;
use crate::plugin::{AnalysisPass, PluginInfo, PluginKind};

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
        for s in &p.bin.symbols {
            p.labels.entry(s.addr).or_insert_with(|| s.name.clone());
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
        for s in &p.strings {
            p.labels
                .entry(s.addr)
                .or_insert_with(|| format!("s_{}", sanitize(&s.value)));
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
