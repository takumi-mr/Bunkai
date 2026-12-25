//! Recognise import thunks (PLT entries, IAT jumps, Mach-O stubs).

use crate::analysis::Program;
use crate::disasm::Flow;
use crate::loader::Format;
use crate::plugin::{AnalysisPass, PluginInfo, PluginKind};
use std::collections::HashMap;

pub struct ThunksPass;

impl AnalysisPass for ThunksPass {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(
            PluginKind::Pass,
            "thunks",
            "Name small functions that only jump to an import",
        )
    }
    fn requires(&self) -> &[&str] {
        &["functions"]
    }
    fn provides(&self) -> &[&str] {
        &["thunks"]
    }
    fn run(&self, p: &mut Program) -> Result<(), String> {
        if p.bin.wasm.is_some() {
            return Ok(());
        }
        let slots: HashMap<u64, String> = p
            .bin
            .imports
            .iter()
            // what is read through the slot of a variable is not the import
            .filter(|i| p.bin.got_imports.get(&i.slot).is_none_or(|g| g.function))
            .map(|i| (i.slot, i.name.clone()))
            .collect();
        let mut renames = vec![];
        for (addr, f) in &p.functions {
            if f.insn_count() > 6 {
                continue;
            }
            let ends_indirect = f
                .insns()
                .last()
                .map(|i| matches!(i.flow, Flow::IndirectJump))
                .unwrap_or(false);
            if !ends_indirect {
                continue;
            }
            for (_, r) in p.data_refs(f) {
                if let Some(n) = slots.get(&r) {
                    renames.push((*addr, n.clone()));
                    break;
                }
            }
        }
        for (addr, imp) in renames {
            let f = p.functions.get_mut(&addr).unwrap();
            f.thunk_of = Some(imp.clone());
            if f.name.starts_with("sub_") || f.name.ends_with("@plt") {
                f.name = imp;
            }
            p.labels.insert(addr, f.name.clone());
        }
        reach_own_exports(p);
        for f in p.functions.values() {
            p.labels.entry(f.addr).or_insert_with(|| f.name.clone());
        }
        Ok(())
    }
}

/// A shared library calls the functions it exports through the PLT, for a program that loads it to
/// be able to replace them. Unless one does, such a call reaches the function itself.
fn reach_own_exports(p: &mut Program) {
    if p.bin.info.format != Format::Elf {
        return;
    }
    let own: HashMap<&str, u64> = p
        .bin
        .exports
        .iter()
        .filter(|e| !p.bin.resolvers.contains(&e.addr))
        .filter(|e| {
            p.functions
                .get(&e.addr)
                .is_some_and(|f| f.thunk_of.is_none())
        })
        .map(|e| (e.name.as_str(), e.addr))
        .collect();
    let through: HashMap<u64, u64> = p
        .functions
        .iter()
        .filter_map(|(a, f)| Some((*a, *own.get(f.thunk_of.as_deref()?)?)))
        .collect();
    if through.is_empty() {
        return;
    }
    for f in p.functions.values_mut() {
        let calls = f.calls.iter_mut();
        let insns = f.blocks.iter_mut().flat_map(|b| &mut b.insns);
        for t in calls.chain(insns.filter_map(|i| i.target.as_mut())) {
            if let Some(&to) = through.get(t) {
                *t = to;
            }
        }
    }
}
