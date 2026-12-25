//! Code (call / jump) and data cross references.

use crate::analysis::{Program, Xref, XrefKind};
use crate::disasm::Flow;
use crate::plugin::{AnalysisPass, PluginInfo, PluginKind};

pub struct XrefsPass;

impl AnalysisPass for XrefsPass {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Pass, "xrefs", "Code and data cross references")
    }
    fn requires(&self) -> &[&str] {
        &["functions"]
    }
    fn provides(&self) -> &[&str] {
        &["xrefs"]
    }
    fn run(&self, p: &mut Program) -> Result<(), String> {
        // the table is made again from all functions, also when a function was edited
        p.xrefs_to.clear();
        p.xrefs_from.clear();
        let mut xs = Vec::new();
        for f in p.functions.values() {
            for i in f.insns() {
                // a tail call of WebAssembly is a call that also returns
                let tail = p.bin.wasm.is_some() && i.flow == Flow::Ret;
                if i.flow == Flow::IndirectCall || tail {
                    for &to in p.arch().indirect_call_targets(&p.bin, i.addr) {
                        xs.push(Xref {
                            from: i.addr,
                            to,
                            kind: XrefKind::Call,
                            func: Some(f.addr),
                        });
                    }
                }
                for &t in &i.targets {
                    xs.push(Xref {
                        from: i.addr,
                        to: t,
                        kind: XrefKind::Jump,
                        func: Some(f.addr),
                    });
                }
                if let Some(t) = i.target {
                    let kind = if matches!(i.flow, Flow::Call) || tail {
                        XrefKind::Call
                    } else {
                        XrefKind::Jump
                    };
                    xs.push(Xref {
                        from: i.addr,
                        to: t,
                        kind,
                        func: Some(f.addr),
                    });
                }
            }
            for (from, to) in p.data_refs(f) {
                if p.bin.is_mapped(to) {
                    xs.push(Xref {
                        from,
                        to,
                        kind: XrefKind::Data,
                        func: Some(f.addr),
                    });
                }
            }
        }
        for x in xs {
            p.add_xref(x);
        }
        Ok(())
    }
}
