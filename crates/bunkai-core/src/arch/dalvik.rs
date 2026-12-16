//! Dalvik bytecode.
//!
//! The DEX loader lays the code of every method out in an address space, two bytes per
//! 16-bit unit, and keeps the files in [`DexImage`]. Operands that name a string, a type, a
//! field or a method are read through it, and shown as the names; the addresses they have in
//! the image (for cross references) are in [`Insn::mem_ref`] and [`Insn::target`].

use crate::dex::{self, Dex, RefKind};
use crate::disasm::{Flow, Insn};
use crate::loader::{Arch, Binary};
use crate::plugin::{ArchPlugin, CodeDecoder, PluginInfo, PluginKind};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// A DEX file and the addresses its indices have in the image.
#[derive(Debug)]
pub struct DexFile {
    pub name: String,
    pub dex: Dex,
    /// string, type, field and method index -> address (the code, or a slot)
    pub addrs: HashMap<(RefKind, u32), u64>,
}

#[derive(Debug, Clone)]
pub struct DexMethod {
    pub start: u64,
    pub end: u64,
    /// index into [`DexImage::files`]
    pub file: usize,
    /// descriptor (`Lcom/example/Main;`)
    pub class: String,
    pub name: String,
    /// `(I)V`
    pub proto: String,
    pub flags: u32,
    pub registers: u16,
    pub ins: u16,
    /// the offset of the code item in its DEX file
    pub code_off: u32,
    /// the source file the class names (`Main.java`)
    pub source: Option<Arc<str>>,
    pub annotations: Vec<String>,
}

#[derive(Debug, Default)]
pub struct DexImage {
    pub files: Vec<DexFile>,
    /// sorted by address
    pub methods: Vec<DexMethod>,
    /// what the file says about a field slot: its initial value and annotations
    pub notes: HashMap<u64, String>,
    /// the debug information of the methods that were asked for
    debug: Mutex<HashMap<u64, Option<Arc<dex::DebugInfo>>>>,
}

impl DexImage {
    /// The method whose code contains `addr`.
    pub fn method_at(&self, addr: u64) -> Option<&DexMethod> {
        let i = self.methods.partition_point(|m| m.start <= addr);
        self.methods[..i].last().filter(|m| addr < m.end)
    }

    /// The line numbers and local variable names of a method (by its first address).
    fn debug_info(&self, m: &DexMethod) -> Option<Arc<dex::DebugInfo>> {
        let mut cache = self.debug.lock().ok()?;
        cache
            .entry(m.start)
            .or_insert_with(|| {
                let dex = &self.files.get(m.file)?.dex;
                dex.debug_info(dex::MethodShape {
                    class: &m.class,
                    proto: &m.proto,
                    is_static: m.flags & 0x8 != 0,
                    code_off: m.code_off,
                    registers: m.registers,
                    ins: m.ins,
                    size: ((m.end - m.start) / 2) as u32,
                })
                .map(Arc::new)
            })
            .clone()
    }

    /// What the debug information and annotations say about the instruction at `addr`: the
    /// annotations of the method, its source line, and the local variables that start here.
    pub fn notes_at(&self, addr: u64) -> Vec<String> {
        let Some(m) = self.method_at(addr) else {
            return vec![];
        };
        let at = ((addr - m.start) / 2) as u32;
        let mut out = vec![];
        if addr == m.start {
            out.extend(m.annotations.iter().cloned());
        }
        let Some(info) = m.code_off.ne(&0).then(|| self.debug_info(m)).flatten() else {
            return out;
        };
        if let Some(&(_, line)) = info.lines.iter().find(|&&(p, _)| p == at) {
            let file = info.file.as_deref().or(m.source.as_deref());
            out.push(match file {
                Some(f) => format!("{f}:{line}"),
                None => format!("line {line}"),
            });
        }
        for l in info.locals.iter().filter(|l| l.start == at) {
            let ty = l.ty.as_deref().map(dex::java_type);
            out.push(match ty {
                Some(t) => format!("v{} = {}: {t}", l.reg, l.name),
                None => format!("v{} = {}", l.reg, l.name),
            });
        }
        out
    }
}

fn flow(op: u8) -> Flow {
    match op {
        0x28..=0x2a => Flow::Jump,
        0x32..=0x3d => Flow::CondJump,
        0x2b | 0x2c => Flow::IndirectJump,
        0x0e..=0x11 => Flow::Ret,
        0x27 => Flow::Halt,
        0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => Flow::Call,
        0xfc | 0xfd => Flow::IndirectCall,
        _ => Flow::Seq,
    }
}

fn decode(image: &DexImage, method: &DexMethod, bytes: &[u8], addr: u64) -> Option<Insn> {
    let file = image.files.get(method.file)?;
    let units = |n: usize| -> Vec<u16> {
        let (pairs, _) = bytes.as_chunks::<2>();
        pairs
            .iter()
            .take(n)
            .map(|c| u16::from_le_bytes(*c))
            .collect()
    };
    // no instruction is longer than five units; a switch looks for its payload further on
    let mut u = units(5);
    if u.is_empty() {
        return None;
    }
    let op = (u[0] & 0xff) as u8;
    if op == 0 && matches!(u[0] >> 8, 1..=3) {
        return None;
    }
    if matches!(op, 0x2b | 0x2c) {
        u = units(usize::MAX);
    }
    let label = |t: i64| format!("0x{:x}", addr.wrapping_add_signed(t * 2));
    let d = dex::decode_one(&file.dex, &u, 0, &label);
    let size = d.units * 2;
    // a backward branch has a negative position
    let to_addr = |t: u32| addr.wrapping_add_signed(i64::from(t as i32) * 2);
    let (mnemonic, op_str) = match d.text.split_once(' ') {
        Some((m, rest)) => (m.to_string(), rest.to_string()),
        None => (d.text.clone(), String::new()),
    };
    let flow = flow(op);
    let looked_up = d.index.and_then(|i| {
        let kind = match op {
            0x1a | 0x1b => RefKind::String,
            0x1c | 0x1f | 0x20 | 0x22 | 0x23 | 0x24 | 0x25 => RefKind::Type,
            0x52..=0x6d => RefKind::Field,
            0xfc | 0xfd => RefKind::CallSite,
            _ => RefKind::Method,
        };
        file.addrs.get(&(kind, i)).copied()
    });
    let mut insn = Insn {
        addr,
        size,
        bytes: bytes.get(..size as usize)?.to_vec(),
        mnemonic,
        op_str,
        flow,
        target: None,
        mem_ref: None,
        targets: vec![],
    };
    match flow {
        Flow::Call => insn.target = looked_up,
        Flow::IndirectJump => {
            insn.targets = d.targets.iter().map(|&t| to_addr(t)).collect();
            // no case matched
            insn.targets.push(addr + u64::from(size));
            insn.targets.sort_unstable();
            insn.targets.dedup();
        }
        Flow::Jump | Flow::CondJump => insn.target = d.targets.first().map(|&t| to_addr(t)),
        _ => insn.mem_ref = looked_up,
    }
    Some(insn)
}

struct Decoder;

impl CodeDecoder for Decoder {
    fn decode(&self, bin: &Binary, code: &[u8], addr: u64) -> Option<Insn> {
        let image = bin.dex.as_deref()?;
        let method = image.method_at(addr)?;
        let rest = usize::try_from(method.end - addr).ok()?;
        decode(image, method, &code[..rest.min(code.len())], addr)
    }
    fn align(&self, _bin: &Binary, _addr: u64) -> u64 {
        2
    }
}

pub struct DalvikPlugin;

impl ArchPlugin for DalvikPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Arch, "dalvik", "Dalvik bytecode")
    }
    fn supports(&self, arch: Arch) -> bool {
        arch == Arch::Dalvik
    }
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        if bin.dex.is_none() {
            return Err("Dalvik bytecode can only be read from a dex or apk file".into());
        }
        Ok(Box::new(Decoder))
    }
}
