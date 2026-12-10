//! Auto-analysis: function discovery, basic blocks / CFG, cross references,
//! import thunk resolution.

use crate::disasm::{Disassembler, Flow, Insn};
use crate::loader::{Arch, Binary, SymbolKind};
use crate::strings::{self, StringEntry};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_INSNS_PER_FUNC: usize = 50_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub insns: Vec<Insn>,
    pub succs: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Function {
    pub addr: u64,
    pub name: String,
    /// sum of instruction sizes
    pub size: u64,
    pub blocks: Vec<BasicBlock>,
    /// direct callees
    pub calls: Vec<u64>,
    /// this function only jumps to an import (PLT / IAT thunk / Mach-O stub)
    pub thunk_of: Option<String>,
}

impl Function {
    pub fn insns(&self) -> impl Iterator<Item = &Insn> {
        self.blocks.iter().flat_map(|b| b.insns.iter())
    }
    pub fn insn_count(&self) -> usize {
        self.blocks.iter().map(|b| b.insns.len()).sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum XrefKind {
    Call,
    Jump,
    Data,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Xref {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
    /// function containing `from`
    pub func: Option<u64>,
}

/// One decoder per instruction set (ARM binaries mix ARM and Thumb code).
struct Decoders {
    main: Disassembler,
    alt: Option<Disassembler>,
}

impl Decoders {
    fn new(bin: &Binary) -> Result<Decoders, String> {
        let main = Disassembler::new(bin.info.arch, bin.info.endian)?;
        let alt = match bin.info.arch {
            Arch::Arm => Some(Disassembler::new(Arch::Thumb, bin.info.endian)?),
            Arch::Thumb => Some(Disassembler::new(Arch::Arm, bin.info.endian)?),
            _ => None,
        };
        Ok(Decoders { main, alt })
    }
    fn at(&self, bin: &Binary, addr: u64) -> &Disassembler {
        match &self.alt {
            Some(alt) => {
                let thumb = bin.is_thumb_at(addr);
                if (self.main.arch() == Arch::Thumb) == thumb {
                    &self.main
                } else {
                    alt
                }
            }
            None => &self.main,
        }
    }
}

pub struct Program {
    pub bin: Binary,
    pub functions: BTreeMap<u64, Function>,
    pub xrefs_to: HashMap<u64, Vec<Xref>>,
    pub xrefs_from: HashMap<u64, Vec<Xref>>,
    /// auto-generated labels (symbols, imports, functions)
    pub labels: HashMap<u64, String>,
    pub strings: Vec<StringEntry>,
    string_at: HashMap<u64, usize>,
    /// instruction address -> owning function
    insn_owner: BTreeMap<u64, u64>,
}

impl Program {
    pub fn analyze(bin: Binary) -> Result<Program, String> {
        let dis = Decoders::new(&bin)?;
        let strings = strings::extract(&bin, 4);
        let string_at = strings
            .iter()
            .enumerate()
            .map(|(i, s)| (s.addr, i))
            .collect();
        let mut p = Program {
            bin,
            functions: BTreeMap::new(),
            xrefs_to: HashMap::new(),
            xrefs_from: HashMap::new(),
            labels: HashMap::new(),
            strings,
            string_at,
            insn_owner: BTreeMap::new(),
        };
        p.seed_labels();
        p.discover_functions(&dis);
        p.resolve_thunks();
        p.build_xrefs();
        Ok(p)
    }

    fn seed_labels(&mut self) {
        for s in &self.bin.symbols {
            self.labels.entry(s.addr).or_insert_with(|| s.name.clone());
        }
        for e in &self.bin.exports {
            self.labels.entry(e.addr).or_insert_with(|| e.name.clone());
        }
        for i in &self.bin.imports {
            if let Some(stub) = i.stub {
                self.labels.insert(stub, format!("{}@plt", i.name));
            }
            self.labels
                .entry(i.slot)
                .or_insert_with(|| format!("__imp_{}", i.name));
        }
        for s in &self.strings {
            self.labels
                .entry(s.addr)
                .or_insert_with(|| format!("s_{}", sanitize(&s.value)));
        }
    }

    fn discover_functions(&mut self, dis: &Decoders) {
        let bin = &self.bin;
        let mut seeds: BTreeSet<u64> = BTreeSet::new();
        if bin.info.entry != 0 && bin.is_exec(bin.info.entry) {
            seeds.insert(bin.info.entry);
        }
        for s in &bin.symbols {
            if s.kind == SymbolKind::Function && bin.is_exec(s.addr) {
                seeds.insert(s.addr);
            }
        }
        for e in &bin.exports {
            if bin.is_exec(e.addr) {
                seeds.insert(e.addr);
            }
        }
        for i in &bin.imports {
            if let Some(s) = i.stub.filter(|s| bin.is_exec(*s)) {
                seeds.insert(s);
            }
        }
        // Stub sections: each indirect jump ends one stub
        for sec in bin
            .sections
            .iter()
            .filter(|s| s.exec && is_stub_section(&s.name))
        {
            let Some(code) = bin.bytes_at(sec.addr) else {
                continue;
            };
            let code = &code[..(sec.size as usize).min(code.len())];
            let mut start = sec.addr;
            let mut first: Option<String> = None;
            for i in dis.at(bin, sec.addr).decode_linear(code, sec.addr, 100_000) {
                if first.is_none() && is_padding(&i) {
                    start = i.end();
                    continue;
                }
                if first.is_none() {
                    first = Some(i.mnemonic.clone());
                }
                if matches!(i.flow, Flow::IndirectJump | Flow::Jump | Flow::Halt) {
                    // skip alignment padding chunks
                    if !first
                        .as_deref()
                        .map(|m| m.starts_with("nop") || m == "int3" || m == ".byte")
                        .unwrap_or(true)
                    {
                        seeds.insert(start);
                    }
                    start = i.end();
                    first = None;
                }
            }
        }
        // Pointer tables (constructors / destructors)
        for sec in bin
            .sections
            .iter()
            .filter(|s| is_ptr_table_section(&s.name))
        {
            let n = (bin.info.bits / 8) as u64;
            let mut a = sec.addr;
            while a + n <= sec.addr + sec.file_size {
                if let Some(v) = bin.read_ptr(a)
                    && bin.is_exec(v)
                {
                    seeds.insert(v);
                }
                a += n;
            }
        }
        // Prologue scan in exec sections when symbols are scarce
        self.prologue_scan(&mut seeds);

        // Breadth-first rounds; each round explores its functions in parallel.
        let mut known: HashSet<u64> = seeds.iter().copied().collect();
        let mut frontier: Vec<u64> = seeds.into_iter().collect();
        while !frontier.is_empty() {
            let this = &*self;
            let known_ref = &known;
            let results: Vec<Function> = frontier
                .par_iter()
                .map_init(
                    || Decoders::new(&this.bin).expect("decoder"),
                    |d, &f| this.explore(d, f, known_ref),
                )
                .collect();
            let mut next = Vec::new();
            for func in results {
                for &c in &func.calls {
                    if self.bin.is_exec(c) && known.insert(c) {
                        next.push(c);
                    }
                }
                for b in &func.blocks {
                    for i in &b.insns {
                        self.insn_owner.entry(i.addr).or_insert(func.addr);
                    }
                }
                self.functions.insert(func.addr, func);
            }
            frontier = next;
        }
    }

    fn prologue_scan(&self, seeds: &mut BTreeSet<u64>) {
        let bin = &self.bin;
        let pats: &[&[u8]] = match bin.info.arch {
            Arch::X86_64 => &[&[0xf3, 0x0f, 0x1e, 0xfa], &[0x55, 0x48, 0x89, 0xe5]],
            Arch::X86 => &[&[0x55, 0x89, 0xe5], &[0x55, 0x8b, 0xec]],
            _ => &[],
        };
        if pats.is_empty() {
            return;
        }
        for sec in bin
            .sections
            .iter()
            .filter(|s| s.exec && !is_stub_section(&s.name))
        {
            let Some(code) = bin.bytes_at(sec.addr) else {
                continue;
            };
            let code = &code[..(sec.size as usize).min(code.len())];
            let mut off = 0usize;
            while off < code.len() {
                let addr = sec.addr + off as u64;
                if addr.is_multiple_of(16) && pats.iter().any(|p| code[off..].starts_with(p)) {
                    seeds.insert(addr);
                }
                off += 1;
            }
        }
    }

    fn explore(&self, decs: &Decoders, start: u64, known: &HashSet<u64>) -> Function {
        let bin = &self.bin;
        let mut insns: BTreeMap<u64, Insn> = BTreeMap::new();
        // effective control flow (handles MIPS delay slots: branch effect applies after the slot)
        let mut eff: HashMap<u64, (Flow, Option<u64>)> = HashMap::new();
        let mut leaders: BTreeSet<u64> = BTreeSet::from([start]);
        let mut calls: BTreeSet<u64> = BTreeSet::new();
        let mut work = vec![start];

        while let Some(mut a) = work.pop() {
            loop {
                if insns.contains_key(&a) || insns.len() >= MAX_INSNS_PER_FUNC {
                    break;
                }
                if a != start && known.contains(&a) {
                    // fell into another function
                    break;
                }
                let Some(code) = bin.bytes_at(a) else { break };
                if !bin.is_exec(a) {
                    break;
                }
                let dis = decs.at(bin, a);
                let Some(i) = dis.decode(code, a) else { break };
                let mut flow = i.flow;
                let target = i.target;
                let mut next = i.end();
                let mut last_addr = i.addr;
                if dis.has_delay_slot() && flow != Flow::Seq && flow != Flow::Halt {
                    // include delay slot
                    let ds = bin.bytes_at(next).and_then(|c| dis.decode(c, next));
                    insns.insert(i.addr, i);
                    if let Some(ds) = ds {
                        last_addr = ds.addr;
                        next = ds.end();
                        insns.insert(ds.addr, ds);
                    }
                } else {
                    insns.insert(i.addr, i);
                }
                if matches!(flow, Flow::Jump)
                    && target
                        .map(|t| t != start && known.contains(&t))
                        .unwrap_or(false)
                {
                    // tail call to known function
                    calls.insert(target.unwrap());
                    flow = Flow::Ret;
                }
                if matches!(flow, Flow::Jump) && target.map(|t| !bin.is_exec(t)).unwrap_or(true) {
                    flow = Flow::IndirectJump;
                }
                eff.insert(last_addr, (flow, target));
                match flow {
                    Flow::Seq => {}
                    Flow::Call => {
                        if let Some(t) = target {
                            calls.insert(t);
                        }
                        // noreturn heuristic: call to known non-returning import
                        if target
                            .and_then(|t| self.labels.get(&t))
                            .map(|n| is_noreturn(n))
                            .unwrap_or(false)
                        {
                            eff.insert(last_addr, (Flow::Halt, target));
                            leaders.insert(next);
                            break;
                        }
                    }
                    Flow::IndirectCall => {}
                    Flow::CondJump => {
                        if let Some(t) = target {
                            leaders.insert(t);
                            work.push(t);
                        }
                        leaders.insert(next);
                    }
                    Flow::Jump => {
                        let t = target.unwrap();
                        leaders.insert(t);
                        work.push(t);
                        leaders.insert(next);
                        break;
                    }
                    Flow::Ret | Flow::IndirectJump | Flow::Halt => {
                        leaders.insert(next);
                        break;
                    }
                }
                a = next;
            }
        }

        // split into basic blocks
        let mut blocks: Vec<BasicBlock> = Vec::new();
        let mut cur: Option<BasicBlock> = None;
        let mut prev_end: Option<u64> = None;
        let mut prev_ends_block = false;
        for (addr, i) in insns {
            let new_block = cur.is_none()
                || leaders.contains(&addr)
                || prev_ends_block
                || prev_end != Some(addr);
            if new_block {
                if let Some(b) = cur.take() {
                    blocks.push(b);
                }
                cur = Some(BasicBlock {
                    start: addr,
                    end: addr,
                    insns: vec![],
                    succs: vec![],
                });
            }
            let b = cur.as_mut().unwrap();
            b.end = i.end();
            prev_end = Some(i.end());
            prev_ends_block = eff
                .get(&addr)
                .map(|(f, _)| f.ends_block() || *f == Flow::Halt)
                .unwrap_or(false);
            b.insns.push(i);
        }
        if let Some(b) = cur.take() {
            blocks.push(b);
        }
        let starts: HashSet<u64> = blocks.iter().map(|b| b.start).collect();
        for b in &mut blocks {
            let last = b.insns.last().unwrap();
            let (flow, target) = eff.get(&last.addr).copied().unwrap_or((Flow::Seq, None));
            let mut succs = vec![];
            match flow {
                Flow::Jump => succs.extend(target),
                Flow::CondJump => {
                    succs.extend(target);
                    succs.push(b.end);
                }
                Flow::Seq | Flow::Call | Flow::IndirectCall => succs.push(b.end),
                _ => {}
            }
            succs.retain(|s| starts.contains(s));
            succs.dedup();
            b.succs = succs;
        }
        let size = blocks.iter().map(|b| b.end - b.start).sum();
        let name = self
            .labels
            .get(&start)
            .cloned()
            .unwrap_or_else(|| format!("sub_{start:x}"));
        Function {
            addr: start,
            name,
            size,
            blocks,
            calls: calls.into_iter().collect(),
            thunk_of: None,
        }
    }

    /// Resolve the data address referenced by an instruction, incl. ARM64 adrp+ldr/add pairs.
    fn refs_in_function(&self, f: &Function) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for b in &f.blocks {
            let mut pages: HashMap<String, u64> = HashMap::new();
            for i in &b.insns {
                if let Some(r) = i.mem_ref
                    && i.mnemonic != "adrp"
                {
                    out.push((i.addr, r));
                }
                if matches!(self.bin.info.arch, Arch::RiscV32 | Arch::RiscV64) {
                    let ops: Vec<&str> = i.op_str.split(',').map(|s| s.trim()).collect();
                    match i.mnemonic.as_str() {
                        "auipc" if ops.len() == 2 => {
                            if let Some(imm) = parse_imm(ops[1]) {
                                let imm = ((imm as i64) << 44 >> 44) << 12; // sign-extend 20 bits
                                pages.insert(ops[0].to_string(), (i.addr as i64 + imm) as u64);
                            }
                        }
                        "addi" | "c.addi" if ops.len() == 3 => {
                            if let (Some(page), Some(off)) =
                                (pages.get(ops[1]).copied(), parse_simm(ops[2]))
                            {
                                out.push((i.addr, (page as i64 + off) as u64));
                            }
                        }
                        m if (m.starts_with('l')
                            || m.starts_with('s')
                            || m.starts_with("c.l")
                            || m.starts_with("c.s")
                            || m.starts_with("fl")
                            || m.starts_with("fs"))
                            && ops.len() == 2 =>
                        {
                            // ld rd, off(base)
                            if let Some((off, base)) = ops[1].trim_end_matches(')').split_once('(')
                                && let (Some(page), Some(off)) =
                                    (pages.get(base).copied(), parse_simm(off))
                            {
                                out.push((i.addr, (page as i64 + off) as u64));
                            }
                        }
                        _ => {}
                    }
                }
                if matches!(self.bin.info.arch, Arch::Arm | Arch::Thumb) {
                    let ops: Vec<&str> = i.op_str.split(',').map(|s| s.trim()).collect();
                    let thumb = self.bin.is_thumb_at(i.addr);
                    let pc = if thumb { i.addr + 4 } else { i.addr + 8 };
                    let m = i.mnemonic.trim_end_matches(".w");
                    if m.starts_with("ldr") && i.op_str.contains("[pc") && ops.len() >= 2 {
                        // literal pool load: remember the loaded constant
                        if let Some(lit) = i.mem_ref.and_then(|a| self.bin.read(a, 4)) {
                            let v = if self.bin.info.endian == crate::loader::Endian::Little {
                                u32::from_le_bytes([lit[0], lit[1], lit[2], lit[3]])
                            } else {
                                u32::from_be_bytes([lit[0], lit[1], lit[2], lit[3]])
                            } as u64;
                            if self.bin.is_mapped(v) && !self.bin.is_exec(v) {
                                out.push((i.addr, v));
                            }
                            pages.insert(ops[0].to_string(), v);
                        }
                    } else if m == "add"
                        && (ops.len() == 2 || ops.len() == 3)
                        && ops.iter().skip(1).any(|o| *o == "pc")
                        && !ops[1..].iter().any(|o| o.starts_with('#'))
                    {
                        // add rX, pc  (PIC: rX = literal + pc)
                        if let Some(v) = pages.get(ops[0]).copied() {
                            let r = (v + pc) & 0xffff_ffff;
                            out.push((i.addr, r));
                            pages.insert(ops[0].to_string(), r);
                        }
                    } else if (m == "add" || m == "sub")
                        && ops.len() >= 3
                        && ops[2].starts_with('#')
                    {
                        let base = if ops[1] == "pc" {
                            Some(pc)
                        } else {
                            pages.get(ops[1]).copied()
                        };
                        let imm = parse_imm(ops[2]).unwrap_or(0) as u32;
                        let rot = ops.get(3).and_then(|r| parse_imm(r)).unwrap_or(0) as u32;
                        let v = imm.rotate_right(rot) as u64;
                        if let Some(b) = base {
                            let r = if m == "add" {
                                b.wrapping_add(v)
                            } else {
                                b.wrapping_sub(v)
                            } & 0xffff_ffff;
                            pages.insert(ops[0].to_string(), r);
                        }
                    } else if m.starts_with("ldr") && ops.len() >= 2 && !i.op_str.contains("[pc") {
                        let base = ops[1].trim_start_matches('[').trim_end_matches(']');
                        if let Some(b) = pages.get(base).copied() {
                            let off = ops
                                .get(2)
                                .and_then(|o| {
                                    parse_simm(o.trim_end_matches('!').trim_end_matches(']'))
                                })
                                .unwrap_or(0);
                            out.push((i.addr, (b as i64 + off) as u64));
                        }
                    }
                }
                if self.bin.info.arch == Arch::Arm64 {
                    let ops: Vec<&str> = i.op_str.split(',').map(|s| s.trim()).collect();
                    if i.mnemonic == "adrp" {
                        if let (Some(reg), Some(v)) = (ops.first(), i.mem_ref) {
                            pages.insert(reg.to_string(), v);
                        }
                    } else if i.mnemonic == "add" && ops.len() == 3 {
                        if let Some(page) = pages.get(ops[1])
                            && let Some(off) = parse_imm(ops[2])
                        {
                            out.push((i.addr, page + off));
                        }
                    } else if (i.mnemonic.starts_with("ldr") || i.mnemonic.starts_with("str"))
                        && ops.len() >= 2
                    {
                        let base = ops[1].trim_start_matches('[').trim_end_matches(']');
                        if let Some(page) = pages.get(base) {
                            let off = ops
                                .get(2)
                                .and_then(|o| {
                                    parse_imm(o.trim_end_matches(']').trim_end_matches('!'))
                                })
                                .unwrap_or(0);
                            out.push((i.addr, page + off));
                        }
                    }
                }
            }
        }
        out
    }

    fn resolve_thunks(&mut self) {
        let slots: HashMap<u64, String> = self
            .bin
            .imports
            .iter()
            .map(|i| (i.slot, i.name.clone()))
            .collect();
        let mut renames = vec![];
        for (addr, f) in &self.functions {
            if f.insn_count() > 6 {
                continue;
            }
            let last = f.insns().last();
            let ends_indirect = last
                .map(|i| matches!(i.flow, Flow::IndirectJump))
                .unwrap_or(false);
            if !ends_indirect {
                continue;
            }
            for (_, r) in self.refs_in_function(f) {
                if let Some(n) = slots.get(&r) {
                    renames.push((*addr, n.clone()));
                    break;
                }
            }
        }
        for (addr, imp) in renames {
            let f = self.functions.get_mut(&addr).unwrap();
            f.thunk_of = Some(imp.clone());
            if f.name.starts_with("sub_") || f.name.ends_with("@plt") {
                f.name = imp.clone();
            }
            self.labels.insert(addr, f.name.clone());
        }
        for f in self.functions.values() {
            self.labels.entry(f.addr).or_insert_with(|| f.name.clone());
        }
    }

    fn build_xrefs(&mut self) {
        let mut xs = Vec::new();
        for f in self.functions.values() {
            for i in f.insns() {
                if let Some(t) = i.target {
                    let kind = if matches!(i.flow, Flow::Call) {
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
            for (from, to) in self.refs_in_function(f) {
                if self.bin.is_mapped(to) {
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
            self.xrefs_from.entry(x.from).or_default().push(x.clone());
            self.xrefs_to.entry(x.to).or_default().push(x);
        }
    }

    // ------------------------------------------------------------ queries

    pub fn function_containing(&self, addr: u64) -> Option<&Function> {
        if let Some(f) = self.functions.get(&addr) {
            return Some(f);
        }
        if let Some((_, f)) = self.insn_owner.range(..=addr).next_back() {
            let f = &self.functions[f];
            if f.blocks.iter().any(|b| addr >= b.start && addr < b.end) {
                return Some(f);
            }
        }
        None
    }

    pub fn string_at(&self, addr: u64) -> Option<&StringEntry> {
        self.string_at.get(&addr).map(|&i| &self.strings[i])
    }

    /// Human readable annotation for an instruction (target names, strings).
    pub fn auto_comment(&self, i: &Insn) -> Option<String> {
        self.auto_comment_with(i, &|a| self.labels.get(&a).cloned())
    }

    /// Like [`auto_comment`], with a custom name resolver (e.g. user renames).
    pub fn auto_comment_with(
        &self,
        i: &Insn,
        name_of: &dyn Fn(u64) -> Option<String>,
    ) -> Option<String> {
        let mut parts = vec![];
        if let Some(t) = i.target
            && let Some(n) = name_of(t)
        {
            parts.push(n);
        }
        let refs: Vec<u64> = self
            .xrefs_from
            .get(&i.addr)
            .map(|v| {
                v.iter()
                    .filter(|x| x.kind == XrefKind::Data)
                    .map(|x| x.to)
                    .collect()
            })
            .unwrap_or_default();
        for r in refs {
            if let Some(s) = self.string_at(r) {
                parts.push(format!("{:?}", truncate(&s.value, 60)));
            } else if let Some(n) = name_of(r) {
                parts.push(n);
            } else {
                parts.push(format!("0x{r:x}"));
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    }
}

fn parse_imm(s: &str) -> Option<u64> {
    let s = s.trim().trim_start_matches('#');
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()
    } else {
        s.parse().ok()
    }
}

fn parse_simm(s: &str) -> Option<i64> {
    let s = s.trim().trim_start_matches('#');
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let v = if s.is_empty() {
        0
    } else {
        parse_imm(s)? as i64
    };
    Some(if neg { -v } else { v })
}

fn is_padding(i: &Insn) -> bool {
    i.mnemonic.starts_with("nop")
        || i.mnemonic == "int3"
        || i.mnemonic == ".byte"
        || i.bytes.iter().all(|&b| b == 0)
        || (i.bytes.len() == 4 && i.bytes.iter().all(|&b| b == 0xd4)) // lld ARM/AArch64 trap padding
}

fn is_stub_section(n: &str) -> bool {
    matches!(n, ".plt" | ".plt.sec" | ".plt.got" | ".iplt")
        || n.ends_with("__stubs")
        || n.ends_with("__auth_stubs")
}

fn is_ptr_table_section(n: &str) -> bool {
    matches!(n, ".init_array" | ".fini_array" | ".ctors" | ".dtors")
        || n.ends_with("__mod_init_func")
        || n.ends_with("__init_offsets")
}

fn is_noreturn(name: &str) -> bool {
    let n = name.trim_start_matches('_').split('@').next().unwrap_or("");
    matches!(
        n,
        "exit"
            | "abort"
            | "Exit"
            | "assert_fail"
            | "stack_chk_fail"
            | "libc_start_main"
            | "ExitProcess"
            | "err"
            | "errx"
            | "longjmp"
            | "cxa_throw"
            | "terminate"
    ) || n.starts_with("_ZSt20__throw")
        || n.starts_with("ZSt20__throw")
        || n.starts_with("ZSt9terminate")
}

fn sanitize(s: &str) -> String {
    let t: String = s
        .chars()
        .take(24)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    t
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        format!("{}…", s.chars().take(n).collect::<String>())
    } else {
        s.to_string()
    }
}
