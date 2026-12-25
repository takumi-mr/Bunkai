//! Function discovery: seed collection and recursive descent with CFG construction.

use crate::analysis::{BasicBlock, Function, Program};
use crate::disasm::{Flow, Insn};
use crate::loader::SymbolKind;
use crate::plugin::{AnalysisPass, CodeDecoder, PluginInfo, PluginKind, decode_linear};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_INSNS_PER_FUNC: usize = 50_000;
const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
const ENDBR32: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfb];

pub struct FunctionsPass;

impl AnalysisPass for FunctionsPass {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(
            PluginKind::Pass,
            "functions",
            "Seeds (entry, symbols, stubs, pointer tables, prologues) + recursive descent",
        )
    }
    fn requires(&self) -> &[&str] {
        &["labels"]
    }
    fn provides(&self) -> &[&str] {
        &["functions", "cfg"]
    }
    fn run(&self, p: &mut Program) -> Result<(), String> {
        discover(p)
    }
}

fn discover(p: &mut Program) -> Result<(), String> {
    let dec = p.decoder()?;
    let bin = &p.bin;
    let mut seeds: BTreeSet<u64> = BTreeSet::new();
    if (bin.info.entry != 0 || matches!(bin.info.arch, crate::Arch::External(_)))
        && bin.is_exec(bin.info.entry)
    {
        seeds.insert(bin.info.entry);
    }
    for s in &bin.symbols {
        if s.kind == SymbolKind::Function && bin.is_exec(s.addr) {
            seeds.insert(s.addr);
        }
    }
    for e in &bin.exports {
        if e.forwarder.is_none() && bin.is_exec(e.addr) {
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
        for i in decode_linear(&*dec, bin, code, sec.addr, 100_000)? {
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
    prologue_scan(p, &mut seeds);

    let mut known: HashSet<u64> = seeds.iter().copied().collect();
    descend(p, &mut known, seeds.into_iter().collect())?;

    // Second phase: code nobody calls directly. Function pointers taken with
    // lea / immediates (main passed to __libc_start_main, callbacks) and
    // CET landing pads at any alignment, as long as they are not already
    // inside a discovered function.
    let covered: HashSet<u64> = p
        .functions
        .values()
        .flat_map(|f| f.blocks.iter().flat_map(|b| b.insns.iter().map(|i| i.addr)))
        .collect();
    let mut extra: BTreeSet<u64> = BTreeSet::new();
    for f in p.functions.values() {
        for b in &f.blocks {
            for i in &b.insns {
                if let Some(r) = i.mem_ref
                    && i.flow == Flow::Seq
                    && (i.mnemonic == "lea" || i.mnemonic.starts_with("adr"))
                    && p.bin.is_exec(r)
                    && !covered.contains(&r)
                    && !known.contains(&r)
                {
                    extra.insert(r);
                }
            }
        }
    }
    landing_pads(p, &covered, &mut extra);
    extra.retain(|a| known.insert(*a));
    descend(p, &mut known, extra.into_iter().collect())
}

/// Find the function that starts at `addr` (and the functions it calls that are not known),
/// replacing the one that is there. Returns the addresses of the functions that were added or
/// replaced. The program is not changed when it fails.
pub(crate) fn define(p: &mut Program, addr: u64) -> Result<Vec<u64>, String> {
    if !p.bin.is_exec(addr) {
        return Err(format!("0x{addr:x} is not in executable code"));
    }
    if let Some(f) = p.function_containing(addr)
        && f.addr != addr
    {
        return Err(format!(
            "0x{addr:x} is inside {} (0x{:x}); undefine that function first",
            f.name, f.addr
        ));
    }
    let before: HashSet<u64> = p.functions.keys().copied().collect();
    let old = p.remove_function(addr);
    let mut known: HashSet<u64> = before.iter().copied().collect();
    known.insert(addr);
    // the callees that exist already are not explored again
    let result = descend(p, &mut known, vec![addr]);
    if result.is_ok() && p.functions.contains_key(&addr) {
        return Ok(p
            .functions
            .keys()
            .copied()
            .filter(|a| *a == addr || !before.contains(a))
            .collect());
    }
    // put back what was there
    let added: Vec<u64> = p
        .functions
        .keys()
        .copied()
        .filter(|a| !before.contains(a) || *a == addr)
        .collect();
    for a in added {
        p.remove_function(a);
    }
    if let Some(old) = old {
        p.add_function(old);
    }
    match result {
        Err(e) => Err(e),
        Ok(()) => Err(format!("no code could be read at 0x{addr:x}")),
    }
}

/// Breadth-first rounds; each round explores its functions in parallel.
fn descend(
    p: &mut Program,
    known: &mut HashSet<u64>,
    mut frontier: Vec<u64>,
) -> Result<(), String> {
    while !frontier.is_empty() {
        let this = &*p;
        let known_ref = &*known;
        let results: Result<Vec<Function>, String> = frontier
            .par_iter()
            .map_init(
                || this.decoder(),
                |d, &f| {
                    let d = d.as_deref().map_err(Clone::clone)?;
                    explore(this, d, f, known_ref, &BTreeMap::new())
                },
            )
            .collect();
        let mut next = Vec::new();
        for func in results? {
            for &c in &func.calls {
                if p.bin.is_exec(c) && known.insert(c) {
                    next.push(c);
                }
            }
            p.add_function(func);
        }
        frontier = next;
    }
    Ok(())
}

/// x86-64 `endbr64` at any offset outside discovered code.
fn landing_pads(p: &Program, covered: &HashSet<u64>, out: &mut BTreeSet<u64>) {
    let bin = &p.bin;
    if bin.info.arch != crate::Arch::X86_64 {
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
        for (off, w) in code.windows(4).enumerate() {
            let a = sec.addr + off as u64;
            if w == ENDBR64 && !covered.contains(&a) {
                out.insert(a);
            }
        }
    }
}

fn prologue_scan(p: &Program, seeds: &mut BTreeSet<u64>) {
    let bin = &p.bin;
    let pats = p.arch().prologues(bin.info.arch);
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
                // with CET the function starts at the landing pad before the frame setup
                let pad = [ENDBR64, ENDBR32].iter().any(|e| code[..off].ends_with(e));
                seeds.insert(if pad { addr - 4 } else { addr });
            }
            off += 1;
        }
    }
}

/// The function `addr` of `p` explored again, with `hints` (jump -> targets a run reached)
/// as the targets of its indirect jumps that no table resolved; `None` when no hint is
/// for one of them. Targets outside code or at the start of another function are left
/// out. The program does not change (ADR-0062).
pub fn with_observed(
    p: &Program,
    addr: u64,
    hints: &BTreeMap<u64, BTreeSet<u64>>,
) -> Result<Option<Function>, String> {
    let Some(f) = p.functions.get(&addr) else {
        return Ok(None);
    };
    let unresolved = f.insns().any(|i| {
        i.flow == Flow::IndirectJump && i.targets.is_empty() && hints.contains_key(&i.addr)
    });
    if !unresolved {
        return Ok(None);
    }
    let dec = p.decoder()?;
    let known: HashSet<u64> = p.functions.keys().copied().collect();
    let g = explore(p, dec.as_ref(), addr, &known, hints)?;
    Ok((!g.observed.is_empty()).then_some(g))
}

fn explore(
    p: &Program,
    dec: &dyn CodeDecoder,
    start: u64,
    known: &HashSet<u64>,
    hints: &BTreeMap<u64, BTreeSet<u64>>,
) -> Result<Function, String> {
    let bin = &p.bin;
    let mut insns: BTreeMap<u64, Insn> = BTreeMap::new();
    // effective control flow (handles MIPS delay slots: branch effect applies after the slot)
    let mut eff: HashMap<u64, (Flow, Option<u64>)> = HashMap::new();
    let mut leaders: BTreeSet<u64> = BTreeSet::from([start]);
    let mut calls: BTreeSet<u64> = BTreeSet::new();
    let mut jump_tables = BTreeMap::new();
    let mut observed: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut work = vec![start];
    // handlers whose protected range turned out to be part of this function
    let mut handled: HashSet<usize> = HashSet::new();
    let first_handler = bin.handlers.partition_point(|h| h.start < start);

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
            let Some(mut i) = dec.try_decode(bin, code, a)? else {
                break;
            };
            if i.flow == Flow::Ret
                && bin.is_thumb_at(a)
                && crate::arch::arm::conditional_return(&insns, &i)
            {
                i.flow = Flow::CondJump;
            }
            if (i.flow == Flow::IndirectJump || (i.flow == Flow::CondJump && i.target.is_none()))
                && i.targets.is_empty()
                && let Some(t) = dec.jump_table(bin, &insns, &i)
            {
                i.targets = t.entries.clone();
                i.targets.sort_unstable();
                i.targets.dedup();
                jump_tables.insert(i.addr, t);
            }
            if i.flow == Flow::IndirectJump
                && i.targets.is_empty()
                && let Some(seen) = hints.get(&i.addr)
            {
                let taken: Vec<u64> = seen
                    .iter()
                    .copied()
                    .filter(|&t| bin.is_exec(t) && (t == start || !known.contains(&t)))
                    .collect();
                if !taken.is_empty() {
                    i.targets = taken.clone();
                    observed.insert(i.addr, taken);
                }
            }
            for (k, h) in bin.handlers.iter().enumerate().skip(first_handler) {
                if h.start > a {
                    break;
                }
                if a < h.end && handled.insert(k) {
                    leaders.extend([h.start, h.end, h.target]);
                    work.push(h.target);
                }
            }
            for &t in &i.targets {
                leaders.insert(t);
                work.push(t);
            }
            let mut flow = i.flow;
            let target = i.target;
            let reference = i.mem_ref;
            let mut next = i.end();
            let mut last_addr = i.addr;
            if dec.has_delay_slot() && flow != Flow::Seq && flow != Flow::Halt {
                // include delay slot
                let ds = bin
                    .bytes_at(next)
                    .map(|c| dec.try_decode(bin, c, next))
                    .transpose()?
                    .flatten();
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
            // a call through a pointer that the instruction itself names (the body of a
            // JVM lambda) is a reference to that code
            if flow == Flow::IndirectCall
                && let Some(r) = reference
                && bin.is_exec(r)
            {
                calls.insert(r);
            }
            eff.insert(last_addr, (flow, target));
            match flow {
                Flow::Seq => {}
                Flow::Call => {
                    if let Some(t) = target {
                        calls.insert(t);
                    }
                    // noreturn heuristic: call to known non-returning import
                    if bin.wasm.is_none()
                        && target
                            .and_then(|t| p.labels.get(&t))
                            .map(|n| is_noreturn(n))
                            .unwrap_or(false)
                    {
                        eff.insert(last_addr, (Flow::Halt, target));
                        leaders.insert(next);
                        break;
                    }
                }
                Flow::IndirectCall => calls.extend(p.arch().indirect_call_targets(bin, a)),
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
                    // the tail calls of WebAssembly are instructions of their own
                    if bin.wasm.is_some() && flow == Flow::Ret {
                        calls.extend(target);
                        calls.extend(p.arch().indirect_call_targets(bin, a));
                    }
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
        let new_block =
            cur.is_none() || leaders.contains(&addr) || prev_ends_block || prev_end != Some(addr);
        if new_block {
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
            cur = Some(BasicBlock {
                start: addr,
                end: addr,
                insns: vec![],
                succs: vec![],
                handlers: vec![],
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
        // With a delay slot the jump owns the xrefs but the slot ends the block.
        let mut succs = if dec.has_delay_slot() && flow == Flow::IndirectJump {
            b.insns
                .iter()
                .rev()
                .find(|i| i.flow == Flow::IndirectJump)
                .unwrap_or(last)
        } else {
            last
        }
        .targets
        .clone();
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
        let mut handlers: Vec<u64> = handled
            .iter()
            .map(|&k| &bin.handlers[k])
            .filter(|h| h.start <= b.start && b.start < h.end && starts.contains(&h.target))
            .map(|h| h.target)
            .collect();
        handlers.sort_unstable();
        handlers.dedup();
        b.handlers = handlers;
    }
    let size = blocks.iter().map(|b| b.end - b.start).sum();
    let name = p
        .labels
        .get(&start)
        .cloned()
        .unwrap_or_else(|| format!("sub_{start:x}"));
    Ok(Function {
        addr: start,
        name,
        size,
        blocks,
        calls: calls.into_iter().collect(),
        thunk_of: None,
        jump_tables,
        observed,
    })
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
