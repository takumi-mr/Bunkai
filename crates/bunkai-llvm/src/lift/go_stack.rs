//! Infer the scalar slots of Go's amd64 stack ABI and model transfers at calls.

use super::{GPRS, Lifter, Stack, slots, stack_heights, step};
use bunkai_core::{Function, Insn, Program};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;

/// These slots are measured from the callee's entry RSP, above the return PC.
const FIRST_SLOT: i64 = 8;

#[derive(Clone, Copy)]
pub(super) struct Slot {
    pub offset: i64,
    pub bits: u32,
}

#[derive(Default)]
pub(super) struct Layout {
    pub args: Vec<Slot>,
    pub results: Vec<Slot>,
}

impl Layout {
    pub(super) fn ret_ty(&self) -> &'static str {
        if self.results.is_empty() {
            "void"
        } else {
            "i64"
        }
    }
}

#[derive(Clone, Copy)]
enum Access {
    Read,
    Write,
    ReadWrite,
}

fn accesses(stack: Stack, insn: &Insn) -> impl Iterator<Item = (Range<i64>, Access)> + '_ {
    let mnemonic = insn.mnemonic.as_str();
    slots(stack, insn).filter_map(move |(index, offset, mem)| {
        if offset < FIRST_SLOT || mem.index.is_some() || mem.seg.is_some() || mem.size == 0 {
            return None;
        }
        let end = offset.checked_add(i64::from(mem.size))?;
        let access = if index != 0 {
            Access::Read
        } else if mnemonic.starts_with("mov")
            || mnemonic.starts_with("vmov")
            || mnemonic.starts_with("set")
            || mnemonic == "pop"
        {
            Access::Write
        } else if matches!(
            mnemonic,
            "add" | "sub" | "and" | "or" | "xor" | "inc" | "dec" | "not" | "neg"
        ) {
            Access::ReadWrite
        } else {
            Access::Read
        };
        Some((offset..end, access))
    })
}

/// Turn overlapping observations of the same stack bytes into one set of slots.
/// Keep adjacent, independently accessed scalars separate, even within one machine word.
fn fields(mut ranges: Vec<Range<i64>>) -> Vec<Slot> {
    ranges.sort_unstable_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<i64>> = Vec::new();
    for range in ranges {
        if let Some(last) = merged.last_mut()
            && range.start < last.end
        {
            last.end = last.end.max(range.end);
        } else {
            merged.push(range);
        }
    }
    merged
        .into_iter()
        .flat_map(|range| {
            let end = range.end;
            range.step_by(8).map(move |offset| Slot {
                offset,
                bits: ((end - offset).min(8) * 8) as u32,
            })
        })
        .collect()
}

pub(super) fn infer(function: &Function, heights: &HashMap<u64, Stack>) -> Layout {
    let entry = if heights.contains_key(&function.addr) {
        function.addr
    } else if let Some(first) = function.blocks.first() {
        first.start
    } else {
        return Layout::default();
    };
    let blocks: BTreeMap<_, _> = function
        .blocks
        .iter()
        .filter_map(|block| {
            let mut stack = *heights.get(&block.start)?;
            let mut ops = Vec::new();
            for insn in &block.insns {
                ops.extend(accesses(stack, insn));
                stack = step(stack, insn);
            }
            Some((block.start, (block, ops)))
        })
        .collect();

    // A load before a definite store consumes incoming bytes. Merge predecessor
    // stores by intersection so a write on one branch cannot hide an argument on another.
    let mut pending = vec![entry];
    let mut written = HashMap::from([(entry, BTreeSet::new())]);
    while let Some(addr) = pending.pop() {
        let (block, ops) = &blocks[&addr];
        let mut out = written[&addr].clone();
        for (bytes, access) in ops {
            if !matches!(access, Access::Read) {
                out.extend(bytes.clone());
            }
        }
        for successor in block
            .succs
            .iter()
            .filter(|a| **a != entry && blocks.contains_key(a))
        {
            match written.entry(*successor) {
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(out.clone());
                }
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    let before = e.get().len();
                    e.get_mut().retain(|b| out.contains(b));
                    if before == e.get().len() {
                        continue;
                    }
                }
            }
            pending.push(*successor);
        }
    }

    let mut incoming = Vec::new();
    let mut stores = Vec::new();
    for (addr, (_, ops)) in blocks {
        let Some(mut local) = written.remove(&addr) else {
            continue;
        };
        for (bytes, access) in ops {
            if !matches!(access, Access::Write) && !bytes.clone().all(|b| local.contains(&b)) {
                incoming.push(bytes.clone());
            }
            if !matches!(access, Access::Read) {
                local.extend(bytes.clone());
                stores.push(bytes);
            }
        }
    }
    let args_end = incoming.iter().map(|r| r.end).max().unwrap_or(FIRST_SLOT);
    stores.retain(|r| r.start >= args_end);
    Layout {
        args: fields(incoming),
        results: fields(stores),
    }
}

pub(super) fn for_callee(prog: &Program, address: u64) -> Option<Arc<Layout>> {
    let function = prog.functions.get(&address)?;
    if function.thunk_of.is_some() {
        return None;
    }
    Some(
        prog.artifacts
            .get_or_init_shared(&format!("llvm.go-stack.{address:x}"), || {
                infer(function, &stack_heights(function))
            }),
    )
}

impl Lifter<'_> {
    fn go_load(&mut self, offset: i64, bits: u32) -> String {
        if offset < self.frame_low
            || offset + i64::from(bits / 8) > self.frame_low + self.frame_size
        {
            return "undef".into();
        }
        let ptr = self.stack_ptr(offset);
        let val = self.calc(format!("load i{bits}, ptr {ptr}, align 1"));
        if bits == 64 {
            val
        } else {
            self.calc(format!("zext i{bits} {val} to i64"))
        }
    }

    pub(super) fn go_ret(&mut self, layout: &Layout) {
        let vals: Vec<_> = layout
            .results
            .iter()
            .map(|s| self.go_load(s.offset, s.bits))
            .collect();
        match vals.as_slice() {
            [] => self.emit("ret void"),
            [val] => self.emit(format!("ret i64 {val}")),
            _ => {
                let result = self.go_tuple(&vals);
                self.emit(format!("ret i64 {result}"));
            }
        }
    }

    fn go_tuple(&mut self, values: &[String]) -> String {
        let name = format!("__bunkai_go_return_{}", values.len());
        self.decls.entry(name.clone()).or_insert_with(|| {
            let params = vec!["i64"; values.len()].join(", ");
            format!("declare i64 @{name}({params}) memory(none) nounwind willreturn")
        });
        let args = values
            .iter()
            .map(|v| format!("i64 {v}"))
            .collect::<Vec<_>>()
            .join(", ");
        self.calc(format!("call i64 @{name}({args})"))
    }

    fn go_store_result(&mut self, offset: i64, bits: u32, val: &str) {
        if offset < self.frame_low
            || offset + i64::from(bits / 8) > self.frame_low + self.frame_size
        {
            return;
        }
        let ptr = self.stack_ptr(offset);
        let value = if bits == 64 {
            val.to_owned()
        } else {
            self.calc(format!("trunc i64 {val} to i{bits}"))
        };
        self.emit(format!("store i{bits} {value}, ptr {ptr}, align 1"));
    }

    pub(super) fn go_call(&mut self, callee: String, target: Option<u64>, tail: bool) {
        // A regular CALL pushes the return PC; a JMP uses the PC already on the stack.
        let base = self
            .st
            .rsp
            .map(|rsp| rsp - if tail { 0 } else { FIRST_SLOT });
        let layout = target.and_then(|address| self.go_callee(address));
        if let Some(layout) = layout {
            let args = layout
                .args
                .iter()
                .map(|slot| {
                    let value = base.map_or_else(
                        || "undef".into(),
                        |b| self.go_load(b + slot.offset, slot.bits),
                    );
                    format!("i64 {value}")
                })
                .collect::<Vec<_>>()
                .join(", ");
            if layout.results.is_empty() {
                self.emit(format!("call void {callee}({args})"));
            } else {
                let first = self.calc(format!("call i64 {callee}({args})"));
                if let Some(base) = base {
                    for (i, slot) in layout.results.iter().enumerate() {
                        let val = if i == 0 {
                            first.clone()
                        } else {
                            self.extra_result(i, &first)
                        };
                        self.go_store_result(base + slot.offset, slot.bits, &val);
                    }
                }
            }
        } else {
            // An indirect call's signature is unknown. Let it observe and change the
            // caller's stack area rather than invent scalar arguments or return registers.
            let area = base.map_or_else(|| "undef".into(), |rsp| self.stack_ptr(rsp + FIRST_SLOT));
            self.emit(format!("call void {callee}(ptr {area})"));
        }
        for reg in self.abi.clobbered.clone() {
            self.emit(format!("store i64 undef, ptr %{}", GPRS[reg]));
        }
        self.outgoing.clear();
        self.flags = None;
    }
}
