//! WebAssembly decoding and structured branch resolution.

use crate::disasm::{Flow, Insn};
use crate::loader::{Arch, Binary, Handler};
use crate::plugin::{ArchPlugin, CodeDecoder, PluginInfo, PluginKind};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::{Arc, OnceLock};
use wasmparser::{
    Catch, FuncToValidate, FuncType, FuncValidator, FuncValidatorAllocations, GlobalType,
    MemoryType, Operator, OperatorsReader, TableType, ValidatorResources,
};

#[derive(Debug, Default)]
pub struct WasmImage {
    pub types: Vec<FuncType>,
    pub functions: Vec<WasmFunction>,
    pub tables: Vec<TableType>,
    pub memories: Vec<MemoryType>,
    pub globals: Vec<WasmGlobal>,
    pub tags: Vec<WasmTag>,
    pub data: Vec<WasmData>,
    /// Initial function entries for tables whose contents cannot change.
    pub(crate) static_tables: Vec<Option<BTreeMap<u32, u32>>>,
    pub(crate) first_defined: usize,
    indirect_calls: BTreeMap<u64, (u32, u32)>,
    indirect_targets: HashMap<(u32, u32), Vec<u64>>,
    branch_tables: BTreeMap<u64, Vec<u64>>,
    insns: BTreeMap<u64, Insn>,
    /// By the address of the `try` or `try_table`.
    tries: BTreeMap<u64, WasmTry>,
    stack_pointer: OnceLock<Option<u32>>,
    /// The known contents of memory 0, sorted by `start`.
    initialized: Vec<InitializedMemory>,
}

/// The addresses in memory that a data segment sets.
#[derive(Debug)]
struct InitializedMemory {
    start: u64,
    end: u64,
    /// the largest `end` up to this one in the sorted order
    furthest_end: u64,
    /// into `WasmImage::data`
    index: usize,
}

#[derive(Debug)]
pub struct WasmFunction {
    pub addr: u64,
    pub type_index: u32,
    pub body: Option<Range<u64>>,
    pub(crate) validation: Option<FuncToValidate<ValidatorResources>>,
}

impl WasmFunction {
    /// A fresh stack and control validator for a defined function.
    pub fn validator(&self) -> Option<FuncValidator<ValidatorResources>> {
        self.validator_with_allocations(Default::default())
    }

    pub(crate) fn validator_with_allocations(
        &self,
        allocations: FuncValidatorAllocations,
    ) -> Option<FuncValidator<ValidatorResources>> {
        let validation = self.validation.as_ref()?;
        Some(
            FuncToValidate {
                resources: validation.resources.clone(),
                index: validation.index,
                ty: validation.ty,
                features: validation.features,
            }
            .into_validator(allocations),
        )
    }
}

#[derive(Debug)]
pub struct WasmGlobal {
    pub addr: u64,
    pub ty: GlobalType,
    /// File range of the initializer, if defined by the module.
    pub init: Option<Range<u64>>,
}

/// The kind of an exception. The parameters of its type are the values it carries.
#[derive(Debug)]
pub struct WasmTag {
    pub addr: u64,
    pub type_index: u32,
    pub name: String,
}

/// A `try` or `try_table`.
#[derive(Debug)]
pub struct WasmTry {
    /// the protected instructions
    pub body: Range<u64>,
    pub catches: Vec<WasmCatch>,
    /// For a body that ends with a `delegate`, unless its exceptions go where those of the
    /// code around it go: the `try` whose catches they go to, or `None` for the caller.
    pub delegate: Option<Option<u64>>,
}

#[derive(Debug)]
pub struct WasmCatch {
    /// `None` catches every exception
    pub tag: Option<u32>,
    pub target: u64,
}

#[derive(Debug)]
pub struct WasmData {
    pub file_range: Range<u64>,
    pub memory_index: Option<u32>,
    pub offset: Option<u32>,
}

pub struct WasmPlugin;

impl ArchPlugin for WasmPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Arch, "wasm", "WebAssembly bytecode")
    }
    fn supports(&self, arch: Arch) -> bool {
        arch == Arch::Wasm
    }
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        let image = bin.wasm.clone().ok_or("missing WebAssembly module")?;
        Ok(Box::new(WasmDecoder(image)))
    }
    fn indirect_call_targets<'a>(&self, bin: &'a Binary, addr: u64) -> &'a [u64] {
        bin.wasm
            .as_ref()
            .and_then(|image| image.indirect_targets.get(image.indirect_calls.get(&addr)?))
            .map_or(&[], Vec::as_slice)
    }
}

struct WasmDecoder(Arc<WasmImage>);

impl CodeDecoder for WasmDecoder {
    fn decode(&self, _: &Binary, code: &[u8], addr: u64) -> Option<Insn> {
        let mut insn = self.0.insns.get(&addr)?.clone();
        insn.bytes = code.get(..insn.size as usize)?.to_vec();
        Some(insn)
    }
    fn align(&self, _: &Binary, _: u64) -> u64 {
        1
    }
}

#[derive(Default)]
struct Frame {
    loop_body: Option<u64>,
    if_false: Option<u64>,
    end: u64,
    protected: Option<Protected>,
}

/// The body of a `try` or `try_table`.
struct Protected {
    /// the address of the instruction
    addr: u64,
    start: u64,
    /// unknown until the first `catch` or the end
    end: Option<u64>,
    /// the tag (`None` catches everything) and where the exception continues
    catches: Vec<(Option<u32>, Destination)>,
    /// the frame with the body around this one
    enclosing: Option<usize>,
    /// the frame that gets the exceptions that no catch takes
    next: Option<usize>,
}

enum Destination {
    Label(usize),
    IfFalse(usize),
    End(usize),
    Addr(u64),
}

impl Destination {
    fn addr(&self, frames: &[Frame]) -> u64 {
        match *self {
            Self::Label(i) => frames[i].loop_body.unwrap_or(frames[i].end),
            Self::IfFalse(i) => frames[i].if_false.unwrap_or(frames[i].end),
            Self::End(i) => frames[i].end,
            Self::Addr(addr) => addr,
        }
    }
}

/// The innermost frame in `stack` whose body is still open.
fn open_body(frames: &[Frame], stack: &[usize]) -> Option<usize> {
    let open = |id: &&usize| {
        let body = frames[**id].protected.as_ref();
        body.is_some_and(|p| p.end.is_none())
    };
    stack.iter().rev().find(open).copied()
}

/// The frame that catches exceptions when they reach `id`.
fn catching(frames: &[Frame], mut id: Option<usize>) -> Option<usize> {
    while let Some(body) = frames[id?].protected.as_ref()
        && body.catches.is_empty()
    {
        id = body.next;
    }
    id
}

/// Whether the catches of `outer` can get an exception raised right in the body of `inner`.
fn reaches(frames: &[Frame], inner: usize, outer: usize) -> bool {
    let mut at = catching(frames, Some(inner));
    while let Some(id) = at {
        if id == outer {
            return true;
        }
        at = catching(frames, frames[id].protected.as_ref().and_then(|p| p.next));
    }
    false
}

/// The parts of the body of `id` whose exceptions its catches can get.
fn covered(frames: &[Frame], id: usize) -> Vec<Range<u64>> {
    let body = |id: usize| {
        let p = frames[id].protected.as_ref()?;
        Some(p.start..p.end?)
    };
    let mut parts: Vec<Range<u64>> = Vec::new();
    let Some(whole) = body(id) else { return parts };
    let mut add = |part: Range<u64>, owner: usize| {
        if part.is_empty() || !reaches(frames, owner, id) {
            return;
        }
        match parts.last_mut() {
            Some(last) if last.end == part.start => last.end = part.end,
            _ => parts.push(part),
        }
    };
    // the bodies around `at`, innermost last
    let mut around = vec![(id, whole.end)];
    let mut at = whole.start;
    let nested = (id + 1..frames.len())
        .filter_map(|n| Some((n, body(n)?)))
        .take_while(|(_, b)| b.start < whole.end);
    for (inner, range) in nested {
        while let Some(&(owner, end)) = around.last()
            && end <= range.start
        {
            add(at..end, owner);
            at = end;
            around.pop();
        }
        if let Some(&(owner, _)) = around.last() {
            add(at..range.start, owner);
        }
        at = range.start;
        around.push((inner, range.end));
    }
    while let Some((owner, end)) = around.pop() {
        add(at..end, owner);
        at = end;
    }
    parts
}

impl WasmImage {
    pub fn defined_function_at(&self, addr: u64) -> Option<&WasmFunction> {
        let defined = &self.functions[self.first_defined..];
        let index = defined.binary_search_by_key(&addr, |f| f.addr).ok()?;
        Some(&defined[index])
    }

    /// The global variable that holds the top of the stack in memory, as compilers for C, C++
    /// and Rust use one. Most functions with such a stack start by taking a part of it
    /// (`global.get`, `i32.const`, `i32.sub`), so it is the variable used most in this way.
    pub fn stack_pointer(&self) -> Option<u32> {
        *self.stack_pointer.get_or_init(|| {
            let mut uses = BTreeMap::<u32, usize>::new();
            let mut last: [Option<&Insn>; 2] = [None, None];
            for insn in self.insns.values() {
                if insn.mnemonic == "i32.sub"
                    && let [Some(global), Some(size)] = last
                    && global.mnemonic == "global.get"
                    && size.mnemonic == "i32.const"
                    && global.addr + u64::from(global.size) == size.addr
                    && size.op_str.parse().is_ok_and(|n: i32| n > 0 && n % 16 == 0)
                    && let Ok(global) = global.op_str.parse()
                {
                    *uses.entry(global).or_default() += 1;
                }
                last = [last[1], Some(insn)];
            }
            // code that is not optimized copies the variable first; linkers put it in front
            let (global, _) = uses
                .into_iter()
                .max_by_key(|&(global, count)| (count, std::cmp::Reverse(global)))
                .unwrap_or((0, 0));
            let ty = self.globals.get(global as usize)?.ty;
            (ty.mutable && ty.content_type == wasmparser::ValType::I32).then_some(global)
        })
    }

    /// The validator has already checked the frame nesting and all index spaces.
    pub(crate) fn decode_body(
        &mut self,
        mut reader: OperatorsReader<'_>,
        handlers: &mut Vec<Handler>,
    ) -> wasmparser::Result<()> {
        let mut frames = vec![Frame::default()];
        let mut stack = vec![0];
        let mut fixups = Vec::new();
        while !reader.eof() {
            let addr = reader.original_position();
            let op = reader.read()?;
            let next = reader.original_position();
            let (mnemonic, op_str) = operator_text(&op);
            let mut insn = Insn {
                addr,
                size: (next - addr) as u32,
                bytes: vec![],
                mnemonic,
                op_str,
                flow: Flow::Seq,
                target: None,
                mem_ref: None,
                targets: vec![],
            };
            let label = |depth: u32| Destination::Label(stack[stack.len() - 1 - depth as usize]);
            match op {
                Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } => {
                    let id = frames.len();
                    frames.push(Frame {
                        loop_body: matches!(op, Operator::Loop { .. }).then_some(next),
                        ..Frame::default()
                    });
                    stack.push(id);
                    if matches!(op, Operator::If { .. }) {
                        insn.flow = Flow::CondJump;
                        fixups.push((addr, vec![Destination::IfFalse(id)]));
                    }
                }
                Operator::Else => {
                    let id = *stack.last().unwrap();
                    frames[id].if_false = Some(next);
                    insn.flow = Flow::Jump;
                    fixups.push((addr, vec![Destination::End(id)]));
                }
                Operator::Try { .. } => {
                    let enclosing = open_body(&frames, &stack);
                    stack.push(frames.len());
                    frames.push(Frame {
                        protected: Some(Protected {
                            addr,
                            start: next,
                            end: None,
                            catches: vec![],
                            enclosing,
                            next: enclosing,
                        }),
                        ..Frame::default()
                    });
                }
                Operator::TryTable { try_table } => {
                    // The labels count from outside the block that `try_table` opens.
                    let catches: Vec<_> = try_table
                        .catches
                        .iter()
                        .map(|catch| {
                            let (tag, depth) = catch_parts(catch);
                            (tag, label(depth))
                        })
                        .collect();
                    // There is room for one reference; the operands name every tag.
                    insn.mem_ref = catches
                        .iter()
                        .find_map(|(tag, _)| Some(self.tags[(*tag)? as usize].addr));
                    let enclosing = open_body(&frames, &stack);
                    stack.push(frames.len());
                    frames.push(Frame {
                        protected: Some(Protected {
                            addr,
                            start: next,
                            end: None,
                            catches,
                            enclosing,
                            next: enclosing,
                        }),
                        ..Frame::default()
                    });
                }
                Operator::Catch { .. } | Operator::CatchAll => {
                    let tag = match op {
                        Operator::Catch { tag_index } => Some(tag_index),
                        _ => None,
                    };
                    insn.mem_ref = tag.map(|tag| self.tags[tag as usize].addr);
                    let id = *stack.last().unwrap();
                    let body = frames[id].protected.as_mut().unwrap();
                    body.end.get_or_insert(addr);
                    body.catches.push((tag, Destination::Addr(next)));
                    // Like `else`: reaching it means that the part before it has finished.
                    insn.flow = Flow::Jump;
                    fixups.push((addr, vec![Destination::End(id)]));
                }
                Operator::Delegate { relative_depth } => {
                    let id = stack.pop().unwrap();
                    frames[id].end = addr;
                    let outer = stack.len() - relative_depth as usize;
                    let next = open_body(&frames, &stack[..outer]);
                    let body = frames[id].protected.as_mut().unwrap();
                    body.end = Some(addr);
                    body.next = next;
                }
                Operator::Throw { tag_index } => {
                    insn.flow = Flow::Halt;
                    insn.mem_ref = Some(self.tags[tag_index as usize].addr);
                }
                Operator::ThrowRef | Operator::Rethrow { .. } => insn.flow = Flow::Halt,
                Operator::End => {
                    let frame = &mut frames[stack.pop().unwrap()];
                    frame.end = addr;
                    if let Some(body) = &mut frame.protected {
                        body.end.get_or_insert(addr);
                    }
                    if stack.is_empty() {
                        insn.flow = Flow::Ret;
                    }
                }
                Operator::Br { relative_depth } | Operator::BrIf { relative_depth } => {
                    insn.flow = if matches!(op, Operator::Br { .. }) {
                        Flow::Jump
                    } else {
                        Flow::CondJump
                    };
                    fixups.push((addr, vec![label(relative_depth)]));
                }
                Operator::BrTable { targets } => {
                    insn.flow = Flow::IndirectJump;
                    let mut labels = targets
                        .targets()
                        .map(|depth| depth.map(label))
                        .collect::<wasmparser::Result<Vec<_>>>()?;
                    labels.push(label(targets.default()));
                    fixups.push((addr, labels));
                }
                Operator::Return => insn.flow = Flow::Ret,
                Operator::Unreachable => insn.flow = Flow::Halt,
                Operator::Call { function_index } => {
                    insn.flow = Flow::Call;
                    insn.target = Some(self.functions[function_index as usize].addr);
                }
                Operator::CallIndirect {
                    type_index,
                    table_index,
                } => {
                    insn.flow = Flow::IndirectCall;
                    self.indirect_calls.insert(addr, (table_index, type_index));
                }
                // A tail call leaves the function, like `return`; it keeps its callee.
                Operator::ReturnCall { function_index } => {
                    insn.flow = Flow::Ret;
                    insn.target = Some(self.functions[function_index as usize].addr);
                }
                Operator::ReturnCallIndirect {
                    type_index,
                    table_index,
                } => {
                    insn.flow = Flow::Ret;
                    self.indirect_calls.insert(addr, (table_index, type_index));
                }
                Operator::GlobalGet { global_index } | Operator::GlobalSet { global_index } => {
                    insn.mem_ref = Some(self.globals[global_index as usize].addr);
                }
                Operator::I32Const { value } => insn.mem_ref = self.data_reference(value as u32),
                Operator::MemoryInit { data_index, .. } => {
                    let range = &self.data[data_index as usize].file_range;
                    insn.mem_ref = (!range.is_empty()).then_some(range.start);
                }
                Operator::TableSet { table }
                | Operator::TableGrow { table }
                | Operator::TableFill { table }
                | Operator::TableInit { table, .. }
                | Operator::TableCopy {
                    dst_table: table, ..
                } => {
                    self.static_tables[table as usize] = None;
                }
                _ => {}
            }
            self.insns.insert(addr, insn);
        }
        self.record_handlers(&frames, handlers);
        for (addr, labels) in fixups {
            let insn = self.insns.get_mut(&addr).unwrap();
            let targets = labels.into_iter().map(|dest| dest.addr(&frames));
            if insn.flow == Flow::IndirectJump {
                let ordered: Vec<_> = targets.collect();
                insn.targets.clone_from(&ordered);
                insn.targets.sort_unstable();
                insn.targets.dedup();
                self.branch_tables.insert(addr, ordered);
            } else {
                insn.target = targets.into_iter().next();
            }
        }
        Ok(())
    }

    /// The ranges nest like the bodies do, so an exception that the inner handlers do not
    /// catch is also covered by the outer ones. A `delegate` can skip some of those.
    fn record_handlers(&mut self, frames: &[Frame], handlers: &mut Vec<Handler>) {
        for (id, frame) in frames.iter().enumerate() {
            let Some(body) = &frame.protected else {
                continue;
            };
            let catches: Vec<_> = body
                .catches
                .iter()
                .map(|(tag, to)| WasmCatch {
                    tag: *tag,
                    target: to.addr(frames),
                })
                .collect();
            if !catches.is_empty() {
                let parts = covered(frames, id);
                for catch in &catches {
                    handlers.extend(parts.iter().map(|p| Handler {
                        start: p.start,
                        end: p.end,
                        target: catch.target,
                        catch: catch.tag.map(|tag| self.tags[tag as usize].name.clone()),
                    }));
                }
            }
            let next = catching(frames, body.next);
            let elsewhere = catches.is_empty() && next != catching(frames, body.enclosing);
            let addr = |id: usize| frames[id].protected.as_ref().map(|p| p.addr);
            self.tries.insert(
                body.addr,
                WasmTry {
                    body: body.start..body.end.unwrap_or(frame.end),
                    catches,
                    delegate: elsewhere.then(|| next.and_then(addr)),
                },
            );
        }
    }

    /// The `try`s and `try_table`s in a range of addresses, by the address of the instruction.
    pub fn tries_in(&self, range: Range<u64>) -> impl Iterator<Item = (u64, &WasmTry)> {
        self.tries.range(range).map(|(&addr, t)| (addr, t))
    }

    /// The entries of a br_table in operand order, followed by the default.
    pub fn branch_table(&self, addr: u64) -> Option<&[u64]> {
        self.branch_tables.get(&addr).map(Vec::as_slice)
    }

    fn data_reference(&self, value: u32) -> Option<u64> {
        // An immediate in initialized memory may be a pointer passed on the stack.
        let value = u64::from(value);
        let before = self.initialized.partition_point(|s| s.start <= value);
        self.initialized[..before]
            .iter()
            .rev()
            .take_while(|s| value < s.furthest_end)
            .filter(|s| value < s.end)
            // The last segment in the module overwrites the others.
            .max_by_key(|s| s.index)
            .map(|s| self.data[s.index].file_range.start + (value - s.start))
    }

    /// Prepares the lookup of data references once every segment is known.
    pub(crate) fn index_data(&mut self) {
        let mut segments = Vec::new();
        for (index, data) in self.data.iter().enumerate() {
            if data.memory_index != Some(0) || data.file_range.is_empty() {
                continue;
            }
            let Some(start) = data.offset.map(u64::from) else {
                // An unknown offset could overwrite any earlier segment.
                segments.clear();
                continue;
            };
            segments.push(InitializedMemory {
                start,
                end: start + (data.file_range.end - data.file_range.start),
                furthest_end: 0,
                index,
            });
        }
        segments.sort_by_key(|s| s.start);
        let mut furthest_end = 0;
        for s in &mut segments {
            furthest_end = s.end.max(furthest_end);
            s.furthest_end = furthest_end;
        }
        self.initialized = segments;
    }

    pub(crate) fn resolve_indirect_calls(&mut self) {
        for &key @ (table, signature) in self.indirect_calls.values() {
            let Some(entries) = &self.static_tables[table as usize] else {
                continue;
            };
            self.indirect_targets.entry(key).or_insert_with(|| {
                let ty = &self.types[signature as usize];
                entries
                    .values()
                    .filter_map(|&index| {
                        let func = &self.functions[index as usize];
                        (self.types[func.type_index as usize] == *ty).then_some(func.addr)
                    })
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            });
        }
    }
}

fn operator_text(op: &Operator<'_>) -> (String, String) {
    macro_rules! format_operator {
        ($( @$proposal:ident $variant:ident $({ $($field:ident: $ty:ty),* })?
            => $visit:ident ($($arity:tt)*))*) => {
            match op {
                $(Operator::$variant $({ $($field),* })? => {
                    let name = stringify!($visit).strip_prefix("visit_").unwrap();
                    let operands: &[&dyn std::fmt::Debug] = &[$($($field),*)?];
                    (mnemonic(name), operands.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join(", "))
                },)*
                _ => unreachable!("unknown operator in validated WebAssembly"),
            }
        };
    }
    let (name, args) = wasmparser::for_each_operator!(format_operator);
    let args = match op {
        Operator::BrTable { targets } => {
            let depths = targets
                .targets()
                .map(|d| d.unwrap().to_string())
                .collect::<Vec<_>>();
            format!("[{}], default {}", depths.join(", "), targets.default())
        }
        Operator::Block { blockty }
        | Operator::Loop { blockty }
        | Operator::If { blockty }
        | Operator::Try { blockty } => block_type(blockty),
        Operator::TryTable { try_table } => {
            let mut parts = vec![block_type(&try_table.ty)];
            parts.retain(|ty| !ty.is_empty());
            parts.extend(try_table.catches.iter().map(|catch| match catch {
                Catch::One { tag, label } => format!("(catch {tag} {label})"),
                Catch::OneRef { tag, label } => format!("(catch_ref {tag} {label})"),
                Catch::All { label } => format!("(catch_all {label})"),
                Catch::AllRef { label } => format!("(catch_all_ref {label})"),
            }));
            parts.join(" ")
        }
        Operator::V128Const { value } => format!("0x{:032x}", u128::from_le_bytes(*value.bytes())),
        Operator::F32Const { value } => format!("{:?}", f32::from_bits(value.bits())),
        Operator::F64Const { value } => format!("{:?}", f64::from_bits(value.bits())),
        _ => args,
    };
    (name, args)
}

fn block_type(ty: &wasmparser::BlockType) -> String {
    match ty {
        wasmparser::BlockType::Empty => String::new(),
        wasmparser::BlockType::Type(ty) => ty.to_string(),
        wasmparser::BlockType::FuncType(index) => format!("type {index}"),
    }
}

/// The tag (`None` for every exception) and the depth of the label.
fn catch_parts(catch: &Catch) -> (Option<u32>, u32) {
    match *catch {
        Catch::One { tag, label } | Catch::OneRef { tag, label } => (Some(tag), label),
        Catch::All { label } | Catch::AllRef { label } => (None, label),
    }
}

fn mnemonic(name: &str) -> String {
    match name.split_once('_') {
        Some((
            prefix @ ("i32" | "i64" | "f32" | "f64" | "local" | "global" | "memory" | "table"
            | "ref" | "data" | "elem" | "v128" | "i8x16" | "i16x8" | "i32x4" | "i64x2"
            | "f32x4" | "f64x2"),
            suffix,
        )) => format!("{prefix}.{suffix}"),
        _ => name.into(),
    }
}
