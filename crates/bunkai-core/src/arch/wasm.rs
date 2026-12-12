//! WebAssembly decoding and structured branch resolution.

use crate::disasm::{Flow, Insn};
use crate::loader::{Arch, Binary};
use crate::plugin::{ArchPlugin, CodeDecoder, PluginInfo, PluginKind};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;
use wasmparser::{
    FuncToValidate, FuncType, FuncValidator, FuncValidatorAllocations, GlobalType, MemoryType,
    Operator, OperatorsReader, TableType, ValidatorResources,
};

#[derive(Debug, Default)]
pub struct WasmImage {
    pub types: Vec<FuncType>,
    pub functions: Vec<WasmFunction>,
    pub tables: Vec<TableType>,
    pub memories: Vec<MemoryType>,
    pub globals: Vec<WasmGlobal>,
    pub data: Vec<WasmData>,
    /// Initial function entries for tables whose contents cannot change.
    pub(crate) static_tables: Vec<Option<BTreeMap<u32, u32>>>,
    pub(crate) first_defined: usize,
    indirect_calls: BTreeMap<u64, (u32, u32)>,
    indirect_targets: HashMap<(u32, u32), Vec<u64>>,
    branch_tables: BTreeMap<u64, Vec<u64>>,
    insns: BTreeMap<u64, Insn>,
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
}

enum Destination {
    Label(usize),
    IfFalse(usize),
    End(usize),
}

impl Destination {
    fn addr(self, frames: &[Frame]) -> u64 {
        match self {
            Self::Label(i) => frames[i].loop_body.unwrap_or(frames[i].end),
            Self::IfFalse(i) => frames[i].if_false.unwrap_or(frames[i].end),
            Self::End(i) => frames[i].end,
        }
    }
}

impl WasmImage {
    pub fn defined_function_at(&self, addr: u64) -> Option<&WasmFunction> {
        let defined = &self.functions[self.first_defined..];
        let index = defined.binary_search_by_key(&addr, |f| f.addr).ok()?;
        Some(&defined[index])
    }

    /// The validator has already checked the frame nesting and all index spaces.
    pub(crate) fn decode_body(
        &mut self,
        mut reader: OperatorsReader<'_>,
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
                Operator::End => {
                    frames[stack.pop().unwrap()].end = addr;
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

    /// The entries of a br_table in operand order, followed by the default.
    pub fn branch_table(&self, addr: u64) -> Option<&[u64]> {
        self.branch_tables.get(&addr).map(Vec::as_slice)
    }

    fn data_reference(&self, value: u32) -> Option<u64> {
        // An immediate in initialized memory may be a pointer passed on the stack.
        for segment in self
            .data
            .iter()
            .rev()
            .filter(|s| s.memory_index == Some(0) && !s.file_range.is_empty())
        {
            // An unknown offset in a later segment could overwrite this address.
            if let Some(delta) = value.checked_sub(segment.offset?)
                && u64::from(delta) < segment.file_range.end - segment.file_range.start
            {
                return Some(segment.file_range.start + u64::from(delta));
            }
        }
        None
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
        Operator::Block { blockty } | Operator::Loop { blockty } | Operator::If { blockty } => {
            match blockty {
                wasmparser::BlockType::Empty => String::new(),
                wasmparser::BlockType::Type(ty) => ty.to_string(),
                wasmparser::BlockType::FuncType(index) => format!("type {index}"),
            }
        }
        Operator::F32Const { value } => format!("{:?}", f32::from_bits(value.bits())),
        Operator::F64Const { value } => format!("{:?}", f64::from_bits(value.bits())),
        _ => args,
    };
    (name, args)
}

fn mnemonic(name: &str) -> String {
    match name.split_once('_') {
        Some((
            prefix @ ("i32" | "i64" | "f32" | "f64" | "local" | "global" | "memory" | "table"
            | "ref" | "data" | "elem"),
            suffix,
        )) => format!("{prefix}.{suffix}"),
        _ => name.into(),
    }
}
