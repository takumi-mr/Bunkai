//! WebAssembly core modules use file offsets for code and data addresses.

use super::empty;
use crate::arch::wasm::{WasmData, WasmFunction, WasmGlobal, WasmImage, WasmTag};
use crate::debuginfo::DebugInfo;
use crate::loader::{
    Arch, Binary, Endian, Export, Format, Import, LoadError, Section, Symbol, SymbolKind,
};
use crate::plugin::{LoaderPlugin, PluginInfo, PluginKind};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;
use wasmparser::{
    Encoding, ExternalKind, FunctionBody, Name, Operator, Parser, Payload, TypeRef, ValidPayload,
    Validator, WasmFeatures,
};

pub struct WasmLoader;

impl LoaderPlugin for WasmLoader {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Loader, "wasm", "WebAssembly core modules")
    }
    fn probe(&self, data: &[u8]) -> bool {
        data.starts_with(b"\0asm")
    }
    fn load(&self, path: &str, data: &[u8]) -> Result<Binary, LoadError> {
        if Parser::is_component(data) {
            return Err(LoadError("WebAssembly components are not supported".into()));
        }
        load(path, data)
            .map_err(|e| LoadError(format!("invalid or unsupported WebAssembly module: {e}")))
    }
}

// Separate address spaces for entities without corresponding bytes in the module.
// These are exact integers in JSON/JavaScript.
const FUNC_IMPORT: u64 = 1 << 40;
const TABLE: u64 = 2 << 40;
const MEMORY: u64 = 3 << 40;
const GLOBAL_IMPORT: u64 = 4 << 40;
const TAG: u64 = 5 << 40;

fn load(path: &str, data: &[u8]) -> wasmparser::Result<Binary> {
    // Toolchains emit either form of exception handling, and the opcodes do not overlap.
    let features = (WasmFeatures::WASM2 - WasmFeatures::SIMD)
        | WasmFeatures::EXCEPTIONS
        | WasmFeatures::LEGACY_EXCEPTIONS
        | WasmFeatures::TAIL_CALL;
    let mut validator = Validator::new_with_features(features);
    let mut binary = empty(path, Format::Wasm, Arch::Wasm, Endian::Little, 32, 0);
    let mut image = WasmImage::default();
    let mut names = HashMap::new();
    let mut tag_names = HashMap::new();
    let mut exports = Vec::new();
    let mut definitions = Vec::new();
    let mut bodies = Vec::new();
    let mut start = None;
    let mut code = 0..0;
    let mut debug_sections = HashMap::new();
    // the addresses of an object file are unknown until it is linked
    let mut relocatable = false;
    for payload in Parser::new(0).parse_all(data) {
        let payload = payload?;
        if let ValidPayload::Func(validation, body) = validator.payload(&payload)? {
            bodies.push((body, validation));
        }
        match payload {
            Payload::Version {
                encoding: Encoding::Module,
                ..
            } => {}
            Payload::TypeSection(reader) => {
                image.types = reader
                    .into_iter_err_on_gc_types()
                    .collect::<Result<_, _>>()?;
            }
            Payload::ImportSection(reader) => {
                for import in reader.into_imports() {
                    let import = import?;
                    let addr = record_import(&mut image, import.ty);
                    binary.imports.push(Import {
                        name: import.name.into(),
                        library: import.module.into(),
                        slot: addr,
                        stub: None,
                    });
                    binary
                        .sections
                        .push(unbacked(format!(".import.{addr:x}"), addr));
                }
            }
            Payload::FunctionSection(reader) => {
                definitions = reader.into_iter().collect::<Result<_, _>>()?;
            }
            Payload::TableSection(reader) => {
                for table in reader {
                    let addr = TABLE + image.tables.len() as u64;
                    image.tables.push(table?.ty);
                    image.static_tables.push(Some(Default::default()));
                    binary
                        .sections
                        .push(unbacked(format!(".table.{}", addr - TABLE), addr));
                }
            }
            Payload::MemorySection(reader) => {
                for memory in reader {
                    let addr = MEMORY + image.memories.len() as u64;
                    image.memories.push(memory?);
                    binary
                        .sections
                        .push(unbacked(format!(".memory.{}", addr - MEMORY), addr));
                }
            }
            Payload::TagSection(reader) => {
                for tag in reader {
                    let addr = record_tag(&mut image, tag?.func_type_idx);
                    binary
                        .sections
                        .push(unbacked(format!(".tag.{}", addr - TAG), addr));
                }
            }
            Payload::GlobalSection(reader) => {
                for global in reader {
                    let global = global?;
                    let range = global.init_expr.get_binary_reader().range();
                    let addr = range.start;
                    let index = image.globals.len();
                    binary
                        .sections
                        .push(backed(format!(".global.{index}"), range.clone(), false));
                    binary.symbols.push(symbol(
                        format!("global_{index}"),
                        addr,
                        range.end - range.start,
                        SymbolKind::Object,
                    ));
                    image.globals.push(WasmGlobal {
                        addr,
                        ty: global.ty,
                        init: Some(range),
                    });
                }
            }
            Payload::ExportSection(reader) => {
                exports = reader.into_iter().collect::<Result<_, _>>()?;
            }
            Payload::StartSection { func, .. } => start = Some(func),
            Payload::ElementSection(reader) => {
                for segment in reader {
                    record_element(&mut image, segment?)?;
                }
            }
            Payload::DataSection(reader) => {
                for segment in reader {
                    let segment = segment?;
                    let end = segment.range.end;
                    let range = end - segment.data.len() as u64..end;
                    let (memory_index, offset) = match segment.kind {
                        wasmparser::DataKind::Passive => (None, None),
                        wasmparser::DataKind::Active {
                            memory_index,
                            offset_expr,
                        } => {
                            let offset = match offset_expr.get_operators_reader().read()? {
                                Operator::I32Const { value } => Some(value as u32),
                                _ => None,
                            };
                            (Some(memory_index), offset)
                        }
                    };
                    if !range.is_empty() {
                        binary.sections.push(backed(
                            format!(".data.{}", image.data.len()),
                            range.clone(),
                            false,
                        ));
                    }
                    image.data.push(WasmData {
                        file_range: range,
                        memory_index,
                        offset,
                    });
                }
            }
            Payload::CodeSectionStart {
                unchecked_range, ..
            } => code = unchecked_range,
            Payload::CustomSection(section) => {
                relocatable |= section.name() == "linking";
                if section.name().starts_with(".debug_") {
                    debug_sections.insert(section.name(), section.data());
                }
                if let wasmparser::KnownCustom::Name(reader) = section.as_known() {
                    for subsection in reader {
                        let (map, names) = match subsection {
                            Ok(Name::Function(map)) => (map, &mut names),
                            Ok(Name::Tag(map)) => (map, &mut tag_names),
                            _ => continue,
                        };
                        for naming in map.into_iter().map_while(Result::ok) {
                            if !naming.name.is_empty() {
                                names.entry(naming.index).or_insert(naming.name);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut export_names = HashMap::new();
    for export in &exports {
        if export.name.is_empty() {
            continue;
        }
        match export.kind {
            ExternalKind::Func => export_names.entry(export.index).or_insert(export.name),
            ExternalKind::Tag => tag_names.entry(export.index).or_insert(export.name),
            _ => continue,
        };
    }
    for (index, tag) in image.tags.iter_mut().enumerate() {
        if let Some(name) = tag_names.get(&(index as u32)) {
            tag.name = (*name).to_owned();
        } else if let Some(import) = binary.imports.iter().find(|i| i.slot == tag.addr) {
            tag.name.clone_from(&import.name);
        }
        binary
            .symbols
            .push(symbol(tag.name.clone(), tag.addr, 0, SymbolKind::Object));
    }
    let debug = if relocatable || !debug_sections.contains_key(".debug_info") {
        Default::default()
    } else {
        let dwarf = crate::debuginfo::read_dwarf(|name| debug_sections.get(name).copied(), true);
        place_debug_info(dwarf, code, bodies.iter().map(|(body, _)| body))
    };
    let mut readers = Vec::with_capacity(bodies.len());
    let mut allocations = Default::default();
    image.first_defined = image.functions.len();
    for ((body, validation), type_index) in bodies.into_iter().zip(definitions) {
        let index = image.functions.len() as u32;
        let reader = body.get_operators_reader()?;
        let range = reader.original_position()..body.range().end;
        let addr = range.start;
        let name = names
            .get(&index)
            .or_else(|| export_names.get(&index))
            .copied()
            .or_else(|| {
                // the mangled name tells overloads and namespaces apart
                let function = debug.functions.get(&addr)?;
                Some(function.linkage_name.as_ref().unwrap_or(&function.name))
            });
        let name = name.map_or_else(|| format!("func_{index}"), str::to_owned);
        binary
            .symbols
            .push(symbol(name, addr, range.end - addr, SymbolKind::Function));
        binary
            .sections
            .push(backed(format!(".code.{index}"), range, true));
        let function = WasmFunction {
            addr,
            type_index,
            body: Some(body.range()),
            validation: Some(validation),
        };
        // Share module resources and reuse the validator's body-local buffers.
        let mut body_validator = function.validator_with_allocations(allocations).unwrap();
        body_validator.validate(&body)?;
        allocations = body_validator.into_allocations();
        image.functions.push(function);
        readers.push(reader);
    }
    for export in exports {
        let index = export.index as usize;
        let addr = match export.kind {
            ExternalKind::Func => image.functions[index].addr,
            ExternalKind::Table => {
                image.static_tables[index] = None;
                TABLE + index as u64
            }
            ExternalKind::Memory => MEMORY + index as u64,
            ExternalKind::Global => image.globals[index].addr,
            ExternalKind::Tag => image.tags[index].addr,
            _ => unreachable!("unsupported export was accepted by the validator"),
        };
        binary.exports.push(Export {
            name: export.name.into(),
            addr,
            forwarder: None,
        });
    }
    image.index_data();
    for reader in readers {
        image.decode_body(reader, &mut binary.handlers)?;
    }
    binary.handlers.sort_by_key(|h| h.start);
    image.resolve_indirect_calls();
    binary.info.entry = start.map_or(0, |index| image.functions[index as usize].addr);
    binary.info.libraries = binary
        .imports
        .iter()
        .map(|i| i.library.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    binary.sections.sort_unstable_by_key(|section| section.addr);
    binary.wasm = Some(Arc::new(image));
    binary.apply_debug_info(debug);
    Ok(binary)
}

/// DWARF gives addresses from the start of the code section, and a function by the start of its
/// body (its local declarations). Put both at the file offsets of this loader, keyed by the first
/// instruction of the function. What the linker removed stays in the debug sections, at addresses
/// where no body starts, and is dropped.
fn place_debug_info<'a>(
    mut debug: DebugInfo,
    code: Range<u64>,
    bodies: impl Iterator<Item = &'a FunctionBody<'a>>,
) -> DebugInfo {
    // start of a body -> (end, first instruction)
    let bodies: BTreeMap<u64, (u64, u64)> = bodies
        .filter_map(|body| {
            let first = body.get_operators_reader().ok()?.original_position();
            Some((body.range().start, (body.range().end, first)))
        })
        .collect();
    let first = |addr: u64| Some(bodies.get(&code.start.checked_add(addr)?)?.1);
    debug.functions = std::mem::take(&mut debug.functions)
        .into_iter()
        .filter_map(|(addr, function)| Some((first(addr)?, function)))
        .collect();
    debug.zig_signatures = std::mem::take(&mut debug.zig_signatures)
        .into_iter()
        .filter_map(|(addr, signature)| Some((first(addr)?, signature)))
        .collect();
    debug.lines.retain_mut(|line| {
        let (Some(start), Some(end)) = (
            code.start.checked_add(line.start),
            code.start.checked_add(line.end),
        ) else {
            return false;
        };
        (line.start, line.end) = (start, end);
        bodies
            .range(..=start)
            .next_back()
            .is_some_and(|(_, &(body_end, _))| end <= body_end)
    });
    debug
}

fn record_import(image: &mut WasmImage, ty: TypeRef) -> u64 {
    match ty {
        TypeRef::Func(type_index) => {
            let addr = FUNC_IMPORT + image.functions.len() as u64;
            image.functions.push(WasmFunction {
                addr,
                type_index,
                body: None,
                validation: None,
            });
            addr
        }
        TypeRef::Table(ty) => {
            let addr = TABLE + image.tables.len() as u64;
            image.tables.push(ty);
            image.static_tables.push(None);
            addr
        }
        TypeRef::Memory(ty) => {
            let addr = MEMORY + image.memories.len() as u64;
            image.memories.push(ty);
            addr
        }
        TypeRef::Global(ty) => {
            let addr = GLOBAL_IMPORT + image.globals.len() as u64;
            image.globals.push(WasmGlobal {
                addr,
                ty,
                init: None,
            });
            addr
        }
        TypeRef::Tag(ty) => record_tag(image, ty.func_type_idx),
        _ => unreachable!("unsupported import was accepted by the validator"),
    }
}

fn record_tag(image: &mut WasmImage, type_index: u32) -> u64 {
    let index = image.tags.len();
    let addr = TAG + index as u64;
    image.tags.push(WasmTag {
        addr,
        type_index,
        name: format!("tag_{index}"),
    });
    addr
}

fn record_element(
    image: &mut WasmImage,
    segment: wasmparser::Element<'_>,
) -> wasmparser::Result<()> {
    use wasmparser::{ElementItems, ElementKind};
    let ElementKind::Active {
        table_index,
        offset_expr,
    } = segment.kind
    else {
        return Ok(());
    };
    let table = &mut image.static_tables[table_index.unwrap_or_default() as usize];
    let Some(entries) = table else { return Ok(()) };
    let Operator::I32Const { value } = offset_expr.get_operators_reader().read()? else {
        *table = None;
        return Ok(());
    };
    let start = value as u32;
    let values = match segment.items {
        ElementItems::Functions(reader) => reader
            .into_iter()
            .map(|i| i.map(Some))
            .collect::<wasmparser::Result<Vec<_>>>()?,
        ElementItems::Expressions(reader_type, reader) => {
            if !reader_type.is_func_ref() {
                *table = None;
                return Ok(());
            }
            let mut values = Vec::new();
            for expr in reader {
                match expr?.get_operators_reader().read()? {
                    Operator::RefFunc { function_index } => values.push(Some(function_index)),
                    Operator::RefNull { .. } => values.push(None),
                    _ => {
                        *table = None;
                        return Ok(());
                    }
                }
            }
            values
        }
    };
    for (offset, value) in values.into_iter().enumerate() {
        let Some(index) = start.checked_add(offset as u32) else {
            *table = None;
            return Ok(());
        };
        match value {
            Some(function) => {
                entries.insert(index, function);
            }
            None => {
                entries.remove(&index);
            }
        }
    }
    Ok(())
}

fn backed(name: String, range: Range<u64>, exec: bool) -> Section {
    Section {
        name,
        addr: range.start,
        size: range.end - range.start,
        file_offset: range.start,
        file_size: range.end - range.start,
        read: true,
        write: false,
        exec,
    }
}

fn unbacked(name: String, addr: u64) -> Section {
    Section {
        name,
        addr,
        size: 1,
        file_offset: 0,
        file_size: 0,
        read: false,
        write: false,
        exec: false,
    }
}

fn symbol(name: String, addr: u64, size: u64, kind: SymbolKind) -> Symbol {
    Symbol {
        name,
        addr,
        size,
        kind,
    }
}
