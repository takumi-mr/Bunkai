//! Compiler-recorded functions, parameters and source locations.

mod companion;
mod pdb_reader;

pub(crate) use companion::read_companion;

use gimli::{AttributeValue, EndianSlice, RunTimeEndian};
use std::borrow::Cow;
use std::collections::BTreeMap;

mod wasm;
mod zig;
pub use zig::ZigSignature;

/// The tags that [`DebugType::tag`] is compared with.
pub use gimli::{
    DW_TAG_array_type, DW_TAG_base_type, DW_TAG_class_type, DW_TAG_const_type,
    DW_TAG_enumeration_type, DW_TAG_pointer_type, DW_TAG_reference_type, DW_TAG_restrict_type,
    DW_TAG_rvalue_reference_type, DW_TAG_structure_type, DW_TAG_typedef, DW_TAG_union_type,
    DW_TAG_volatile_type,
};

/// How a parameter is passed: in an integer register, or otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamClass {
    /// integers, pointers, enumerations, booleans
    Int,
    /// floating point numbers, which use other registers than integers
    Float,
    /// structures, arrays and what is not known: how they are passed varies
    Other,
}

pub use wasm::{WasmPlace, WasmVariable};

#[derive(Debug, Clone)]
pub struct DebugParam {
    pub name: String,
    pub class: ParamClass,
    pub ty: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct DebugFunction {
    /// the variables of a WebAssembly function (`locals` are those of native code)
    pub wasm_variables: Vec<WasmVariable>,
    pub name: String,
    /// the mangled name, when it differs from `name`
    pub linkage_name: Option<String>,
    pub params: Vec<DebugParam>,
    pub return_type: Option<usize>,
    pub locals: Vec<DebugLocal>,
    pub frame_base: Option<DebugFrameBase>,
    /// Index of the table holding this function's DWARF type references.
    pub type_table: Option<usize>,
}

impl DebugFunction {
    /// Win64 shares argument positions between integer and floating-point registers.
    pub fn win64_integer_names(&self) -> Vec<String> {
        self.params
            .iter()
            .take_while(|param| param.class != ParamClass::Other)
            .map(|param| {
                if param.class == ParamClass::Int {
                    param.name.clone()
                } else {
                    String::new()
                }
            })
            .collect()
    }

    /// The names of the parameters passed in integer registers, in the order of the
    /// registers (`""` for one without a name). Ends at the first parameter whose
    /// registers are not known.
    pub fn integer_names(&self) -> Vec<String> {
        let mut names = vec![];
        for p in &self.params {
            match p.class {
                ParamClass::Int => names.push(p.name.clone()),
                ParamClass::Float => {}
                ParamClass::Other => break,
            }
        }
        names
    }
}

/// What the debug sections say, by the address of the function.
#[derive(Debug, Clone, Default)]
pub struct DebugInfo {
    pub type_tables: Vec<BTreeMap<usize, DebugType>>,
    pub functions: BTreeMap<u64, DebugFunction>,
    pub zig_signatures: BTreeMap<u64, ZigSignature>,
    pub lines: Vec<SourceLine>,
}

#[derive(Debug, Clone)]
pub struct SourceLine {
    pub start: u64,
    pub end: u64,
    pub file: std::sync::Arc<str>,
    pub line: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugFrameBase {
    Cfa,
    Register(gimli::Register),
}

#[derive(Debug, Clone)]
pub struct DebugLocal {
    pub name: String,
    pub ty: Option<usize>,
    pub frame_offset: i64,
}

#[derive(Debug, Clone)]
pub struct DebugType {
    pub tag: gimli::DwTag,
    pub name: Option<String>,
    pub byte_size: Option<u64>,
    pub target: Option<usize>,
    pub fields: Vec<DebugField>,
}

#[derive(Debug, Clone)]
pub struct DebugField {
    pub name: Option<String>,
    pub ty: Option<usize>,
    pub byte_offset: Option<u64>,
}

type R<'a> = EndianSlice<'a, RunTimeEndian>;
type Dwarf<'a> = gimli::Dwarf<R<'a>>;
type Unit<'a> = gimli::Unit<R<'a>>;
type Entry<'a> = gimli::DebuggingInformationEntry<R<'a>>;

/// Read the DWARF of a file. `section` gives the bytes of a section by name
/// (`.debug_info`); sections it does not have are empty. Damaged information
/// gives what could be read up to the damage.
pub fn read_dwarf<'a, Bytes: Into<Cow<'a, [u8]>>>(
    section: impl Fn(&str) -> Option<Bytes>,
    little_endian: bool,
) -> DebugInfo {
    let endian = if little_endian {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let sections = gimli::DwarfSections::load(|id| {
        Ok::<_, std::convert::Infallible>(section(id.name()).map(Into::into).unwrap_or_default())
    })
    .unwrap();
    let mut info = DebugInfo::default();
    let dwarf = sections.borrow(|bytes| EndianSlice::new(bytes, endian));
    info.type_tables.push(BTreeMap::new());
    let mut units = dwarf.units();
    let mut headers = Vec::new();
    while let Ok(Some(header)) = units.next() {
        headers.push(header);
    }
    let zig_types = zig::Types::new(&dwarf, &headers);
    for header in headers {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        read_lines(&dwarf, &unit, &mut info.lines);
        let Ok(mut tree) = unit.entries_tree(None) else {
            continue;
        };
        if let Ok(root) = tree.root() {
            let zig_types = zig_types
                .as_ref()
                .filter(|_| zig::produced_by_zig(&dwarf, &unit, root.entry()));
            let _ = walk(&dwarf, &unit, root, &mut info, zig_types, 0);
        }
    }
    info
}

fn read_lines(dwarf: &Dwarf<'_>, unit: &Unit<'_>, lines: &mut Vec<SourceLine>) {
    let Some(program) = unit.line_program.clone() else {
        return;
    };
    let mut rows = program.rows();
    let mut files = BTreeMap::<u64, std::sync::Arc<str>>::new();
    let mut previous: Option<SourceLine> = None;
    while let Ok(Some((header, row))) = rows.next_row() {
        if let Some(mut line) = previous.take()
            && line.start < row.address()
        {
            line.end = row.address();
            lines.push(line);
        }
        if row.end_sequence() {
            continue;
        }
        let (Some(line), Some(file)) = (row.line(), row.file(header)) else {
            continue;
        };
        let path = if let Some(path) = files.get(&row.file_index()) {
            path.clone()
        } else {
            let Ok(path) = dwarf.attr_string(unit, file.path_name()) else {
                continue;
            };
            let path = std::path::PathBuf::from(path.to_string_lossy().as_ref());
            let path = if path.is_absolute() {
                path
            } else if let Some(dir) = file
                .directory(header)
                .and_then(|attr| dwarf.attr_string(unit, attr).ok())
            {
                std::path::Path::new(dir.to_string_lossy().as_ref()).join(path)
            } else {
                path
            };
            let path: std::sync::Arc<str> = path.to_string_lossy().as_ref().into();
            files.insert(row.file_index(), path.clone());
            path
        };
        previous = Some(SourceLine {
            start: row.address(),
            end: 0,
            file: path,
            line: line.get(),
        });
    }
}

fn walk<'a>(
    dwarf: &Dwarf<'a>,
    unit: &Unit<'a>,
    node: gimli::EntriesTreeNode<R<'a>>,
    info: &mut DebugInfo,
    zig_types: Option<&zig::Types<'_, 'a>>,
    depth: usize,
) -> gimli::Result<()> {
    if depth > 128 {
        return Ok(());
    }
    let entry = node.entry().clone();
    if let Some(id) = entry.offset().to_debug_info_offset(&unit.header)
        && matches!(
            entry.tag(),
            gimli::DW_TAG_base_type
                | gimli::DW_TAG_structure_type
                | gimli::DW_TAG_class_type
                | gimli::DW_TAG_union_type
                | gimli::DW_TAG_pointer_type
                | gimli::DW_TAG_array_type
                | gimli::DW_TAG_reference_type
                | gimli::DW_TAG_rvalue_reference_type
                | gimli::DW_TAG_enumeration_type
                | gimli::DW_TAG_typedef
                | gimli::DW_TAG_const_type
                | gimli::DW_TAG_volatile_type
                | gimli::DW_TAG_restrict_type
                | gimli::DW_TAG_atomic_type
                | gimli::DW_TAG_subroutine_type
        )
    {
        let mut fields = Vec::new();
        let mut children = node.children();
        while let Some(child) = children.next()? {
            let member = child.entry();
            if member.tag() == gimli::DW_TAG_member {
                fields.push(DebugField {
                    name: name_of(dwarf, unit, member, 0).unwrap_or_default(),
                    ty: type_id(unit, member),
                    byte_offset: member
                        .attr_value(gimli::DW_AT_data_member_location)
                        .and_then(|attr| attr.udata_value()),
                });
            }
            walk(dwarf, unit, child, info, zig_types, depth + 1)?;
        }
        info.type_tables[0].insert(
            id.0,
            DebugType {
                tag: entry.tag(),
                name: name_of(dwarf, unit, &entry, 0).unwrap_or_default(),
                byte_size: entry
                    .attr_value(gimli::DW_AT_byte_size)
                    .and_then(|attr| attr.udata_value()),
                target: type_id(unit, &entry),
                fields,
            },
        );
        return Ok(());
    }
    if entry.tag() == gimli::DW_TAG_subprogram {
        // functions nested in functions are not part of C, and not looked for
        if let Some(addr) = low_pc(dwarf, unit, &entry)?
            && let Some(name) = name_of(dwarf, unit, &entry, 0)?
        {
            let frame_base = match single_operation(unit, &entry, gimli::DW_AT_frame_base) {
                Some(gimli::Operation::CallFrameCFA) => Some(DebugFrameBase::Cfa),
                Some(gimli::Operation::Register { register }) => {
                    Some(DebugFrameBase::Register(register))
                }
                _ => None,
            };
            let mut locals = Vec::new();
            let mut params = Vec::new();
            let mut zig_params = Vec::new();
            let mut children = node.children();
            while let Some(child) = children.next()? {
                let p = child.entry();
                if p.tag() == gimli::DW_TAG_formal_parameter {
                    let name = name_of(dwarf, unit, p, 0)?.unwrap_or_default();
                    if let Some(types) = zig_types {
                        zig_params.push((name.clone(), types.of(unit, p)));
                    }
                    params.push(DebugParam {
                        name,
                        class: param_class(unit, p, 0)?,
                        ty: type_id(unit, p),
                    });
                }
                // Function-scope locals with a stable frame location. Lexical blocks
                // can reuse a slot and need PC-sensitive names.
                if p.tag() == gimli::DW_TAG_variable
                    && let Some(gimli::Operation::FrameOffset { offset }) =
                        single_operation(unit, p, gimli::DW_AT_location)
                    && let Some(name) = name_of(dwarf, unit, p, 0).unwrap_or_default()
                {
                    locals.push(DebugLocal {
                        name,
                        ty: type_id(unit, p),
                        frame_offset: offset,
                    });
                }
                if p.tag() != gimli::DW_TAG_lexical_block {
                    walk(dwarf, unit, child, info, zig_types, depth + 1)?;
                }
            }
            if let Some(types) = zig_types
                && let Some(signature) = zig::signature(&name, zig_params, types.of(unit, &entry))
            {
                info.zig_signatures.entry(addr).or_insert(signature);
            }
            let linkage_name = linkage_name(dwarf, unit, &entry, 0)?;
            let wasm_variables = wasm::variables(dwarf, unit, &entry)?;
            info.functions.entry(addr).or_insert(DebugFunction {
                wasm_variables,
                name,
                linkage_name,
                params,
                return_type: type_id(unit, &entry),
                locals,
                frame_base,
                type_table: Some(0),
            });
        }
        return Ok(());
    }
    let mut children = node.children();
    while let Some(child) = children.next()? {
        walk(dwarf, unit, child, info, zig_types, depth + 1)?;
    }
    Ok(())
}

fn single_operation<'a>(
    unit: &Unit<'a>,
    entry: &Entry<'a>,
    attr: gimli::DwAt,
) -> Option<gimli::Operation<R<'a>>> {
    let AttributeValue::Exprloc(loc) = entry.attr_value(attr)? else {
        return None;
    };
    let mut ops = loc.operations(unit.encoding());
    let op = ops.next().ok()??;
    ops.next().ok()?.is_none().then_some(op)
}

fn type_id<'a>(unit: &Unit<'a>, entry: &Entry<'a>) -> Option<usize> {
    match type_ref(unit, entry, 0).ok()?? {
        AttributeValue::UnitRef(offset) => Some(offset.to_debug_info_offset(&unit.header)?.0),
        AttributeValue::DebugInfoRef(offset) => Some(offset.0),
        _ => None,
    }
}

fn low_pc<'a>(dwarf: &Dwarf<'a>, unit: &Unit<'a>, entry: &Entry<'a>) -> gimli::Result<Option<u64>> {
    match entry.attr_value(gimli::DW_AT_low_pc) {
        Some(v) => dwarf.attr_address(unit, v),
        None => Ok(None),
    }
}

/// How the parameter is passed, from its type (`typedef` and `const` looked through).
fn param_class<'a>(unit: &Unit<'a>, entry: &Entry<'a>, depth: u32) -> gimli::Result<ParamClass> {
    if depth > 16 {
        return Ok(ParamClass::Other);
    }
    let Some(AttributeValue::UnitRef(off)) = type_ref(unit, entry, 0)? else {
        return Ok(ParamClass::Other);
    };
    let ty = unit.entry(off)?;
    Ok(match ty.tag() {
        gimli::DW_TAG_pointer_type
        | gimli::DW_TAG_reference_type
        | gimli::DW_TAG_rvalue_reference_type
        | gimli::DW_TAG_enumeration_type
        | gimli::DW_TAG_ptr_to_member_type => ParamClass::Int,
        gimli::DW_TAG_base_type => match ty.attr_value(gimli::DW_AT_encoding) {
            Some(AttributeValue::Encoding(e)) if e == gimli::DW_ATE_float => ParamClass::Float,
            // complex numbers and the like: not a single register
            Some(AttributeValue::Encoding(e)) if e == gimli::DW_ATE_complex_float => {
                ParamClass::Other
            }
            _ => {
                // 128-bit integers take two registers
                match ty.attr_value(gimli::DW_AT_byte_size) {
                    Some(AttributeValue::Udata(n)) if n > 8 => ParamClass::Other,
                    _ => ParamClass::Int,
                }
            }
        },
        gimli::DW_TAG_typedef
        | gimli::DW_TAG_const_type
        | gimli::DW_TAG_volatile_type
        | gimli::DW_TAG_restrict_type
        | gimli::DW_TAG_atomic_type => param_class(unit, &ty, depth + 1)?,
        _ => ParamClass::Other,
    })
}

/// `DW_AT_type` of an entry, or of what it is an instance of.
fn type_ref<'a>(
    unit: &Unit<'a>,
    entry: &Entry<'a>,
    depth: u32,
) -> gimli::Result<Option<AttributeValue<R<'a>>>> {
    if let Some(v) = entry.attr_value(gimli::DW_AT_type) {
        return Ok(Some(v));
    }
    if depth < 4
        && let Some(origin) = origin(unit, entry)?
    {
        return type_ref(unit, &origin, depth + 1);
    }
    Ok(None)
}

/// The name of an entry, or of what it is an instance or definition of.
fn name_of<'a>(
    dwarf: &Dwarf<'a>,
    unit: &Unit<'a>,
    entry: &Entry<'a>,
    depth: u32,
) -> gimli::Result<Option<String>> {
    if let Some(v) = entry.attr_value(gimli::DW_AT_name) {
        let s = dwarf.attr_string(unit, v)?;
        return Ok(Some(s.to_string_lossy().into_owned()));
    }
    if depth < 4
        && let Some(origin) = origin(unit, entry)?
    {
        return name_of(dwarf, unit, &origin, depth + 1);
    }
    Ok(None)
}

fn linkage_name<'a>(
    dwarf: &Dwarf<'a>,
    unit: &Unit<'a>,
    entry: &Entry<'a>,
    depth: u32,
) -> gimli::Result<Option<String>> {
    if let Some(v) = entry.attr_value(gimli::DW_AT_linkage_name) {
        let s = dwarf.attr_string(unit, v)?;
        return Ok(Some(s.to_string_lossy().into_owned()));
    }
    if depth < 4
        && let Some(origin) = origin(unit, entry)?
    {
        return linkage_name(dwarf, unit, &origin, depth + 1);
    }
    Ok(None)
}

/// The entry that this one is an instance (`DW_AT_abstract_origin`) or the definition (`DW_AT_specification`) of.
fn origin<'a>(unit: &Unit<'a>, entry: &Entry<'a>) -> gimli::Result<Option<Entry<'a>>> {
    for at in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(AttributeValue::UnitRef(off)) = entry.attr_value(at) {
            return Ok(Some(unit.entry(off)?));
        }
    }
    Ok(None)
}
