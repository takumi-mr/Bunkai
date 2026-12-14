//! Debug information: what a compiler recorded about the functions (DWARF).
//!
//! Function and parameter names, and source signatures for Zig slices and error unions.

use gimli::{AttributeValue, EndianSlice, RunTimeEndian};
use std::collections::BTreeMap;

mod zig;
pub use zig::ZigSignature;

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

#[derive(Debug, Clone)]
pub struct DebugParam {
    pub name: String,
    pub class: ParamClass,
}

#[derive(Debug, Clone)]
pub struct DebugFunction {
    pub name: String,
    pub params: Vec<DebugParam>,
}

impl DebugFunction {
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
    pub functions: BTreeMap<u64, DebugFunction>,
    pub zig_signatures: BTreeMap<u64, ZigSignature>,
}

type R<'a> = EndianSlice<'a, RunTimeEndian>;
type Dwarf<'a> = gimli::Dwarf<R<'a>>;
type Unit<'a> = gimli::Unit<R<'a>>;
type Entry<'a> = gimli::DebuggingInformationEntry<R<'a>>;

/// Read the DWARF of a file. `section` gives the bytes of a section by name
/// (`.debug_info`); sections it does not have are empty. Damaged information
/// gives what could be read up to the damage.
pub fn read_dwarf<'a>(
    section: impl Fn(&str) -> Option<&'a [u8]>,
    little_endian: bool,
) -> DebugInfo {
    let endian = if little_endian {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let load = |id: gimli::SectionId| -> Result<R<'a>, gimli::Error> {
        Ok(EndianSlice::new(section(id.name()).unwrap_or(&[]), endian))
    };
    let mut info = DebugInfo::default();
    if section(".debug_info").is_none_or(<[u8]>::is_empty) {
        return info;
    }
    let Ok(dwarf) = gimli::Dwarf::load(load) else {
        return info;
    };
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
        let Ok(mut tree) = unit.entries_tree(None) else {
            continue;
        };
        if let Ok(root) = tree.root() {
            let zig_types = zig_types
                .as_ref()
                .filter(|_| zig::produced_by_zig(&dwarf, &unit, root.entry()));
            let _ = walk(&dwarf, &unit, root, &mut info, zig_types);
        }
    }
    info
}

fn walk<'a>(
    dwarf: &Dwarf<'a>,
    unit: &Unit<'a>,
    node: gimli::EntriesTreeNode<R<'a>>,
    info: &mut DebugInfo,
    zig_types: Option<&zig::Types<'_, 'a>>,
) -> gimli::Result<()> {
    let entry = node.entry().clone();
    if entry.tag() == gimli::DW_TAG_subprogram {
        // functions nested in functions are not part of C, and not looked for
        if let Some(addr) = low_pc(dwarf, unit, &entry)?
            && let Some(name) = name_of(dwarf, unit, &entry, 0)?
        {
            let mut params = vec![];
            let mut zig_params = vec![];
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
                    });
                }
            }
            if let Some(types) = zig_types
                && let Some(signature) = zig::signature(&name, zig_params, types.of(unit, &entry))
            {
                info.zig_signatures.entry(addr).or_insert(signature);
            }
            info.functions
                .entry(addr)
                .or_insert(DebugFunction { name, params });
        }
        return Ok(());
    }
    let mut children = node.children();
    while let Some(child) = children.next()? {
        walk(dwarf, unit, child, info, zig_types)?;
    }
    Ok(())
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

/// The entry that this one is an instance (`DW_AT_abstract_origin`) or the definition (`DW_AT_specification`) of.
fn origin<'a>(unit: &Unit<'a>, entry: &Entry<'a>) -> gimli::Result<Option<Entry<'a>>> {
    for at in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(AttributeValue::UnitRef(off)) = entry.attr_value(at) {
            return Ok(Some(unit.entry(off)?));
        }
    }
    Ok(None)
}
