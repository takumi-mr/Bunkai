//! Where the variables of a WebAssembly function are (`DW_OP_WASM_location`).

use super::{Dwarf, Entry, R, Unit, name_of, type_id};
use gimli::{AttributeValue, Operation};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmPlace {
    /// a local of the function, the parameters first
    Local(u32),
    /// this far into the stack frame in linear memory
    Frame(u64),
}

#[derive(Debug, Clone)]
pub struct WasmVariable {
    pub name: String,
    pub ty: Option<usize>,
    pub place: WasmPlace,
    pub param: bool,
    /// the debug information only says where it is for a part of its scope
    pub partial: bool,
    /// declared in a block of the function: its local can hold something else outside of it
    pub nested: bool,
}

/// The variables of the subprogram at `entry` that stay in one place. Nothing when it is not
/// a function of WebAssembly. Those of inlined functions are left out.
pub(super) fn variables<'a>(
    dwarf: &Dwarf<'a>,
    unit: &Unit<'a>,
    entry: &Entry<'a>,
) -> gimli::Result<Vec<WasmVariable>> {
    let mut out = Vec::new();
    // Offsets are from the frame base, which has to be the local that holds the bottom of the
    // frame: a function that only uses the stack pointer as it is has no frame of its own.
    let framed = match entry.attr_value(gimli::DW_AT_frame_base) {
        Some(AttributeValue::Exprloc(base)) => match base.operations(unit.encoding()).next()? {
            Some(Operation::WasmLocal { .. }) => true,
            Some(Operation::WasmGlobal { .. }) => false,
            _ => return Ok(out),
        },
        _ => return Ok(out),
    };
    let mut tree = unit.entries_tree(Some(entry.offset()))?;
    collect(dwarf, unit, tree.root()?, framed, 0, &mut out)?;
    Ok(out)
}

fn collect<'a>(
    dwarf: &Dwarf<'a>,
    unit: &Unit<'a>,
    node: gimli::EntriesTreeNode<R<'a>>,
    framed: bool,
    depth: u32,
    out: &mut Vec<WasmVariable>,
) -> gimli::Result<()> {
    let mut children = node.children();
    while let Some(child) = children.next()? {
        let entry = child.entry().clone();
        let param = entry.tag() == gimli::DW_TAG_formal_parameter;
        if (param || entry.tag() == gimli::DW_TAG_variable)
            && let Some(place) = place(dwarf, unit, &entry, param)?
            && (framed || matches!(place, WasmPlace::Local(_)))
            && let Some(name) = name_of(dwarf, unit, &entry, 0)?
        {
            let partial = !matches!(
                entry.attr_value(gimli::DW_AT_location),
                Some(AttributeValue::Exprloc(_))
            );
            out.push(WasmVariable {
                partial,
                name,
                ty: type_id(unit, &entry),
                place,
                param,
                nested: depth > 0,
            });
        }
        if entry.tag() == gimli::DW_TAG_lexical_block && depth < 32 {
            collect(dwarf, unit, child, framed, depth + 1, out)?;
        }
    }
    Ok(())
}

fn place<'a>(
    dwarf: &Dwarf<'a>,
    unit: &Unit<'a>,
    entry: &Entry<'a>,
    param: bool,
) -> gimli::Result<Option<WasmPlace>> {
    let Some(location) = entry.attr_value(gimli::DW_AT_location) else {
        return Ok(None);
    };
    if let AttributeValue::Exprloc(expression) = location {
        return single(unit, expression);
    }
    // A list of places. A parameter arrives in its local, so it is the local's name as long as
    // the list never says otherwise; a variable can be elsewhere outside of the list.
    let Some(mut list) = dwarf.attr_locations(unit, location)? else {
        return Ok(None);
    };
    let mut found = None;
    while let Some(range) = list.next()? {
        let place = single(unit, range.data)?;
        if !param
            || !matches!(place, Some(WasmPlace::Local(_)))
            || found.is_some_and(|f| Some(f) != place)
        {
            return Ok(None);
        }
        found = place;
    }
    Ok(found)
}

/// `DW_OP_fbreg`, or a local whose value is the variable.
fn single<'a>(
    unit: &Unit<'a>,
    expression: gimli::Expression<R<'a>>,
) -> gimli::Result<Option<WasmPlace>> {
    let mut operations = expression.operations(unit.encoding());
    let first = operations.next()?;
    let second = operations.next()?;
    Ok(match (first, second) {
        (Some(Operation::FrameOffset { offset }), None) => {
            u64::try_from(offset).ok().map(WasmPlace::Frame)
        }
        (Some(Operation::WasmLocal { index }), Some(Operation::StackValue)) => {
            Some(WasmPlace::Local(index))
        }
        _ => None,
    })
}
