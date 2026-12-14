use super::{Dwarf, Entry, R, Unit, name_of, type_ref};
use gimli::{AttributeValue, DebugInfoOffset, UnitHeader};

#[derive(Debug, Clone)]
pub struct ZigSignature {
    pub name: String,
    pub params: Vec<(String, Option<String>)>,
    pub result: Option<String>,
}

pub(super) fn produced_by_zig(dwarf: &Dwarf<'_>, unit: &Unit<'_>, entry: &Entry<'_>) -> bool {
    entry
        .attr_value(gimli::DW_AT_producer)
        .and_then(|producer| dwarf.attr_string(unit, producer).ok())
        .is_some_and(|producer| producer.slice().starts_with(b"zig "))
}

pub(super) struct Types<'d, 'a> {
    dwarf: &'d Dwarf<'a>,
    starts: Vec<usize>,
}

#[derive(Debug)]
pub(super) struct SourceType {
    name: String,
    is_slice: bool,
    is_error_union: bool,
}

impl<'d, 'a> Types<'d, 'a> {
    pub(super) fn new(dwarf: &'d Dwarf<'a>, headers: &[UnitHeader<R<'a>>]) -> Option<Self> {
        let starts: Vec<_> = headers.iter().map(|header| header.offset().0).collect();
        (!starts.is_empty()).then_some(Self { dwarf, starts })
    }

    pub(super) fn of(&self, unit: &Unit<'a>, entry: &Entry<'a>) -> Option<SourceType> {
        match type_ref(unit, entry, 0).ok()?? {
            AttributeValue::UnitRef(offset) => self.named(unit, &unit.entry(offset).ok()?),
            AttributeValue::DebugInfoRef(offset) => {
                let index = self
                    .starts
                    .partition_point(|&start| start <= offset.0)
                    .checked_sub(1)?;
                let header = self
                    .dwarf
                    .debug_info
                    .header_from_offset(DebugInfoOffset(self.starts[index]))
                    .ok()?;
                let offset = offset.to_unit_offset(&header)?;
                let unit = self.dwarf.unit(header).ok()?;
                self.named(&unit, &unit.entry(offset).ok()?)
            }
            _ => None,
        }
    }

    fn named(&self, unit: &Unit<'a>, ty: &Entry<'a>) -> Option<SourceType> {
        let name = name_of(self.dwarf, unit, ty, 0).ok()??;
        let is_slice = ty.tag() == gimli::DW_TAG_structure_type
            && (name.starts_with("[]") || name.starts_with("[:"));
        let is_error_union = ty.tag() == gimli::DW_TAG_union_type
            && ((name.starts_with("error{") && name.contains("}!"))
                || name.starts_with("anyerror!"));
        Some(SourceType {
            name,
            is_slice,
            is_error_union,
        })
    }
}

pub(super) fn signature(
    name: &str,
    params: Vec<(String, Option<SourceType>)>,
    result: Option<SourceType>,
) -> Option<ZigSignature> {
    let relevant = |ty: &SourceType| ty.is_slice || ty.is_error_union;
    (result.as_ref().is_some_and(relevant)
        || params
            .iter()
            .any(|(_, ty)| ty.as_ref().is_some_and(relevant)))
    .then(|| ZigSignature {
        name: name.to_owned(),
        params: params
            .into_iter()
            .map(|(name, ty)| (name, ty.map(|t| t.name)))
            .collect(),
        result: result.map(|t| t.name),
    })
}
