//! Read CodeView symbols and line records from a matching native PDB.

use super::{DebugFunction, DebugInfo, DebugParam, ParamClass, SourceLine};

pub(super) fn read_pdb(
    data: &[u8],
    base: u64,
    rsds: &goblin::pe::debug::CodeviewPDB70DebugInfo<'_>,
) -> pdb::Result<Option<DebugInfo>> {
    use pdb::{FallibleIterator, SymbolData};
    let mut pdb = pdb::PDB::open(std::io::Cursor::new(data))?;
    let identity = pdb.pdb_information()?;
    let dbi = pdb.debug_information()?;
    if identity.guid.to_bytes_le() != rsds.signature
        || dbi
            .age()
            .map_or(identity.age < rsds.age, |age| age != rsds.age)
    {
        return Ok(None);
    }

    let types = pdb.type_information().ok();
    let mut finder = types.as_ref().map(|types| types.finder());
    if let (Some(types), Some(finder)) = (&types, &mut finder) {
        let mut entries = types.iter();
        while let Ok(Some(_)) = entries.next() {
            finder.update(&entries);
        }
    }
    let map = pdb.address_map()?;
    let strings = pdb.string_table().ok();
    let mut output = DebugInfo::default();
    let mut modules = dbi.modules()?;
    while let Some(module) = modules.next()? {
        let Ok(Some(info)) = pdb.module_info(&module) else {
            continue;
        };
        let Ok(mut symbols) = info.symbols() else {
            continue;
        };
        let program = info.line_program().ok();
        let mut active: Option<(u64, pdb::SymbolIndex)> = None;
        while let Ok(Some(symbol)) = symbols.next() {
            if active.is_some_and(|(_, end)| symbol.index() >= end) {
                active = None;
            }
            let parsed = symbol.parse();
            if let Ok(SymbolData::Local(param)) = &parsed
                && param.flags.isparam
                && let Some((start, _)) = active
                && let Some(function) = output.functions.get_mut(&start)
            {
                function.params.push(DebugParam {
                    name: param.name.to_string().into_owned(),
                    class: finder.as_ref().map_or(ParamClass::Other, |finder| {
                        pdb_param_class(finder, param.type_index, 0)
                    }),
                    ty: None,
                });
            }
            let Ok(SymbolData::Procedure(proc)) = parsed else {
                continue;
            };
            let Some(rva) = proc.offset.to_rva(&map) else {
                continue;
            };
            let start = base + u64::from(rva.0);
            let end = start + u64::from(proc.len);
            active = (!output.functions.contains_key(&start)).then_some((start, proc.end));
            output
                .functions
                .entry(start)
                .or_insert_with(|| DebugFunction {
                    linkage_name: None,
                    wasm_variables: Vec::new(),
                    name: proc.name.to_string().into_owned(),
                    params: Vec::new(),
                    return_type: None,
                    locals: Vec::new(),
                    frame_base: None,
                    type_table: None,
                });
            if let (Some(program), Some(strings)) = (&program, &strings) {
                let mut rows = program.lines_for_symbol(proc.offset);
                let mut previous: Option<SourceLine> = None;
                while let Ok(Some(row)) = rows.next() {
                    let Some(rva) = row.offset.to_rva(&map) else {
                        continue;
                    };
                    let addr = base + u64::from(rva.0);
                    if addr >= end {
                        break;
                    }
                    if let Some(mut line) = previous.take()
                        && line.start < addr
                    {
                        line.end = line.end.min(addr);
                        output.lines.push(line);
                    }
                    let Ok(file) = program
                        .get_file_info(row.file_index)
                        .and_then(|file| file.name.to_string_lossy(strings))
                    else {
                        continue;
                    };
                    let limit = row
                        .length
                        .map_or(end, |length| end.min(addr + u64::from(length)));
                    previous = Some(SourceLine {
                        start: addr,
                        end: limit,
                        file: file.as_ref().into(),
                        line: u64::from(row.line_start),
                    });
                }
                output
                    .lines
                    .extend(previous.filter(|line| line.start < line.end));
            }
        }
    }
    if let Ok(publics) = pdb.global_symbols() {
        let mut symbols = publics.iter();
        while let Ok(Some(symbol)) = symbols.next() {
            if let Ok(SymbolData::Public(public)) = symbol.parse()
                && public.function
                && let Some(rva) = public.offset.to_rva(&map)
            {
                output
                    .functions
                    .entry(base + u64::from(rva.0))
                    .or_insert_with(|| DebugFunction {
                        linkage_name: None,
                        wasm_variables: Vec::new(),
                        name: public.name.to_string().into_owned(),
                        params: Vec::new(),
                        return_type: None,
                        locals: Vec::new(),
                        frame_base: None,
                        type_table: None,
                    });
            }
        }
    }
    Ok(Some(output))
}

fn pdb_param_class(types: &pdb::TypeFinder<'_>, index: pdb::TypeIndex, depth: usize) -> ParamClass {
    use pdb::{PrimitiveKind::*, TypeData};
    if depth > 16 {
        return ParamClass::Other;
    }
    match types.find(index).and_then(|ty| ty.parse()) {
        Ok(TypeData::Pointer(_) | TypeData::Enumeration(_)) => ParamClass::Int,
        Ok(TypeData::Modifier(modifier)) => {
            pdb_param_class(types, modifier.underlying_type, depth + 1)
        }
        Ok(TypeData::Primitive(ty)) if ty.indirection.is_some() => ParamClass::Int,
        Ok(TypeData::Primitive(ty)) => match ty.kind {
            F32 | F64 => ParamClass::Float,
            Char | UChar | RChar | WChar | RChar16 | RChar32 | I8 | U8 | Short | UShort | I16
            | U16 | Long | ULong | I32 | U32 | Quad | UQuad | I64 | U64 | Bool8 | Bool16
            | Bool32 | Bool64 => ParamClass::Int,
            _ => ParamClass::Other,
        },
        _ => ParamClass::Other,
    }
}
