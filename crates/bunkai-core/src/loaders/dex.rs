//! Dalvik executables (`.dex`) and Android packages (`.apk`).
//!
//! Like the Java loader, this builds an address space: the bytecode of every method
//! (`.text`, two bytes per unit), the string constants (`.strings`), and a four byte slot for
//! each field (`.fields`), class (`.classes`) and member defined elsewhere (`.imports`) that
//! the code refers to. An APK puts the classes of all its `classes*.dex` together.

use super::empty;
use super::java::{PAGE, SLOT, Slots, dotted, page_after, parameters};
use crate::android;
use crate::arch::dalvik::{DexFile, DexImage, DexMethod};
use crate::dex::{self, Dex, RefKind};
use crate::loader::*;
use crate::plugin::{LoaderPlugin, PluginInfo, PluginKind};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

pub struct DexLoader;

impl LoaderPlugin for DexLoader {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Loader, "dex", "Dalvik executables")
    }
    fn probe(&self, data: &[u8]) -> bool {
        dex::is_dex(data)
    }
    fn load(&self, path: &str, data: &[u8]) -> Result<Binary, LoadError> {
        let d = Dex::parse(data).map_err(LoadError)?;
        build(path, Format::Dex, vec![("classes.dex".into(), d)])
    }
}

pub struct ApkLoader;

impl LoaderPlugin for ApkLoader {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Loader, "apk", "Android packages (APK)")
    }
    fn probe(&self, data: &[u8]) -> bool {
        android::is_apk(data)
    }
    fn load(&self, path: &str, data: &[u8]) -> Result<Binary, LoadError> {
        let report = android::inspect(data).map_err(LoadError)?;
        let mut files = vec![];
        for e in report
            .entries
            .iter()
            .filter(|e| e.kind == android::EntryKind::Dex)
        {
            let bytes = android::extract(data, &e.name).map_err(LoadError)?;
            let d = Dex::parse(&bytes).map_err(|m| LoadError(format!("{}: {m}", e.name)))?;
            files.push((e.name.clone(), d));
        }
        if files.is_empty() {
            return Err(LoadError("the package has no classes*.dex".into()));
        }
        // classes.dex, classes2.dex, ... in the order Android loads them
        files.sort_by_key(|(n, _)| {
            let k = n.trim_start_matches("classes").trim_end_matches(".dex");
            k.parse::<u32>().unwrap_or(1)
        });
        build(path, Format::Apk, files)
    }
}

/// The class a method or field of `owner` is declared in, searching the superclasses and then
/// the interfaces among the classes of the program.
struct Hierarchy<'a> {
    classes: HashMap<&'a str, &'a dex::Class>,
}

impl<'a> Hierarchy<'a> {
    fn declaring(&self, owner: &str, has: &dyn Fn(&dex::Class) -> bool) -> Option<&'a str> {
        let mut seen = vec![];
        let mut work = vec![owner];
        while let Some(name) = work.pop() {
            if seen.contains(&name) {
                continue;
            }
            seen.push(name);
            let Some(c) = self.classes.get(name) else {
                continue;
            };
            if has(c) {
                return Some(c.name.as_str());
            }
            work.extend(c.interfaces.iter().map(String::as_str));
            work.extend(c.superclass.as_deref());
        }
        None
    }
}

fn build(path: &str, format: Format, files: Vec<(String, Dex)>) -> Result<Binary, LoadError> {
    let mut b = empty(path, format, Arch::Dalvik, Endian::Little, 32, 0);
    let all: Vec<&dex::Class> = files.iter().flat_map(|(_, d)| &d.classes).collect();
    let hierarchy = Hierarchy {
        classes: all.iter().map(|c| (c.name.as_str(), *c)).collect(),
    };
    // names that several methods share are told apart by their parameters
    let mut same: HashMap<(&str, &str), usize> = HashMap::new();
    for c in &all {
        for m in &c.methods {
            *same.entry((&c.name, &m.name)).or_default() += 1;
        }
    }
    let method_name = |class: &str, name: &str, proto: &str| {
        let base = format!("{}.{name}", dotted(&dex::java_type(class)));
        if same.get(&(class, name)).is_none_or(|&n| n <= 1) {
            base
        } else {
            format!("{base}({})", parameters(proto))
        }
    };

    // the code of all methods
    let text = PAGE;
    let mut image = vec![];
    let mut at = text;
    let mut dex_image = DexImage::default();
    let mut defined: HashMap<(String, String, String), u64> = HashMap::new();
    let mut starts: Vec<Vec<Option<u64>>> = vec![];
    for (k, (_, d)) in files.iter().enumerate() {
        for c in &d.classes {
            let mut row = vec![];
            for m in &c.methods {
                let code = d.code(m);
                if code.is_empty() {
                    row.push(None);
                    continue;
                }
                let start = at;
                let end = start + code.len() as u64 * 2;
                image.resize((start - text) as usize, 0);
                image.extend(code.iter().flat_map(|u| u.to_le_bytes()));
                at = end.next_multiple_of(SLOT);
                row.push(Some(start));
                defined
                    .entry((c.name.clone(), m.name.clone(), m.proto.clone()))
                    .or_insert(start);
                let name = method_name(&c.name, &m.name, &m.proto);
                b.symbols.push(Symbol {
                    name,
                    addr: start,
                    size: end - start,
                    kind: SymbolKind::Function,
                });
                dex_image.methods.push(DexMethod {
                    start,
                    end,
                    file: k,
                    class: c.name.clone(),
                    name: m.name.clone(),
                    proto: m.proto.clone(),
                    flags: m.access,
                    registers: m.registers,
                    ins: m.ins,
                    code_off: m.code_off.unwrap_or(0),
                    source: c.source_file.as_deref().map(Arc::from),
                    annotations: m.annotations.clone(),
                });
            }
            starts.push(row);
        }
    }
    let text_end = text + image.len() as u64;

    // what the code refers to
    let mut strings_data: Vec<u8> = vec![];
    let strings_base = page_after(text_end);
    let mut string_at: HashMap<String, u64> = HashMap::new();
    let mut slots = [Slots::default(), Slots::default(), Slots::default()];
    // the strings come first, so their size is known before the slots are placed
    let mut per_file_refs: Vec<Vec<(RefKind, u32)>> = vec![];
    for (_, d) in &files {
        let mut refs = vec![];
        for c in &d.classes {
            for m in &c.methods {
                refs.extend(dex::scan_refs(&d.code(m)));
            }
        }
        // a lambda's body is reached through its call site
        let bodies: Vec<_> = refs
            .iter()
            .filter(|&&(k, _)| k == RefKind::CallSite)
            .filter_map(|&(_, i)| d.call_site(i)?.implementation()?.method)
            .map(|m| (RefKind::Method, m))
            .collect();
        refs.extend(bodies);
        refs.sort_unstable_by_key(|&(k, i)| (k as u8, i));
        refs.dedup();
        for &(kind, idx) in &refs {
            if kind == RefKind::String
                && let Some(s) = d.string(idx)
            {
                string_at.entry(s.clone()).or_insert_with(|| {
                    let a = strings_base + strings_data.len() as u64;
                    strings_data.extend_from_slice(s.replace('\0', "\\0").as_bytes());
                    strings_data.push(0);
                    a
                });
            }
        }
        per_file_refs.push(refs);
    }
    let members: usize = per_file_refs.iter().map(Vec::len).sum::<usize>()
        + all.iter().map(|c| c.fields.len()).sum::<usize>();
    let span = page_after(members as u64 * SLOT);
    let first = page_after(strings_base + strings_data.len() as u64);
    for (k, s) in slots.iter_mut().enumerate() {
        s.base = first + span * k as u64;
    }
    let [fields, types, imports] = &mut slots;
    let mut libraries: BTreeMap<u64, String> = BTreeMap::new();

    let mut addrs_all = vec![];
    for (k, (_, d)) in files.iter().enumerate() {
        let mut addrs = HashMap::new();
        for &(kind, idx) in &per_file_refs[k] {
            let addr = match kind {
                RefKind::String => d.string(idx).and_then(|s| string_at.get(&s).copied()),
                RefKind::Type => d.type_name(idx).map(|t| {
                    let n = dex::java_type(&t);
                    types.get(&n.clone(), || n)
                }),
                RefKind::Field => d.field_parts(idx).map(|(class, f, _)| {
                    let has = |c: &dex::Class| c.fields.iter().any(|x| x.name == f);
                    match hierarchy.declaring(&class, &has) {
                        Some(owner) => {
                            let full = format!("{}.{f}", dotted(&dex::java_type(owner)));
                            fields.get(&full.clone(), || full)
                        }
                        None => {
                            let full = format!("{}.{f}", dotted(&dex::java_type(&class)));
                            let a = imports.get(&full.clone(), || full);
                            libraries
                                .entry(a)
                                .or_insert_with(|| dotted(&dex::java_type(&class)));
                            a
                        }
                    }
                }),
                RefKind::Method => d.method_parts(idx).map(|(class, m, proto)| {
                    let has = |c: &dex::Class| {
                        c.methods
                            .iter()
                            .any(|x| x.name == m && x.proto == proto && x.code_off.is_some())
                    };
                    let code = hierarchy
                        .declaring(&class, &has)
                        .and_then(|o| defined.get(&(o.to_string(), m.clone(), proto.clone())));
                    match code {
                        Some(&a) => a,
                        // library, abstract and native methods
                        None => {
                            let key = format!("{class} {m} {proto}");
                            let a = imports.get(&key, || method_name(&class, &m, &proto));
                            libraries
                                .entry(a)
                                .or_insert_with(|| dotted(&dex::java_type(&class)));
                            a
                        }
                    }
                }),
                RefKind::CallSite => None,
            };
            if let Some(a) = addr {
                addrs.insert((kind, idx), a);
            }
        }
        // an `invoke-custom` stands for the method it was made to run
        for &(kind, idx) in &per_file_refs[k] {
            if kind == RefKind::CallSite
                && let Some(m) = d.call_site(idx).and_then(|c| c.implementation()?.method)
                && let Some(&a) = addrs.get(&(RefKind::Method, m))
            {
                addrs.insert((kind, idx), a);
            }
        }
        // fields the program defines get a slot even when no code uses them
        for c in &d.classes {
            for f in &c.fields {
                let full = format!("{}.{}", dotted(&dex::java_type(&c.name)), f.name);
                let slot = fields.get(&full.clone(), || full);
                let mut note: Vec<String> = f.value.iter().map(|v| format!("= {v}")).collect();
                note.extend(f.annotations.iter().cloned());
                if !note.is_empty() {
                    dex_image.notes.insert(slot, note.join(" "));
                }
            }
        }
        addrs_all.push(addrs);
    }
    dex_image.methods.sort_by_key(|m| m.start);

    // exception handlers
    let mut index = 0;
    for (_, d) in &files {
        for c in &d.classes {
            for (mi, m) in c.methods.iter().enumerate() {
                let Some(start) = starts[index][mi] else {
                    continue;
                };
                let end = start + u64::from(m.size) * 2;
                for t in d.tries(m) {
                    let from = start + u64::from(t.start) * 2;
                    let to = from + u64::from(t.len) * 2;
                    for (class, handler) in &t.handlers {
                        let target = start + u64::from(*handler) * 2;
                        if from < to && to <= end && target < end {
                            b.handlers.push(Handler {
                                start: from,
                                end: to,
                                target,
                                catch: class.as_deref().map(dex::java_type),
                            });
                        }
                    }
                }
            }
            index += 1;
        }
    }
    b.handlers.sort_by_key(|h| h.start);
    for ((name, dex), addrs) in files.into_iter().zip(addrs_all) {
        dex_image.files.push(DexFile { name, dex, addrs });
    }

    let mut section = |name: &str, addr: u64, bytes: &[u8], exec: bool, data: &mut Vec<u8>| {
        if bytes.is_empty() {
            return;
        }
        b.sections.push(Section {
            name: name.into(),
            addr,
            size: bytes.len() as u64,
            file_offset: data.len() as u64,
            file_size: bytes.len() as u64,
            read: true,
            write: false,
            exec,
        });
        data.extend_from_slice(bytes);
    };
    let mut data = vec![];
    section(".text", text, &image, true, &mut data);
    section(".strings", strings_base, &strings_data, false, &mut data);
    for (name, s) in [".fields", ".classes", ".imports"].iter().zip(&slots) {
        let zeros = vec![0; s.names.len() * SLOT as usize];
        section(name, s.base, &zeros, false, &mut data);
    }
    let [fields, types, imports] = &slots;
    for (s, kind) in [
        (fields, SymbolKind::Object),
        (types, SymbolKind::Other),
        (imports, SymbolKind::Other),
    ] {
        for (k, name) in s.names.iter().enumerate() {
            b.symbols.push(Symbol {
                name: name.clone(),
                addr: s.base + SLOT * k as u64,
                size: SLOT,
                kind,
            });
        }
    }
    for (k, name) in imports.names.iter().enumerate() {
        let slot = imports.base + SLOT * k as u64;
        b.imports.push(Import {
            name: name.clone(),
            library: libraries.get(&slot).cloned().unwrap_or_default(),
            slot,
            stub: None,
        });
    }
    b.data = data;
    b.dex = Some(Arc::new(dex_image));
    Ok(b)
}
