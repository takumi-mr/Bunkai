//! Java class files and JAR archives.
//!
//! Neither has an address space, so the loader builds one: the bytecode of every
//! method (`.text`), the string constants (`.strings`), and a four byte slot for
//! each field (`.fields`), class (`.classes`) and member defined elsewhere
//! (`.imports`) that is referred to. [`Binary::data`] is that image.

use super::empty;
use crate::arch::jvm::{self, Bootstrap, BootstrapArg, Constant, JvmImage, Local, Method, Value};
use crate::loader::*;
use crate::plugin::{LoaderPlugin, PluginInfo, PluginKind};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Cursor, Read};
use std::sync::Arc;

const CLASS_MAGIC: [u8; 4] = [0xca, 0xfe, 0xba, 0xbe];
/// The first major version; a Mach-O fat header has its (small) slice count there.
const FIRST_VERSION: u32 = 45;
const ZIP_MAGIC: [u8; 4] = *b"PK\x03\x04";
const JMOD_MAGIC: [u8; 4] = *b"JM\x01\x00";
const MAX_NESTING: usize = 4;
/// Limit on the unpacked classes of an archive, against decompression bombs.
const MAX_UNPACKED: u64 = 512 << 20;
pub(super) const PAGE: u64 = 0x1000;
pub(super) const SLOT: u64 = 4;

const ACC_PUBLIC: u16 = 0x0001;
const ACC_STATIC: u16 = 0x0008;

/// Is this a class file (and not a Mach-O universal binary)?
pub fn is_class(data: &[u8]) -> bool {
    data.starts_with(&CLASS_MAGIC)
        && data
            .get(4..8)
            .is_some_and(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]) >= FIRST_VERSION)
}

pub struct ClassLoader;

impl LoaderPlugin for ClassLoader {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Loader, "class", "Java class files")
    }
    fn probe(&self, data: &[u8]) -> bool {
        is_class(data)
    }
    fn load(&self, path: &str, data: &[u8]) -> Result<Binary, LoadError> {
        build(path, Format::Class, vec![Class::parse(data)?], None)
    }
}

pub struct JarLoader;

impl LoaderPlugin for JarLoader {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Loader, "jar", "JAR (zip) archives of classes")
    }
    fn probe(&self, data: &[u8]) -> bool {
        data.strip_prefix(&JMOD_MAGIC)
            .unwrap_or(data)
            .starts_with(&ZIP_MAGIC)
    }
    fn load(&self, path: &str, data: &[u8]) -> Result<Binary, LoadError> {
        let mut archive = Archive {
            left: MAX_UNPACKED,
            classes: vec![],
            seen: HashSet::new(),
            main: None,
        };
        let payload = data.strip_prefix(&JMOD_MAGIC);
        archive.collect(payload.unwrap_or(data), 0, payload.is_some())?;
        if archive.classes.is_empty() {
            return Err(LoadError("the archive has no readable .class file".into()));
        }
        build(path, Format::Jar, archive.classes, archive.main)
    }
}

struct Archive {
    left: u64,
    classes: Vec<Class>,
    seen: HashSet<String>,
    main: Option<String>,
}

impl Archive {
    fn collect(&mut self, data: &[u8], depth: usize, jmod: bool) -> Result<(), LoadError> {
        let bad = |e: &dyn std::fmt::Display| LoadError(format!("bad archive: {e}"));
        let mut zip = match zip::ZipArchive::new(Cursor::new(data)) {
            Ok(zip) => zip,
            Err(_) if depth != 0 => return Ok(()),
            Err(e) => return Err(bad(&e)),
        };
        let mut names: Vec<String> = zip
            .file_names()
            .filter_map(Result::ok)
            .map(|n| n.into_owned())
            .collect();
        names.sort();
        // Count inner archive bytes as well as extracted classes against one limit.
        let mut read = |name: &str, left: &mut u64| -> Result<Vec<u8>, LoadError> {
            let mut out = vec![];
            let entry = zip.by_name(name).map_err(|e| bad(&e))?;
            entry
                .take(*left + 1)
                .read_to_end(&mut out)
                .map_err(|e| bad(&e))?;
            *left = left
                .checked_sub(out.len() as u64)
                .ok_or_else(|| LoadError("archive unpacks to too much data".into()))?;
            Ok(out)
        };
        if depth == 0 && !jmod && names.iter().any(|n| n == "META-INF/MANIFEST.MF") {
            let manifest = read("META-INF/MANIFEST.MF", &mut self.left)?;
            self.main = String::from_utf8_lossy(&manifest)
                .lines()
                .find_map(|l| l.strip_prefix("Main-Class:"))
                .map(|c| c.trim().replace('.', "/"));
        }
        // Application classes take precedence over bundled library copies.
        for name in names.iter().filter(|n| {
            n.ends_with(".class")
                && !n.starts_with("META-INF/")
                && (!jmod || n.starts_with("classes/"))
        }) {
            if let Ok(class) = Class::parse(&read(name, &mut self.left)?)
                && self.seen.insert(class.name().to_string())
            {
                self.classes.push(class);
            }
        }
        if !jmod && depth < MAX_NESTING {
            for name in names
                .iter()
                .filter(|n| n.ends_with(".jar") && !n.starts_with("META-INF/versions/"))
            {
                let nested = read(name, &mut self.left)?;
                if nested.starts_with(&ZIP_MAGIC) {
                    self.collect(&nested, depth + 1, false)?;
                }
            }
        }
        if depth == 0 && self.classes.is_empty() && names.iter().any(|n| n == "AndroidManifest.xml")
        {
            return Err(LoadError("this is an Android package (APK): DEX is not supported yet; bunkai apk lists its contents and manifest".into()));
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ class files

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], LoadError> {
        let (head, rest) = self
            .data
            .split_at_checked(n)
            .ok_or_else(|| LoadError("truncated class file".into()))?;
        self.data = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, LoadError> {
        Ok(self.bytes(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, LoadError> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, LoadError> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, LoadError> {
        Ok(u64::from(self.u32()?) << 32 | u64::from(self.u32()?))
    }
}

/// Class files store strings as "modified UTF-8": NUL takes two bytes and
/// characters beyond the BMP are two encoded surrogates.
fn modified_utf8(b: &[u8]) -> String {
    let mut units = Vec::with_capacity(b.len());
    let mut i = 0;
    let tail = |i: usize| u16::from(b.get(i).copied().unwrap_or(0) & 0x3f);
    while i < b.len() {
        let c = u16::from(b[i]);
        let (unit, n) = match c >> 4 {
            0xc | 0xd => ((c & 0x1f) << 6 | tail(i + 1), 2),
            0xe => ((c & 0x0f) << 12 | tail(i + 1) << 6 | tail(i + 2), 3),
            _ => (c, 1),
        };
        units.push(unit);
        i += n;
    }
    String::from_utf16_lossy(&units)
}

enum Pool {
    Utf8(String),
    Number(Value),
    Class(u16),
    Str(u16),
    /// field or (interface) method: class, name and type
    Member {
        field: bool,
        class: u16,
        name_and_type: u16,
    },
    NameAndType(u16, u16),
    /// bootstrap method index, name and type
    InvokeDynamic(u16, u16),
    /// kind, member
    MethodHandle(u8, u16),
    Other,
}

struct Member {
    access: u16,
    name: String,
    descriptor: String,
    code: Option<Code>,
    parameters: Vec<u16>,
    exceptions: Vec<u16>,
}

struct Code {
    bytes: Vec<u8>,
    /// start, end, handler offsets and the pool index of the caught class
    handlers: Vec<(u16, u16, u16, u16)>,
    /// start, length, name, descriptor, slot of the `LocalVariableTable`
    locals: Vec<(u16, u16, u16, u16, u16)>,
}

struct Class {
    pool: Vec<Pool>,
    access: u16,
    this: u16,
    parents: Vec<u16>,
    fields: Vec<Member>,
    methods: Vec<Member>,
    /// method handle and arguments (pool indices) of each bootstrap method
    bootstraps: Vec<(u16, Vec<u16>)>,
}

impl Class {
    fn parse(data: &[u8]) -> Result<Class, LoadError> {
        if !is_class(data) {
            return Err(LoadError("not a class file".into()));
        }
        let mut r = Reader { data: &data[8..] };
        let count = r.u16()?;
        let mut pool = vec![Pool::Other];
        while pool.len() < usize::from(count) {
            let mut wide = false;
            let entry = match r.u8()? {
                1 => {
                    let n = r.u16()?;
                    Pool::Utf8(modified_utf8(r.bytes(n.into())?))
                }
                3 => Pool::Number(Value::Int(r.u32()? as i32)),
                4 => Pool::Number(Value::Float(f32::from_bits(r.u32()?))),
                5 => {
                    wide = true;
                    Pool::Number(Value::Long(r.u64()? as i64))
                }
                6 => {
                    wide = true;
                    Pool::Number(Value::Double(f64::from_bits(r.u64()?)))
                }
                7 => Pool::Class(r.u16()?),
                8 => Pool::Str(r.u16()?),
                tag @ 9..=11 => Pool::Member {
                    field: tag == 9,
                    class: r.u16()?,
                    name_and_type: r.u16()?,
                },
                12 => Pool::NameAndType(r.u16()?, r.u16()?),
                15 => Pool::MethodHandle(r.u8()?, r.u16()?),
                16 | 19 | 20 => {
                    r.u16()?;
                    Pool::Other
                }
                17 => {
                    r.u32()?;
                    Pool::Other
                }
                18 => Pool::InvokeDynamic(r.u16()?, r.u16()?),
                tag => return Err(LoadError(format!("unknown constant pool tag {tag}"))),
            };
            pool.push(entry);
            // longs and doubles take two entries
            if wide {
                pool.push(Pool::Other);
            }
        }
        let access = r.u16()?;
        let this = r.u16()?;
        let mut parents = vec![r.u16()?];
        for _ in 0..r.u16()? {
            parents.push(r.u16()?);
        }
        let mut class = Class {
            pool,
            access,
            this,
            parents,
            fields: vec![],
            methods: vec![],
            bootstraps: vec![],
        };
        class.fields = class.members(&mut r)?;
        class.methods = class.members(&mut r)?;
        for _ in 0..r.u16()? {
            let name = r.u16()?;
            let len = r.u32()?;
            let body = r.bytes(len as usize)?;
            if class.utf8(name) == "BootstrapMethods" {
                let mut r = Reader { data: body };
                for _ in 0..r.u16()? {
                    let handle = r.u16()?;
                    let mut args = vec![];
                    for _ in 0..r.u16()? {
                        args.push(r.u16()?);
                    }
                    class.bootstraps.push((handle, args));
                }
            }
        }
        Ok(class)
    }

    fn members(&self, r: &mut Reader) -> Result<Vec<Member>, LoadError> {
        let mut out = vec![];
        for _ in 0..r.u16()? {
            let mut member = Member {
                access: r.u16()?,
                name: self.utf8(r.u16()?).to_string(),
                descriptor: self.utf8(r.u16()?).to_string(),
                code: None,
                parameters: vec![],
                exceptions: vec![],
            };
            for _ in 0..r.u16()? {
                let name = r.u16()?;
                let len = r.u32()?;
                let body = r.bytes(len as usize)?;
                let mut attr = Reader { data: body };
                match self.utf8(name) {
                    "Code" => member.code = Some(self.code(body)?),
                    "MethodParameters" => {
                        for _ in 0..attr.u8()? {
                            member.parameters.push(attr.u16()?);
                            attr.u16()?; // access flags
                        }
                    }
                    "Exceptions" => {
                        for _ in 0..attr.u16()? {
                            member.exceptions.push(attr.u16()?);
                        }
                    }
                    _ => {}
                }
            }
            out.push(member);
        }
        Ok(out)
    }

    fn utf8(&self, i: u16) -> &str {
        match self.pool.get(usize::from(i)) {
            Some(Pool::Utf8(s)) => s,
            _ => "?",
        }
    }

    /// Internal name (`java/lang/String`) of a class entry.
    fn class_name(&self, i: u16) -> Option<&str> {
        match self.pool.get(usize::from(i)) {
            Some(Pool::Class(n)) => Some(self.utf8(*n)),
            _ => None,
        }
    }

    fn name_and_type(&self, i: u16) -> (&str, &str) {
        match self.pool.get(usize::from(i)) {
            Some(Pool::NameAndType(n, t)) => (self.utf8(*n), self.utf8(*t)),
            _ => ("?", "?"),
        }
    }

    fn name(&self) -> &str {
        self.class_name(self.this).unwrap_or("?")
    }

    fn member(&self, i: u16) -> Option<jvm::Member> {
        let Some(Pool::Member {
            class,
            name_and_type,
            ..
        }) = self.pool.get(usize::from(i))
        else {
            return None;
        };
        let (name, descriptor) = self.name_and_type(*name_and_type);
        Some(jvm::Member {
            class: self.class_name(*class)?.to_string(),
            name: name.to_string(),
            descriptor: descriptor.to_string(),
        })
    }

    fn bootstrap(&self, i: u16) -> Option<Bootstrap> {
        /// `REF_newInvokeSpecial`
        const NEW: u8 = 8;
        let handle = |i: u16| match self.pool.get(usize::from(i)) {
            Some(Pool::MethodHandle(kind, member)) => Some((self.member(*member)?, *kind == NEW)),
            _ => None,
        };
        let (method, args) = self.bootstraps.get(usize::from(i))?;
        Some(Bootstrap {
            method: handle(*method)?.0,
            args: args
                .iter()
                .map(|&a| match self.pool.get(usize::from(a)) {
                    Some(Pool::Str(s)) => BootstrapArg::String(self.utf8(*s).to_string()),
                    _ => handle(a)
                        .map_or(BootstrapArg::Other, |(m, new)| BootstrapArg::Handle(m, new)),
                })
                .collect(),
        })
    }

    fn code(&self, body: &[u8]) -> Result<Code, LoadError> {
        let mut r = Reader { data: body };
        r.u32()?; // max stack and locals
        let len = r.u32()?;
        let bytes = r.bytes(len as usize)?.to_vec();
        let mut handlers = vec![];
        for _ in 0..r.u16()? {
            handlers.push((r.u16()?, r.u16()?, r.u16()?, r.u16()?));
        }
        let mut locals = vec![];
        for _ in 0..r.u16()? {
            let name = r.u16()?;
            let len = r.u32()?;
            let body = r.bytes(len as usize)?;
            if self.utf8(name) == "LocalVariableTable" {
                let mut r = Reader { data: body };
                for _ in 0..r.u16()? {
                    locals.push((r.u16()?, r.u16()?, r.u16()?, r.u16()?, r.u16()?));
                }
            }
        }
        Ok(Code {
            bytes,
            handlers,
            locals,
        })
    }
}

// ------------------------------------------------------------------ names

pub(super) fn dotted(internal: &str) -> String {
    internal.replace('/', ".")
}

/// Short names of the parameter types of a method descriptor: `int,String[]`.
pub(super) fn parameters(descriptor: &str) -> String {
    let mut out = vec![];
    let mut dims = 0;
    let mut chars = descriptor.trim_start_matches('(').chars();
    while let Some(c) = chars.next() {
        let name = match c {
            ')' => break,
            '[' => {
                dims += 1;
                continue;
            }
            'B' => "byte".into(),
            'C' => "char".into(),
            'D' => "double".into(),
            'F' => "float".into(),
            'I' => "int".into(),
            'J' => "long".into(),
            'S' => "short".into(),
            'Z' => "boolean".into(),
            'L' => {
                let full: String = chars.by_ref().take_while(|&c| c != ';').collect();
                full.rsplit('/').next().unwrap_or("?").to_string()
            }
            _ => "?".to_string(),
        };
        out.push(name + &"[]".repeat(dims));
        dims = 0;
    }
    out.join(",")
}

/// Method names that need their parameter types to be told apart.
struct Overloads(HashMap<(String, String), BTreeSet<String>>);

impl Overloads {
    fn collect(classes: &[Class]) -> Overloads {
        let mut seen: HashMap<(String, String), BTreeSet<String>> = HashMap::new();
        let mut add = |class: &str, name: &str, descriptor: &str| {
            seen.entry((class.into(), name.into()))
                .or_default()
                .insert(parameters(descriptor));
        };
        for c in classes {
            for m in &c.methods {
                add(c.name(), &m.name, &m.descriptor);
            }
            for p in &c.pool {
                if let Pool::Member {
                    field: false,
                    class,
                    name_and_type,
                } = p
                    && let Some(owner) = c.class_name(*class)
                {
                    let (name, descriptor) = c.name_and_type(*name_and_type);
                    add(owner, name, descriptor);
                }
            }
        }
        Overloads(seen)
    }

    fn method(&self, class: &str, name: &str, descriptor: &str) -> String {
        let overloaded = self
            .0
            .get(&(class.into(), name.into()))
            .is_some_and(|s| s.len() > 1);
        if overloaded {
            format!("{}.{name}({})", dotted(class), parameters(descriptor))
        } else {
            format!("{}.{name}", dotted(class))
        }
    }
}

// ------------------------------------------------------------------ the image

/// A section of equally sized slots, one per name.
#[derive(Default)]
pub(super) struct Slots {
    pub(super) base: u64,
    pub(super) names: Vec<String>,
    index: HashMap<String, u64>,
}

impl Slots {
    pub(super) fn get(&mut self, key: &str, name: impl FnOnce() -> String) -> u64 {
        if let Some(&a) = self.index.get(key) {
            return a;
        }
        let a = self.base + SLOT * self.names.len() as u64;
        self.names.push(name());
        self.index.insert(key.to_string(), a);
        a
    }
}

pub(super) fn page_after(addr: u64) -> u64 {
    (addr + 1).next_multiple_of(PAGE)
}

struct Builder<'a> {
    classes: &'a [Class],
    by_name: HashMap<&'a str, usize>,
    /// `class name descriptor` -> address of the code
    code: HashMap<String, u64>,
}

impl Builder<'_> {
    /// The class that declares a member, looking at `class` and then its parents.
    fn declaring(&self, class: &str, found: &dyn Fn(&Class) -> bool) -> Option<usize> {
        let mut queue = vec![class];
        let mut seen = HashSet::new();
        while let Some(name) = queue.pop() {
            if !seen.insert(name) {
                continue;
            }
            let Some(&k) = self.by_name.get(name) else {
                continue;
            };
            let c = &self.classes[k];
            if found(c) {
                return Some(k);
            }
            queue.extend(c.parents.iter().rev().filter_map(|&p| c.class_name(p)));
        }
        None
    }
}

fn build(
    path: &str,
    format: Format,
    classes: Vec<Class>,
    main: Option<String>,
) -> Result<Binary, LoadError> {
    let mut b = empty(path, format, Arch::Jvm, Endian::Big, 32, 0);
    let overloads = Overloads::collect(&classes);
    let mut image = vec![];
    let mut jvm = JvmImage::default();
    let mut builder = Builder {
        classes: &classes,
        by_name: classes
            .iter()
            .enumerate()
            .map(|(k, c)| (c.name(), k))
            .collect(),
        code: HashMap::new(),
    };

    // the code of all methods
    let text = PAGE;
    let mut at = text;
    for (k, c) in classes.iter().enumerate() {
        for m in &c.methods {
            let Some(code) = m.code.as_ref().filter(|c| !c.bytes.is_empty()) else {
                continue;
            };
            let start = at;
            let end = start + code.bytes.len() as u64;
            image.resize((start - text) as usize, 0);
            image.extend_from_slice(&code.bytes);
            at = end.next_multiple_of(SLOT);
            jvm.methods.push(Method {
                start,
                end,
                pool: k,
                class: c.name().to_string(),
                super_class: c
                    .parents
                    .first()
                    .and_then(|&p| c.class_name(p))
                    .map(str::to_string),
                name: m.name.clone(),
                descriptor: m.descriptor.clone(),
                flags: m.access,
                parameter_names: m
                    .parameters
                    .iter()
                    .map(|&i| match c.pool.get(usize::from(i)) {
                        Some(Pool::Utf8(s)) if !s.is_empty() => Some(s.clone()),
                        _ => None,
                    })
                    .collect(),
                exceptions: m
                    .exceptions
                    .iter()
                    .filter_map(|&i| c.class_name(i).map(str::to_owned))
                    .collect(),
                locals: code
                    .locals
                    .iter()
                    .map(|&(start, length, name, descriptor, slot)| Local {
                        start,
                        length,
                        slot,
                        name: c.utf8(name).to_string(),
                        descriptor: c.utf8(descriptor).to_string(),
                    })
                    .collect(),
            });
            let name = overloads.method(c.name(), &m.name, &m.descriptor);
            builder
                .code
                .insert(format!("{} {} {}", c.name(), m.name, m.descriptor), start);
            b.symbols.push(Symbol {
                name: name.clone(),
                addr: start,
                size: end - start,
                kind: SymbolKind::Function,
            });
            if c.access & ACC_PUBLIC != 0 && m.access & ACC_PUBLIC != 0 {
                b.exports.push(Export {
                    name,
                    addr: start,
                    forwarder: None,
                });
            }
            let is_main = m.access & ACC_STATIC != 0
                && m.name == "main"
                && m.descriptor == "([Ljava/lang/String;)V";
            if is_main && (b.info.entry == 0 || main.as_deref() == Some(c.name())) {
                b.info.entry = start;
            }
        }
    }
    let text_end = text + image.len() as u64;

    // string constants
    let strings_base = page_after(text_end);
    let mut strings = vec![];
    let mut string_at: HashMap<&str, u64> = HashMap::new();
    for c in &classes {
        for p in &c.pool {
            let Pool::Str(i) = p else { continue };
            string_at.entry(c.utf8(*i)).or_insert_with(|| {
                let a = strings_base + strings.len() as u64;
                // the terminator separates the entries
                strings.extend_from_slice(c.utf8(*i).replace('\0', "\\0").as_bytes());
                strings.push(0);
                a
            });
        }
    }

    // slots: fields, classes and what lives elsewhere
    let mut slots = [Slots::default(), Slots::default(), Slots::default()];
    let members: usize = classes.iter().map(|c| c.pool.len() + c.fields.len()).sum();
    let span = page_after(members as u64 * SLOT);
    let first = page_after(strings_base + strings.len() as u64);
    for (k, s) in slots.iter_mut().enumerate() {
        s.base = first + span * k as u64;
    }
    let [fields, types, imports] = &mut slots;
    let mut libraries: BTreeMap<u64, String> = BTreeMap::new();
    for c in &classes {
        for f in &c.fields {
            let name = format!("{}.{}", dotted(c.name()), f.name);
            fields.get(&name.clone(), || name);
        }
    }

    // where a method is: its code, or a slot for what lives elsewhere
    let method_slot = |imports: &mut Slots,
                       libraries: &mut BTreeMap<u64, String>,
                       owner: &str,
                       name: &str,
                       descriptor: &str|
     -> u64 {
        let key = |class: &str| format!("{class} {name} {descriptor}");
        let declares = |c: &Class| {
            c.methods
                .iter()
                .any(|m| m.name == name && m.descriptor == descriptor)
        };
        let defined = builder
            .declaring(owner, &declares)
            .and_then(|k| builder.code.get(&key(classes[k].name())));
        match defined {
            Some(&a) => a,
            // library, abstract and native methods
            None => {
                let a = imports.get(&key(owner), || overloads.method(owner, name, descriptor));
                libraries.entry(a).or_insert_with(|| dotted(owner));
                a
            }
        }
    };

    for c in &classes {
        let mut pool = HashMap::new();
        for (i, p) in c.pool.iter().enumerate() {
            let constant = match p {
                Pool::Number(n) => Constant {
                    text: match n {
                        Value::Int(v) => v.to_string(),
                        Value::Long(v) => format!("{v}L"),
                        Value::Float(v) => format!("{v:?}f"),
                        Value::Double(v) => format!("{v:?}"),
                        _ => String::new(),
                    },
                    addr: None,
                    reference: None,
                    value: n.clone(),
                },
                Pool::Str(s) => Constant {
                    text: String::new(),
                    addr: string_at.get(c.utf8(*s)).copied(),
                    reference: None,
                    value: Value::String(c.utf8(*s).to_string()),
                },
                Pool::Class(n) => {
                    let name = dotted(c.utf8(*n));
                    Constant {
                        text: String::new(),
                        addr: Some(types.get(&name.clone(), || name)),
                        reference: None,
                        value: Value::Class(c.utf8(*n).to_string()),
                    }
                }
                Pool::Member {
                    field,
                    class,
                    name_and_type,
                } => {
                    let Some(owner) = c.class_name(*class) else {
                        continue;
                    };
                    let (name, descriptor) = c.name_and_type(*name_and_type);
                    let addr = if *field {
                        let declares = |c: &Class| c.fields.iter().any(|f| f.name == name);
                        match builder.declaring(owner, &declares) {
                            Some(k) => {
                                let full = format!("{}.{name}", dotted(classes[k].name()));
                                fields.get(&full.clone(), || full)
                            }
                            None => {
                                let full = format!("{}.{name}", dotted(owner));
                                let a = imports.get(&full.clone(), || full);
                                libraries.entry(a).or_insert_with(|| dotted(owner));
                                a
                            }
                        }
                    } else {
                        method_slot(imports, &mut libraries, owner, name, descriptor)
                    };
                    let member = jvm::Member {
                        class: owner.to_string(),
                        name: name.to_string(),
                        descriptor: descriptor.to_string(),
                    };
                    Constant {
                        text: String::new(),
                        addr: Some(addr),
                        reference: None,
                        value: if *field {
                            Value::Field(member)
                        } else {
                            Value::Method(member)
                        },
                    }
                }
                Pool::InvokeDynamic(bootstrap, nt) => {
                    let (name, descriptor) = c.name_and_type(*nt);
                    let bootstrap = c.bootstrap(*bootstrap);
                    // a lambda or method reference: the method that is its body
                    let reference = match &bootstrap {
                        Some(jvm::Bootstrap { method, args })
                            if method.class == "java/lang/invoke/LambdaMetafactory" =>
                        {
                            match args.get(1) {
                                Some(BootstrapArg::Handle(m, _)) => Some(method_slot(
                                    imports,
                                    &mut libraries,
                                    &m.class,
                                    &m.name,
                                    &m.descriptor,
                                )),
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                    Constant {
                        text: format!("{name}({})", parameters(descriptor)),
                        addr: None,
                        reference,
                        value: Value::Dynamic {
                            name: name.to_string(),
                            descriptor: descriptor.to_string(),
                            bootstrap,
                        },
                    }
                }
                _ => continue,
            };
            pool.insert(i as u16, constant);
        }
        jvm.pools.push(pool);
    }

    // exception handlers, in the order the methods were laid out
    let mut methods = jvm.methods.iter();
    for c in &classes {
        for code in c.methods.iter().filter_map(|m| m.code.as_ref()) {
            if code.bytes.is_empty() {
                continue;
            }
            let Some(m) = methods.next() else { break };
            for &(from, to, handler, class) in &code.handlers {
                let [from, to, handler] = [from, to, handler].map(|o| m.start + u64::from(o));
                if from < to && to <= m.end && handler < m.end {
                    b.handlers.push(Handler {
                        start: from,
                        end: to,
                        target: handler,
                        catch: c.class_name(class).map(dotted),
                    });
                }
            }
        }
    }
    b.handlers.sort_by_key(|h| h.start);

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
    section(".strings", strings_base, &strings, false, &mut data);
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
    b.jvm = Some(Arc::new(jvm));
    Ok(b)
}
