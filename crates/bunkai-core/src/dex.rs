//! Dalvik executables (DEX): classes, fields, methods, and a disassembler for the bytecode.
//!
//! [`Dex::parse`] reads the identifier tables and class definitions. Code is not decoded
//! until [`Dex::disassemble`] is asked for a method, so a large file stays cheap to list.

mod extra;

pub use extra::{Annotation, CallSite, DebugInfo, Handle, Local, MethodShape, Value};

use serde::Serialize;
use std::sync::OnceLock;

const NO_INDEX: u32 = 0xffff_ffff;
/// Names and lists in a file cannot be longer than the file.
const MAX_ITEMS: usize = 1 << 24;

/// Is this a DEX file (`dex\n035\0` up to version 041)?
pub fn is_dex(data: &[u8]) -> bool {
    data.len() >= 0x70
        && data.starts_with(b"dex\n")
        && data[4..7].iter().all(u8::is_ascii_digit)
        && data[7] == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct Field {
    pub name: String,
    /// type descriptor (`I`, `Ljava/lang/String;`)
    pub ty: String,
    pub access: u32,
    /// the value a static field starts with (`"abc"`, `42`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// `@Lcom/example/Foo;(name = value)`
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Method {
    pub name: String,
    /// `(ILjava/lang/String;)V`
    pub proto: String,
    pub access: u32,
    /// index into the method id table, which calls refer to
    pub index: u32,
    /// the offset of the code item; none for abstract and native methods
    #[serde(skip)]
    pub code_off: Option<u32>,
    pub registers: u16,
    pub ins: u16,
    pub outs: u16,
    /// size of the bytecode in 16-bit units
    pub size: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Class {
    /// type descriptor (`Lcom/example/Main;`)
    pub name: String,
    pub access: u32,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    pub fields: Vec<Field>,
    pub methods: Vec<Method>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<String>,
}

impl Class {
    /// `com.example.Main`
    pub fn java_name(&self) -> String {
        java_type(&self.name)
    }
}

/// A range of code and where exceptions raised in it go.
#[derive(Debug, Clone)]
pub struct Try {
    /// units
    pub start: u32,
    pub len: u32,
    /// (caught class descriptor, handler position in units); no class catches everything
    pub handlers: Vec<(Option<String>, u32)>,
}

#[derive(Debug)]
pub struct Dex {
    data: Vec<u8>,
    strings: Vec<u32>,
    types: Vec<u32>,
    /// (shorty, return type, parameters offset)
    protos: Vec<(u32, u32, u32)>,
    /// (class, type, name)
    fields: Vec<(u16, u16, u32)>,
    /// (class, proto, name)
    methods: Vec<(u16, u16, u32)>,
    /// offset and number of the method handle items
    handles: usize,
    handle_count: u32,
    /// offset and number of the call site ids
    call_sites: usize,
    call_site_count: u32,
    pub classes: Vec<Class>,
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        d.get(o..o.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(o..o.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn uleb(d: &[u8], o: &mut usize) -> Option<u32> {
    let mut v = 0u32;
    for shift in (0..35).step_by(7) {
        let b = *d.get(*o)?;
        *o += 1;
        v |= u32::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Decode modified UTF-8 (NUL as `C0 80`, supplementary characters as surrogate pairs).
fn mutf8(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let (u, n) = match b {
            0..=0x7f => (u16::from(b), 1),
            0xc0..=0xdf if i + 1 < bytes.len() => (
                (u16::from(b & 0x1f) << 6) | u16::from(bytes[i + 1] & 0x3f),
                2,
            ),
            0xe0..=0xef if i + 2 < bytes.len() => (
                (u16::from(b & 0x0f) << 12)
                    | (u16::from(bytes[i + 1] & 0x3f) << 6)
                    | u16::from(bytes[i + 2] & 0x3f),
                3,
            ),
            _ => (0xfffd, 1),
        };
        units.push(u);
        i += n;
    }
    String::from_utf16_lossy(&units)
}

/// `Lcom/example/Main;` → `com.example.Main`, `[I` → `int[]`
pub fn java_type(desc: &str) -> String {
    let dims = desc.bytes().take_while(|&b| b == b'[').count();
    let base = match &desc[dims..] {
        "V" => "void".to_string(),
        "Z" => "boolean".into(),
        "B" => "byte".into(),
        "S" => "short".into(),
        "C" => "char".into(),
        "I" => "int".into(),
        "J" => "long".into(),
        "F" => "float".into(),
        "D" => "double".into(),
        s => s
            .strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or(s)
            .replace('/', "."),
    };
    base + &"[]".repeat(dims)
}

/// The modifiers of an access flag word, as in source (`public static final`).
pub fn access_string(flags: u32, method: bool) -> String {
    let table: &[(u32, &str, &str)] = &[
        (0x1, "public", "public"),
        (0x2, "private", "private"),
        (0x4, "protected", "protected"),
        (0x8, "static", "static"),
        (0x10, "final", "final"),
        (0x20, "synchronized", "synchronized"),
        (0x40, "bridge", "volatile"),
        (0x80, "varargs", "transient"),
        (0x100, "native", "native"),
        (0x200, "interface", "interface"),
        (0x400, "abstract", "abstract"),
        (0x800, "strictfp", "strictfp"),
        (0x1000, "synthetic", "synthetic"),
        (0x2000, "annotation", "annotation"),
        (0x4000, "enum", "enum"),
        (0x10000, "constructor", "constructor"),
    ];
    table
        .iter()
        .filter(|(bit, ..)| flags & bit != 0)
        .map(|&(_, m, f)| if method { m } else { f })
        .collect::<Vec<_>>()
        .join(" ")
}

impl Dex {
    pub fn parse(data: &[u8]) -> Result<Dex, String> {
        if !is_dex(data) {
            return Err("not a DEX file".into());
        }
        let bad = || "malformed DEX file".to_string();
        let tab = |count_at: usize, width: usize| -> Result<(usize, usize), String> {
            let n = u32_at(data, count_at).ok_or_else(bad)? as usize;
            let off = u32_at(data, count_at + 4).ok_or_else(bad)? as usize;
            if n > MAX_ITEMS || off.checked_add(n * width).is_none_or(|e| e > data.len()) {
                return Err(bad());
            }
            Ok((n, off))
        };
        let rows = |at: usize, width: usize| -> Result<Vec<usize>, String> {
            let (n, off) = tab(at, width)?;
            Ok((0..n).map(|i| off + i * width).collect())
        };
        let strings = rows(0x38, 4)?
            .into_iter()
            .map(|o| u32_at(data, o).ok_or_else(bad))
            .collect::<Result<Vec<_>, _>>()?;
        let types = rows(0x40, 4)?
            .into_iter()
            .map(|o| u32_at(data, o).ok_or_else(bad))
            .collect::<Result<Vec<_>, _>>()?;
        let protos = rows(0x48, 12)?
            .into_iter()
            .map(|o| Some((u32_at(data, o)?, u32_at(data, o + 4)?, u32_at(data, o + 8)?)))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(bad)?;
        let fields = rows(0x50, 8)?
            .into_iter()
            .map(|o| Some((u16_at(data, o)?, u16_at(data, o + 2)?, u32_at(data, o + 4)?)))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(bad)?;
        let methods = rows(0x58, 8)?
            .into_iter()
            .map(|o| Some((u16_at(data, o)?, u16_at(data, o + 2)?, u32_at(data, o + 4)?)))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(bad)?;
        let defs = rows(0x60, 32)?;
        let mut dex = Dex {
            data: data.to_vec(),
            strings,
            types,
            protos,
            fields,
            methods,
            handles: 0,
            handle_count: 0,
            call_sites: 0,
            call_site_count: 0,
            classes: vec![],
        };
        dex.read_map();
        let mut classes = Vec::with_capacity(defs.len());
        for o in defs {
            classes.push(dex.read_class(o).ok_or_else(bad)?);
        }
        dex.classes = classes;
        Ok(dex)
    }

    /// The offsets of the call site ids and the method handles, which only the map lists.
    fn read_map(&mut self) {
        let Some(map) = u32_at(&self.data, 0x34)
            .map(|o| o as usize)
            .filter(|&o| o != 0)
        else {
            return;
        };
        let n = u32_at(&self.data, map).unwrap_or(0) as usize;
        for i in 0..n.min(MAX_ITEMS) {
            let at = map + 4 + i * 12;
            let (Some(ty), Some(count), Some(off)) = (
                u16_at(&self.data, at),
                u32_at(&self.data, at + 4),
                u32_at(&self.data, at + 8),
            ) else {
                return;
            };
            let (count, off) = (count, off as usize);
            let width = if ty == 0x0007 { 4 } else { 8 };
            if !matches!(ty, 0x0007 | 0x0008)
                || (count as usize)
                    .checked_mul(width)
                    .and_then(|n| n.checked_add(off))
                    .is_none_or(|e| e > self.data.len())
            {
                continue;
            }
            if ty == 0x0007 {
                (self.call_sites, self.call_site_count) = (off, count);
            } else {
                (self.handles, self.handle_count) = (off, count);
            }
        }
    }

    pub fn string(&self, idx: u32) -> Option<String> {
        let mut o = *self.strings.get(idx as usize)? as usize;
        uleb(&self.data, &mut o)?;
        let end = self.data.get(o..)?.iter().position(|&b| b == 0)? + o;
        Some(mutf8(&self.data[o..end]))
    }

    pub fn type_name(&self, idx: u32) -> Option<String> {
        self.string(*self.types.get(idx as usize)?)
    }

    fn type_list(&self, off: u32) -> Option<Vec<String>> {
        if off == 0 {
            return Some(vec![]);
        }
        let off = off as usize;
        let n = u32_at(&self.data, off)? as usize;
        (0..n.min(MAX_ITEMS))
            .map(|i| self.type_name(u32::from(u16_at(&self.data, off + 4 + i * 2)?)))
            .collect()
    }

    /// `(ILjava/lang/String;)V`
    pub fn proto(&self, idx: u32) -> Option<String> {
        let &(_, ret, params) = self.protos.get(idx as usize)?;
        Some(format!(
            "({}){}",
            self.type_list(params)?.concat(),
            self.type_name(ret)?
        ))
    }

    /// `Lcom/example/Main;->run(I)V`
    pub fn method_ref(&self, idx: u32) -> Option<String> {
        let &(class, proto, name) = self.methods.get(idx as usize)?;
        Some(format!(
            "{}->{}{}",
            self.type_name(class.into())?,
            self.string(name)?,
            self.proto(proto.into())?
        ))
    }

    /// `Lcom/example/Main;->count:I`
    pub fn field_ref(&self, idx: u32) -> Option<String> {
        let &(class, ty, name) = self.fields.get(idx as usize)?;
        Some(format!(
            "{}->{}:{}",
            self.type_name(class.into())?,
            self.string(name)?,
            self.type_name(ty.into())?
        ))
    }

    fn read_class(&self, def: usize) -> Option<Class> {
        let d = &self.data;
        let access = u32_at(d, def + 4)?;
        let opt = |i: u32| (i != NO_INDEX).then_some(i);
        let class_data = u32_at(d, def + 24)?;
        let mut class = Class {
            name: self.type_name(u32_at(d, def)?)?,
            access,
            superclass: match opt(u32_at(d, def + 8)?) {
                Some(i) => Some(self.type_name(i)?),
                None => None,
            },
            interfaces: self.type_list(u32_at(d, def + 12)?)?,
            source_file: opt(u32_at(d, def + 16)?).and_then(|i| self.string(i)),
            fields: vec![],
            methods: vec![],
            annotations: vec![],
        };
        // annotations: the class's own, then those of the fields and methods by id
        let mut field_notes = std::collections::HashMap::new();
        let mut method_notes = std::collections::HashMap::new();
        let dir = u32_at(d, def + 20)? as usize;
        if dir != 0 {
            class.annotations = self.annotation_set(u32_at(d, dir)?);
            let counts = [4, 8, 12].map(|k| u32_at(d, dir + k));
            let [Some(nf), Some(nm), Some(_)] = counts else {
                return None;
            };
            let (nf, nm) = (nf as usize, nm as usize);
            if nf.max(nm) > MAX_ITEMS {
                return None;
            }
            for i in 0..nf {
                let at = dir + 16 + i * 8;
                field_notes.insert(u32_at(d, at)?, u32_at(d, at + 4)?);
            }
            for i in 0..nm {
                let at = dir + 16 + nf * 8 + i * 8;
                method_notes.insert(u32_at(d, at)?, u32_at(d, at + 4)?);
            }
        }
        if class_data == 0 {
            return Some(class);
        }
        let mut o = class_data as usize;
        let counts: Vec<u32> = (0..4).map(|_| uleb(d, &mut o)).collect::<Option<_>>()?;
        if counts.iter().any(|&c| c as usize > MAX_ITEMS) {
            return None;
        }
        for &n in &counts[..2] {
            let mut idx = 0u32;
            for _ in 0..n {
                idx = idx.wrapping_add(uleb(d, &mut o)?);
                let access = uleb(d, &mut o)?;
                let &(_, ty, name) = self.fields.get(idx as usize)?;
                class.fields.push(Field {
                    name: self.string(name)?,
                    ty: self.type_name(ty.into())?,
                    access,
                    value: None,
                    annotations: field_notes
                        .get(&idx)
                        .map(|&o| self.annotation_set(o))
                        .unwrap_or_default(),
                });
            }
        }
        for &n in &counts[2..] {
            let mut idx = 0u32;
            for _ in 0..n {
                idx = idx.wrapping_add(uleb(d, &mut o)?);
                let access = uleb(d, &mut o)?;
                let code = uleb(d, &mut o)?;
                let &(_, proto, name) = self.methods.get(idx as usize)?;
                let mut m = Method {
                    name: self.string(name)?,
                    proto: self.proto(proto.into())?,
                    access,
                    index: idx,
                    code_off: (code != 0).then_some(code),
                    registers: 0,
                    ins: 0,
                    outs: 0,
                    size: 0,
                    annotations: method_notes
                        .get(&idx)
                        .map(|&o| self.annotation_set(o))
                        .unwrap_or_default(),
                };
                if code != 0 {
                    let c = code as usize;
                    m.registers = u16_at(d, c)?;
                    m.ins = u16_at(d, c + 2)?;
                    m.outs = u16_at(d, c + 4)?;
                    m.size = u32_at(d, c + 12)?;
                    // the bytecode must lie inside the file
                    if (m.size as usize).checked_mul(2)?.checked_add(c + 16)? > d.len() {
                        return None;
                    }
                }
                class.methods.push(m);
            }
        }
        // the static fields come first, and their values in the same order
        let values = u32_at(d, def + 28)?;
        if values != 0 {
            let statics = (counts[0] as usize).min(class.fields.len());
            for (f, v) in class.fields[..statics]
                .iter_mut()
                .zip(self.encoded_array(values).unwrap_or_default())
            {
                f.value = Some(v.to_string());
            }
        }
        Some(class)
    }

    /// The bytecode of a method (empty for a method without code).
    pub fn code(&self, m: &Method) -> Vec<u16> {
        let Some(off) = m.code_off else {
            return vec![];
        };
        let start = off as usize + 16;
        (0..m.size as usize)
            .map_while(|i| u16_at(&self.data, start + i * 2))
            .collect()
    }

    /// The `size` units of the code item at `code_off` (all there are if the file ends first).
    pub fn code_units(&self, code_off: u32, size: u32) -> Vec<u16> {
        let start = code_off as usize + 16;
        (0..size as usize)
            .map_while(|i| u16_at(&self.data, start + i * 2))
            .collect()
    }

    /// Disassemble a method's bytecode (empty for a method without code).
    pub fn disassemble(&self, m: &Method) -> Vec<Insn> {
        disassemble(self, &self.code(m))
    }

    /// (class, name, prototype) of a method id.
    pub fn method_parts(&self, idx: u32) -> Option<(String, String, String)> {
        let &(class, proto, name) = self.methods.get(idx as usize)?;
        Some((
            self.type_name(class.into())?,
            self.string(name)?,
            self.proto(proto.into())?,
        ))
    }

    /// (class, name, type) of a field id.
    pub fn field_parts(&self, idx: u32) -> Option<(String, String, String)> {
        let &(class, ty, name) = self.fields.get(idx as usize)?;
        Some((
            self.type_name(class.into())?,
            self.string(name)?,
            self.type_name(ty.into())?,
        ))
    }

    /// The try blocks of a method: the range they protect and where the exceptions go.
    pub fn tries(&self, m: &Method) -> Vec<Try> {
        self.read_tries(m).unwrap_or_default()
    }

    fn read_tries(&self, m: &Method) -> Option<Vec<Try>> {
        let d = &self.data;
        let code = m.code_off? as usize;
        let count = u16_at(d, code + 6)? as usize;
        if count == 0 {
            return Some(vec![]);
        }
        // after the code, aligned to four bytes
        let mut at = code + 16 + m.size as usize * 2;
        at = at.next_multiple_of(4);
        let handlers = at + count * 8;
        let mut out = vec![];
        for i in 0..count {
            let t = at + i * 8;
            let start = u32_at(d, t)?;
            let len = u32::from(u16_at(d, t + 4)?);
            let mut o = handlers + u16_at(d, t + 6)? as usize;
            // a negative size: the number of typed handlers, then a catch-all
            let (mut shift, mut v) = (0, 0u64);
            let size = loop {
                let b = *d.get(o)?;
                o += 1;
                v |= u64::from(b & 0x7f) << shift;
                shift += 7;
                if b & 0x80 == 0 {
                    break if b & 0x40 != 0 {
                        (v | (!0u64 << shift)) as i64
                    } else {
                        v as i64
                    };
                }
                if shift > 35 {
                    return None;
                }
            };
            let mut h = vec![];
            for _ in 0..size.unsigned_abs().min(MAX_ITEMS as u64) {
                let ty = uleb(d, &mut o)?;
                let addr = uleb(d, &mut o)?;
                h.push((self.type_name(ty), addr));
            }
            if size <= 0 {
                h.push((None, uleb(d, &mut o)?));
            }
            out.push(Try {
                start,
                len,
                handlers: h,
            });
        }
        Some(out)
    }
}

// ------------------------------------------------------------------ Dalvik bytecode

#[derive(Debug, Clone, Serialize)]
pub struct Insn {
    /// position in 16-bit units from the start of the method's code
    pub offset: u32,
    /// length in 16-bit units
    pub units: u32,
    pub text: String,
    /// the method this calls (`Lcom/example/Main;->run(I)V`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call: Option<String>,
    /// the string constant this loads
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string: Option<String>,
    /// where a branch goes, in units
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<u32>,
    /// for a switch: where its payload is, in units
    #[serde(skip)]
    pub payload: Option<u32>,
    /// the opcode
    #[serde(skip)]
    pub op: u8,
    /// the index operand (of a string, type, field or method)
    #[serde(skip)]
    pub index: Option<u32>,
}

#[derive(Clone, Copy, PartialEq)]
enum F {
    X10,
    X12,
    N11,
    X11,
    T10,
    T20,
    X22,
    T21,
    S21,
    H21,
    C21,
    X23,
    B22,
    T22,
    S22,
    C22,
    T30,
    X32,
    I31,
    T31,
    C31,
    C35,
    Rc3,
    Cc45,
    Rc4,
    L51,
}

#[derive(Clone, Copy, PartialEq)]
enum Ref {
    None,
    Str,
    Type,
    Field,
    Method,
    CallSite,
}

type Table = Vec<Option<(String, F)>>;

fn table() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    T.get_or_init(|| {
        let mut t: Table = vec![None; 256];
        let mut set = |op: usize, name: &str, f: F| t[op] = Some((name.to_string(), f));
        let fixed: &[(usize, &str, F)] = &[
            (0x00, "nop", F::X10),
            (0x01, "move", F::X12),
            (0x02, "move/from16", F::X22),
            (0x03, "move/16", F::X32),
            (0x04, "move-wide", F::X12),
            (0x05, "move-wide/from16", F::X22),
            (0x06, "move-wide/16", F::X32),
            (0x07, "move-object", F::X12),
            (0x08, "move-object/from16", F::X22),
            (0x09, "move-object/16", F::X32),
            (0x0a, "move-result", F::X11),
            (0x0b, "move-result-wide", F::X11),
            (0x0c, "move-result-object", F::X11),
            (0x0d, "move-exception", F::X11),
            (0x0e, "return-void", F::X10),
            (0x0f, "return", F::X11),
            (0x10, "return-wide", F::X11),
            (0x11, "return-object", F::X11),
            (0x12, "const/4", F::N11),
            (0x13, "const/16", F::S21),
            (0x14, "const", F::I31),
            (0x15, "const/high16", F::H21),
            (0x16, "const-wide/16", F::S21),
            (0x17, "const-wide/32", F::I31),
            (0x18, "const-wide", F::L51),
            (0x19, "const-wide/high16", F::H21),
            (0x1a, "const-string", F::C21),
            (0x1b, "const-string/jumbo", F::C31),
            (0x1c, "const-class", F::C21),
            (0x1d, "monitor-enter", F::X11),
            (0x1e, "monitor-exit", F::X11),
            (0x1f, "check-cast", F::C21),
            (0x20, "instance-of", F::C22),
            (0x21, "array-length", F::X12),
            (0x22, "new-instance", F::C21),
            (0x23, "new-array", F::C22),
            (0x24, "filled-new-array", F::C35),
            (0x25, "filled-new-array/range", F::Rc3),
            (0x26, "fill-array-data", F::T31),
            (0x27, "throw", F::X11),
            (0x28, "goto", F::T10),
            (0x29, "goto/16", F::T20),
            (0x2a, "goto/32", F::T30),
            (0x2b, "packed-switch", F::T31),
            (0x2c, "sparse-switch", F::T31),
            (0x2d, "cmpl-float", F::X23),
            (0x2e, "cmpg-float", F::X23),
            (0x2f, "cmpl-double", F::X23),
            (0x30, "cmpg-double", F::X23),
            (0x31, "cmp-long", F::X23),
            (0xfa, "invoke-polymorphic", F::Cc45),
            (0xfb, "invoke-polymorphic/range", F::Rc4),
            (0xfc, "invoke-custom", F::C35),
            (0xfd, "invoke-custom/range", F::Rc3),
            (0xfe, "const-method-handle", F::C21),
            (0xff, "const-method-type", F::C21),
        ];
        for &(op, n, f) in fixed {
            set(op, n, f);
        }
        for (i, c) in ["eq", "ne", "lt", "ge", "gt", "le"].iter().enumerate() {
            set(0x32 + i, &format!("if-{c}"), F::T22);
            set(0x38 + i, &format!("if-{c}z"), F::T21);
        }
        let kinds = [
            "", "-wide", "-object", "-boolean", "-byte", "-char", "-short",
        ];
        for (i, k) in kinds.iter().enumerate() {
            set(0x44 + i, &format!("aget{k}"), F::X23);
            set(0x4b + i, &format!("aput{k}"), F::X23);
            set(0x52 + i, &format!("iget{k}"), F::C22);
            set(0x59 + i, &format!("iput{k}"), F::C22);
            set(0x60 + i, &format!("sget{k}"), F::C21);
            set(0x67 + i, &format!("sput{k}"), F::C21);
        }
        for (i, k) in ["virtual", "super", "direct", "static", "interface"]
            .iter()
            .enumerate()
        {
            set(0x6e + i, &format!("invoke-{k}"), F::C35);
            set(0x74 + i, &format!("invoke-{k}/range"), F::Rc3);
        }
        let unary = [
            "neg-int",
            "not-int",
            "neg-long",
            "not-long",
            "neg-float",
            "neg-double",
            "int-to-long",
            "int-to-float",
            "int-to-double",
            "long-to-int",
            "long-to-float",
            "long-to-double",
            "float-to-int",
            "float-to-long",
            "float-to-double",
            "double-to-int",
            "double-to-long",
            "double-to-float",
            "int-to-byte",
            "int-to-char",
            "int-to-short",
        ];
        for (i, n) in unary.iter().enumerate() {
            set(0x7b + i, n, F::X12);
        }
        let ops = [
            "add", "sub", "mul", "div", "rem", "and", "or", "xor", "shl", "shr", "ushr",
        ];
        // (first opcode, type, number of operations)
        for (base, ty, n) in [
            (0x90, "int", 11),
            (0x9b, "long", 11),
            (0xa6, "float", 5),
            (0xab, "double", 5),
        ] {
            for (i, op) in ops.iter().take(n).enumerate() {
                set(base + i, &format!("{op}-{ty}"), F::X23);
            }
        }
        for (base, ty, n) in [
            (0xb0, "int", 11),
            (0xbb, "long", 11),
            (0xc6, "float", 5),
            (0xcb, "double", 5),
        ] {
            for (i, op) in ops.iter().take(n).enumerate() {
                set(base + i, &format!("{op}-{ty}/2addr"), F::X12);
            }
        }
        for (i, op) in ops.iter().take(8).enumerate() {
            let op = if *op == "sub" { "rsub" } else { op };
            set(0xd0 + i, &format!("{op}-int/lit16"), F::S22);
        }
        for (i, op) in ops.iter().enumerate() {
            let op = if *op == "sub" { "rsub" } else { op };
            set(0xd8 + i, &format!("{op}-int/lit8"), F::B22);
        }
        t
    })
}

fn ref_kind(op: u8) -> Ref {
    match op {
        0x1a | 0x1b => Ref::Str,
        0x1c | 0x1f | 0x20 | 0x22 | 0x23 | 0x24 | 0x25 => Ref::Type,
        0x52..=0x6d => Ref::Field,
        0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => Ref::Method,
        0xfc | 0xfd => Ref::CallSite,
        _ => Ref::None,
    }
}

fn quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c.is_control() => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn lit(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", -(v as i128))
    } else {
        format!("0x{v:x}")
    }
}

/// The length in units of the instruction at `pos`, with the pseudo instructions that hold
/// switch and array data.
pub fn insn_units(u: &[u16], pos: usize) -> usize {
    let Some(&u0) = u.get(pos) else { return 1 };
    let at = |i: usize| u.get(pos + i).copied().map(usize::from);
    if u0 & 0xff == 0 && matches!(u0 >> 8, 1..=3) {
        let len = match (u0 >> 8, at(1)) {
            (1, Some(n)) => n * 2 + 4,
            (2, Some(n)) => n * 4 + 2,
            (3, Some(width)) => match at(2).zip(at(3)) {
                Some((a, b)) => (width * (a | b << 16)).div_ceil(2) + 4,
                None => u.len() - pos,
            },
            _ => u.len() - pos,
        };
        return len.clamp(1, u.len() - pos);
    }
    match table()[(u0 & 0xff) as usize].as_ref().map(|t| t.1) {
        Some(f) => format_units(f),
        None => 1,
    }
}

fn format_units(f: F) -> usize {
    match f {
        F::X10 | F::X12 | F::N11 | F::X11 | F::T10 => 1,
        F::T20
        | F::X22
        | F::T21
        | F::S21
        | F::H21
        | F::C21
        | F::X23
        | F::B22
        | F::T22
        | F::S22
        | F::C22 => 2,
        F::T30 | F::X32 | F::I31 | F::T31 | F::C31 | F::C35 | F::Rc3 => 3,
        F::Cc45 | F::Rc4 => 4,
        F::L51 => 5,
    }
}

/// What an instruction's index operand names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefKind {
    String,
    Type,
    Field,
    Method,
    /// the call site of an `invoke-custom`
    CallSite,
}

/// The indices of strings, types, fields and methods that the code refers to, without
/// decoding it fully.
pub fn scan_refs(u: &[u16]) -> Vec<(RefKind, u32)> {
    let mut out = vec![];
    let mut pos = 0;
    while pos < u.len() {
        let op = (u[pos] & 0xff) as u8;
        let len = insn_units(u, pos);
        let kind = match ref_kind(op) {
            Ref::None => None,
            Ref::Str => Some(RefKind::String),
            Ref::Type => Some(RefKind::Type),
            Ref::Field => Some(RefKind::Field),
            Ref::Method => Some(RefKind::Method),
            Ref::CallSite => Some(RefKind::CallSite),
        };
        let valid = !(op == 0 && matches!(u[pos] >> 8, 1..=3));
        if let (Some(k), true, Some(&lo)) = (kind, valid && pos + len <= u.len(), u.get(pos + 1)) {
            let idx = if op == 0x1b {
                u32::from(lo) | u32::from(u.get(pos + 2).copied().unwrap_or(0)) << 16
            } else {
                u32::from(lo)
            };
            out.push((k, idx));
        }
        pos += len;
    }
    out
}

/// How to print the target of a branch given its position in units.
pub type Label<'a> = &'a dyn Fn(i64) -> String;

pub fn disassemble(dex: &Dex, u: &[u16]) -> Vec<Insn> {
    let mut out = vec![];
    let mut pos = 0usize;
    // payload position -> the switch instruction it belongs to (case offsets are relative to it)
    let mut switches = std::collections::HashMap::new();
    while pos < u.len() {
        let u0 = u[pos];
        let op = (u0 & 0xff) as u8;
        let hi = u0 >> 8;
        let at = |i: usize| u.get(pos + i).copied();
        // data payloads are embedded after the code, behind a pseudo-opcode
        if op == 0 && matches!(hi, 1..=3) {
            let mut ins = Insn::new(pos);
            let n = at(1).map(usize::from);
            ins.units = insn_units(u, pos) as u32;
            let text = match (hi, n) {
                (1, Some(n)) => format!("packed-switch-payload ({n} cases)"),
                (2, Some(n)) => format!("sparse-switch-payload ({n} cases)"),
                (3, Some(width)) => match at(2).zip(at(3)) {
                    Some((a, b)) => format!(
                        "fill-array-data-payload ({} elements of {width} bytes)",
                        usize::from(a) | usize::from(b) << 16
                    ),
                    None => "truncated payload".into(),
                },
                _ => "truncated payload".into(),
            };
            let n = n.unwrap_or(0);
            let base = switches.get(&pos).copied().unwrap_or(0) as i64;
            let mut text = text;
            for (key, rel) in switch_cases(u, pos, hi, n) {
                let t = (base + rel) as u32;
                ins.targets.push(t);
                text += &format!("\n          {}: :{t:04x}", lit(key));
            }
            ins.text = text;
            pos += ins.units as usize;
            out.push(ins);
            continue;
        }
        let label = |t: i64| format!(":{t:04x}");
        let ins = decode_one(dex, u, pos, &label);
        if let Some(p) = ins.payload {
            switches.insert(p as usize, pos);
        }
        pos += ins.units as usize;
        out.push(ins);
    }
    out
}

/// The (key, offset relative to the switch) pairs of a switch payload at `pos`.
fn switch_cases(u: &[u16], pos: usize, kind: u16, n: usize) -> Vec<(i64, i64)> {
    let i32_at = |i: usize| {
        Some(i64::from(
            (u32::from(*u.get(pos + i)?) | u32::from(*u.get(pos + i + 1)?) << 16) as i32,
        ))
    };
    let mut cases = vec![];
    match kind {
        1 => {
            let first = i32_at(2).unwrap_or(0);
            for k in 0..n {
                cases.extend(i32_at(4 + k * 2).map(|t| (first + k as i64, t)));
            }
        }
        2 => {
            for k in 0..n {
                cases.extend(i32_at(2 + k * 2).zip(i32_at(2 + n * 2 + k * 2)));
            }
        }
        _ => {}
    }
    cases
}

impl Insn {
    fn new(pos: usize) -> Insn {
        Insn {
            offset: pos as u32,
            units: 1,
            text: String::new(),
            call: None,
            string: None,
            targets: vec![],
            payload: None,
            op: 0,
            index: None,
        }
    }
}

/// Decode the instruction at `pos` of `u`. Branch targets are positions in `u` (in units),
/// printed by `label`; a switch also lists its cases when the payload follows in `u`.
pub fn decode_one(dex: &Dex, u: &[u16], pos: usize, label: Label) -> Insn {
    let u0 = u[pos];
    let op = (u0 & 0xff) as u8;
    let hi = u0 >> 8;
    let mut ins = Insn::new(pos);
    ins.op = op;
    let Some((name, f)) = table()[op as usize].clone() else {
        ins.text = format!(".unused 0x{op:02x}");
        return ins;
    };
    let len = format_units(f);
    if pos + len > u.len() {
        ins.text = format!("{name} <truncated>");
        ins.units = (u.len() - pos) as u32;
        return ins;
    }
    ins.units = len as u32;
    let a8 = hi as usize;
    let (a4, b4) = (a8 & 0xf, a8 >> 4);
    let w = |i: usize| u[pos + i];
    let sw = |i: usize| i64::from(w(i) as i16);
    let w32 = |i: usize| i64::from((u32::from(w(i)) | u32::from(w(i + 1)) << 16) as i32);
    let target = |rel: i64| {
        let t = pos as i64 + rel;
        (t as u32, label(t))
    };
    let rk = ref_kind(op);
    let ref_text = |idx: u32, ins: &mut Insn| -> String {
        ins.index = Some(idx);
        let text = match rk {
            Ref::Str => dex.string(idx).map(|s| {
                let q = quote(&s);
                ins.string = Some(s);
                q
            }),
            Ref::Type => dex.type_name(idx),
            Ref::Field => dex.field_ref(idx),
            Ref::Method => dex.method_ref(idx).inspect(|m| ins.call = Some(m.clone())),
            Ref::CallSite => dex.call_site(idx).map(|c| {
                let mut s = format!(
                    "call_site@{idx} {}{} via {}",
                    c.name, c.proto, c.bootstrap.target
                );
                if let Some(h) = c.implementation() {
                    s += &format!(" -> {}", h.target);
                }
                s
            }),
            Ref::None => None,
        };
        text.unwrap_or_else(|| format!("#{idx}"))
    };
    let proto_text = |idx: u16| {
        dex.proto(u32::from(idx))
            .unwrap_or_else(|| format!("proto@{idx}"))
    };
    let range = |first: usize, n: usize| match n {
        0 => "{}".to_string(),
        1 => format!("{{v{first}}}"),
        _ => format!("{{v{first} .. v{}}}", first + n - 1),
    };
    let list = |n: usize, regs: [usize; 5]| {
        format!(
            "{{{}}}",
            regs[..n.min(5)]
                .iter()
                .map(|r| format!("v{r}"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let args = match f {
        F::X10 => String::new(),
        F::X12 => format!("v{a4}, v{b4}"),
        F::N11 => format!("v{a4}, {}", lit(i64::from((b4 as i8) << 4 >> 4))),
        F::X11 => format!("v{a8}"),
        F::T10 => {
            let (t, s) = target(i64::from(hi as u8 as i8));
            ins.targets.push(t);
            s
        }
        F::T20 => {
            let (t, s) = target(sw(1));
            ins.targets.push(t);
            s
        }
        F::X22 => format!("v{a8}, v{}", w(1)),
        F::T21 => {
            let (t, s) = target(sw(1));
            ins.targets.push(t);
            format!("v{a8}, {s}")
        }
        F::S21 => format!("v{a8}, {}", lit(sw(1))),
        F::H21 => {
            let shift = if op == 0x19 { 48 } else { 16 };
            format!("v{a8}, {}", lit(sw(1) << shift))
        }
        F::C21 => format!("v{a8}, {}", ref_text(u32::from(w(1)), &mut ins)),
        F::X23 => format!("v{a8}, v{}, v{}", w(1) & 0xff, w(1) >> 8),
        F::B22 => format!(
            "v{a8}, v{}, {}",
            w(1) & 0xff,
            lit(i64::from((w(1) >> 8) as u8 as i8))
        ),
        F::T22 => {
            let (t, s) = target(sw(1));
            ins.targets.push(t);
            format!("v{a4}, v{b4}, {s}")
        }
        F::S22 => format!("v{a4}, v{b4}, {}", lit(sw(1))),
        F::C22 => format!("v{a4}, v{b4}, {}", ref_text(u32::from(w(1)), &mut ins)),
        F::T30 => {
            let (t, s) = target(w32(1));
            ins.targets.push(t);
            s
        }
        F::X32 => format!("v{}, v{}", w(1), w(2)),
        F::I31 => format!("v{a8}, {}", lit(w32(1))),
        F::T31 => {
            let (t, s) = target(w32(1));
            if matches!(op, 0x2b | 0x2c) {
                ins.payload = Some(t);
                // the cases, when the payload comes after the switch
                let p = t as usize;
                if p >= pos && u.get(p).is_some_and(|&x| x == (op as u16 - 0x2a) << 8) {
                    let n = usize::from(u.get(p + 1).copied().unwrap_or(0));
                    for (_, rel) in switch_cases(u, p, op as u16 - 0x2a, n) {
                        ins.targets.push((pos as i64 + rel) as u32);
                    }
                }
            }
            format!("v{a8}, {s}")
        }
        F::C31 => format!(
            "v{a8}, {}",
            ref_text(u32::from(w(1)) | u32::from(w(2)) << 16, &mut ins)
        ),
        F::C35 | F::Cc45 => {
            let c = w(2) as usize;
            let regs = [c & 0xf, (c >> 4) & 0xf, (c >> 8) & 0xf, c >> 12, a4];
            let mut s = format!(
                "{}, {}",
                list(b4, regs),
                ref_text(u32::from(w(1)), &mut ins)
            );
            if f == F::Cc45 {
                s += &format!(", {}", proto_text(w(3)));
            }
            s
        }
        F::Rc3 | F::Rc4 => {
            let mut s = format!(
                "{}, {}",
                range(w(2) as usize, a8),
                ref_text(u32::from(w(1)), &mut ins)
            );
            if f == F::Rc4 {
                s += &format!(", {}", proto_text(w(3)));
            }
            s
        }
        F::L51 => {
            let v = (0..4).fold(0u64, |v, i| v | u64::from(w(1 + i)) << (16 * i));
            format!("v{a8}, {}", lit(v as i64))
        }
    };
    ins.text = if args.is_empty() {
        name
    } else {
        format!("{name} {args}")
    };
    ins
}
