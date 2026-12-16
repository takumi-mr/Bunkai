//! What a DEX file records besides the code: encoded values (static field values,
//! annotation elements, call site arguments), annotations, call sites and method handles,
//! and debug information (line numbers and local variable names).

use super::{Dex, MAX_ITEMS, java_type, quote, u16_at, u32_at, uleb};
use serde::Serialize;
use std::fmt;

/// An `encoded_value` of the file.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f32),
    Double(f64),
    Char(u16),
    String(String),
    /// a type descriptor
    Type(String),
    /// `Lcom/example/Main;->count:I`
    Field(String),
    /// `Lcom/example/Main;->run()V`
    Method(String),
    /// a prototype (`(I)V`)
    MethodType(String),
    MethodHandle(Handle),
    /// the constant of an enum, as `Lcom/example/Color;->RED:Lcom/example/Color;`
    Enum(String),
    Array(Vec<Value>),
    Annotation(Annotation),
}

/// `@Lcom/example/Foo;(name = value)`
#[derive(Debug, Clone, PartialEq)]
pub struct Annotation {
    pub ty: String,
    pub elements: Vec<(String, Value)>,
}

/// A method handle: an access to a field or a call of a method, as a value.
#[derive(Debug, Clone, PartialEq)]
pub struct Handle {
    /// `invoke-static`, `invoke-instance`, `invoke-constructor`, `invoke-direct`,
    /// `invoke-interface`, `static-get`, `static-put`, `instance-get` or `instance-put`
    pub kind: &'static str,
    /// the field or method it names
    pub target: String,
    /// the index of the method id, for the kinds that call
    pub method: Option<u32>,
}

/// What an `invoke-custom` instruction calls: a bootstrap method that makes the call site.
#[derive(Debug, Clone, PartialEq)]
pub struct CallSite {
    pub bootstrap: Handle,
    /// the name the call site is linked for (the interface method of a lambda)
    pub name: String,
    pub proto: String,
    /// the extra arguments of the bootstrap method
    pub args: Vec<Value>,
}

impl CallSite {
    /// The method that a lambda or method reference runs: the first method handle among the
    /// bootstrap arguments (`LambdaMetafactory` passes it second).
    pub fn implementation(&self) -> Option<&Handle> {
        self.args.iter().find_map(|a| match a {
            Value::MethodHandle(h) if h.method.is_some() => Some(h),
            _ => None,
        })
    }
}

impl fmt::Display for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.kind, self.target)
    }
}

impl fmt::Display for Annotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "@{}", java_type(&self.ty))?;
        if !self.elements.is_empty() {
            let items: Vec<String> = self
                .elements
                .iter()
                .map(|(k, v)| format!("{k} = {v}"))
                .collect();
            write!(f, "({})", items.join(", "))?;
        }
        Ok(())
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => f.write_str("null"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Int(v) => write!(f, "{v}"),
            Value::Float(v) => write!(f, "{v}f"),
            Value::Double(v) => write!(f, "{v}"),
            Value::Char(c) => match char::from_u32(u32::from(*c)).filter(|c| !c.is_control()) {
                Some(c) => write!(f, "'{c}'"),
                None => write!(f, "'\\u{c:04x}'"),
            },
            Value::String(s) => f.write_str(&quote(s)),
            Value::Type(t) => write!(f, "{}.class", java_type(t)),
            Value::Field(s) | Value::Method(s) | Value::MethodType(s) => f.write_str(s),
            Value::MethodHandle(h) => write!(f, "{h}"),
            Value::Enum(s) => {
                // `Lcom/example/Color;->RED:Lcom/example/Color;` as `com.example.Color.RED`
                let shown = s.split_once("->").and_then(|(class, rest)| {
                    Some(format!("{}.{}", java_type(class), rest.split_once(':')?.0))
                });
                f.write_str(shown.as_deref().unwrap_or(s))
            }
            Value::Array(items) => {
                let items: Vec<String> = items.iter().map(Value::to_string).collect();
                write!(f, "{{{}}}", items.join(", "))
            }
            Value::Annotation(a) => write!(f, "{a}"),
        }
    }
}

/// Sign-extended little-endian integer of 1 to 8 bytes.
fn signed(b: &[u8]) -> i64 {
    let v = unsigned(b);
    let bits = 8 * b.len();
    if bits < 64 && (v >> (bits - 1)) & 1 == 1 {
        (v | (!0u64 << bits)) as i64
    } else {
        v as i64
    }
}

fn unsigned(b: &[u8]) -> u64 {
    b.iter()
        .enumerate()
        .fold(0u64, |v, (i, &x)| v | u64::from(x) << (8 * i))
}

/// The depth of nested arrays and annotations that is read.
const MAX_DEPTH: u8 = 16;

impl Dex {
    fn handle(&self, idx: u32) -> Option<Handle> {
        let at = self.handles.checked_add(idx as usize * 8)?;
        if idx >= self.handle_count {
            return None;
        }
        let kind = u16_at(&self.data, at)?;
        let id = u32::from(u16_at(&self.data, at + 4)?);
        let (kind, field) = match kind {
            0 => ("static-put", true),
            1 => ("static-get", true),
            2 => ("instance-put", true),
            3 => ("instance-get", true),
            4 => ("invoke-static", false),
            5 => ("invoke-instance", false),
            6 => ("invoke-constructor", false),
            7 => ("invoke-direct", false),
            8 => ("invoke-interface", false),
            _ => return None,
        };
        Some(if field {
            Handle {
                kind,
                target: self.field_ref(id)?,
                method: None,
            }
        } else {
            Handle {
                kind,
                target: self.method_ref(id)?,
                method: Some(id),
            }
        })
    }

    fn value_at(&self, o: &mut usize, depth: u8) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        let d = &self.data;
        let head = *d.get(*o)?;
        *o += 1;
        let (ty, arg) = (head & 0x1f, usize::from(head >> 5));
        let mut bytes = |n: usize| -> Option<&[u8]> {
            let b = d.get(*o..o.checked_add(n)?)?;
            *o += n;
            Some(b)
        };
        Some(match ty {
            0x00 | 0x02 | 0x04 | 0x06 => Value::Int(signed(bytes(arg + 1)?)),
            0x03 => Value::Char(unsigned(bytes(arg + 1)?) as u16),
            // floating point values keep their most significant bytes
            0x10 => {
                let b = bytes(arg + 1)?;
                if b.len() > 4 {
                    return None;
                }
                Value::Float(f32::from_bits((unsigned(b) << (32 - 8 * b.len())) as u32))
            }
            0x11 => {
                let b = bytes(arg + 1)?;
                Value::Double(f64::from_bits(unsigned(b) << (64 - 8 * b.len())))
            }
            0x15..=0x1b => {
                let b = bytes(arg + 1)?;
                if b.len() > 4 {
                    return None;
                }
                let idx = unsigned(b) as u32;
                match ty {
                    0x15 => Value::MethodType(self.proto(idx)?),
                    0x16 => Value::MethodHandle(self.handle(idx)?),
                    0x17 => Value::String(self.string(idx)?),
                    0x18 => Value::Type(self.type_name(idx)?),
                    0x19 => Value::Field(self.field_ref(idx)?),
                    0x1a => Value::Method(self.method_ref(idx)?),
                    _ => Value::Enum(self.field_ref(idx)?),
                }
            }
            0x1c => {
                let n = uleb(d, o)? as usize;
                if n > MAX_ITEMS {
                    return None;
                }
                let mut items = vec![];
                for _ in 0..n {
                    items.push(self.value_at(o, depth + 1)?);
                }
                Value::Array(items)
            }
            0x1d => Value::Annotation(self.annotation_at(o, depth + 1)?),
            0x1e => Value::Null,
            0x1f => Value::Bool(arg != 0),
            _ => return None,
        })
    }

    /// An `encoded_annotation`: the type, then the named elements.
    fn annotation_at(&self, o: &mut usize, depth: u8) -> Option<Annotation> {
        let ty = self.type_name(uleb(&self.data, o)?)?;
        let n = uleb(&self.data, o)? as usize;
        if n > MAX_ITEMS {
            return None;
        }
        let mut elements = vec![];
        for _ in 0..n {
            let name = self.string(uleb(&self.data, o)?)?;
            elements.push((name, self.value_at(o, depth)?));
        }
        Some(Annotation { ty, elements })
    }

    /// The values of an `encoded_array_item` (the static values of a class).
    pub(super) fn encoded_array(&self, off: u32) -> Option<Vec<Value>> {
        if off == 0 {
            return Some(vec![]);
        }
        let mut o = off as usize;
        let n = uleb(&self.data, &mut o)? as usize;
        if n > MAX_ITEMS {
            return None;
        }
        (0..n).map(|_| self.value_at(&mut o, 0)).collect()
    }

    /// The annotations of an `annotation_set_item`, as `@Lcom/example/Foo;(name = value)`.
    pub(super) fn annotation_set(&self, off: u32) -> Vec<String> {
        let d = &self.data;
        let Some(n) = (off != 0).then(|| u32_at(d, off as usize)).flatten() else {
            return vec![];
        };
        (0..(n as usize).min(MAX_ITEMS))
            .filter_map(|i| {
                let item = u32_at(d, off as usize + 4 + i * 4)? as usize;
                // visibility (build, runtime, system), then the annotation
                let mut o = item.checked_add(1)?;
                self.annotation_at(&mut o, 0).map(|a| a.to_string())
            })
            .collect()
    }

    /// The call site that an `invoke-custom` names.
    pub fn call_site(&self, idx: u32) -> Option<CallSite> {
        if idx >= self.call_site_count {
            return None;
        }
        let off = u32_at(&self.data, self.call_sites.checked_add(idx as usize * 4)?)?;
        let mut values = self.encoded_array(off)?.into_iter();
        let (
            Some(Value::MethodHandle(bootstrap)),
            Some(Value::String(name)),
            Some(Value::MethodType(proto)),
        ) = (values.next(), values.next(), values.next())
        else {
            return None;
        };
        Some(CallSite {
            bootstrap,
            name,
            proto,
            args: values.collect(),
        })
    }
}

// ------------------------------------------------------------------ debug information

/// A local variable that the debug information names: it lives in a register over a range.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Local {
    pub reg: u16,
    pub name: String,
    /// type descriptor
    pub ty: Option<String>,
    /// generic signature
    pub signature: Option<String>,
    /// first and end position in units
    pub start: u32,
    pub end: u32,
}

/// The line numbers and the named locals of a method.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct DebugInfo {
    /// (position in units, source line), ascending by position
    pub lines: Vec<(u32, u32)>,
    pub locals: Vec<Local>,
    /// the source file the debug information names, when it differs from the class's
    pub file: Option<String>,
}

/// The parameter types of `(ILjava/lang/String;[J)V`.
fn parameter_types(proto: &str) -> Vec<String> {
    let inner = proto
        .strip_prefix('(')
        .and_then(|p| p.split_once(')'))
        .map_or("", |p| p.0);
    let b = inner.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        let start = i;
        while b[i] == b'[' {
            i += 1;
            if i == b.len() {
                return out;
            }
        }
        if b[i] == b'L' {
            while i < b.len() && b[i] != b';' {
                i += 1;
            }
        }
        i += 1;
        out.push(inner[start..i.min(b.len())].to_string());
    }
    out
}

fn sleb(d: &[u8], o: &mut usize) -> Option<i32> {
    let (mut v, mut shift) = (0i64, 0);
    loop {
        let b = *d.get(*o)?;
        *o += 1;
        v |= i64::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 64 && b & 0x40 != 0 {
                v |= -1i64 << shift;
            }
            return Some(v as i32);
        }
        if shift > 35 {
            return None;
        }
    }
}

/// A method as far as its debug information is concerned.
pub struct MethodShape<'a> {
    pub class: &'a str,
    pub proto: &'a str,
    pub is_static: bool,
    pub code_off: u32,
    pub registers: u16,
    pub ins: u16,
    /// the length of the code in units
    pub size: u32,
}

impl Dex {
    /// The line numbers and local variable names of a method, if the file has them.
    pub fn debug_info(&self, m: MethodShape) -> Option<DebugInfo> {
        let d = &self.data;
        let mut o = u32_at(d, m.code_off as usize + 8)? as usize;
        if o == 0 {
            return None;
        }
        let name = |idx: u32| (idx != 0).then(|| self.string(idx - 1)).flatten();
        let ty = |idx: u32| (idx != 0).then(|| self.type_name(idx - 1)).flatten();
        let mut line = uleb(d, &mut o)? as i64;
        let nparams = uleb(d, &mut o)? as usize;
        if nparams > MAX_ITEMS {
            return None;
        }
        let mut out = DebugInfo::default();
        let mut open: std::collections::HashMap<u16, usize> = Default::default();

        // the parameters sit in the last registers
        let mut reg = m.registers.saturating_sub(m.ins);
        if !m.is_static {
            open.insert(reg, out.locals.len());
            out.locals.push(Local {
                reg,
                name: "this".into(),
                ty: Some(m.class.to_string()),
                signature: None,
                start: 0,
                end: m.size,
            });
            reg += 1;
        }
        let types = parameter_types(m.proto);
        for i in 0..nparams {
            let n = uleb(d, &mut o)?;
            let t = types.get(i);
            if let (Some(n), Some(t)) = (name(n), t) {
                open.insert(reg, out.locals.len());
                out.locals.push(Local {
                    reg,
                    name: n,
                    ty: Some(t.clone()),
                    signature: None,
                    start: 0,
                    end: m.size,
                });
            }
            reg += if matches!(t.map(String::as_str), Some("J" | "D")) {
                2
            } else {
                1
            };
        }

        let mut addr = 0u32;
        let close = |open: &mut std::collections::HashMap<u16, usize>,
                     locals: &mut Vec<Local>,
                     reg: u16,
                     at: u32| {
            if let Some(i) = open.remove(&reg) {
                locals[i].end = at;
            }
        };
        loop {
            let op = *d.get(o)?;
            o += 1;
            match op {
                0 => break,
                1 => addr = addr.saturating_add(uleb(d, &mut o)?),
                2 => line += i64::from(sleb(d, &mut o)?),
                3 | 4 => {
                    let r = uleb(d, &mut o)? as u16;
                    let n = uleb(d, &mut o)?;
                    let t = uleb(d, &mut o)?;
                    let sig = if op == 4 { uleb(d, &mut o)? } else { 0 };
                    close(&mut open, &mut out.locals, r, addr);
                    if let Some(n) = name(n) {
                        open.insert(r, out.locals.len());
                        out.locals.push(Local {
                            reg: r,
                            name: n,
                            ty: ty(t),
                            signature: name(sig),
                            start: addr,
                            end: m.size,
                        });
                    }
                }
                5 => {
                    let r = uleb(d, &mut o)? as u16;
                    close(&mut open, &mut out.locals, r, addr);
                }
                6 => {
                    let r = uleb(d, &mut o)? as u16;
                    let last = out.locals.iter().rev().find(|l| l.reg == r).cloned();
                    if let (Some(mut l), false) = (last, open.contains_key(&r)) {
                        l.start = addr;
                        l.end = m.size;
                        open.insert(r, out.locals.len());
                        out.locals.push(l);
                    }
                }
                7 | 8 => {}
                9 => {
                    let f = uleb(d, &mut o)?;
                    out.file = name(f);
                }
                special => {
                    let adjusted = u32::from(special - 0x0a);
                    addr = addr.saturating_add(adjusted / 15);
                    line += i64::from(adjusted % 15) - 4;
                    if let Ok(l) = u32::try_from(line) {
                        out.lines.push((addr, l));
                    }
                }
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file that holds only the given strings, each a type descriptor too, and `tail`
    /// (the bytes a test reads) after them. Returns it with the offset of `tail`.
    fn fake(strings: &[&str], tail: &[u8]) -> (Dex, usize) {
        let mut data = vec![0u8; 0x70];
        let mut offs = vec![];
        for s in strings {
            offs.push(data.len() as u32);
            data.push(s.len() as u8);
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        }
        let at = data.len();
        data.extend_from_slice(tail);
        let dex = Dex {
            data,
            types: (0..strings.len() as u32).collect(),
            strings: offs,
            protos: vec![],
            fields: vec![],
            methods: vec![],
            handles: 0,
            handle_count: 0,
            call_sites: 0,
            call_site_count: 0,
            classes: vec![],
        };
        (dex, at)
    }

    fn value(tail: &[u8]) -> String {
        let (d, at) = fake(&["name", "Lcom/example/Foo;", "text"], tail);
        d.value_at(&mut { at }, 0).unwrap().to_string()
    }

    #[test]
    fn decodes_encoded_values() {
        // header byte: (size - 1) << 5 | type
        assert_eq!(value(&[0x04, 0x2a]), "42");
        assert_eq!(value(&[0x04, 0xff]), "-1");
        assert_eq!(value(&[0x22, 0x00, 0x80]), "-32768");
        assert_eq!(value(&[0x03, 0x41]), "'A'");
        assert_eq!(value(&[0x1f]), "false");
        assert_eq!(value(&[0x3f]), "true");
        assert_eq!(value(&[0x1e]), "null");
        assert_eq!(value(&[0x17, 0x02]), "\"text\"");
        assert_eq!(value(&[0x18, 0x01]), "com.example.Foo.class");
        // 1.5f keeps its high bytes: 0x3fc00000
        assert_eq!(value(&[0x30, 0xc0, 0x3f]), "1.5f");
        assert_eq!(value(&[0x31, 0xf8, 0x3f]), "1.5");
        // {1, 2}
        assert_eq!(value(&[0x1c, 0x02, 0x04, 0x01, 0x04, 0x02]), "{1, 2}");
        // @Foo(name = 7)
        assert_eq!(
            value(&[0x1d, 0x01, 0x01, 0x00, 0x04, 0x07]),
            "@com.example.Foo(name = 7)"
        );
        // truncated and unknown values are not read
        let (d, at) = fake(&[], &[0x26, 0x01]);
        assert!(d.value_at(&mut { at }, 0).is_none());
        assert!(d.value_at(&mut { at }, MAX_DEPTH + 1).is_none());
    }

    #[test]
    fn reads_call_sites_and_method_handles() {
        let strings = ["Lcom/Bs;", "boot", "V", "run", "Lcom/Impl;", "body"];
        let (mut d, at) = fake(&strings, &[]);
        let site_ids = at;
        let handles = at + 4;
        let array = (handles + 16) as u32;
        let mut tail = vec![];
        tail.extend_from_slice(&array.to_le_bytes());
        // invoke-static of method 0, then of method 1
        tail.extend_from_slice(&[4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0]);
        // four values: handle 0, "run", the prototype ()V, handle 1
        tail.extend_from_slice(&[4, 0x16, 0, 0x17, 3, 0x15, 0, 0x16, 1]);
        d.data.extend_from_slice(&tail);
        d.protos = vec![(0, 2, 0)];
        d.methods = vec![(0, 0, 1), (4, 0, 5)];
        (d.call_sites, d.call_site_count) = (site_ids, 1);
        (d.handles, d.handle_count) = (handles, 2);

        let c = d.call_site(0).unwrap();
        assert_eq!(c.bootstrap.kind, "invoke-static");
        assert_eq!(c.bootstrap.target, "Lcom/Bs;->boot()V");
        assert_eq!((c.name.as_str(), c.proto.as_str()), ("run", "()V"));
        // the body that the bootstrap method is given
        let body = c.implementation().unwrap();
        assert_eq!(body.target, "Lcom/Impl;->body()V");
        assert_eq!(body.method, Some(1));
        assert!(d.call_site(1).is_none());
    }

    #[test]
    fn splits_parameter_types() {
        assert_eq!(
            parameter_types("(I[JLjava/lang/String;[[D)V"),
            ["I", "[J", "Ljava/lang/String;", "[[D"]
        );
        assert!(parameter_types("()V").is_empty());
    }

    #[test]
    fn reads_debug_information() {
        // code item header (16 bytes, debug info offset at +8), then the debug info
        let strings = ["count", "I", "msg", "Ljava/lang/String;"];
        let (mut d, at) = fake(&strings, &[]);
        let debug_at = (at + 16) as u32;
        let mut code = vec![0u8; 16];
        code[8..12].copy_from_slice(&debug_at.to_le_bytes());
        code.extend_from_slice(&[
            10, // line_start
            2,  // two parameters: (I, String)
            1,
            0, // names: "count" (string 0 + 1), none
            // start local v1 "msg" (string 2), type String (3)
            0x03,
            0x01,
            0x03,
            0x04,
            // advance pc 2, advance line +3, then a special opcode: adjusted 0x0a + 15 + 5
            0x01,
            0x02,
            0x02,
            0x03,
            0x0a + 20,
            // end local v1
            0x05,
            0x01,
            0x00,
        ]);
        d.data.extend_from_slice(&code);
        let info = d
            .debug_info(MethodShape {
                class: "Lcom/example/Foo;",
                proto: "(ILjava/lang/String;)V",
                is_static: false,
                code_off: at as u32,
                registers: 4,
                ins: 3,
                size: 30,
            })
            .unwrap();
        // this = v1, count = v2, the unnamed String parameter v3
        let names: Vec<_> = info
            .locals
            .iter()
            .map(|l| (l.reg, l.name.as_str()))
            .collect();
        assert_eq!(names, [(1, "this"), (2, "count"), (1, "msg")]);
        assert_eq!(info.locals[1].ty.as_deref(), Some("I"));
        // `msg` takes v1 over from `this` at position 0 and ends at 2 + 20 / 15 = 3
        assert_eq!((info.locals[2].start, info.locals[2].end), (0, 3));
        assert_eq!(info.locals[2].ty.as_deref(), Some("Ljava/lang/String;"));
        // line 10 + 3 + (20 % 15 - 4) = 14 at position 3
        assert_eq!(info.lines, [(3, 14)]);
    }
}
