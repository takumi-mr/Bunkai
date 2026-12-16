//! Library functions of the host: what a call to an import does when the library is
//! not loaded.
//!
//! [`Machine::bind_import`] points the import slot of the program at an address where
//! nothing is. When the pc gets there, the machine runs a model of the function (by
//! name) and returns to the caller, as the real function would. A function without a
//! model stops the run with [`Stop::Import`]. The models see the program's memory
//! and nothing else: output goes to the machine's output, and there are no files.

use crate::Machine;
use std::collections::BTreeMap;

/// Where the imports that are bound live: no memory is mapped here.
const HOST: u64 = 0xfeed_0000_0000;
const HOST_32: u64 = 0xfeed_0000;
const HEAP: u64 = 0x5000_0000_0000;
const HEAP_32: u64 = 0x5000_0000;
/// Longest string or format the models read.
const STRING: usize = 1 << 20;
/// Most calls to imports kept in the [`crate::Trace`].
pub(crate) const CALLS: usize = 10_000;

/// A call to an import, as the trace keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportCall {
    pub name: String,
    /// the first four arguments, as the registers held them
    pub args: [u64; 4],
    pub result: u64,
}

/// The heap of the models: blocks handed out by `malloc` and friends.
#[derive(Default)]
pub(crate) struct Heap {
    next: u64,
    blocks: BTreeMap<u64, u64>,
    /// data the C library keeps (errno, the character tables), made when first asked for
    statics: BTreeMap<&'static str, u64>,
}

/// What the model of a function did.
pub(crate) enum Done {
    Return(u64),
    /// `exit`
    Exit(i64),
}

/// The function cannot be modeled, or what it was given is wrong: the run stops.
pub(crate) type Failure = String;

/// The integer argument registers of the calling convention.
pub(crate) fn argument_registers(arch: &str, windows: bool) -> &'static [&'static str] {
    match arch {
        "x86_64" if windows => &["rcx", "rdx", "r8", "r9"],
        "x86_64" => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        "arm64" => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        _ => &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
    }
}

/// `__printf_chk`, `_puts`, `strlen@GLIBC_2.2.5`: the name the models are listed by.
fn normalize(name: &str) -> &str {
    let name = name.split('@').next().unwrap_or(name);
    let name = name
        .strip_prefix("__")
        .or_else(|| name.strip_prefix('_'))
        .unwrap_or(name);
    name.strip_suffix("_chk").unwrap_or(name)
}

impl Machine {
    /// Makes calls to the import `name` run its model. `slot` is the pointer the program
    /// calls through (GOT, IAT); `stub` is a call stub, used when the slot is not in the
    /// image. Returns whether the import was bound.
    pub fn bind_import(&mut self, name: &str, slot: Option<u64>, stub: Option<u64>) -> bool {
        let width = (self.cpu().bits() / 8) as usize;
        let base = if width == 4 { HOST_32 } else { HOST };
        let fake = base + self.imports.len() as u64 * 16;
        let bound = match slot {
            Some(slot) => self
                .mem
                .poke(slot, &fake.to_le_bytes()[..width])
                .is_ok()
                .then_some(fake),
            None => None,
        };
        match bound.or(stub) {
            Some(at) => {
                self.imports.insert(at, name.to_string());
                true
            }
            None => false,
        }
    }

    /// The import that calls arriving at `addr` run the model of, if any.
    pub fn import_at(&self, addr: u64) -> Option<&str> {
        self.imports.get(&addr).map(String::as_str)
    }

    /// Selects the Microsoft x64 calling convention for the arguments of the models.
    pub fn set_windows(&mut self, on: bool) {
        self.windows = on;
    }

    /// Why the last [`crate::Stop::Import`] happened.
    pub fn import_note(&self) -> &str {
        &self.note
    }

    fn register(&self, name: &str) -> Option<usize> {
        self.cpu().reg_names().iter().position(|&n| n == name)
    }

    /// The `i`-th integer argument of the call that is being made.
    fn argument(&mut self, i: usize) -> u64 {
        let regs = argument_registers(self.arch(), self.windows);
        if let Some(r) = regs.get(i).and_then(|n| self.register(n)) {
            return self.cpu().reg(r);
        }
        let sp_name = if self.arch() == "x86_64" { "rsp" } else { "sp" };
        let sp = self.register(sp_name).map_or(0, |r| self.cpu().reg(r));
        let width = u64::from(self.cpu().bits() / 8);
        let extra = (i - regs.len()) as u64 * width;
        // x86-64: the return address is on top, and Microsoft's shadow space after it
        let at = match self.arch() {
            "x86_64" => sp + 8 + if self.windows { 32 } else { 0 } + extra,
            _ => sp + extra,
        };
        let mut b = [0; 8];
        let _ = self.mem.read(at, &mut b[..width as usize]);
        u64::from_le_bytes(b)
    }

    fn string(&mut self, at: u64) -> Result<Vec<u8>, Failure> {
        let mut out = vec![];
        loop {
            let mut b = [0];
            self.mem
                .read(at.wrapping_add(out.len() as u64), &mut b)
                .map_err(|f| format!("reads unmapped memory at 0x{:x}", f.addr()))?;
            if b[0] == 0 || out.len() >= STRING {
                return Ok(out);
            }
            out.push(b[0]);
        }
    }

    fn bytes(&mut self, at: u64, len: u64) -> Result<Vec<u8>, Failure> {
        let mut v = vec![0; len.min(STRING as u64 * 16) as usize];
        self.mem
            .read(at, &mut v)
            .map_err(|f| format!("reads unmapped memory at 0x{:x}", f.addr()))?;
        Ok(v)
    }

    fn put(&mut self, at: u64, bytes: &[u8]) -> Result<(), Failure> {
        self.mem
            .write(at, bytes)
            .map_err(|f| format!("writes unmapped memory at 0x{:x}", f.addr()))
    }

    fn alloc(&mut self, size: u64) -> u64 {
        let base = if self.cpu().bits() <= 32 {
            HEAP_32
        } else {
            HEAP
        };
        let at = if self.heap.next == 0 {
            base
        } else {
            self.heap.next
        };
        let size = size.max(1);
        let end = at.saturating_add(size).next_multiple_of(16);
        if self.mem.map(at, end - at).is_err() {
            return 0;
        }
        self.heap.next = end;
        self.heap.blocks.insert(at, size);
        at
    }

    /// A block of the C library's own data that lives as long as the machine.
    fn static_data(&mut self, name: &'static str, make: impl FnOnce(&mut Self) -> Vec<u8>) -> u64 {
        if let Some(&at) = self.heap.statics.get(name) {
            return at;
        }
        let bytes = make(self);
        let at = self.alloc(bytes.len() as u64);
        if at != 0 {
            let _ = self.mem.poke(at, &bytes);
            self.heap.statics.insert(name, at);
        }
        at
    }

    /// `__ctype_b_loc` and the like: a pointer to a pointer to a table indexed from -128.
    fn ctype_table(&mut self, name: &'static str) -> u64 {
        let width = (self.cpu().bits() / 8) as usize;
        let table = self.static_data(name, |_| {
            let mut v = vec![];
            for i in -128i32..256 {
                let c = i as u8 as char;
                let ascii = (0..128).contains(&i);
                match name {
                    "ctype_b" => {
                        let bit = |on: bool, n: u32| u16::from(on && ascii) << n;
                        let bits = bit(c.is_ascii_uppercase(), 8)
                            | bit(c.is_ascii_lowercase(), 9)
                            | bit(c.is_ascii_alphabetic(), 10)
                            | bit(c.is_ascii_digit(), 11)
                            | bit(c.is_ascii_hexdigit(), 12)
                            | bit(c.is_ascii_whitespace() || c == '\x0b', 13)
                            | bit(c.is_ascii_graphic() || c == ' ', 14)
                            | bit(c.is_ascii_graphic(), 15)
                            | bit(c == ' ' || c == '\t', 0)
                            | bit(c.is_ascii_control(), 1)
                            | bit(c.is_ascii_punctuation(), 2)
                            | bit(c.is_ascii_alphanumeric(), 3);
                        v.extend(bits.to_le_bytes());
                    }
                    _ => {
                        let mapped = match (name, ascii) {
                            ("ctype_toupper", true) => i32::from((i as u8).to_ascii_uppercase()),
                            ("ctype_tolower", true) => i32::from((i as u8).to_ascii_lowercase()),
                            _ => i,
                        };
                        v.extend(mapped.to_le_bytes());
                    }
                }
            }
            v
        });
        if table == 0 {
            return 0;
        }
        let element = if name == "ctype_b" { 2 } else { 4 };
        let cell = match name {
            "ctype_b" => "ctype_b_cell",
            "ctype_toupper" => "ctype_toupper_cell",
            _ => "ctype_tolower_cell",
        };
        self.static_data(cell, |_| {
            (table + 128 * element).to_le_bytes()[..width].to_vec()
        })
    }

    fn free(&mut self, at: u64) -> Result<(), Failure> {
        if at != 0 && self.heap.blocks.remove(&at).is_none() {
            return Err(format!(
                "free(0x{at:x}): not a block from malloc (freed twice, or not allocated)"
            ));
        }
        Ok(())
    }

    /// `printf`-style formatting; `first` is the index of the first argument after the format.
    fn format(&mut self, format: &[u8], mut next: usize) -> Result<Vec<u8>, Failure> {
        let mut out = vec![];
        let mut i = 0;
        while i < format.len() {
            if format[i] != b'%' {
                out.push(format[i]);
                i += 1;
                continue;
            }
            i += 1;
            let (mut left, mut zero, mut plus, mut space, mut alt) =
                (false, false, false, false, false);
            while let Some(&c) = format.get(i) {
                match c {
                    b'-' => left = true,
                    b'0' => zero = true,
                    b'+' => plus = true,
                    b' ' => space = true,
                    b'#' => alt = true,
                    _ => break,
                }
                i += 1;
            }
            let mut number = |m: &mut Self, i: &mut usize| -> Option<usize> {
                if format.get(*i) == Some(&b'*') {
                    *i += 1;
                    let v = m.argument(next) as i32;
                    next += 1;
                    return Some(v.unsigned_abs() as usize);
                }
                let start = *i;
                while format.get(*i).is_some_and(u8::is_ascii_digit) {
                    *i += 1;
                }
                std::str::from_utf8(&format[start..*i]).ok()?.parse().ok()
            };
            let width = number(self, &mut i).unwrap_or(0);
            let precision = if format.get(i) == Some(&b'.') {
                i += 1;
                Some(number(self, &mut i).unwrap_or(0))
            } else {
                None
            };
            let mut long = 0;
            while let Some(&c) = format.get(i) {
                match c {
                    b'l' | b'z' | b'j' | b't' | b'q' => long = 8,
                    b'h' => long = if long == 8 { 8 } else { 2 },
                    b'L' => long = 8,
                    _ => break,
                }
                i += 1;
            }
            let Some(&conv) = format.get(i) else { break };
            i += 1;
            let mut arg = |m: &mut Self| {
                let v = m.argument(next);
                next += 1;
                v
            };
            let body: Vec<u8> = match conv {
                b'%' => b"%".to_vec(),
                b'c' => vec![arg(self) as u8],
                b's' => {
                    let p = arg(self);
                    let mut s = if p == 0 {
                        b"(null)".to_vec()
                    } else {
                        self.string(p)?
                    };
                    if let Some(p) = precision {
                        s.truncate(p);
                    }
                    s
                }
                b'd' | b'i' => {
                    let v = arg(self);
                    let v = if long == 8 {
                        v as i64
                    } else if long == 2 {
                        v as i16 as i64
                    } else {
                        v as i32 as i64
                    };
                    let mut t = v.unsigned_abs().to_string();
                    if let Some(p) = precision {
                        while t.len() < p {
                            t.insert(0, '0');
                        }
                    }
                    let sign = if v < 0 {
                        "-"
                    } else if plus {
                        "+"
                    } else if space {
                        " "
                    } else {
                        ""
                    };
                    let pad = if zero && !left && precision.is_none() {
                        width.saturating_sub(sign.len() + t.len())
                    } else {
                        0
                    };
                    format!("{sign}{}{t}", "0".repeat(pad)).into_bytes()
                }
                b'u' | b'x' | b'X' | b'o' | b'p' => {
                    let v = arg(self);
                    let v = match (conv, long) {
                        (b'p', _) | (_, 8) => v,
                        (_, 2) => v & 0xffff,
                        _ => v & 0xffff_ffff,
                    };
                    let mut t = match conv {
                        b'x' | b'p' => format!("{v:x}"),
                        b'X' => format!("{v:X}"),
                        b'o' => format!("{v:o}"),
                        _ => v.to_string(),
                    };
                    if let Some(p) = precision {
                        while t.len() < p {
                            t.insert(0, '0');
                        }
                    }
                    let prefix = match conv {
                        b'p' => "0x",
                        b'x' if alt && v != 0 => "0x",
                        b'X' if alt && v != 0 => "0X",
                        _ => "",
                    };
                    let pad = if zero && !left && precision.is_none() {
                        width.saturating_sub(prefix.len() + t.len())
                    } else {
                        0
                    };
                    format!("{prefix}{}{t}", "0".repeat(pad)).into_bytes()
                }
                other => return Err(format!("the format `%{}` is not modeled", other as char)),
            };
            let pad = width.saturating_sub(body.len());
            if left {
                out.extend(&body);
                out.resize(out.len() + pad, b' ');
            } else {
                out.resize(out.len() + pad, b' ');
                out.extend(&body);
            }
        }
        Ok(out)
    }

    /// Runs the model of the import `name`, then returns to the caller.
    pub(crate) fn host_call(&mut self, name: &str) -> Result<Done, Failure> {
        let n = normalize(name);
        let a = |m: &mut Self, i| m.argument(i);
        let (x, y, z) = (a(self, 0), a(self, 1), a(self, 2));
        let chk = name.split('@').next().is_some_and(|s| s.ends_with("_chk"));
        let cmp = |l: &[u8], r: &[u8]| match l.cmp(r) {
            std::cmp::Ordering::Less => -1i64,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        } as u64;
        let ret = match n {
            "strlen" => self.string(x)?.len() as u64,
            "strnlen" => self.string(x)?.len().min(y as usize) as u64,
            "strcmp" => {
                let (l, r) = (self.string(x)?, self.string(y)?);
                cmp(&l, &r)
            }
            "strncmp" => {
                let (mut l, mut r) = (self.string(x)?, self.string(y)?);
                l.truncate(z as usize);
                r.truncate(z as usize);
                cmp(&l, &r)
            }
            "strcasecmp" | "strncasecmp" => {
                let (mut l, mut r) = (self.string(x)?, self.string(y)?);
                if n == "strncasecmp" {
                    l.truncate(z as usize);
                    r.truncate(z as usize);
                }
                cmp(&l.to_ascii_lowercase(), &r.to_ascii_lowercase())
            }
            "memcmp" | "bcmp" => {
                let (l, r) = (self.bytes(x, z)?, self.bytes(y, z)?);
                cmp(&l, &r)
            }
            "memchr" => {
                let v = self.bytes(x, z)?;
                v.iter()
                    .position(|&b| b == y as u8)
                    .map_or(0, |p| x + p as u64)
            }
            "strchr" | "strrchr" | "index" | "rindex" => {
                let mut s = self.string(x)?;
                s.push(0);
                let found = if n.contains("rchr") || n == "rindex" {
                    s.iter().rposition(|&b| b == y as u8)
                } else {
                    s.iter().position(|&b| b == y as u8)
                };
                found.map_or(0, |p| x + p as u64)
            }
            "strstr" => {
                let (h, nd) = (self.string(x)?, self.string(y)?);
                if nd.is_empty() {
                    x
                } else {
                    h.windows(nd.len())
                        .position(|w| w == nd)
                        .map_or(0, |p| x + p as u64)
                }
            }
            "strcpy" | "stpcpy" => {
                let mut s = self.string(y)?;
                s.push(0);
                self.put(x, &s)?;
                if n == "stpcpy" {
                    x + s.len() as u64 - 1
                } else {
                    x
                }
            }
            "strncpy" => {
                let mut s = self.string(y)?;
                s.resize(z as usize, 0);
                s.truncate(z as usize);
                self.put(x, &s)?;
                x
            }
            "strcat" | "strncat" => {
                let mut s = self.string(y)?;
                if n == "strncat" {
                    s.truncate(z as usize);
                }
                s.push(0);
                let end = x + self.string(x)?.len() as u64;
                self.put(end, &s)?;
                x
            }
            "memcpy" | "memmove" | "bcopy" => {
                let (dst, src) = if n == "bcopy" { (y, x) } else { (x, y) };
                let v = self.bytes(src, z)?;
                self.put(dst, &v)?;
                if n == "bcopy" { 0 } else { x }
            }
            "mempcpy" => {
                let v = self.bytes(y, z)?;
                self.put(x, &v)?;
                x + z
            }
            "memset" => {
                self.put(x, &vec![y as u8; z as usize])?;
                x
            }
            "bzero" => {
                self.put(x, &vec![0; y as usize])?;
                0
            }
            "strdup" => {
                let mut s = self.string(x)?;
                s.push(0);
                let p = self.alloc(s.len() as u64);
                if p != 0 {
                    self.put(p, &s)?;
                }
                p
            }
            "malloc" => self.alloc(x),
            "calloc" => self.alloc(x.saturating_mul(y)),
            "realloc" => {
                let old = self.heap.blocks.get(&x).copied();
                if x != 0 && old.is_none() {
                    return Err(format!("realloc(0x{x:x}): not a block from malloc"));
                }
                let p = self.alloc(y);
                if let (true, Some(old)) = (p != 0, old) {
                    let v = self.bytes(x, old.min(y))?;
                    self.put(p, &v)?;
                    self.free(x)?;
                }
                p
            }
            "free" => {
                self.free(x)?;
                0
            }
            "abs" => (x as i32).unsigned_abs().into(),
            "labs" | "llabs" => (x as i64).unsigned_abs(),
            "atoi" | "atol" | "atoll" => {
                let s = self.string(x)?;
                let s = String::from_utf8_lossy(&s);
                let t = s.trim_start();
                let end = t
                    .char_indices()
                    .find(|&(i, c)| !(c.is_ascii_digit() || (i == 0 && (c == '-' || c == '+'))))
                    .map_or(t.len(), |(i, _)| i);
                t[..end].parse::<i64>().unwrap_or(0) as u64
            }
            "strtol" | "strtoul" | "strtoll" | "strtoull" => {
                let s = self.string(x)?;
                let mut base = z as u32;
                let t: Vec<u8> = s.clone();
                let mut i = t.iter().take_while(|b| b.is_ascii_whitespace()).count();
                let neg = t.get(i) == Some(&b'-');
                if matches!(t.get(i), Some(b'-' | b'+')) {
                    i += 1;
                }
                if (base == 0 || base == 16) && t[i..].starts_with(b"0x") {
                    i += 2;
                    base = 16;
                } else if base == 0 {
                    base = if t.get(i) == Some(&b'0') { 8 } else { 10 };
                }
                let start = i;
                let mut v = 0u64;
                while let Some(d) = t.get(i).and_then(|&c| (c as char).to_digit(base)) {
                    v = v.wrapping_mul(u64::from(base)).wrapping_add(u64::from(d));
                    i += 1;
                }
                if y != 0 {
                    let end = if i == start { x } else { x + i as u64 };
                    let w = (self.cpu().bits() / 8) as usize;
                    self.put(y, &end.to_le_bytes()[..w])?;
                }
                if neg { v.wrapping_neg() } else { v }
            }
            "isdigit" | "isalpha" | "isalnum" | "isspace" | "isupper" | "islower" | "isxdigit"
            | "ispunct" | "isprint" | "isgraph" | "iscntrl" => {
                let c = x as u8 as char;
                let ok = x < 256
                    && match n {
                        "isdigit" => c.is_ascii_digit(),
                        "isalpha" => c.is_ascii_alphabetic(),
                        "isalnum" => c.is_ascii_alphanumeric(),
                        "isspace" => c.is_ascii_whitespace() || c == '\x0b',
                        "isupper" => c.is_ascii_uppercase(),
                        "islower" => c.is_ascii_lowercase(),
                        "isxdigit" => c.is_ascii_hexdigit(),
                        "ispunct" => c.is_ascii_punctuation(),
                        "isprint" => c.is_ascii_graphic() || c == ' ',
                        "isgraph" => c.is_ascii_graphic(),
                        _ => c.is_ascii_control(),
                    };
                u64::from(ok)
            }
            "toupper" => {
                if x < 256 {
                    u64::from((x as u8).to_ascii_uppercase())
                } else {
                    x
                }
            }
            "tolower" => {
                if x < 256 {
                    u64::from((x as u8).to_ascii_lowercase())
                } else {
                    x
                }
            }
            "puts" => {
                let mut s = self.string(x)?;
                s.push(b'\n');
                self.write_output(&s);
                1
            }
            "putchar" => {
                self.write_output(&[x as u8]);
                x & 0xff
            }
            "fputs" => {
                let s = self.string(x)?;
                self.write_output(&s);
                1
            }
            "printf" => {
                // `__printf_chk(flag, format, ...)`
                let k = usize::from(chk);
                let p = a(self, k);
                let f = self.string(p)?;
                let out = self.format(&f, k + 1)?;
                self.write_output(&out);
                out.len() as u64
            }
            "fprintf" => {
                let k = 1 + usize::from(chk);
                let p = a(self, k);
                let f = self.string(p)?;
                let out = self.format(&f, k + 1)?;
                self.write_output(&out);
                out.len() as u64
            }
            "sprintf" => {
                let k = 1 + if chk { 2 } else { 0 };
                let p = a(self, k);
                let f = self.string(p)?;
                let mut out = self.format(&f, k + 1)?;
                let len = out.len() as u64;
                out.push(0);
                self.put(x, &out)?;
                len
            }
            "snprintf" => {
                let k = 2 + if chk { 2 } else { 0 };
                let p = a(self, k);
                let f = self.string(p)?;
                let out = self.format(&f, k + 1)?;
                if y > 0 {
                    let mut kept = out.clone();
                    kept.truncate(y as usize - 1);
                    kept.push(0);
                    self.put(x, &kept)?;
                }
                out.len() as u64
            }
            "getenv" | "secure_getenv" => 0,
            "errno_location" => self.static_data("errno", |_| vec![0; 8]),
            "ctype_b_loc" => self.ctype_table("ctype_b"),
            "ctype_toupper_loc" => self.ctype_table("ctype_toupper"),
            "ctype_tolower_loc" => self.ctype_table("ctype_tolower"),
            "ctype_get_mb_cur_max" => 1,
            // no translations: the message is the message
            "gettext" | "dgettext" | "dcgettext" => {
                if n == "gettext" {
                    x
                } else {
                    y
                }
            }
            "ngettext" | "dngettext" | "dcngettext" => {
                let k = usize::from(n != "ngettext");
                let (one, many, count) = (a(self, k), a(self, k + 1), a(self, k + 2));
                if count == 1 { one } else { many }
            }
            "setlocale" => self.static_data("locale", |_| b"C\0".to_vec()),
            "bindtextdomain" | "textdomain" => x,
            "cxa_atexit" | "atexit" | "cxa_finalize" | "gmon_start" | "signal" | "sigaction"
            | "sigprocmask" | "sigemptyset" | "sigaddset" | "sigfillset" | "setvbuf" | "fflush"
            | "fclose" | "isatty" => 0,
            "reallocarray" => self.alloc(y.saturating_mul(z)),
            "read" | "fread" => 0,
            "write" => {
                let data = self.bytes(y, z)?;
                if matches!(x, 1 | 2) {
                    self.write_output(&data);
                    z
                } else {
                    u64::MAX
                }
            }
            "fwrite" => {
                let data = self.bytes(x, y.saturating_mul(z))?;
                self.write_output(&data);
                z
            }
            "fputc" | "putc" => {
                self.write_output(&[x as u8]);
                x & 0xff
            }
            "exit" | "_exit" | "Exit" => return Ok(Done::Exit(x as i32 as i64)),
            "abort" => return Err("`abort` was called".into()),
            "stack_chk_fail" => {
                return Err(
                    "`__stack_chk_fail` was called: the stack canary was overwritten".into(),
                );
            }
            "assert_fail" | "chk_fail" => {
                return Err(format!(
                    "`{name}` was called: a check in the program failed"
                ));
            }
            _ => return Err(format!("no model for the import `{name}`")),
        };
        Ok(Done::Return(ret))
    }

    /// Sets the result of a modeled call and goes back to the caller.
    pub(crate) fn host_return(&mut self, value: u64) {
        let result = if self.arch().starts_with("riscv") {
            "a0"
        } else if self.arch() == "arm64" {
            "x0"
        } else {
            "rax"
        };
        if let Some(r) = self.register(result) {
            self.cpu_mut().set_reg(r, value);
        }
        let pc = match self.arch() {
            "x86_64" => {
                let sp = self.register("rsp").map_or(0, |r| self.cpu().reg(r));
                let mut b = [0; 8];
                let _ = self.mem.read(sp, &mut b);
                if let Some(r) = self.register("rsp") {
                    self.cpu_mut().set_reg(r, sp.wrapping_add(8));
                }
                u64::from_le_bytes(b)
            }
            "arm64" => self.register("x30").map_or(0, |r| self.cpu().reg(r)),
            _ => self.register("ra").map_or(0, |r| self.cpu().reg(r)),
        };
        self.cpu_mut().set_pc(pc);
    }

    /// What the program printed, within the limit of the output.
    fn write_output(&mut self, bytes: &[u8]) {
        let room = (1usize << 20).saturating_sub(self.output.len());
        self.output
            .extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    pub(crate) fn host_args(&mut self) -> [u64; 4] {
        [0, 1, 2, 3].map(|i| self.argument(i))
    }
}
