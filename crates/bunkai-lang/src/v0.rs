//! Rust's v0 symbol mangling (`_R…`, the default of current rustc), as far as readable names need:
//! paths, inherent and trait impls, generic arguments, closures, and the common types.

struct P<'a> {
    s: &'a [u8],
    i: usize,
    depth: u32,
}

type R<T> = Option<T>;

pub fn demangle(sym: &str) -> Option<String> {
    let body = sym.strip_prefix("_R")?;
    // drop a trailing `.llvm.123`-style suffix
    let body = body.split('.').next()?;
    let mut p = P {
        s: body.as_bytes(),
        i: 0,
        depth: 0,
    };
    // an optional decimal version
    while p.peek().is_some_and(|c| c.is_ascii_digit()) {
        p.i += 1;
    }
    p.path()
}

impl P<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn next(&mut self) -> R<u8> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    /// `<base-62-number>_`: `_` is 0, otherwise the digits' value plus one.
    fn base62(&mut self) -> R<u64> {
        if self.eat(b'_') {
            return Some(0);
        }
        let mut v: u64 = 0;
        loop {
            let c = self.next()?;
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'z' => c - b'a' + 10,
                b'A'..=b'Z' => c - b'A' + 36,
                b'_' => return v.checked_add(1),
                _ => return None,
            };
            v = v.checked_mul(62)?.checked_add(d as u64)?;
        }
    }

    /// `[s <base-62-number>]`: the disambiguator (0 when absent).
    fn disambiguator(&mut self) -> R<u64> {
        if self.eat(b's') {
            Some(self.base62()? + 1)
        } else {
            Some(0)
        }
    }

    fn ident(&mut self) -> R<(u64, String)> {
        let d = self.disambiguator()?;
        if self.peek() == Some(b'u') {
            return None; // punycode
        }
        let mut n = 0usize;
        let mut any = false;
        while let Some(c) = self.peek().filter(u8::is_ascii_digit) {
            n = n.checked_mul(10)?.checked_add((c - b'0') as usize)?;
            self.i += 1;
            any = true;
        }
        if !any {
            return None;
        }
        self.eat(b'_');
        let b = self.s.get(self.i..self.i.checked_add(n)?)?;
        self.i += n;
        Some((d, String::from_utf8(b.to_vec()).ok()?))
    }

    fn lifetime(&mut self) -> R<()> {
        if self.eat(b'L') {
            self.base62()?;
        }
        Some(())
    }

    /// Run `f` at the position a backref (`B<base62>_`) points to.
    fn backref<T>(&mut self, f: impl FnOnce(&mut Self) -> R<T>) -> R<T> {
        let at = self.base62()? as usize;
        if at >= self.i || self.depth > 64 {
            return None;
        }
        let saved = self.i;
        self.i = at;
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        self.i = saved;
        r
    }

    fn path(&mut self) -> R<String> {
        if self.depth > 64 {
            return None;
        }
        match self.next()? {
            b'C' => Some(self.ident()?.1),
            b'M' => {
                self.disambiguator()?;
                self.path()?; // the impl's parent
                Some(format!("<{}>", self.ty()?))
            }
            b'X' => {
                self.disambiguator()?;
                self.path()?;
                let t = self.ty()?;
                let tr = self.path()?;
                Some(format!("<{t} as {tr}>"))
            }
            b'Y' => {
                let t = self.ty()?;
                let tr = self.path()?;
                Some(format!("<{t} as {tr}>"))
            }
            b'N' => {
                let ns = self.next()?;
                let parent = self.path()?;
                let (d, name) = self.ident_or_empty()?;
                Some(match ns {
                    b'C' => format!("{parent}::{{closure#{d}}}"),
                    b'S' => format!("{parent}::{{shim:{name}#{d}}}"),
                    _ if name.is_empty() => parent,
                    _ => format!("{parent}::{name}"),
                })
            }
            b'I' => {
                let base = self.path()?;
                let mut args = vec![];
                while !self.eat(b'E') {
                    args.push(self.generic_arg()?);
                }
                let args: Vec<String> = args.into_iter().flatten().collect();
                Some(if args.is_empty() {
                    base
                } else {
                    format!("{base}::<{}>", args.join(", "))
                })
            }
            b'B' => self.backref(|p| p.path()),
            _ => None,
        }
    }

    /// A closure has an empty identifier name.
    fn ident_or_empty(&mut self) -> R<(u64, String)> {
        self.ident()
    }

    /// `None` is a parse failure; `Some(None)` a lifetime, which is not shown.
    fn generic_arg(&mut self) -> R<Option<String>> {
        match self.peek()? {
            b'L' => {
                self.lifetime()?;
                Some(None)
            }
            b'K' => {
                self.i += 1;
                Some(Some(self.constant()?))
            }
            _ => Some(Some(self.ty()?)),
        }
    }

    fn constant(&mut self) -> R<String> {
        if self.eat(b'p') {
            return Some("_".into());
        }
        if self.eat(b'B') {
            return self.backref(|p| p.constant());
        }
        let t = self.next()?;
        let neg = self.eat(b'n');
        let mut v: u128 = 0;
        while let Some(c) = self.peek() {
            self.i += 1;
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'_' => {
                    return Some(match t {
                        b'b' => (v != 0).to_string(),
                        _ if neg => format!("-{v}"),
                        _ => v.to_string(),
                    });
                }
                _ => return None,
            };
            v = v.checked_mul(16)?.checked_add(d as u128)?;
        }
        None
    }

    fn ty(&mut self) -> R<String> {
        if self.depth > 64 {
            return None;
        }
        let c = self.peek()?;
        let basic = match c {
            b'a' => "i8",
            b'b' => "bool",
            b'c' => "char",
            b'd' => "f64",
            b'e' => "str",
            b'f' => "f32",
            b'h' => "u8",
            b'i' => "isize",
            b'j' => "usize",
            b'l' => "i32",
            b'm' => "u32",
            b'n' => "i128",
            b'o' => "u128",
            b's' => "i16",
            b't' => "u16",
            b'u' => "()",
            b'v' => "...",
            b'x' => "i64",
            b'y' => "u64",
            b'z' => "!",
            b'p' => "_",
            _ => "",
        };
        if !basic.is_empty() {
            self.i += 1;
            return Some(basic.to_string());
        }
        self.i += 1;
        match c {
            b'A' => {
                let t = self.ty()?;
                let n = self.constant()?;
                Some(format!("[{t}; {n}]"))
            }
            b'S' => Some(format!("[{}]", self.ty()?)),
            b'T' => {
                let mut v = vec![];
                while !self.eat(b'E') {
                    v.push(self.ty()?);
                }
                Some(if v.len() == 1 {
                    format!("({},)", v[0])
                } else {
                    format!("({})", v.join(", "))
                })
            }
            b'R' | b'Q' => {
                self.lifetime()?;
                let t = self.ty()?;
                Some(format!("&{}{t}", if c == b'Q' { "mut " } else { "" }))
            }
            b'P' => Some(format!("*const {}", self.ty()?)),
            b'O' => Some(format!("*mut {}", self.ty()?)),
            b'D' => {
                let mut v = vec![];
                while !self.eat(b'E') {
                    v.push(self.path()?);
                }
                self.lifetime()?;
                Some(format!("dyn {}", v.join(" + ")))
            }
            b'B' => self.backref(|p| p.ty()),
            b'C' | b'M' | b'X' | b'Y' | b'N' | b'I' => {
                self.i -= 1;
                self.path()
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_paths() {
        assert_eq!(
            demangle("_RNvCs8rjewcRAIBx_1h4main").as_deref(),
            Some("h::main")
        );
        assert_eq!(
            demangle("_RNvNtCs1234_4core9panicking5panic").as_deref(),
            Some("core::panicking::panic")
        );
    }

    #[test]
    fn generics_and_backrefs() {
        // core::ptr::drop_in_place::<alloc::string::String>
        let s = "_RINvNtCs1_4core3ptr13drop_in_placeNtNtCs2_5alloc6string6StringE";
        assert_eq!(
            demangle(s).as_deref(),
            Some("core::ptr::drop_in_place::<alloc::string::String>")
        );
        // the crate `core` again through a backref (`B4_` points at the `Cs1_4core` path)
        let s = "_RINvNtCs1_4core3ptr13drop_in_placeNtNtB4_3fmt5ErrorE";
        assert_eq!(
            demangle(s).as_deref(),
            Some("core::ptr::drop_in_place::<core::fmt::Error>")
        );
    }

    #[test]
    fn impls_and_closures() {
        // <alloc::string::String>::len
        assert_eq!(
            demangle("_RNvMs_NtCs1_5alloc6stringNtB4_6String3len").as_deref(),
            Some("<alloc::string::String>::len")
        );
        // main::{closure#0}
        assert_eq!(
            demangle("_RNCNvCs1_1h4main0").as_deref(),
            Some("h::main::{closure#0}")
        );
        assert!(demangle("_ZN4core3fooE").is_none());
    }
}
