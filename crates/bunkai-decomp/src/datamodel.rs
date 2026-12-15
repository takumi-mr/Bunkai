//! The C data model of the target: how wide `int`, `long` and pointers are.
//!
//! Machine code only says "32 bits were read"; whether that is an `int` or a
//! `long` is a property of the compiler's ABI. The decompiler keeps widths
//! (`int32_t`) and uses a [`DataModel`] only to choose the C spelling.

use std::cell::RefCell;

/// Widths in bits of the C types of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataModel {
    pub name: &'static str,
    /// is plain `char` signed (x86: yes, ARM / PowerPC / RISC-V Linux: no)
    pub char_signed: bool,
    /// write `signed char` / `unsigned char` for numbers, so that they do not depend on
    /// what plain `char` is for the compiler that reads them
    pub explicit_char: bool,
    pub short: u32,
    pub int: u32,
    pub long: u32,
    pub long_long: u32,
    pub pointer: u32,
    /// `wchar_t`
    pub wchar: u32,
    /// The C library of the target, when the catalog has the structure layouts of
    /// that build. `None` names no structure from the catalog.
    pub layouts: Option<Layouts>,
}

/// Which structure layouts of the catalog the target uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layouts {
    pub library: &'static str,
    /// as `Arch` prints it (`x86_64`)
    pub arch: &'static str,
    /// the version of the library as far as the binary tells: major, minor, patch
    /// (`None`: unknown, so the newest build of the catalog is taken)
    pub version: Option<(u16, u16, u16)>,
}

impl Layouts {
    pub fn new(library: &'static str, arch: &'static str) -> Layouts {
        Layouts {
            library,
            arch,
            version: None,
        }
    }

    pub fn with_version(self, version: Option<(u16, u16, u16)>) -> Layouts {
        Layouts { version, ..self }
    }

    /// The version as the catalog writes it (`2.33.0`).
    pub fn version_text(&self) -> Option<String> {
        self.version.map(|(a, b, c)| format!("{a}.{b}.{c}"))
    }
}

impl DataModel {
    /// 32-bit targets: `int`, `long` and pointers are all 32 bits.
    pub const ILP32: DataModel = DataModel {
        name: "ilp32",
        char_signed: true,
        explicit_char: false,
        short: 16,
        int: 32,
        long: 32,
        long_long: 64,
        pointer: 32,
        wchar: 4,
        layouts: None,
    };
    /// 64-bit Unix (Linux, macOS, BSD): `long` and pointers are 64 bits.
    pub const LP64: DataModel = DataModel {
        name: "lp64",
        char_signed: true,
        explicit_char: false,
        short: 16,
        int: 32,
        long: 64,
        long_long: 64,
        pointer: 64,
        wchar: 4,
        layouts: None,
    };
    /// 64-bit Windows: `long` stays 32 bits, only `long long` and pointers are 64.
    pub const LLP64: DataModel = DataModel {
        name: "llp64",
        char_signed: true,
        explicit_char: false,
        short: 16,
        int: 32,
        long: 32,
        long_long: 64,
        pointer: 64,
        wchar: 2,
        layouts: None,
    };
    /// 16-bit `int` with 32-bit `long` and pointers (AVR, MSP430 and similar).
    pub const IP16L32: DataModel = DataModel {
        name: "ip16l32",
        char_signed: true,
        explicit_char: false,
        short: 16,
        int: 16,
        long: 32,
        long_long: 64,
        pointer: 16,
        wchar: 2,
        layouts: None,
    };

    pub const ALL: [DataModel; 4] = [Self::LP64, Self::LLP64, Self::ILP32, Self::IP16L32];

    pub fn by_name(n: &str) -> Option<DataModel> {
        let n = n.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|m| m.name == n)
    }

    pub fn with_char_signed(self, signed: bool) -> DataModel {
        DataModel {
            char_signed: signed,
            ..self
        }
    }

    /// For code that is compiled for another target than the one it was read from.
    pub fn with_explicit_char(self) -> DataModel {
        DataModel {
            explicit_char: true,
            ..self
        }
    }

    /// C spelling of an integer type of `bits` width.
    pub fn int_name(&self, bits: u32, signed: bool) -> String {
        let u = if signed { "" } else { "unsigned " };
        let base = match bits {
            8 => {
                // `char` is its own type: plain `char` only when it has the requested signedness
                return match (signed, self.char_signed) {
                    (true, true) | (false, false) if !self.explicit_char => "char".into(),
                    (true, _) => "signed char".into(),
                    (false, _) => "unsigned char".into(),
                };
            }
            128 => return format!("{u}__int128"),
            b if b == self.int => "int",
            b if b == self.short => "short",
            b if b == self.long => "long",
            b if b == self.long_long => "long long",
            // no C type of this width: keep the exact-width name
            b => return format!("{}int{b}_t", if signed { "" } else { "u" }),
        };
        format!("{u}{base}")
    }
}

/// How integer types are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TypeStyle {
    /// `int32_t`, `uint64_t`: exact widths, no data model needed
    #[default]
    Fixed,
    /// `int`, `unsigned long`: names chosen by the data model
    Native(DataModel),
}

impl TypeStyle {
    pub fn int_name(&self, bits: u32, signed: bool) -> String {
        match self {
            TypeStyle::Fixed => format!("{}int{bits}_t", if signed { "" } else { "u" }),
            TypeStyle::Native(m) => m.int_name(bits, signed),
        }
    }

    /// Respell a type name that contains exact-width names (`uint8_t [96]` for the frame).
    pub fn respell(&self, s: &str) -> String {
        let TypeStyle::Native(m) = self else {
            return s.to_string();
        };
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find("int") {
            let start = rest[..i].strip_suffix('u').map_or(i, |_| i - 1);
            let after = &rest[i + 3..];
            let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty()
                && after[digits.len()..].starts_with("_t")
                && (start == 0 || !rest.as_bytes()[start - 1].is_ascii_alphanumeric())
            {
                out.push_str(&rest[..start]);
                out.push_str(&m.int_name(digits.parse().unwrap_or(64), start == i));
                rest = &after[digits.len() + 2..];
            } else {
                out.push_str(&rest[..i + 3]);
                rest = after;
            }
        }
        out.push_str(rest);
        out
    }
}

thread_local! {
    static STYLE: RefCell<TypeStyle> = const { RefCell::new(TypeStyle::Fixed) };
}

/// The style the printer is using on this thread.
pub(crate) fn current() -> TypeStyle {
    STYLE.with(|s| *s.borrow())
}

/// Run `f` with `style` in force for everything it prints.
pub fn with_style<T>(style: TypeStyle, f: impl FnOnce() -> T) -> T {
    let old = STYLE.with(|s| s.replace(style));
    let r = f();
    STYLE.with(|s| *s.borrow_mut() = old);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_model() {
        let (lp64, llp64, ilp32) = (DataModel::LP64, DataModel::LLP64, DataModel::ILP32);
        assert_eq!(lp64.int_name(32, true), "int");
        assert_eq!(lp64.int_name(64, false), "unsigned long");
        assert_eq!(llp64.int_name(64, true), "long long");
        assert_eq!(llp64.int_name(32, false), "unsigned int");
        assert_eq!(ilp32.int_name(64, true), "long long");
        assert_eq!(lp64.int_name(16, false), "unsigned short");
        assert_eq!(DataModel::IP16L32.int_name(16, true), "int");
        // 16-bit int: 32 bits is long
        assert_eq!(DataModel::IP16L32.int_name(32, true), "long");
    }

    #[test]
    fn char_signedness_is_part_of_the_model() {
        assert_eq!(DataModel::LP64.int_name(8, false), "unsigned char");
        assert_eq!(DataModel::LP64.int_name(8, true), "char");
        let arm = DataModel::LP64.with_char_signed(false);
        assert_eq!(arm.int_name(8, false), "char");
        assert_eq!(arm.int_name(8, true), "signed char");
        let portable = arm.with_explicit_char();
        assert_eq!(portable.int_name(8, false), "unsigned char");
        assert_eq!(portable.int_name(8, true), "signed char");
    }

    #[test]
    fn respells_exact_width_names() {
        let s = TypeStyle::Native(DataModel::LP64);
        assert_eq!(s.respell("uint8_t [96]"), "unsigned char [96]");
        assert_eq!(s.respell("int64_t"), "long");
        assert_eq!(s.respell("uint32_t"), "unsigned int");
        assert_eq!(s.respell("xuint32_t"), "xuint32_t");
        assert_eq!(TypeStyle::Fixed.respell("uint8_t [96]"), "uint8_t [96]");
    }

    #[test]
    fn by_name() {
        assert_eq!(DataModel::by_name("LLP64"), Some(DataModel::LLP64));
        assert_eq!(DataModel::by_name("nope"), None);
    }
}
