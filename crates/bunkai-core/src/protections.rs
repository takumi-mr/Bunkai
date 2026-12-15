//! Exploit mitigations of an executable, as `checksec` reports them.
//!
//! The checks read the file's headers and symbol tables, not its code: whether the
//! stack is executable, whether the image can be moved (ASLR / PIE), how the
//! relocations are protected (RELRO), whether the compiler added stack canaries or
//! fortified library calls, and the control-flow protections the file declares.
//! Each [`Check`] has a [`Status`] that says how much of the protection is there, and
//! a `detail` that says what the status was read from.
//!
//! [`scan`] works on the bytes of the file alone, so it applies to any executable that
//! the loaders accept: ELF, PE and Mach-O. A format without such a notion (raw code,
//! Java, DEX, WebAssembly) has no report.

use goblin::{Object, elf, mach, pe};
use serde::{Deserialize, Serialize};

/// How much of a protection a file has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// all of it (`Full RELRO`, `PIE enabled`)
    Enabled,
    /// some of it (`Partial RELRO`, only one of `IBT` and `SHSTK`)
    Partial,
    /// none of it
    Disabled,
    /// the question does not arise (`PIE` of a shared library)
    NotApplicable,
    /// the file does not say (no symbols to look for a canary in)
    Unknown,
}

/// One protection and what the file says about it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    /// stable name for programs: `nx`, `pie`, `relro`, `canary`, `fortify`, `rpath`,
    /// `cet`, `bti`, `aslr`, `dep`, `cfg`, `seh`, `gs`, `codesign`
    pub id: String,
    /// as a person reads it (`Stack canary`)
    pub name: String,
    pub status: Status,
    /// what the status was read from (`PT_GNU_STACK flags rw-`)
    pub detail: String,
}

/// The protections of one executable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// `elf`, `pe` or `macho`
    pub format: String,
    pub checks: Vec<Check>,
}

impl Report {
    pub fn get(&self, id: &str) -> Option<&Check> {
        self.checks.iter().find(|c| c.id == id)
    }

    /// One line per check: the name, the status and what it was read from.
    pub fn to_text(&self) -> String {
        let width = self.checks.iter().map(|c| c.name.len()).max().unwrap_or(0);
        self.checks
            .iter()
            .map(|c| {
                format!(
                    "{:width$}  {:<8}  {}\n",
                    c.name,
                    c.status.label(),
                    c.detail,
                    width = width
                )
            })
            .collect()
    }
}

impl Status {
    /// The word for a person (`n/a` for [`Status::NotApplicable`]).
    pub fn label(self) -> &'static str {
        match self {
            Status::Enabled => "enabled",
            Status::Partial => "partial",
            Status::Disabled => "disabled",
            Status::NotApplicable => "n/a",
            Status::Unknown => "unknown",
        }
    }
}

fn check(id: &str, name: &str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        id: id.into(),
        name: name.into(),
        status,
        detail: detail.into(),
    }
}

/// Why a file has no report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported(pub String);

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unsupported {}

/// The protections of one native library of an APK.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LibraryReport {
    /// the entry name (`lib/arm64-v8a/libfoo.so`)
    pub name: String,
    /// the ABI directory of the entry
    pub abi: Option<String>,
    pub report: Option<Report>,
    /// why the library has no report
    pub error: Option<String>,
}

/// Read the protections of every native library (`lib/<abi>/*.so`) of the APK in `data`.
/// A library that cannot be read has an error and the others are still reported.
pub fn scan_apk(data: &[u8]) -> Result<Vec<LibraryReport>, Unsupported> {
    use crate::android::{self, EntryKind};
    if !android::is_apk(data) {
        return Err(Unsupported("not an APK".into()));
    }
    let apk = android::inspect(data).map_err(Unsupported)?;
    Ok(apk
        .entries
        .into_iter()
        .filter(|e| e.kind == EntryKind::NativeLib)
        .map(|e| {
            let result = android::extract(data, &e.name)
                .map_err(|m| m.to_string())
                .and_then(|bytes| scan(&bytes).map_err(|m| m.to_string()));
            let (report, error) = match result {
                Ok(r) => (Some(r), None),
                Err(m) => (None, Some(m)),
            };
            LibraryReport {
                name: e.name,
                abi: e.abi,
                report,
                error,
            }
        })
        .collect())
}

/// Read the protections of the executable in `data`.
///
/// A universal Mach-O file (several architectures in one) is read in every slice; a check
/// has the weakest status of its slices, and says which slice differs.
pub fn scan(data: &[u8]) -> Result<Report, Unsupported> {
    let object = Object::parse(data).map_err(|e| Unsupported(format!("not an executable: {e}")))?;
    match object {
        Object::Elf(e) => Ok(Report {
            format: "elf".into(),
            checks: elf_checks(&e, data),
        }),
        Object::PE(p) => Ok(Report {
            format: "pe".into(),
            checks: pe_checks(&p, data),
        }),
        Object::Mach(mach::Mach::Binary(m)) => Ok(Report {
            format: "macho".into(),
            checks: macho_checks(&m, data),
        }),
        Object::Mach(mach::Mach::Fat(fat)) => {
            let arches = fat
                .arches()
                .map_err(|e| Unsupported(format!("universal Mach-O: {e}")))?;
            let mut slices = vec![];
            for (i, a) in arches.iter().enumerate() {
                // a slice that is not a Mach-O file (an archive) has nothing to read
                if let Ok(mach::SingleArch::MachO(m)) = fat.get(i) {
                    let bytes = data
                        .get(a.offset as usize..a.offset as usize + a.size as usize)
                        .unwrap_or(&[]);
                    let name =
                        mach::constants::cputype::get_arch_name_from_types(a.cputype, a.cpusubtype)
                            .unwrap_or("unknown");
                    slices.push((name.to_string(), macho_checks(&m, bytes)));
                }
            }
            if slices.is_empty() {
                return Err(Unsupported("empty universal Mach-O file".into()));
            }
            Ok(Report {
                format: "macho".into(),
                checks: merge_slices(slices),
            })
        }
        _ => Err(Unsupported(
            "protections are read from ELF, PE and Mach-O files".into(),
        )),
    }
}

/// Functions that glibc can replace with a bounds-checked `__*_chk` version.
const FORTIFIABLE: [&str; 24] = [
    "memcpy",
    "memmove",
    "memset",
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "stpcpy",
    "sprintf",
    "snprintf",
    "vsprintf",
    "vsnprintf",
    "printf",
    "fprintf",
    "vprintf",
    "vfprintf",
    "read",
    "pread",
    "recv",
    "gets",
    "fgets",
    "realpath",
    "getcwd",
    "wcscpy",
];

/// What the symbol names say about stack canaries and fortified calls.
fn name_checks<'a>(names: impl Iterator<Item = &'a str>, has_symbols: bool) -> [Check; 2] {
    let (mut canary, mut fortified, mut plain) = (false, vec![], false);
    for name in names {
        // Mach-O prefixes C names with one more underscore
        let name = name.trim_start_matches('_');
        let name = name.split('@').next().unwrap_or(name);
        match name {
            "stack_chk_fail" | "stack_chk_guard" | "security_cookie" => canary = true,
            n if n.ends_with("_chk") && !n.starts_with("stack") => fortified.push(n.to_string()),
            n if FORTIFIABLE.contains(&n) => plain = true,
            _ => {}
        }
    }
    fortified.sort();
    fortified.dedup();
    let canary = if canary {
        check(
            "canary",
            "Stack canary",
            Status::Enabled,
            "calls __stack_chk_fail",
        )
    } else if has_symbols {
        check(
            "canary",
            "Stack canary",
            Status::Disabled,
            "no __stack_chk_fail",
        )
    } else {
        check(
            "canary",
            "Stack canary",
            Status::Unknown,
            "no symbols to look in",
        )
    };
    let fortify = if !fortified.is_empty() {
        let shown: Vec<_> = fortified.iter().take(4).cloned().collect();
        let more = fortified.len().saturating_sub(shown.len());
        let mut detail = format!("{} fortified: {}", fortified.len(), shown.join(", "));
        if more > 0 {
            detail.push_str(&format!(", and {more} more"));
        }
        check("fortify", "FORTIFY_SOURCE", Status::Enabled, detail)
    } else if plain {
        check(
            "fortify",
            "FORTIFY_SOURCE",
            Status::Disabled,
            "calls fortifiable functions without a _chk version",
        )
    } else if has_symbols {
        check(
            "fortify",
            "FORTIFY_SOURCE",
            Status::NotApplicable,
            "no fortifiable library calls",
        )
    } else {
        check(
            "fortify",
            "FORTIFY_SOURCE",
            Status::Unknown,
            "no symbols to look in",
        )
    };
    [canary, fortify]
}

// ---------------------------------------------------------------------- ELF

const PT_NOTE: u32 = 4;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_X: u32 = 1;
const DT_BIND_NOW: u64 = 24;
const DT_FLAGS: u64 = 30;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;
const DF_1_PIE: u64 = 0x0800_0000;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;

fn flags(f: u32) -> String {
    format!(
        "{}{}{}",
        if f & 4 != 0 { 'r' } else { '-' },
        if f & 2 != 0 { 'w' } else { '-' },
        if f & 1 != 0 { 'x' } else { '-' }
    )
}

/// What the machine code of an ELF file shows about protections that leave no symbol.
#[derive(Debug, Default, PartialEq, Eq)]
struct CodeFacts {
    /// reads of the stack guard in the thread block (`%fs:0x28`, `%gs:0x14`)
    canary_reads: usize,
    /// AArch64 `paciasp` / `pacibsp`: return addresses are signed
    pac_signs: usize,
    /// stack probes (the 4 KiB steps of `-fstack-clash-protection`)
    clash_probes: usize,
}

/// `bytes` is little-endian code of `machine`.
fn code_facts_of(machine: u16, little_endian: bool, bytes: &[u8]) -> CodeFacts {
    use elf::header::{EM_386, EM_AARCH64, EM_X86_64};
    let mut f = CodeFacts::default();
    match machine {
        EM_X86_64 | EM_386 => {
            for (i, w) in bytes.windows(5).enumerate() {
                let at = |n: usize| bytes.get(i + n).copied();
                // mov reg, fs:[0x28]: 64 REX.W 8b /r (modrm 00 reg 100) 25 28 00 00 00
                if machine == EM_X86_64
                    && w[0] == 0x64
                    && matches!(w[1], 0x48 | 0x4c)
                    && w[2] == 0x8b
                    && w[3] & 0xc7 == 0x04
                    && w[4] == 0x25
                    && bytes.get(i + 5..i + 9) == Some(&[0x28, 0, 0, 0])
                {
                    f.canary_reads += 1;
                }
                // mov eax, gs:[0x14] (65 a1 ...), or mov reg, gs:[0x14] (65 8b modrm 00 reg 101 ...)
                if machine == EM_386
                    && w[0] == 0x65
                    && ((w[1] == 0xa1 && bytes.get(i + 2..i + 6) == Some(&[0x14, 0, 0, 0]))
                        || (w[1] == 0x8b
                            && w[2] & 0xc7 == 0x05
                            && bytes.get(i + 3..i + 7) == Some(&[0x14, 0, 0, 0])))
                {
                    f.canary_reads += 1;
                }
                // sub rsp, 0x1000 ; or qword [rsp], 0
                if machine == EM_X86_64
                    && w == [0x48, 0x81, 0xec, 0x00, 0x10]
                    && at(5) == Some(0)
                    && at(6) == Some(0)
                    && bytes.get(i + 7..i + 12) == Some(&[0x48, 0x83, 0x0c, 0x24, 0x00])
                {
                    f.clash_probes += 1;
                }
            }
        }
        EM_AARCH64 if little_endian => {
            let words: Vec<u32> = bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect();
            for (i, w) in words.iter().enumerate() {
                match *w {
                    0xd503_233f | 0xd503_237f => f.pac_signs += 1, // paciasp, pacibsp
                    // sub sp, sp, #1, lsl #12 ; str xzr, [sp]
                    0xd140_04ff if words.get(i + 1) == Some(&0xf900_03ff) => f.clash_probes += 1,
                    _ => {}
                }
            }
        }
        _ => {}
    }
    f
}

/// The facts of the executable segments (the section table may be stripped).
fn code_facts(e: &elf::Elf, data: &[u8]) -> CodeFacts {
    let mut total = CodeFacts::default();
    for ph in e
        .program_headers
        .iter()
        .filter(|p| p.p_type == elf::program_header::PT_LOAD && p.p_flags & PF_X != 0)
    {
        let range = ph.p_offset as usize..(ph.p_offset.saturating_add(ph.p_filesz)) as usize;
        if let Some(code) = data.get(range) {
            let f = code_facts_of(e.header.e_machine, e.little_endian, code);
            total.canary_reads += f.canary_reads;
            total.pac_signs += f.pac_signs;
            total.clash_probes += f.clash_probes;
        }
    }
    total
}

fn elf_checks(e: &elf::Elf, data: &[u8]) -> Vec<Check> {
    let mut out = vec![];
    let dynamic = |tag: u64| {
        e.dynamic
            .as_ref()
            .and_then(|d| d.dyns.iter().find(|x| x.d_tag == tag))
            .map(|x| x.d_val)
    };
    let relocatable = e.header.e_type == elf::header::ET_REL;

    // NX: the stack segment says whether the stack may run code
    out.push(
        match e.program_headers.iter().find(|p| p.p_type == PT_GNU_STACK) {
            _ if relocatable => check(
                "nx",
                "NX (non-executable stack)",
                Status::NotApplicable,
                "object file",
            ),
            Some(p) if p.p_flags & PF_X == 0 => check(
                "nx",
                "NX (non-executable stack)",
                Status::Enabled,
                format!("PT_GNU_STACK flags {}", flags(p.p_flags)),
            ),
            Some(p) => check(
                "nx",
                "NX (non-executable stack)",
                Status::Disabled,
                format!("PT_GNU_STACK flags {}", flags(p.p_flags)),
            ),
            None => check(
                "nx",
                "NX (non-executable stack)",
                Status::Disabled,
                "no PT_GNU_STACK: the loader makes the stack executable",
            ),
        },
    );

    // PIE: an executable that can be loaded anywhere
    let interp = e
        .program_headers
        .iter()
        .any(|p| p.p_type == elf::program_header::PT_INTERP);
    out.push(match e.header.e_type {
        elf::header::ET_EXEC => check(
            "pie",
            "PIE",
            Status::Disabled,
            "ET_EXEC: fixed load address",
        ),
        elf::header::ET_DYN if interp || dynamic(DT_FLAGS_1).is_some_and(|v| v & DF_1_PIE != 0) => {
            check("pie", "PIE", Status::Enabled, "ET_DYN executable")
        }
        elf::header::ET_DYN => check("pie", "PIE", Status::NotApplicable, "shared object"),
        _ => check("pie", "PIE", Status::NotApplicable, "not an executable"),
    });

    // RELRO: the segment makes the relocated data read-only; BIND_NOW makes that cover the GOT
    let relro = e.program_headers.iter().any(|p| p.p_type == PT_GNU_RELRO);
    let now = dynamic(DT_BIND_NOW).is_some()
        || dynamic(DT_FLAGS).is_some_and(|v| v & DF_BIND_NOW != 0)
        || dynamic(DT_FLAGS_1).is_some_and(|v| v & DF_1_NOW != 0);
    out.push(match (relro, now) {
        _ if relocatable => check("relro", "RELRO", Status::NotApplicable, "object file"),
        (true, true) => check(
            "relro",
            "RELRO",
            Status::Enabled,
            "PT_GNU_RELRO and BIND_NOW (full)",
        ),
        (true, false) => check(
            "relro",
            "RELRO",
            Status::Partial,
            "PT_GNU_RELRO without BIND_NOW: the GOT stays writable",
        ),
        (false, _) => check("relro", "RELRO", Status::Disabled, "no PT_GNU_RELRO"),
    });

    // canary and fortify, from the symbols (imports, and the symbol table of a static file)
    let names: Vec<&str> = e
        .dynsyms
        .iter()
        .filter_map(|s| e.dynstrtab.get_at(s.st_name))
        .chain(e.syms.iter().filter_map(|s| e.strtab.get_at(s.st_name)))
        .collect();
    let code = code_facts(e, data);
    let mut named = name_checks(names.iter().copied(), !names.is_empty());
    // a stripped static file has no names: the guard reads in the code still tell
    if named[0].status == Status::Unknown && code.canary_reads > 0 {
        named[0] = check(
            "canary",
            "Stack canary",
            Status::Enabled,
            format!(
                "{} reads of the stack guard (a static libc can account for them)",
                code.canary_reads
            ),
        );
    }
    out.extend(named);
    // stack clash protection leaves probes only in functions with frames of 4 KiB or more
    if matches!(
        e.header.e_machine,
        elf::header::EM_X86_64 | elf::header::EM_AARCH64
    ) && !relocatable
    {
        out.push(if code.clash_probes > 0 {
            check(
                "clash",
                "Stack clash protection",
                Status::Enabled,
                format!("{} stack probes", code.clash_probes),
            )
        } else {
            check(
                "clash",
                "Stack clash protection",
                Status::Unknown,
                "no probes; only functions with frames of 4 KiB or more have them",
            )
        });
    }

    // a library search path written into the file
    out.push(if !e.rpaths.is_empty() {
        check(
            "rpath",
            "RPATH / RUNPATH",
            Status::Disabled,
            format!("RPATH {}", e.rpaths.join(":")),
        )
    } else if !e.runpaths.is_empty() {
        check(
            "rpath",
            "RPATH / RUNPATH",
            Status::Partial,
            format!("RUNPATH {}", e.runpaths.join(":")),
        )
    } else {
        check("rpath", "RPATH / RUNPATH", Status::Enabled, "none")
    });

    // control-flow protections that the object declares in `.note.gnu.property`
    let features = gnu_property_features(e, data);
    use elf::header::{EM_386, EM_AARCH64, EM_X86_64};
    match e.header.e_machine {
        EM_X86_64 | EM_386 => {
            let f = features.filter(|(m, _)| *m == GNU_PROPERTY_X86_FEATURE_1_AND);
            out.push(match f.map(|(_, v)| v) {
                Some(v) if v & 3 == 3 => check(
                    "cet",
                    "CET (IBT and shadow stack)",
                    Status::Enabled,
                    "IBT and SHSTK",
                ),
                Some(v) if v & 3 != 0 => check(
                    "cet",
                    "CET (IBT and shadow stack)",
                    Status::Partial,
                    if v & 1 != 0 { "IBT only" } else { "SHSTK only" },
                ),
                _ => check(
                    "cet",
                    "CET (IBT and shadow stack)",
                    Status::Disabled,
                    "no x86 feature note",
                ),
            });
        }
        EM_AARCH64 => {
            let f = features.filter(|(m, _)| *m == GNU_PROPERTY_AARCH64_FEATURE_1_AND);
            let bits = f.map_or(0, |(_, v)| v);
            // BTI only counts when the note asks the loader to enforce it; PAC is in the code
            let (bti, pac) = (bits & 1 != 0, bits & 2 != 0 || code.pac_signs > 0);
            out.push(match (bti, pac) {
                (true, true) => check("bti", "BTI and PAC", Status::Enabled, "BTI and PAC"),
                (true, false) => check("bti", "BTI and PAC", Status::Partial, "BTI only"),
                (false, true) => check("bti", "BTI and PAC", Status::Partial, "PAC only"),
                (false, false) => check(
                    "bti",
                    "BTI and PAC",
                    Status::Disabled,
                    "no AArch64 feature note",
                ),
            });
        }
        _ => {}
    }
    out
}

/// The (property type, bits) of the `GNU_PROPERTY_*_FEATURE_1_AND` note, if there is one.
fn gnu_property_features(e: &elf::Elf, data: &[u8]) -> Option<(u32, u32)> {
    let word = |b: &[u8], at: usize| -> Option<u32> {
        let s = b.get(at..at + 4)?;
        let a = [s[0], s[1], s[2], s[3]];
        Some(if e.little_endian {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    };
    let pad = |n: usize, to: usize| n.div_ceil(to) * to;
    let align = if e.is_64 { 8 } else { 4 };
    for ph in e.program_headers.iter().filter(|p| p.p_type == PT_NOTE) {
        let seg = data.get(ph.p_offset as usize..(ph.p_offset + ph.p_filesz) as usize)?;
        let mut at = 0;
        while at + 12 <= seg.len() {
            let (namesz, descsz, kind) = (
                word(seg, at)? as usize,
                word(seg, at + 4)? as usize,
                word(seg, at + 8)?,
            );
            let desc = at + 12 + pad(namesz, 4);
            let end = desc + pad(descsz, 4);
            // NT_GNU_PROPERTY_TYPE_0 of owner "GNU"
            if kind == 5 && seg.get(at + 12..at + 15) == Some(b"GNU") {
                let props = seg.get(desc..desc + descsz)?;
                let mut p = 0;
                while p + 8 <= props.len() {
                    let (ty, size) = (word(props, p)?, word(props, p + 4)? as usize);
                    if matches!(
                        ty,
                        GNU_PROPERTY_X86_FEATURE_1_AND | GNU_PROPERTY_AARCH64_FEATURE_1_AND
                    ) && size >= 4
                    {
                        return Some((ty, word(props, p + 8)?));
                    }
                    p += 8 + pad(size, align);
                }
            }
            at = end;
        }
    }
    None
}

// ----------------------------------------------------------------------- PE

const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;
const HIGH_ENTROPY_VA: u16 = 0x0020;
const DYNAMIC_BASE: u16 = 0x0040;
const NX_COMPAT: u16 = 0x0100;
const NO_SEH: u16 = 0x0400;
const GUARD_CF: u16 = 0x4000;
/// `GuardFlags` of the load configuration
const CF_FUNCTION_TABLE_PRESENT: u32 = 0x400;
const EH_CONTINUATION_TABLE_PRESENT: u32 = 0x40_0000;
/// `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`: its data is a word of extended DLL flags
const DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;
const EX_CET_COMPAT: u32 = 0x1;

fn pe_checks(p: &pe::PE, data: &[u8]) -> Vec<Check> {
    let Some(oh) = p.header.optional_header else {
        return vec![];
    };
    let dll = oh.windows_fields.dll_characteristics;
    let file = p.header.coff_header.characteristics;
    let mut out = vec![];

    out.push(if dll & DYNAMIC_BASE == 0 {
        check(
            "aslr",
            "ASLR (dynamic base)",
            Status::Disabled,
            "no DYNAMIC_BASE",
        )
    } else if file & IMAGE_FILE_RELOCS_STRIPPED != 0 {
        check(
            "aslr",
            "ASLR (dynamic base)",
            Status::Partial,
            "DYNAMIC_BASE, but the relocations are stripped: the image cannot move",
        )
    } else if p.is_64 && dll & HIGH_ENTROPY_VA == 0 {
        check(
            "aslr",
            "ASLR (dynamic base)",
            Status::Partial,
            "DYNAMIC_BASE without HIGH_ENTROPY_VA",
        )
    } else {
        check(
            "aslr",
            "ASLR (dynamic base)",
            Status::Enabled,
            if p.is_64 {
                "DYNAMIC_BASE and HIGH_ENTROPY_VA"
            } else {
                "DYNAMIC_BASE"
            },
        )
    });
    out.push(if dll & NX_COMPAT != 0 {
        check("dep", "DEP (NX compatible)", Status::Enabled, "NX_COMPAT")
    } else {
        check(
            "dep",
            "DEP (NX compatible)",
            Status::Disabled,
            "no NX_COMPAT",
        )
    });
    let load_config = load_config(p, data);
    let word = |at: usize| -> Option<u64> {
        let b = load_config.as_ref()?;
        if p.is_64 {
            Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
        } else {
            Some(u64::from(u32::from_le_bytes(
                b.get(at..at + 4)?.try_into().ok()?,
            )))
        }
    };
    let dword = |at: usize| -> Option<u32> {
        let b = load_config.as_ref()?;
        Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
    };
    // offsets of IMAGE_LOAD_CONFIG_DIRECTORY32 / 64
    let (cookie_at, cf_count_at, guard_flags_at, eh_count_at) = if p.is_64 {
        (0x58, 0x88, 0x90, 0x110)
    } else {
        (0x3c, 0x54, 0x58, 0xa8)
    };
    let guard_flags = dword(guard_flags_at).unwrap_or(0);

    // CFG: the image opts in, and the linker lists the valid call targets
    out.push(if dll & GUARD_CF == 0 {
        check("cfg", "Control Flow Guard", Status::Disabled, "no GUARD_CF")
    } else if guard_flags & CF_FUNCTION_TABLE_PRESENT != 0 {
        let n = word(cf_count_at).unwrap_or(0);
        check(
            "cfg",
            "Control Flow Guard",
            Status::Enabled,
            format!("GUARD_CF, {n} valid call targets"),
        )
    } else {
        check(
            "cfg",
            "Control Flow Guard",
            Status::Partial,
            "GUARD_CF without a function table",
        )
    });

    // `/GS`: the cookie is set up by the load configuration, and the functions that use it
    // load it and mix in the frame pointer. The CRT's own code counts as well.
    let cookie = word(cookie_at).filter(|v| *v != 0);
    let uses = cookie.map_or(0, |c| cookie_uses(p, data, c));
    out.push(match (&load_config, cookie) {
        (_, Some(_)) if uses > 0 => check(
            "gs",
            "Stack cookie (/GS)",
            Status::Enabled,
            format!("{uses} functions check the cookie (the CRT's own count too)"),
        ),
        (_, Some(_)) => check(
            "gs",
            "Stack cookie (/GS)",
            Status::Disabled,
            "SecurityCookie set, but no function uses it",
        ),
        (Some(_), None) => check(
            "gs",
            "Stack cookie (/GS)",
            Status::Disabled,
            "no SecurityCookie",
        ),
        (None, None) => check(
            "gs",
            "Stack cookie (/GS)",
            Status::Disabled,
            "no load configuration",
        ),
    });
    // exceptions: tables on x64, SafeSEH on x86
    out.push(if dll & NO_SEH != 0 {
        check(
            "seh",
            "SafeSEH",
            Status::Enabled,
            "NO_SEH: the image uses no handlers",
        )
    } else if p.is_64 {
        check(
            "seh",
            "SafeSEH",
            Status::NotApplicable,
            "x64 handlers come from tables",
        )
    } else {
        match word(0x40) {
            Some(table) if table != 0 && word(0x44).is_some_and(|n| n != 0) => {
                check("seh", "SafeSEH", Status::Enabled, "SEHandlerTable")
            }
            _ => check("seh", "SafeSEH", Status::Disabled, "no SEHandlerTable"),
        }
    });

    // `/guard:ehcont`: valid exception-handler return targets, for shadow stacks (x64 only)
    out.push(if !p.is_64 {
        check(
            "ehcont",
            "EH continuation (/guard:ehcont)",
            Status::NotApplicable,
            "x64 only",
        )
    } else if guard_flags & EH_CONTINUATION_TABLE_PRESENT != 0 {
        check(
            "ehcont",
            "EH continuation (/guard:ehcont)",
            Status::Enabled,
            format!("{} targets", word(eh_count_at).unwrap_or(0)),
        )
    } else {
        check(
            "ehcont",
            "EH continuation (/guard:ehcont)",
            Status::Disabled,
            "no EH continuation table",
        )
    });

    // `/CETCOMPAT`: hardware shadow stacks may be turned on for the image
    out.push(
        if extended_dll_characteristics(p, data).is_some_and(|v| v & EX_CET_COMPAT != 0) {
            check(
                "cet",
                "CET shadow stack (/CETCOMPAT)",
                Status::Enabled,
                "CET compatible",
            )
        } else {
            check(
                "cet",
                "CET shadow stack (/CETCOMPAT)",
                Status::Disabled,
                "not marked CET compatible",
            )
        },
    );

    // an Authenticode signature: only its presence is read, the chain is not checked
    let signed = oh
        .data_directories
        .get_certificate_table()
        .filter(|d| d.virtual_address != 0 && d.size != 0);
    out.push(match signed {
        Some(d) => check(
            "signature",
            "Authenticode signature",
            Status::Enabled,
            format!("certificate table of {} bytes (not verified)", d.size),
        ),
        None => check(
            "signature",
            "Authenticode signature",
            Status::Disabled,
            "no certificate table",
        ),
    });
    out
}

/// The extended DLL characteristics, a debug directory entry of its own.
fn extended_dll_characteristics(p: &pe::PE, data: &[u8]) -> Option<u32> {
    let oh = p.header.optional_header?;
    let dir = oh.data_directories.get_debug_table()?;
    let offset = pe::utils::find_offset(
        dir.virtual_address as usize,
        &p.sections,
        oh.windows_fields.file_alignment,
        &pe::options::ParseOptions::default(),
    )?;
    let dword = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
    };
    // IMAGE_DEBUG_DIRECTORY is 28 bytes: the type is at 12, the raw data's file offset at 24
    (0..dir.size as usize / 28).find_map(|i| {
        let e = offset + i * 28;
        (dword(e + 12)? == DEBUG_TYPE_EX_DLLCHARACTERISTICS && dword(e + 16)? >= 4)
            .then(|| dword(dword(e + 24)? as usize))
            .flatten()
    })
}

/// How many places in the code load the security cookie and mix the frame into it (the
/// prologue `/GS` writes). `cookie` is the cookie's virtual address.
fn cookie_uses(p: &pe::PE, data: &[u8], cookie: u64) -> usize {
    const MEM_EXECUTE: u32 = 0x2000_0000;
    let base = p.image_base;
    let mut n = 0;
    for s in p
        .sections
        .iter()
        .filter(|s| s.characteristics & MEM_EXECUTE != 0)
    {
        let start = s.pointer_to_raw_data as usize;
        let len = (s
            .size_of_raw_data
            .min(s.virtual_size.max(s.size_of_raw_data))) as usize;
        let Some(code) = data.get(start..start.saturating_add(len)) else {
            continue;
        };
        let rva = u64::from(s.virtual_address);
        for (i, w) in code.windows(10).enumerate() {
            if p.is_64 {
                // mov reg, [rip+disp32] ; then xor reg, rsp|rbp (REX.W 33 /r)
                let rex = matches!(w[0], 0x48 | 0x4c);
                if rex && w[1] == 0x8b && w[2] & 0xc7 == 0x05 {
                    let disp = i64::from(i32::from_le_bytes([w[3], w[4], w[5], w[6]]));
                    let target = (base + rva + i as u64 + 7).wrapping_add_signed(disp);
                    if target == cookie
                        && matches!(w[7], 0x48 | 0x4c)
                        && w[8] == 0x33
                        && matches!(w[9] & 0x07, 4 | 5)
                    {
                        n += 1;
                    }
                }
            } else if w[0] == 0xa1
                && u64::from(u32::from_le_bytes([w[1], w[2], w[3], w[4]])) == cookie
            {
                // mov eax, [cookie] ; then xor eax, esp|ebp, or xor [ebp+disp8], eax
                if (w[5] == 0x33 && matches!(w[6], 0xc4 | 0xc5)) || (w[5] == 0x31 && w[6] == 0x45) {
                    n += 1;
                }
            }
        }
    }
    n
}

/// The load configuration directory of the image, as bytes.
fn load_config(p: &pe::PE, data: &[u8]) -> Option<Vec<u8>> {
    let oh = p.header.optional_header?;
    let dir = *oh.data_directories.get_load_config_table()?;
    if dir.virtual_address == 0 || dir.size == 0 {
        return None;
    }
    let offset = pe::utils::find_offset(
        dir.virtual_address as usize,
        &p.sections,
        oh.windows_fields.file_alignment,
        &pe::options::ParseOptions::default(),
    )?;
    // The structure says how long it is. Older linkers wrote a shorter size in the data
    // directory (0x40 for a 0xc0 structure), which would cut off the fields read later.
    let own = data
        .get(offset..offset + 4)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let len = own.clamp(dir.size, 0x1000) as usize;
    data.get(offset..offset + len).map(<[u8]>::to_vec)
}

// ------------------------------------------------------------------- Mach-O

const MH_EXECUTE: u32 = 2;
const MH_PIE: u32 = 0x0020_0000;
const MH_ALLOW_STACK_EXECUTION: u32 = 0x0002_0000;
const MH_NO_HEAP_EXECUTION: u32 = 0x0100_0000;

/// The checks of a universal file: one per id, as weak as its weakest slice.
fn merge_slices(slices: Vec<(String, Vec<Check>)>) -> Vec<Check> {
    // how much a status promises, so that the weakest one wins
    let rank = |s: Status| match s {
        Status::Disabled => 0,
        Status::Unknown => 1,
        Status::Partial => 2,
        Status::Enabled => 3,
        Status::NotApplicable => 4,
    };
    let mut ids: Vec<String> = vec![];
    for (_, checks) in &slices {
        for c in checks {
            if !ids.contains(&c.id) {
                ids.push(c.id.clone());
            }
        }
    }
    ids.into_iter()
        .map(|id| {
            let found: Vec<(&str, &Check)> = slices
                .iter()
                .filter_map(|(arch, cs)| cs.iter().find(|c| c.id == id).map(|c| (arch.as_str(), c)))
                .collect();
            let weakest = found.iter().map(|(_, c)| c).min_by_key(|c| rank(c.status));
            let weakest = weakest.expect("an id comes from a slice");
            let same = found.iter().all(|(_, c)| c.status == weakest.status);
            let detail = if same && found.len() == slices.len() {
                weakest.detail.clone()
            } else {
                found
                    .iter()
                    .map(|(arch, c)| format!("{arch}: {}", c.detail))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            Check {
                id,
                name: weakest.name.clone(),
                status: weakest.status,
                detail,
            }
        })
        .collect()
}

// code signature blobs (all big-endian)
const CS_SUPERBLOB: u32 = 0xfade_0cc0;
const CS_CODEDIRECTORY: u32 = 0xfade_0c02;
const CS_ENTITLEMENTS: u32 = 0xfade_7171;
const CS_DER_ENTITLEMENTS: u32 = 0xfade_7172;
const CS_CMS_SIGNATURE: u32 = 0xfade_0b01;
const CS_ADHOC: u32 = 0x2;
const CS_RUNTIME: u32 = 0x1_0000;
const CS_LINKER_SIGNED: u32 = 0x2_0000;
const CS_REQUIRE_LV: u32 = 0x2000;

/// What the embedded signature of a slice says.
#[derive(Debug, Default, PartialEq, Eq)]
struct Signature {
    /// flags of the code directory
    flags: u32,
    /// a signature by a certificate, not an empty wrapper (ad hoc signatures have one)
    cms: bool,
    /// the entitlements, as the text the blob holds
    entitlements: Option<String>,
}

fn signature(blob: &[u8]) -> Option<Signature> {
    let word = |at: usize| Some(u32::from_be_bytes(blob.get(at..at + 4)?.try_into().ok()?));
    if word(0)? != CS_SUPERBLOB {
        return None;
    }
    let mut sig = Signature::default();
    let mut found = false;
    for i in 0..word(8)? as usize {
        let at = word(16 + i * 8)? as usize;
        let len = word(at + 4)? as usize;
        match word(at)? {
            CS_CODEDIRECTORY if !found => {
                sig.flags = word(at + 12)?;
                found = true;
            }
            // an ad hoc signature carries an empty CMS wrapper of 8 bytes
            CS_CMS_SIGNATURE => sig.cms = len > 8,
            CS_ENTITLEMENTS | CS_DER_ENTITLEMENTS if sig.entitlements.is_none() => {
                let body = blob.get(at + 8..at + len)?;
                sig.entitlements = Some(String::from_utf8_lossy(body).into_owned());
            }
            _ => {}
        }
    }
    found.then_some(sig)
}

/// Entitlements that take protections away from a hardened process.
const RISKY_ENTITLEMENTS: [&str; 6] = [
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.disable-executable-page-protection",
    "com.apple.security.cs.allow-dyld-environment-variables",
];

/// `slice` is the bytes of this Mach-O file (a slice of a universal file); the offsets of
/// the signature are relative to it.
fn macho_checks(m: &mach::MachO, slice: &[u8]) -> Vec<Check> {
    let f = m.header.flags;
    let exe = m.header.filetype == MH_EXECUTE;
    let mut out = vec![];
    out.push(if !exe {
        check("pie", "PIE", Status::NotApplicable, "not an executable")
    } else if f & MH_PIE != 0 {
        check("pie", "PIE", Status::Enabled, "MH_PIE")
    } else {
        check("pie", "PIE", Status::Disabled, "no MH_PIE")
    });
    out.push(if f & MH_ALLOW_STACK_EXECUTION != 0 {
        check(
            "nx",
            "NX (non-executable stack)",
            Status::Disabled,
            "MH_ALLOW_STACK_EXECUTION",
        )
    } else {
        check(
            "nx",
            "NX (non-executable stack)",
            Status::Enabled,
            if f & MH_NO_HEAP_EXECUTION != 0 {
                "stack not executable; MH_NO_HEAP_EXECUTION"
            } else {
                "stack not executable"
            },
        )
    });
    let names: Vec<String> = m
        .symbols()
        .filter_map(|s| s.ok())
        .map(|(n, _)| n.to_string())
        .collect();
    out.extend(name_checks(
        names.iter().map(String::as_str),
        !names.is_empty(),
    ));
    let blob = m.load_commands.iter().find_map(|c| match c.command {
        mach::load_command::CommandVariant::CodeSignature(l) => {
            slice.get(l.dataoff as usize..(l.dataoff as usize).checked_add(l.datasize as usize)?)
        }
        _ => None,
    });
    let has_command = m.load_commands.iter().any(|c| {
        matches!(
            c.command,
            mach::load_command::CommandVariant::CodeSignature(_)
        )
    });
    let sig = blob.and_then(signature);
    out.push(match (&sig, has_command) {
        (Some(s), _) if s.cms => check(
            "codesign",
            "Code signature",
            Status::Enabled,
            "signed with a certificate (not verified)",
        ),
        (Some(s), _) if s.flags & CS_LINKER_SIGNED != 0 => check(
            "codesign",
            "Code signature",
            Status::Partial,
            "ad hoc, signed by the linker: it names no one",
        ),
        (Some(s), _) if s.flags & CS_ADHOC != 0 => check(
            "codesign",
            "Code signature",
            Status::Partial,
            "ad hoc: it names no one",
        ),
        (Some(_), _) => check(
            "codesign",
            "Code signature",
            Status::Enabled,
            "code directory without an ad hoc flag",
        ),
        (None, true) => check(
            "codesign",
            "Code signature",
            Status::Unknown,
            "LC_CODE_SIGNATURE that could not be read",
        ),
        (None, false) => check(
            "codesign",
            "Code signature",
            Status::Disabled,
            "no LC_CODE_SIGNATURE",
        ),
    });
    if exe {
        out.push(match &sig {
            Some(s) if s.flags & CS_RUNTIME != 0 => check(
                "runtime",
                "Hardened Runtime",
                Status::Enabled,
                if s.flags & CS_REQUIRE_LV != 0 {
                    "runtime flag, library validation required"
                } else {
                    "runtime flag"
                },
            ),
            Some(_) => check(
                "runtime",
                "Hardened Runtime",
                Status::Disabled,
                "no runtime flag in the code directory",
            ),
            None => check(
                "runtime",
                "Hardened Runtime",
                Status::Disabled,
                "not signed",
            ),
        });
        if let Some(text) = sig.as_ref().and_then(|s| s.entitlements.as_deref()) {
            let risky: Vec<&str> = RISKY_ENTITLEMENTS
                .iter()
                .filter(|k| text.contains(**k))
                .map(|k| k.trim_start_matches("com.apple.security."))
                .collect();
            out.push(if risky.is_empty() {
                check(
                    "entitlements",
                    "Risky entitlements",
                    Status::Enabled,
                    "none of the ones that weaken the runtime",
                )
            } else {
                check(
                    "entitlements",
                    "Risky entitlements",
                    Status::Disabled,
                    risky.join(", "),
                )
            });
        }
    }

    // Objective-C: with ARC the compiler calls the retain / release functions itself
    let objc = names
        .iter()
        .any(|n| n.starts_with("_objc_") || n.starts_with("_OBJC_CLASS_"));
    let arc = names.iter().any(|n| {
        matches!(
            n.as_str(),
            "_objc_release"
                | "_objc_retain"
                | "_objc_storeStrong"
                | "_objc_autoreleaseReturnValue"
                | "_objc_retainAutoreleasedReturnValue"
        )
    });
    out.push(match (objc, arc) {
        (_, true) => check(
            "arc",
            "ARC",
            Status::Enabled,
            "calls objc_retain / objc_release",
        ),
        (true, false) => check(
            "arc",
            "ARC",
            Status::Disabled,
            "Objective-C without calls to objc_retain / objc_release",
        ),
        (false, false) => check("arc", "ARC", Status::NotApplicable, "no Objective-C"),
    });

    // arm64e: pointers are signed (pointer authentication)
    const CPU_TYPE_ARM64: u32 = 0x0100_000c;
    if m.header.cputype == CPU_TYPE_ARM64 {
        out.push(if m.header.cpusubtype & 0xff == 2 {
            check("pac", "Pointer authentication", Status::Enabled, "arm64e")
        } else {
            check(
                "pac",
                "Pointer authentication",
                Status::Disabled,
                "not arm64e",
            )
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_that_is_no_executable_has_no_report() {
        assert!(scan(b"not a binary at all").is_err());
        assert!(scan(&[]).is_err());
    }

    #[test]
    fn code_facts_are_found_in_the_bytes() {
        use elf::header::{EM_386, EM_AARCH64, EM_X86_64};
        // mov rax, fs:[0x28]
        let x64 = [0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0];
        assert_eq!(code_facts_of(EM_X86_64, true, &x64).canary_reads, 1);
        // the same bytes are no guard read on another machine
        assert_eq!(code_facts_of(EM_AARCH64, true, &x64).canary_reads, 0);
        // another offset of the thread block is not the guard
        let other = [0x64, 0x48, 0x8b, 0x04, 0x25, 0x30, 0, 0, 0];
        assert_eq!(code_facts_of(EM_X86_64, true, &other).canary_reads, 0);
        // mov eax, gs:[0x14]
        let x86 = [0x65, 0xa1, 0x14, 0, 0, 0];
        assert_eq!(code_facts_of(EM_386, true, &x86).canary_reads, 1);
        // sub rsp, 0x1000 ; or qword [rsp], 0
        let probe = [0x48, 0x81, 0xec, 0, 0x10, 0, 0, 0x48, 0x83, 0x0c, 0x24, 0];
        assert_eq!(code_facts_of(EM_X86_64, true, &probe).clash_probes, 1);
        // a large `sub` without the probe is not one
        assert_eq!(code_facts_of(EM_X86_64, true, &probe[..7]).clash_probes, 0);
        // paciasp, then a probe step
        let arm: Vec<u8> = [0xd503_233f_u32, 0xd140_04ff, 0xf900_03ff]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let f = code_facts_of(EM_AARCH64, true, &arm);
        assert_eq!((f.pac_signs, f.clash_probes), (1, 1));
        // big-endian code is not decoded
        assert_eq!(code_facts_of(EM_AARCH64, false, &arm), CodeFacts::default());
    }

    #[test]
    fn a_signature_blob_gives_its_flags_and_entitlements() {
        // a super blob with a code directory (flags 0x10002) and an entitlements blob
        let ent = b"<key>com.apple.security.get-task-allow</key>";
        let mut blob = vec![];
        let be = |v: u32| v.to_be_bytes();
        let cd_at = 12 + 16;
        let ent_at = cd_at + 20;
        blob.extend(be(CS_SUPERBLOB));
        blob.extend(be(0));
        blob.extend(be(2));
        blob.extend(be(0));
        blob.extend(be(cd_at as u32));
        blob.extend(be(5));
        blob.extend(be(ent_at as u32));
        blob.extend(be(CS_CODEDIRECTORY));
        blob.extend(be(20));
        blob.extend(be(0x20400));
        blob.extend(be(0x1_0002));
        blob.extend(be(0));
        blob.extend(be(CS_ENTITLEMENTS));
        blob.extend(be(8 + ent.len() as u32));
        blob.extend(ent);
        let s = signature(&blob).unwrap();
        assert_eq!(s.flags, 0x1_0002);
        assert!(!s.cms);
        assert!(s.entitlements.unwrap().contains("get-task-allow"));
        // not a signature, and a cut one
        assert!(signature(b"nothing").is_none());
        assert!(signature(&blob[..14]).is_none());
    }

    #[test]
    fn the_weakest_slice_decides() {
        let c = |status| {
            vec![Check {
                id: "x".into(),
                name: "X".into(),
                status,
                detail: "d".into(),
            }]
        };
        let m = merge_slices(vec![
            ("arm64".into(), c(Status::Enabled)),
            ("x86_64".into(), c(Status::Disabled)),
        ]);
        assert_eq!(m[0].status, Status::Disabled);
        assert_eq!(m[0].detail, "arm64: d; x86_64: d");
        // the same everywhere: the detail is not repeated
        let m = merge_slices(vec![
            ("a".into(), c(Status::Enabled)),
            ("b".into(), c(Status::Enabled)),
        ]);
        assert_eq!(m[0].detail, "d");
    }

    #[test]
    fn flags_are_spelled_like_readelf() {
        assert_eq!(flags(6), "rw-");
        assert_eq!(flags(7), "rwx");
    }

    #[test]
    fn names_tell_canaries_and_fortified_calls() {
        let [canary, fortify] = name_checks(
            [
                "puts",
                "__stack_chk_fail",
                "__printf_chk",
                "__memcpy_chk",
                "memcpy@GLIBC_2.14",
            ]
            .into_iter(),
            true,
        );
        assert_eq!(canary.status, Status::Enabled);
        assert_eq!(fortify.status, Status::Enabled);
        assert!(
            fortify.detail.starts_with("2 fortified"),
            "{}",
            fortify.detail
        );
        // a canary alone is not a fortified call; plain `memcpy` without `_chk` is not either
        let [canary, fortify] = name_checks(["__stack_chk_fail", "memcpy"].into_iter(), true);
        assert_eq!(canary.status, Status::Enabled);
        assert_eq!(fortify.status, Status::Disabled);
        // Mach-O adds an underscore to C names
        let [canary, _] = name_checks(["___stack_chk_fail"].into_iter(), true);
        assert_eq!(canary.status, Status::Enabled);
        // nothing fortifiable is imported; or there are no names at all
        let [canary, fortify] = name_checks(["puts"].into_iter(), true);
        assert_eq!(canary.status, Status::Disabled);
        assert_eq!(fortify.status, Status::NotApplicable);
        let [canary, fortify] = name_checks([].into_iter(), false);
        assert_eq!(
            (canary.status, fortify.status),
            (Status::Unknown, Status::Unknown)
        );
    }
}
