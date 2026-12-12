//! String extraction (ASCII + UTF-16LE).

use crate::loader::Binary;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringEntry {
    pub addr: u64,
    pub encoding: &'static str,
    pub value: String,
    pub section: String,
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r'
}

/// The string constants of a Java program, which the loader lists in `.strings`.
fn java_constants(bin: &Binary) -> Vec<StringEntry> {
    let mut out = Vec::new();
    for sec in bin.sections.iter().filter(|s| s.name == ".strings") {
        let mut addr = sec.addr;
        let all = bin.bytes_at(sec.addr).unwrap_or_default();
        let all = &all[..all.len().min(sec.size as usize)];
        for s in all.split_inclusive(|&b| b == 0) {
            out.push(StringEntry {
                addr,
                encoding: "utf8",
                value: String::from_utf8_lossy(s.strip_suffix(&[0]).unwrap_or(s)).into_owned(),
                section: sec.name.clone(),
            });
            addr += s.len() as u64;
        }
    }
    out
}

pub fn extract(bin: &Binary, min_len: usize) -> Vec<StringEntry> {
    if bin.jvm.is_some() || bin.dex.is_some() {
        return java_constants(bin);
    }
    let mut out = Vec::new();
    let raw = bin.info.format == crate::loader::Format::Raw;
    for sec in &bin.sections {
        if bin.wasm.is_some() && !sec.name.starts_with(".data.") {
            continue;
        }
        if sec.file_size == 0 || (sec.exec && !raw) {
            continue;
        }
        let start = sec.file_offset as usize;
        let end = (sec.file_offset + sec.file_size).min(bin.data.len() as u64) as usize;
        let Some(d) = bin.data.get(start..end) else {
            continue;
        };

        // ASCII / UTF-8-ish
        let mut i = 0;
        while i < d.len() {
            if printable(d[i]) {
                let s = i;
                while i < d.len() && printable(d[i]) {
                    i += 1;
                }
                if i - s >= min_len {
                    out.push(StringEntry {
                        addr: sec.addr + s as u64,
                        encoding: "ascii",
                        value: String::from_utf8_lossy(&d[s..i]).into_owned(),
                        section: sec.name.clone(),
                    });
                }
            }
            i += 1;
        }
        // UTF-16LE
        let mut i = 0;
        while i + 1 < d.len() {
            if printable(d[i]) && d[i + 1] == 0 {
                let s = i;
                let mut chars = Vec::new();
                while i + 1 < d.len() && printable(d[i]) && d[i + 1] == 0 {
                    chars.push(d[i] as u16);
                    i += 2;
                }
                if chars.len() >= min_len {
                    out.push(StringEntry {
                        addr: sec.addr + s as u64,
                        encoding: "utf16le",
                        value: String::from_utf16_lossy(&chars),
                        section: sec.name.clone(),
                    });
                }
            } else {
                i += 2;
            }
        }
    }
    out.sort_by_key(|s| s.addr);
    out
}
