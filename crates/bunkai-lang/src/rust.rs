use crate::{Evidence, Lang};

/// Rust: legacy (`_ZN…17h<hash>E`) and v0 (`_R…`) symbol mangling, SysV/Win64 calls.
pub struct Rust;

impl Lang for Rust {
    fn id(&self) -> &'static str {
        "rust"
    }
    fn name(&self) -> &'static str {
        "Rust"
    }
    fn detect(&self, e: &Evidence) -> u8 {
        let hashed = e
            .symbols
            .iter()
            .filter(|s| demangle(s).is_some_and(|_| has_hash(s)))
            .count();
        if hashed >= 1 {
            return 90;
        }
        if e.symbols
            .iter()
            .any(|s| s.starts_with("_R") && s.contains("Cs"))
        {
            return 80;
        }
        if e.symbols
            .iter()
            .any(|s| s == "rust_begin_unwind" || s == "rust_eh_personality")
            || e.sections.iter().any(|s| s == ".rustc")
        {
            return 85;
        }
        if e.strings.iter().any(|s| s.contains("/rustc/")) {
            return 70;
        }
        0
    }
    fn demangle(&self, symbol: &str) -> Option<String> {
        demangle(symbol)
    }
}

fn has_hash(sym: &str) -> bool {
    let Some(parts) = segments(sym) else {
        return false;
    };
    parts.last().is_some_and(|h| is_hash(h))
}

fn is_hash(s: &str) -> bool {
    s.len() == 17 && s.starts_with('h') && s[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// The length-prefixed path segments of `_ZN<len><name>…E`.
fn segments(sym: &str) -> Option<Vec<&str>> {
    let mut rest = sym.strip_prefix("_ZN").or_else(|| sym.strip_prefix("ZN"))?;
    let mut out = vec![];
    loop {
        if rest == "E" {
            return (!out.is_empty()).then_some(out);
        }
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        let n: usize = rest[..digits].parse().ok()?;
        let body = rest.get(digits..digits + n)?;
        out.push(body);
        rest = &rest[digits + n..];
    }
}

fn unescape(seg: &str) -> String {
    let seg = seg
        .strip_prefix("_$")
        .map(|r| format!("${r}"))
        .unwrap_or_else(|| seg.to_string());
    let mut out = String::new();
    let mut s = seg.as_str();
    while !s.is_empty() {
        if s.starts_with("..") {
            out.push_str("::");
            s = &s[2..];
        } else if let Some(r) = s.strip_prefix('$') {
            let Some(end) = r.find('$') else {
                out.push('$');
                s = r;
                continue;
            };
            let code = &r[..end];
            let c = match code {
                "LT" => "<".to_string(),
                "GT" => ">".to_string(),
                "RF" => "&".to_string(),
                "BP" => "*".to_string(),
                "SP" => "@".to_string(),
                "C" => ",".to_string(),
                "LP" => "(".to_string(),
                "RP" => ")".to_string(),
                c if c.starts_with('u') => u32::from_str_radix(&c[1..], 16)
                    .ok()
                    .and_then(char::from_u32)
                    .map(String::from)
                    .unwrap_or_else(|| format!("${c}$")),
                c => format!("${c}$"),
            };
            out.push_str(&c);
            s = &r[end + 1..];
        } else {
            let c = s.chars().next().unwrap();
            out.push(c);
            s = &s[c.len_utf8()..];
        }
    }
    out
}

/// `_ZN4core9panicking5panic17h0123456789abcdefE` → `core::panicking::panic`
/// (the trailing hash is dropped). `None` when it is not a legacy Rust symbol.
pub fn demangle(sym: &str) -> Option<String> {
    if sym.starts_with("_R") {
        return crate::v0::demangle(sym);
    }
    let mut parts = segments(sym)?;
    if parts.last().is_some_and(|h| is_hash(h)) {
        parts.pop();
    }
    if parts.is_empty() {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|p| unescape(p))
            .collect::<Vec<_>>()
            .join("::"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_names() {
        assert_eq!(
            demangle("_ZN4core9panicking5panic17h0123456789abcdefE").as_deref(),
            Some("core::panicking::panic")
        );
        assert_eq!(
            demangle("_ZN3std2io5stdio6_print17h0123456789abcdefE").as_deref(),
            Some("std::io::stdio::_print")
        );
        // generic and trait impls
        assert_eq!(
            demangle("_ZN60_$LT$alloc..string..String$u20$as$u20$core..fmt..Display$GT$3fmt17h0123456789abcdefE")
                .as_deref(),
            Some("<alloc::string::String as core::fmt::Display>::fmt")
        );
        assert!(demangle("main").is_none());
        assert!(demangle("_ZN4core5panic").is_none());
    }
}
