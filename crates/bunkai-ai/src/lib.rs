//! AI-assisted analysis for Bunkai.
//!
//! [`label`] walks the call graph bottom-up (callees first) and asks Claude for a
//! provisional name for each function that still has an auto-generated one, plus
//! names for its stack variables / argument registers and the globals it uses.
//! The evidence per function is what a reverse engineer looks at first: the code
//! by basic block with resolved calls and strings, loop structure, callers and
//! callees (see `Session::naming_context`). Names are stored as *suggestions*
//! with a confidence, shown as provisional (`name?`) until a human accepts them.

pub mod claude;

pub use claude::{Claude, DEFAULT_MODEL, Usage};

use anyhow::Result;
use bunkai_service::{Service, Suggestion};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const SYSTEM: &str = "\
You name functions and variables in disassembled machine code for a reverse engineer. \
You get one function at a time: its basic blocks (B0 is the entry; `-> B2, B1` lists successors; \
`[loop back to Bn]` marks a loop), callers, callees, strings and data it references.

Propose the identifier a careful engineer would have written in the source:
- snake_case, C style (parse_http_header, crc32_update, free_node_list). For well-known library \
or runtime routines (memcpy, strlen, a CRC or hash, an allocator, CRT startup code) use the \
conventional name.
- Names ending in `?` are earlier guesses for other functions. Use them as hints, not facts.
- confidence is calibrated, since the human filters by it: 0.9 or more only when strings, imports \
or an unmistakable algorithm settle it; 0.5 to 0.8 for a sound inference from structure and \
neighbours; below 0.5 for a guess. A plain name with honest confidence beats a clever one.
- reason: one short sentence naming the evidence.
- variables: stack slots exactly as written under `Stack slots` (e.g. rbp-0x14) or argument \
registers as used on entry (edi, x0, a0, r0) whose role you can tell. Leave out the rest.
- globals: addresses listed under `Globals` (as 0x...) whose role is clear. Leave out the rest.";

pub fn schema() -> Value {
    let named = |key: &str| {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [key, "name", "confidence"],
            "properties": {
                key: {"type": "string"},
                "name": {"type": "string"},
                "confidence": {"type": "number"},
            }
        })
    };
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["function", "variables", "globals"],
        "properties": {
            "function": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name", "confidence", "reason"],
                "properties": {
                    "name": {"type": "string"},
                    "confidence": {"type": "number"},
                    "reason": {"type": "string"},
                }
            },
            "variables": {"type": "array", "items": named("slot")},
            "globals": {"type": "array", "items": named("addr")},
        }
    })
}

#[derive(Debug, Deserialize)]
struct Answer {
    function: Named,
    #[serde(default)]
    variables: Vec<Slot>,
    #[serde(default)]
    globals: Vec<Global>,
}
#[derive(Debug, Deserialize)]
struct Named {
    name: String,
    confidence: f32,
    #[serde(default)]
    reason: String,
}
#[derive(Debug, Deserialize)]
struct Slot {
    slot: String,
    name: String,
    confidence: f32,
}
#[derive(Debug, Deserialize)]
struct Global {
    addr: String,
    name: String,
    confidence: f32,
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Functions to name at most.
    pub limit: usize,
    /// Suggestions below this confidence are reported but not stored.
    pub min_confidence: f32,
    /// Hide symbol names from the model (evaluation on unstripped binaries).
    pub hide_symbols: bool,
    /// Re-name functions that already have a name (other than user names).
    pub all: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            limit: 50,
            min_confidence: 0.3,
            hide_symbols: false,
            all: false,
        }
    }
}

/// The outcome for one function.
#[derive(Debug, Clone, Serialize)]
pub struct Labeled {
    pub addr: String,
    /// Name before labeling.
    pub before: String,
    /// The analysis name (the real symbol on unstripped binaries).
    pub symbol: String,
    pub name: String,
    pub confidence: f32,
    pub reason: String,
    pub stored: bool,
    pub variables: Vec<(String, String, f32)>,
    pub globals: Vec<(String, String, f32)>,
    pub error: Option<String>,
}

/// Name the functions of the loaded program bottom-up. `each` sees every result
/// as soon as it is stored (for progress output).
pub fn label(
    svc: &Service,
    ai: &Claude,
    opts: &Options,
    mut each: impl FnMut(&Labeled),
) -> Result<(Vec<Labeled>, Usage)> {
    let queue = svc.naming_queue(opts.limit, opts.all, opts.hide_symbols)?;
    let mut usage = Usage::default();
    let mut out = vec![];
    let schema = schema();
    for item in queue.as_array().into_iter().flatten() {
        let addr = item["addr"].as_str().unwrap_or_default().to_string();
        let ctx = svc.naming_context(&addr, opts.hide_symbols)?;
        let mut r = Labeled {
            addr: addr.clone(),
            before: item["name"].as_str().unwrap_or_default().into(),
            symbol: ctx["symbol"].as_str().unwrap_or_default().into(),
            name: String::new(),
            confidence: 0.0,
            reason: String::new(),
            stored: false,
            variables: vec![],
            globals: vec![],
            error: None,
        };
        let binary = ctx["binary"].as_str().unwrap_or_default();
        let user = format!(
            "{}\nName this function.",
            ctx["context"].as_str().unwrap_or_default()
        );
        match ai.json(&[SYSTEM, binary], &user, &schema, &mut usage) {
            Err(e) => r.error = Some(format!("{e:#}")),
            Ok(v) => match serde_json::from_value::<Answer>(v) {
                Err(e) => r.error = Some(format!("unexpected answer shape: {e}")),
                Ok(a) => store(svc, opts, &mut r, a)?,
            },
        }
        each(&r);
        out.push(r);
    }
    Ok((out, usage))
}

fn store(svc: &Service, opts: &Options, r: &mut Labeled, a: Answer) -> Result<()> {
    let sug = |name: &str, confidence: f32, reason: &str| Suggestion {
        name: name.to_string(),
        confidence,
        reason: reason.to_string(),
        source: "claude".into(),
    };
    r.name = a.function.name.clone();
    r.confidence = a.function.confidence;
    r.reason = a.function.reason.clone();
    if !r.name.trim().is_empty() && r.confidence >= opts.min_confidence {
        svc.suggest(&r.addr, None, sug(&r.name, r.confidence, &r.reason))?;
        r.stored = true;
    }
    for v in a.variables {
        if v.confidence >= opts.min_confidence && !v.name.trim().is_empty() {
            svc.suggest(&r.addr, Some(&v.slot), sug(&v.name, v.confidence, ""))?;
        }
        r.variables.push((v.slot, v.name, v.confidence));
    }
    for g in a.globals {
        // only data the function actually references
        if g.confidence >= opts.min_confidence
            && !g.name.trim().is_empty()
            && svc
                .suggest(
                    &g.addr,
                    None,
                    sug(&g.name, g.confidence, &format!("used by {}", r.addr)),
                )
                .is_ok()
        {
            r.globals.push((g.addr, g.name, g.confidence));
        }
    }
    Ok(())
}

/// Lower-case word tokens of an identifier (`parseHTTPHeader`, `parse_http_header`
/// and `_parse_http_header` give the same tokens).
pub fn tokens(name: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let cs: Vec<char> = name.chars().collect();
    for (i, &c) in cs.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let split = !cur.is_empty()
            && c.is_uppercase()
            && (cs[i - 1].is_lowercase() || cs.get(i + 1).is_some_and(|n| n.is_lowercase()));
        if split {
            out.push(std::mem::take(&mut cur));
        }
        cur.extend(c.to_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Similarity of a guess to the real name: (same tokens, token overlap 0..1).
/// Tokens match when equal or when one abbreviates the other
/// (`fib` / `fibonacci`, `str` / `string`, `init` / `initialize`).
pub fn score(guess: &str, truth: &str) -> (bool, f32) {
    let (g, t) = (tokens(guess), tokens(truth));
    let close = |a: &str, b: &str| {
        a == b || (a.len().min(b.len()) >= 3 && (a.starts_with(b) || b.starts_with(a)))
    };
    let mut used = vec![false; t.len()];
    let mut m = 0;
    for x in &g {
        if let Some(k) = (0..t.len()).find(|&k| !used[k] && close(x, &t[k])) {
            used[k] = true;
            m += 1;
        }
    }
    let denom = g.len() + t.len() - m;
    (
        g == t && !g.is_empty(),
        if denom == 0 {
            0.0
        } else {
            m as f32 / denom as f32
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_split() {
        assert_eq!(tokens("parseHTTPHeader"), ["parse", "http", "header"]);
        assert_eq!(tokens("_parse_http_header"), ["parse", "http", "header"]);
        assert_eq!(score("fibonacci", "fib"), (false, 1.0));
        assert_eq!(score("crt_helper", "frame_dummy"), (false, 0.0));
        assert_eq!(score("register_tm_clones", "registerTmClones"), (true, 1.0));
        assert_eq!(score("check_password", "check").1, 0.5);
    }
}
