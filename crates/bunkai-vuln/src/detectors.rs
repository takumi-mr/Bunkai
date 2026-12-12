//! The built-in detectors: calls that cannot be used safely, unbounded copies and formats, and
//! format strings that the program does not fix.
//!
//! All of them read the lifted LLVM IR. A call is found by its callee (an import, a symbol or a
//! thunk), its arguments are followed back through copies, casts, `phi` and `select` to where the
//! value came from, and the way it went is the evidence of the finding.

use crate::{
    Detector, Evidence, Finding, IrContext, Location, RuleMeta, Severity, StepKind, TraceStep,
};
use bunkai_decomp::ast::Ty;
use bunkai_decomp::ir::{Inst, Op, Value};
use std::collections::HashSet;
use std::sync::Arc;

/// How far back a value is followed.
const DEPTH: usize = 24;

/// Functions that return what the outside world sent.
const INPUT: &[&str] = &[
    "getenv",
    "secure_getenv",
    "fgets",
    "gets",
    "read",
    "recv",
    "recvfrom",
    "fread",
    "getline",
    "getdelim",
    "readline",
    "getpass",
];

/// Message translation: (callee, index of the message).
const GETTEXT: &[(&str, usize)] = &[
    ("gettext", 0),
    ("dgettext", 1),
    ("dcgettext", 1),
    ("ngettext", 0),
    ("dngettext", 1),
    ("dcngettext", 1),
];

/// `name` as the table spells it: without a PLT / version suffix and a leading underscore.
fn base(name: &str, known: impl Fn(&str) -> bool) -> Option<&str> {
    let n = name.split('@').next().unwrap_or(name);
    [n, n.strip_prefix('_').unwrap_or(n)]
        .into_iter()
        .find(|c| known(c))
}

/// A call instruction with its callee's name and arguments.
fn calls<'a, 'b>(
    ctx: &'b IrContext<'a>,
) -> impl Iterator<Item = (&'a Inst, String, &'a [Value])> + 'b {
    ctx.ir
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(move |i| match &i.op {
            Op::Call { callee, args } => Some((i, ctx.callee_name(callee)?, args.as_slice())),
            _ => None,
        })
}

fn step(ctx: &IrContext<'_>, inst: Option<&Inst>, kind: StepKind, note: String) -> TraceStep {
    let addr = inst.and_then(|i| ctx.insn_addr(i.loc));
    TraceStep {
        kind,
        addr,
        func: Some(ctx.func.addr),
        func_name: Some(ctx.func.name.clone()),
        ir: inst.map(|i| ctx.format_inst(i)),
        note,
    }
}

/// Where a value came from.
#[derive(Debug, Clone, PartialEq)]
enum Origin {
    /// a string of the binary's own data
    Const,
    /// an argument of the function
    Param(String),
    /// the result of a call
    Call(String),
    /// read from memory
    Memory,
    Unknown,
}

/// Follow `v` back to where it came from. The steps are collected sink-first.
fn origins(
    ctx: &IrContext<'_>,
    v: &Value,
    steps: &mut Vec<TraceStep>,
    seen: &mut HashSet<String>,
    depth: usize,
) -> Vec<Origin> {
    if depth == 0 {
        return vec![Origin::Unknown];
    }
    match v {
        Value::Global(_) | Value::GlobalOff(..) => {
            if ctx.c_string(v).is_some() {
                vec![Origin::Const]
            } else {
                steps.push(step(
                    ctx,
                    None,
                    StepKind::Source,
                    format!("data at {}", fmt(v)),
                ));
                vec![Origin::Memory]
            }
        }
        Value::Local(n) => {
            if !seen.insert(n.clone()) {
                return vec![];
            }
            if ctx.ir.params.iter().any(|(p, _)| p == n) {
                steps.push(step(
                    ctx,
                    None,
                    StepKind::Source,
                    format!(
                        "argument `{}` of `{}`",
                        n.trim_start_matches("arg_"),
                        ctx.func.name
                    ),
                ));
                return vec![Origin::Param(n.clone())];
            }
            let Some(def) = ctx.def(n) else {
                return vec![Origin::Unknown];
            };
            match &def.op {
                Op::Copy(x) | Op::Cast { v: x, .. } => {
                    steps.push(step(
                        ctx,
                        Some(def),
                        StepKind::Propagate,
                        "value is passed on".into(),
                    ));
                    origins(ctx, x, steps, seen, depth - 1)
                }
                Op::Phi { incoming } => {
                    steps.push(step(
                        ctx,
                        Some(def),
                        StepKind::Branch,
                        format!("one of {} values, by the path taken", incoming.len()),
                    ));
                    incoming
                        .iter()
                        .flat_map(|(x, _)| origins(ctx, x, steps, seen, depth - 1))
                        .collect()
                }
                Op::Select { a, b, .. } => {
                    steps.push(step(
                        ctx,
                        Some(def),
                        StepKind::Branch,
                        "one of two values".into(),
                    ));
                    let mut o = origins(ctx, a, steps, seen, depth - 1);
                    o.extend(origins(ctx, b, steps, seen, depth - 1));
                    o
                }
                // an address that is moved by a constant keeps what it points into
                Op::Bin { op, a, b } if matches!(op.as_str(), "add" | "sub") => {
                    steps.push(step(
                        ctx,
                        Some(def),
                        StepKind::Propagate,
                        "offset added".into(),
                    ));
                    let x = if matches!(a, Value::Int(_)) { b } else { a };
                    origins(ctx, x, steps, seen, depth - 1)
                }
                Op::Gep { ptr, .. } => {
                    steps.push(step(
                        ctx,
                        Some(def),
                        StepKind::Propagate,
                        "offset added".into(),
                    ));
                    origins(ctx, ptr, steps, seen, depth - 1)
                }
                Op::Call { callee, args } => {
                    let name = ctx
                        .callee_name(callee)
                        .unwrap_or_else(|| "an indirect call".into());
                    // a translated message is as constant as the message
                    let message = GETTEXT
                        .iter()
                        .find(|(n, _)| *n == name.trim_start_matches('_'))
                        .and_then(|(_, at)| args.get(*at));
                    if let Some(msg) = message {
                        steps.push(step(
                            ctx,
                            Some(def),
                            StepKind::Propagate,
                            format!("`{name}` translates the message"),
                        ));
                        return origins(ctx, msg, steps, seen, depth - 1);
                    }
                    steps.push(step(
                        ctx,
                        Some(def),
                        StepKind::Source,
                        format!("returned by `{name}`"),
                    ));
                    vec![Origin::Call(name)]
                }
                Op::Load { .. } => {
                    steps.push(step(
                        ctx,
                        Some(def),
                        StepKind::Source,
                        "read from memory".into(),
                    ));
                    vec![Origin::Memory]
                }
                _ => vec![Origin::Unknown],
            }
        }
        _ => vec![],
    }
}

fn fmt(v: &Value) -> String {
    match v {
        Value::Global(g) => format!("@{g}"),
        Value::GlobalOff(g, o) => format!("@{g}+{o}"),
        _ => "a value".into(),
    }
}

/// How much a non-constant value is believed to be the program's input.
fn taint(o: &Origin) -> f32 {
    match o {
        Origin::Const => 0.0,
        Origin::Call(n) if INPUT.contains(&n.trim_start_matches('_')) => 0.9,
        Origin::Param(_) => 0.7,
        Origin::Call(_) => 0.6,
        Origin::Memory => 0.5,
        Origin::Unknown => 0.4,
    }
}

/// What a detector knows about one place it flags.
struct Hit {
    severity: Severity,
    confidence: f32,
    message: String,
    /// where the value came from, before the sink
    path: Vec<TraceStep>,
    note: String,
}

fn finding(ctx: &IrContext<'_>, rule: &RuleMeta, inst: &Inst, hit: Hit) -> Finding {
    let addr = ctx.insn_addr(inst.loc).unwrap_or(ctx.func.addr);
    let mut path = hit.path;
    path.push(step(ctx, Some(inst), StepKind::Sink, hit.message.clone()));
    Finding {
        rule: rule.id.clone(),
        cwe: rule.cwe,
        severity: hit.severity,
        confidence: hit.confidence,
        message: hit.message,
        location: Location {
            addr,
            func: None,
            func_name: None,
        },
        evidence: Evidence {
            ir: Some(ctx.format_inst(inst)),
            insn: None,
            note: hit.note,
            path,
        },
    }
}

/// The steps of the path that led to a value, in the order the value took.
fn path_of(ctx: &IrContext<'_>, v: &Value) -> (Vec<Origin>, Vec<TraceStep>) {
    let mut steps = vec![];
    let o = origins(ctx, v, &mut steps, &mut HashSet::new(), DEPTH);
    steps.reverse();
    (o, steps)
}

fn has_string_conversion(format: &str) -> bool {
    let mut it = format.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            continue;
        }
        if it.peek() == Some(&'%') {
            it.next();
            continue;
        }
        // flags, width, precision and length are not the conversion
        while let Some(&n) = it.peek() {
            if n.is_ascii_digit() || "-+ #.*hlLqjzt".contains(n) {
                it.next();
            } else {
                break;
            }
        }
        if matches!(it.next(), Some('s' | 'S' | '[')) {
            return true;
        }
    }
    false
}

// ------------------------------------------------------------------ gets

/// `gets` reads a line of any length (CWE-242).
pub struct BannedFunction;

impl BannedFunction {
    fn meta() -> RuleMeta {
        RuleMeta {
            id: "banned-function".into(),
            name: "Use of an inherently dangerous function".into(),
            cwe: 242,
            severity: Severity::Critical,
            description: "gets() reads a line of any length: no buffer is big enough".into(),
        }
    }
}

impl Detector for BannedFunction {
    fn info(&self) -> RuleMeta {
        Self::meta()
    }

    fn check_ir(&self, ctx: &IrContext<'_>, out: &mut Vec<Finding>) {
        let rule = Self::meta();
        for (inst, name, _) in calls(ctx) {
            if base(&name, |n| n == "gets").is_none() {
                continue;
            }
            let hit = Hit {
                severity: Severity::Critical,
                confidence: 0.95,
                message: "`gets` cannot limit how much it reads".into(),
                path: vec![],
                note: "the length of the input decides how far the buffer is overrun".into(),
            };
            out.push(finding(ctx, &rule, inst, hit));
        }
    }
}

// ------------------------------------------------------------------ strcpy / sprintf

/// Copies and formats that do not know the size of their destination (CWE-120).
pub struct UnboundedCopy;

/// (callee, index of the source or format, is it a format)
const COPIES: &[(&str, usize, bool)] = &[
    ("strcpy", 1, false),
    ("stpcpy", 1, false),
    ("strcat", 1, false),
    ("wcscpy", 1, false),
    ("wcscat", 1, false),
    ("sprintf", 1, true),
    ("vsprintf", 1, true),
];

impl UnboundedCopy {
    fn meta() -> RuleMeta {
        RuleMeta {
            id: "unbounded-copy".into(),
            name: "Copy without a bound on the size of the destination".into(),
            cwe: 120,
            severity: Severity::High,
            description: "strcpy / strcat / sprintf write as much as the source holds, whatever the destination's size is".into(),
        }
    }
}

impl Detector for UnboundedCopy {
    fn info(&self) -> RuleMeta {
        Self::meta()
    }

    fn check_ir(&self, ctx: &IrContext<'_>, out: &mut Vec<Finding>) {
        let rule = Self::meta();
        for (inst, name, args) in calls(ctx) {
            let Some(callee) = base(&name, |n| COPIES.iter().any(|c| c.0 == n)) else {
                continue;
            };
            let (_, at, is_format) = *COPIES.iter().find(|c| c.0 == callee).unwrap();
            let Some(src) = args.get(at) else { continue };
            if matches!(src, Value::Undef) {
                continue;
            }
            let (origin, path) = path_of(ctx, src);
            let constant = ctx.c_string(src);
            let (severity, confidence, what) = match (&constant, is_format) {
                // the copy of a constant is as long as the constant
                (Some(s), false) => (
                    Severity::Low,
                    0.3,
                    format!("copies the {}-byte constant {s:?}", s.len()),
                ),
                // a format of numbers only writes a bounded amount
                (Some(f), true) if !has_string_conversion(f) => (
                    Severity::Low,
                    0.2,
                    format!("writes the numbers of the format {f:?}"),
                ),
                (Some(f), true) => (
                    Severity::High,
                    0.65,
                    format!("writes the strings of the format {f:?}"),
                ),
                (None, _) => {
                    let t = origin.iter().map(taint).fold(0.0, f32::max);
                    (
                        Severity::High,
                        (0.55 + t * 0.25).min(0.85),
                        if is_format {
                            "writes a format that the program does not fix".into()
                        } else {
                            "copies data of unknown length".into()
                        },
                    )
                }
            };
            let hit = Hit {
                severity,
                confidence,
                message: format!("`{callee}` {what} into a buffer of unknown size"),
                path,
                note: "the destination's size is never compared with what is written".into(),
            };
            out.push(finding(ctx, &rule, inst, hit));
        }
    }
}

// ------------------------------------------------------------------ printf

/// A format string that is not a constant (CWE-134).
pub struct FormatString;

/// (callee, index of the format)
const FORMATTERS: &[(&str, usize)] = &[
    ("printf", 0),
    ("vprintf", 0),
    ("fprintf", 1),
    ("vfprintf", 1),
    ("dprintf", 1),
    ("vdprintf", 1),
    ("sprintf", 1),
    ("vsprintf", 1),
    ("snprintf", 2),
    ("vsnprintf", 2),
    ("asprintf", 1),
    ("vasprintf", 1),
    ("syslog", 1),
    ("vsyslog", 1),
    ("wprintf", 0),
    ("fwprintf", 1),
    ("printf_chk", 1),
    ("fprintf_chk", 2),
    ("dprintf_chk", 2),
    ("sprintf_chk", 3),
    ("snprintf_chk", 4),
    ("syslog_chk", 2),
];

impl FormatString {
    fn meta() -> RuleMeta {
        RuleMeta {
            id: "format-string".into(),
            name: "Externally-controlled format string".into(),
            cwe: 134,
            severity: Severity::High,
            description: "the format of a printf-like call is not a constant, so its conversions can be chosen from outside".into(),
        }
    }
}

impl Detector for FormatString {
    fn info(&self) -> RuleMeta {
        Self::meta()
    }

    fn check_ir(&self, ctx: &IrContext<'_>, out: &mut Vec<Finding>) {
        let rule = Self::meta();
        for (inst, name, args) in calls(ctx) {
            // `__printf_chk` is `printf_chk` with its leading underscores removed
            let Some(callee) = base(name.trim_start_matches('_'), |n| {
                FORMATTERS.iter().any(|c| c.0 == n)
            }) else {
                continue;
            };
            let (_, at) = *FORMATTERS.iter().find(|c| c.0 == callee).unwrap();
            let Some(format) = args.get(at) else { continue };
            if matches!(format, Value::Undef | Value::Null | Value::Int(_)) {
                continue;
            }
            let (origin, path) = path_of(ctx, format);
            let t = origin.iter().map(taint).fold(0.0, f32::max);
            if t == 0.0 {
                continue;
            }
            let hit = Hit {
                severity: Severity::High,
                confidence: t,
                message: format!("the format string of `{callee}` is not a constant"),
                path,
                note:
                    "a `%n` or `%s` in the string reads or writes memory the caller did not choose"
                        .into(),
            };
            out.push(finding(ctx, &rule, inst, hit));
        }
    }
}

// ------------------------------------------------------------------ stack buffer

/// A write whose length is known, into a buffer on the stack (CWE-121).
pub struct StackOverflow;

/// The least distance between two addresses of the frame that makes them two objects.
const MIN_OBJECT: i64 = 8;

/// How a call's length is known.
#[derive(Clone, Copy)]
enum Len {
    /// the NUL-terminated constant at this argument, and its terminator
    CString(usize),
    /// a constant at this argument
    Arg(usize),
    /// a constant format (without conversions) at this argument, and the terminator
    Format(usize),
    /// the product of two constant arguments
    Product(usize, usize),
}

/// (callee, index of the destination, the length)
const WRITES: &[(&str, usize, Len)] = &[
    ("strcpy", 0, Len::CString(1)),
    ("stpcpy", 0, Len::CString(1)),
    ("sprintf", 0, Len::Format(1)),
    ("memcpy", 0, Len::Arg(2)),
    ("memmove", 0, Len::Arg(2)),
    ("memset", 0, Len::Arg(2)),
    ("strncpy", 0, Len::Arg(2)),
    ("fgets", 0, Len::Arg(1)),
    ("read", 1, Len::Arg(2)),
    ("recv", 1, Len::Arg(2)),
    ("fread", 0, Len::Product(1, 2)),
];

impl StackOverflow {
    fn meta() -> RuleMeta {
        RuleMeta {
            id: "stack-overflow".into(),
            name: "Write past the end of a stack buffer".into(),
            cwe: 121,
            severity: Severity::High,
            description: "a call writes more bytes than the stack has room for after the buffer"
                .into(),
        }
    }
}

/// The offset in `%frame` that `v` points at, and the instruction that makes it so.
fn frame_offset<'a>(ctx: &IrContext<'a>, v: &Value, depth: usize) -> Option<(i64, &'a Inst)> {
    let Value::Local(n) = v else { return None };
    if depth == 0 {
        return None;
    }
    let def = ctx.def(n)?;
    match &def.op {
        Op::Cast { v: x, .. } | Op::Copy(x) => frame_offset(ctx, x, depth - 1),
        Op::Gep { ptr, idx } if matches!(def.opty, Ty::Int(8) | Ty::UInt(8)) => {
            let [Value::Int(k)] = idx.as_slice() else {
                return None;
            };
            let k = i64::try_from(*k).ok()?;
            match ptr {
                Value::Local(base) if base == "frame" => Some((k, def)),
                _ => frame_offset(ctx, ptr, depth - 1).map(|(o, root)| (o + k, root)),
            }
        }
        Op::Bin { op, a, b } if op == "add" => match (a, b) {
            (x, Value::Int(k)) | (Value::Int(k), x) => {
                let k = i64::try_from(*k).ok()?;
                frame_offset(ctx, x, depth - 1).map(|(o, root)| (o + k, root))
            }
            _ => None,
        },
        _ => None,
    }
}

fn constant(v: &Value) -> Option<u64> {
    match v {
        Value::Int(k) => u64::try_from(*k).ok().filter(|&n| n <= u64::from(u32::MAX)),
        _ => None,
    }
}

impl Detector for StackOverflow {
    fn info(&self) -> RuleMeta {
        Self::meta()
    }

    fn check_ir(&self, ctx: &IrContext<'_>, out: &mut Vec<Finding>) {
        let rule = Self::meta();
        let Some(entry) = ctx.frame_entry else { return };
        // where the frame's objects begin: the addresses that the code takes
        let mut starts: Vec<i64> = ctx
            .ir
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .filter_map(|i| match &i.op {
                Op::Gep {
                    ptr: Value::Local(p),
                    ..
                } if p == "frame" => {
                    Some(frame_offset(ctx, &Value::Local(i.dest.clone()?), DEPTH)?.0)
                }
                _ => None,
            })
            .collect();
        starts.sort_unstable();
        starts.dedup();

        for (inst, name, args) in calls(ctx) {
            let Some(callee) = base(&name, |n| WRITES.iter().any(|w| w.0 == n)) else {
                continue;
            };
            let &(_, at, len) = WRITES.iter().find(|w| w.0 == callee).unwrap();
            let Some(dest) = args.get(at) else { continue };
            let Some((offset, root)) = frame_offset(ctx, dest, DEPTH) else {
                continue;
            };
            let written = match len {
                Len::CString(i) => args
                    .get(i)
                    .and_then(|s| ctx.c_string(s))
                    .map(|s| s.len() as u64 + 1),
                Len::Arg(i) => args.get(i).and_then(constant),
                Len::Format(i) => args
                    .get(i)
                    .and_then(|s| ctx.c_string(s))
                    .filter(|f| !f.contains('%'))
                    .map(|f| f.len() as u64 + 1),
                Len::Product(i, j) => args
                    .get(i)
                    .and_then(constant)
                    .zip(args.get(j).and_then(constant))
                    .map(|(a, b)| a * b),
            };
            let Some(written) = written.filter(|&n| n > 0) else {
                continue;
            };
            let to_frame_end = entry - offset;
            let to_next = starts
                .iter()
                .find(|&&s| s > offset)
                .map(|s| s - offset)
                // an address a few bytes on is the same buffer, indexed
                .filter(|&n| (MIN_OBJECT..to_frame_end).contains(&n));
            let written_i = i64::try_from(written).unwrap_or(i64::MAX);
            let (confidence, message, note) = if written_i > to_frame_end {
                (
                    0.9,
                    format!(
                        "`{callee}` writes {written} bytes into a stack buffer that has {to_frame_end} bytes up to the end of the frame"
                    ),
                    "the write reaches the saved registers and the return address".to_string(),
                )
            } else if let Some(room) = to_next.filter(|&r| written_i > r) {
                (
                    0.5,
                    format!(
                        "`{callee}` writes {written} bytes into a stack buffer that is followed by another object after {room} bytes"
                    ),
                    "the write runs into the next object of the frame (the size of the buffer is not recorded in the binary, so this is a guess from the addresses the function takes)".to_string(),
                )
            } else {
                continue;
            };
            let hit = Hit {
                severity: Severity::High,
                confidence,
                message,
                path: vec![step(
                    ctx,
                    Some(root),
                    StepKind::Source,
                    format!(
                        "buffer on the stack at frame offset {offset} ({to_frame_end} bytes below the end of the frame)"
                    ),
                )],
                note,
            };
            out.push(finding(ctx, &rule, inst, hit));
        }
    }
}

/// The detectors that [`crate::Scanner::builtin`] runs.
pub fn builtin() -> Vec<Arc<dyn Detector>> {
    vec![
        Arc::new(BannedFunction),
        Arc::new(UnboundedCopy),
        Arc::new(FormatString),
        Arc::new(StackOverflow),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_format_of_numbers_has_no_string_conversion() {
        assert!(has_string_conversion("hello %s"));
        assert!(has_string_conversion("%-20.5s|"));
        assert!(has_string_conversion("%ls"));
        assert!(has_string_conversion("%[a-z]"));
        assert!(!has_string_conversion("%d and %5.2f"));
        assert!(!has_string_conversion("100%% sure"));
        assert!(!has_string_conversion("%lu bytes"));
    }

    #[test]
    fn names_are_matched_without_decoration() {
        let known = |n: &str| n == "strcpy";
        assert_eq!(base("strcpy", known), Some("strcpy"));
        assert_eq!(base("strcpy@plt", known), Some("strcpy"));
        assert_eq!(base("_strcpy", known), Some("strcpy"));
        assert_eq!(base("strcpy_s", known), None);
    }

    #[test]
    fn only_input_is_believed_more_than_unknown_memory() {
        assert_eq!(taint(&Origin::Const), 0.0);
        assert!(taint(&Origin::Call("getenv".into())) > taint(&Origin::Param("arg_rdi".into())));
        assert!(taint(&Origin::Param("arg_rdi".into())) > taint(&Origin::Memory));
        assert!(taint(&Origin::Memory) > taint(&Origin::Unknown));
    }
}
