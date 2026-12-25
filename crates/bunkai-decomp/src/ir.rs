//! Parser for the textual LLVM IR that Bunkai's lifter and LLVM's scalar
//! optimizer produce (a subset: integer and pointer values, no vectors, no
//! aggregates, no exceptions).

use crate::ast::Ty;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Local(String),
    Int(i128),
    Float(String),
    Bool(bool),
    Global(String),
    GlobalOff(String, i64),
    Undef,
    Null,
    Raw(String),
}

#[derive(Debug, Clone)]
pub enum Op {
    Bin {
        op: String,
        a: Value,
        b: Value,
    },
    Icmp {
        pred: String,
        a: Value,
        b: Value,
    },
    Fcmp {
        pred: String,
        a: Value,
        b: Value,
    },
    /// zext / sext / trunc / ptrtoint / inttoptr / bitcast
    Cast {
        op: String,
        v: Value,
    },
    Select {
        c: Value,
        a: Value,
        b: Value,
    },
    Load {
        ptr: Value,
    },
    Store {
        val: Value,
        ptr: Value,
    },
    Gep {
        ptr: Value,
        idx: Vec<Value>,
    },
    Call {
        callee: Value,
        args: Vec<Value>,
    },
    Phi {
        incoming: Vec<(Value, String)>,
    },
    Copy(Value),
    /// `llvm.dbg.value`: `v` is now the variable `var` (a stack slot such as `rbp-0x14`)
    Dbg {
        var: String,
        v: Value,
    },
    Other(String),
}

#[derive(Debug, Clone)]
pub struct Inst {
    pub dest: Option<String>,
    /// type of the result (loaded type for `load`, return type for `call`)
    pub ty: Ty,
    /// type of the operands (source type for casts, stored type for `store`, element type for `getelementptr`)
    pub opty: Ty,
    pub op: Op,
    /// source location: the line of the `!dbg` location (the lifter stores the machine address there)
    pub loc: Option<u32>,
}

#[derive(Debug, Clone)]
pub enum Term {
    Br(String),
    CondBr(Value, String, String),
    Switch {
        v: Value,
        default: String,
        cases: Vec<(i128, String)>,
    },
    Ret(Option<Value>),
    Unreachable,
}

#[derive(Debug, Clone)]
pub struct Block {
    pub label: String,
    pub insts: Vec<Inst>,
    pub term: Term,
    pub term_loc: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Func {
    pub name: String,
    pub ret: Ty,
    pub params: Vec<(String, Ty)>,
    pub blocks: Vec<Block>,
    /// globals the module declares with a known integer width, in bits (see [`global_width`])
    pub globals: HashMap<String, u32>,
    /// takes more arguments than `params` (see [`crate::varargs`])
    pub variadic: bool,
    /// the `sext`s of values that are known not to be negative (`zext nneg`)
    pub positive: HashSet<String>,
}

impl Func {
    /// Names of the functions this one calls directly (not itself), in first-use order.
    pub fn callees(&self) -> Vec<String> {
        let mut v: Vec<String> = vec![];
        for i in self.blocks.iter().flat_map(|b| &b.insts) {
            if let Op::Call {
                callee: Value::Global(g),
                ..
            } = &i.op
                && *g != self.name
                && !g.starts_with("llvm.")
                && !g.starts_with("__bunkai")
                && !v.contains(g)
            {
                v.push(g.clone());
            }
        }
        v
    }
}

impl Op {
    /// Every value an operation reads (phi incoming values included).
    pub fn values(&self) -> Vec<&Value> {
        match self {
            Op::Bin { a, b, .. } | Op::Icmp { a, b, .. } | Op::Fcmp { a, b, .. } => vec![a, b],
            Op::Cast { v, .. } | Op::Copy(v) => vec![v],
            Op::Select { c, a, b } => vec![c, a, b],
            Op::Load { ptr } => vec![ptr],
            Op::Store { val, ptr } => vec![val, ptr],
            Op::Gep { ptr, idx } => std::iter::once(ptr).chain(idx).collect(),
            Op::Call { callee, args } => std::iter::once(callee).chain(args).collect(),
            Op::Phi { incoming } => incoming.iter().map(|(v, _)| v).collect(),
            // a debug value is not a use: it must not keep a value from being folded away
            Op::Dbg { .. } | Op::Other(_) => vec![],
        }
    }
}

// ---------------------------------------------------------------- lexing helpers

/// The line without its `; comment` (quotes respected).
fn strip_comment(l: &str) -> &str {
    let mut q = false;
    for (i, c) in l.char_indices() {
        match c {
            '"' => q = !q,
            ';' if !q => return &l[..i],
            _ => {}
        }
    }
    l
}

/// Split at top-level `sep` (outside (), [], {} and quotes).
fn split_top(s: &str, sep: char) -> Vec<&str> {
    let mut out = vec![];
    let (mut depth, mut q, mut start) = (0i32, false, 0);
    for (i, c) in s.char_indices() {
        match c {
            '"' => q = !q,
            '(' | '[' | '{' if !q => depth += 1,
            ')' | ']' | '}' if !q => depth -= 1,
            c if c == sep && depth == 0 && !q => {
                out.push(s[start..i].trim());
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    let last = s[start..].trim();
    if !last.is_empty() || !out.is_empty() {
        out.push(last);
    }
    out
}

fn split_word(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    match s.find(char::is_whitespace) {
        Some(i) => (&s[..i], s[i..].trim_start()),
        None => (s, ""),
    }
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    s.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(s)
        .to_string()
}

const FLAGS: &[&str] = &[
    "nuw", "nsw", "exact", "inbounds", "disjoint", "samesign", "nneg", "fast", "nnan", "ninf",
    "nsz", "arcp", "contract", "afn", "reassoc", "volatile", "atomic", "nusw",
];

fn strip_flags(mut s: &str) -> &str {
    loop {
        let (w, r) = split_word(s);
        if FLAGS.contains(&w) { s = r } else { return s }
    }
}

fn format_float(v: f64) -> String {
    if v.is_nan() {
        "NAN".into()
    } else if v.is_infinite() {
        if v.is_sign_negative() {
            "-INFINITY".into()
        } else {
            "INFINITY".into()
        }
    } else {
        let s = format!("{v}");
        if !s.contains('.') && !s.contains('e') && !s.contains('E') {
            format!("{s}.0")
        } else {
            s
        }
    }
}

/// An x87 80-bit constant (its 20 hexadecimal digits) as a `long double` of C.
fn long_double(digits: &str) -> Option<String> {
    let bits = u128::from_str_radix(digits, 16).ok()?;
    let (head, mantissa) = ((bits >> 64) as u32, bits as u64);
    let sign = if head & 0x8000 != 0 { "-" } else { "" };
    let exponent = (head & 0x7fff) as i32;
    if exponent == 0x7fff {
        let v = if mantissa << 1 == 0 {
            "INFINITY"
        } else {
            "NAN"
        };
        return Some(format!("{sign}{v}"));
    }
    if mantissa == 0 {
        return Some(format!("{sign}0.0L"));
    }
    let shift = mantissa.trailing_zeros();
    let (m, e) = (mantissa >> shift, exponent - 16383 - 63 + shift as i32);
    // in decimal where that is exact, otherwise as a hexadecimal constant
    Some(if m < 1 << 53 && (-40..=60).contains(&e) {
        format!("{sign}{}L", format_float(m as f64 * 2f64.powi(e)))
    } else {
        format!("{sign}{m:#x}p{e}L")
    })
}

fn parse_value(s: &str) -> Value {
    let s = s.trim();
    if let Some(r) = s.strip_prefix('%') {
        return Value::Local(unquote(r));
    }
    if let Some(r) = s.strip_prefix('@') {
        return Value::Global(unquote(r));
    }
    match s {
        "true" => return Value::Bool(true),
        "false" => return Value::Bool(false),
        "undef" | "poison" => return Value::Undef,
        "null" | "zeroinitializer" => return Value::Null,
        _ => {}
    }
    if let Ok(v) = s.parse::<i128>() {
        return Value::Int(v);
    }
    if s.starts_with("0x")
        && s.len() == 18
        && let Ok(bits) = u64::from_str_radix(&s[2..], 16)
    {
        return Value::Float(format_float(f64::from_bits(bits)));
    }
    if let Some(v) = s.strip_prefix("0xK").and_then(long_double) {
        return Value::Float(v);
    }
    if (s.contains('.')
        || s.contains("e+")
        || s.contains("e-")
        || matches!(s, "inf" | "-inf" | "nan"))
        && let Ok(v) = s.parse::<f64>()
    {
        return Value::Float(format_float(v));
    }
    // constant expressions on globals
    for pre in ["ptrtoint", "inttoptr", "bitcast", "addrspacecast"] {
        if let Some(r) = s.strip_prefix(pre)
            && let Some(inner) = r.trim().strip_prefix('(').and_then(|x| x.strip_suffix(')'))
        {
            let l = inner.rsplit_once(" to ").map_or(inner, |x| x.0);
            return parse_value(split_word(l).1);
        }
    }
    if s.starts_with("getelementptr")
        && let (Some(a), Some(b)) = (s.find('('), s.rfind(')'))
    {
        let parts = split_top(&s[a + 1..b], ',');
        if parts.len() == 3
            && let (Value::Global(g), Value::Int(o)) = (
                parse_value(split_word(parts[1]).1),
                parse_value(split_word(parts[2]).1),
            )
        {
            return Value::GlobalOff(g, o as i64);
        }
    }
    // an address plus a constant: `add (i64 ptrtoint (ptr @g to i64), i64 6)`
    let (op, rest) = split_word(s);
    if matches!(op, "add" | "sub")
        && let Some(a) = rest.find('(')
        && let Some(inner) = rest[a + 1..].strip_suffix(')')
        && let [x, y] = split_top(inner, ',')[..]
    {
        let side = |s: &str| parse_value(split_word(s.trim()).1);
        let (mut x, mut y) = (side(x), side(y));
        if op == "add" && matches!(x, Value::Int(_)) {
            std::mem::swap(&mut x, &mut y);
        }
        if let Value::Int(k) = y {
            let k = if op == "sub" { -k } else { k } as i64;
            match x {
                Value::Global(g) => return Value::GlobalOff(g, k),
                Value::GlobalOff(g, o) => return Value::GlobalOff(g, o.wrapping_add(k)),
                _ => {}
            }
        }
    }
    Value::Raw(s.to_string())
}

/// The operands of a constant `add` / `sub` that [`parse_value`] left as raw text, such as the
/// distance between two globals: `sub (i64 ptrtoint (ptr @a to i64), i64 ptrtoint (ptr @b to i64))`.
pub fn const_add_sub(raw: &str) -> Option<(bool, Value, Value)> {
    let (op, rest) = split_word(raw.trim());
    let inner = rest
        .trim()
        .strip_prefix('(')
        .and_then(|x| x.strip_suffix(')'))?;
    let [x, y] = split_top(inner, ',')[..] else {
        return None;
    };
    let side = |s: &str| parse_value(split_word(s.trim()).1);
    match op {
        "add" => Some((true, side(x), side(y))),
        "sub" => Some((false, side(x), side(y))),
        _ => None,
    }
}

fn split_type(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    if s.starts_with('<')
        && let Some(end) = s.find('>')
    {
        return (&s[..end + 1], s[end + 1..].trim_start());
    }
    if s.starts_with('{')
        && let Some(end) = s.find('}')
    {
        return (&s[..end + 1], s[end + 1..].trim_start());
    }
    split_word(s)
}

/// `i32 %x` -> (i32, %x)
fn typed(s: &str) -> (Ty, Value) {
    let (t, v) = split_type(s);
    (Ty::parse(t), parse_value(v))
}

fn strip_atomic_ptr_suffix(s: &str) -> &str {
    let mut s = s.trim();
    loop {
        let before = s;
        for ord in [
            "unordered",
            "monotonic",
            "acquire",
            "release",
            "acq_rel",
            "seq_cst",
        ] {
            if let Some(rest) = s.strip_suffix(ord)
                && (rest.is_empty() || rest.ends_with(char::is_whitespace))
            {
                s = rest.trim_end();
                break;
            }
        }
        if s.ends_with(')')
            && let Some(i) = s.rfind("syncscope(")
            && (i == 0 || s.as_bytes()[i - 1].is_ascii_whitespace())
        {
            s = s[..i].trim_end();
        }
        if s == before {
            break;
        }
    }
    s
}

fn label(s: &str) -> String {
    let s = s.trim();
    let s = s.strip_prefix("label").map_or(s, str::trim);
    unquote(s.strip_prefix('%').unwrap_or(s))
}

// ---------------------------------------------------------------- parsing

enum Item {
    Inst(Inst),
    Term(Term),
}

fn parse_define(l: &str) -> Result<Func, String> {
    let at = l.find('@').ok_or("define without a name")?;
    let ret = Ty::parse(
        l[..at]
            .split_whitespace()
            .last()
            .filter(|w| *w != "define")
            .unwrap_or("void"),
    );
    let rest = &l[at + 1..];
    let (name, rest) = if let Some(q) = rest.strip_prefix('"') {
        let e = q.find('"').ok_or("unterminated function name")?;
        (q[..e].to_string(), &q[e + 1..])
    } else {
        let e = rest.find('(').ok_or("define without parameters")?;
        (rest[..e].to_string(), &rest[e..])
    };
    let open = rest.find('(').ok_or("define without parameters")?;
    let mut depth = 0;
    let mut close = None;
    for (i, c) in rest[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close.ok_or("unbalanced parameter list")?;
    let mut params = vec![];
    for p in split_top(&rest[open + 1..close], ',') {
        if p.is_empty() || p == "..." {
            continue;
        }
        let ty = Ty::parse(split_word(p).0);
        let n = p
            .split_whitespace()
            .rev()
            .find(|w| w.starts_with('%'))
            .map(|w| unquote(&w[1..]))
            .unwrap_or_else(|| format!("p{}", params.len()));
        params.push((n, ty));
    }
    Ok(Func {
        name,
        ret,
        params,
        blocks: vec![],
        globals: HashMap::new(),
        variadic: false,
        positive: HashSet::new(),
    })
}

/// `%d = call i64 @__bunkai_ret0(i64 %r)` only keeps LLVM from replacing the result `%r` of a
/// call with a constant that an equality test implies (the other `__bunkai_retN(%r)` reads
/// name the call by it). It is the same value as `%r`: drop it and read `%r` instead.
fn fold_first_result(src: &str) -> std::borrow::Cow<'_, str> {
    if !src.contains("@__bunkai_ret0(") {
        return src.into();
    }
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while !rest.is_empty() {
        // one function: up to the next `define`
        let end = rest[1..].find("\ndefine ").map_or(rest.len(), |i| i + 2);
        let (chunk, tail) = rest.split_at(end);
        rest = tail;
        let mut alias: std::collections::HashMap<&str, &str> = Default::default();
        for l in chunk.lines() {
            let t = l.trim();
            if let Some((d, call)) = t.split_once(" = call ")
                && let Some(arg) = call.split_once("@__bunkai_ret0(").map(|x| x.1)
                && let Some(r) = arg
                    .split(')')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .last()
                && d.starts_with('%')
                && r.starts_with('%')
            {
                alias.insert(d, r);
            }
        }
        if alias.is_empty() {
            out.push_str(chunk);
            continue;
        }
        for l in chunk.split_inclusive('\n') {
            if l.contains("@__bunkai_ret0(")
                && alias.contains_key(l.trim().split(' ').next().unwrap_or(""))
            {
                continue;
            }
            let mut i = 0;
            let b = l.as_bytes();
            while i < l.len() {
                if b[i] == b'%' {
                    let mut j = i + 1;
                    while j < l.len()
                        && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'_' | b'.' | b'-'))
                    {
                        j += 1;
                    }
                    out.push_str(alias.get(&l[i..j]).copied().unwrap_or(&l[i..j]));
                    i = j;
                } else {
                    let c = l[i..].chars().next().unwrap();
                    out.push(c);
                    i += c.len_utf8();
                }
            }
        }
    }
    out.into()
}

pub fn parse_module(src: &str) -> Result<Vec<Func>, String> {
    let folded = fold_first_result(src);
    let src: &str = &folded;
    let mut funcs = vec![];
    let mut cur: Option<Func> = None;
    let mut block: Option<(String, Vec<Inst>)> = None;
    // `!N = !DILocation(line: L, ...)`
    let mut locs: std::collections::HashMap<u32, u32> = Default::default();
    for l in src.lines().filter(|l| l.starts_with('!')) {
        if let Some((id, rest)) = l[1..].split_once(" = !DILocation(line: ")
            && let (Ok(id), Some(n)) = (id.parse::<u32>(), rest.split(',').next())
            && let Ok(n) = n.trim().parse::<u32>()
            && n != 0
        {
            locs.insert(id, n);
        }
    }
    // `!N = !DILocalVariable(name: "rbp-0x14", ...)`
    let mut vars: std::collections::HashMap<u32, String> = Default::default();
    for l in src.lines().filter(|l| l.starts_with('!')) {
        if let Some((id, rest)) = l[1..].split_once(" = !DILocalVariable(name: \"")
            && let Ok(id) = id.parse::<u32>()
            && let Some((name, _)) = rest.split_once('"')
        {
            vars.insert(id, name.to_string());
        }
    }
    let mut lines = src.lines();
    while let Some(raw) = lines.next() {
        let line = strip_comment(raw).trim().to_string();
        if line.is_empty() {
            continue;
        }
        let Some(f) = cur.as_mut() else {
            if line.starts_with("define ") {
                cur = Some(parse_define(&line)?);
            }
            continue;
        };
        if line == "}" {
            if let Some((l, insts)) = block.take() {
                f.blocks.push(Block {
                    label: l,
                    insts,
                    term: Term::Unreachable,
                    term_loc: None,
                });
            }
            funcs.push(cur.take().unwrap());
            continue;
        }
        if line.ends_with(':') && !line.starts_with('%') {
            if let Some((l, insts)) = block.take() {
                f.blocks.push(Block {
                    label: l,
                    insts,
                    term: Term::Unreachable,
                    term_loc: None,
                });
            }
            block = Some((unquote(&line[..line.len() - 1]), vec![]));
            continue;
        }
        let mut line = line;
        if line.starts_with("switch ") && line.ends_with('[') {
            for n in lines.by_ref() {
                let n = strip_comment(n).trim();
                line.push(' ');
                line.push_str(n);
                if n.starts_with(']') {
                    break;
                }
            }
        }
        let blk = block.get_or_insert_with(|| ("entry".to_string(), vec![]));
        if let Some(d) = line
            .strip_prefix("call void @llvm.dbg.value(")
            .or_else(|| line.strip_prefix("#dbg_value("))
        {
            let parts = split_top(d, ',');
            if let [val, var, ..] = parts.as_slice()
                && let Some(id) = var.trim_start_matches("metadata ").strip_prefix('!')
                && let Ok(id) = id.parse::<u32>()
                && let Some(var) = vars.get(&id)
            {
                let (_, v) = typed(val.trim_start_matches("metadata "));
                blk.1.push(Inst {
                    dest: None,
                    ty: Ty::Void,
                    opty: Ty::Void,
                    op: Op::Dbg {
                        var: var.clone(),
                        v,
                    },
                    loc: None,
                });
            }
            continue;
        }
        if line.starts_with("#dbg_") {
            continue;
        }
        let loc = line
            .rfind(", !dbg !")
            .and_then(|i| line[i + 8..].split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|n| n.parse::<u32>().ok())
            .and_then(|n| locs.get(&n).copied());
        match parse_line(&line).map_err(|e| format!("{e}: `{line}`"))? {
            Item::Inst(mut i) => {
                i.loc = loc;
                if line.contains(" = zext nneg ")
                    && let Some(d) = &i.dest
                {
                    f.positive.insert(d.clone());
                }
                blk.1.push(i);
            }
            Item::Term(t) => {
                let (l, insts) = block.take().unwrap();
                f.blocks.push(Block {
                    label: l,
                    insts,
                    term: t,
                    term_loc: loc,
                });
            }
        }
    }
    for f in &mut funcs {
        lower_disjoint(f);
        lower_overflow(f);
        split_pairs(f)?;
        lower_cmpxchg(f);
    }
    let globals: HashMap<String, u32> = src.lines().filter_map(global_width).collect();
    for f in &mut funcs {
        f.globals.clone_from(&globals);
    }
    Ok(funcs)
}

/// `@g = external global i32, align 4`: a global the lifter knows the width of (it says so with
/// the alignment; one of unknown type is a plain `i8`).
fn global_width(line: &str) -> Option<(String, u32)> {
    let (name, rest) = line.strip_prefix('@')?.split_once(" = ")?;
    let rest = rest.strip_prefix("external global i")?;
    let (bits, align) = rest.split_once(", align ")?;
    let bits: u32 = bits.parse().ok()?;
    let align: u32 = align
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    (matches!(bits, 8 | 16 | 32 | 64) && align * 8 == bits).then(|| (unquote(name), bits))
}

/// `{iN, i1} @llvm.{u,s}{add,sub,mul}.with.overflow.iN` and its `extractvalue`s: the value is the
/// plain operation, the flag a call to `__overflow_<op>` (LLVM produces these from range checks).
fn lower_overflow(f: &mut Func) {
    use std::collections::HashMap;
    // pair name -> (operation, a, b, signed, result type)
    let mut pairs: HashMap<String, (&'static str, Value, Value, bool, Ty)> = HashMap::new();
    for i in f.blocks.iter_mut().flat_map(|b| b.insts.iter_mut()) {
        match &i.op {
            Op::Call {
                callee: Value::Global(g),
                args,
            } if g.contains(".with.overflow.") && args.len() == 2 && i.dest.is_some() => {
                let rest = g.strip_prefix("llvm.").unwrap_or(g);
                let signed = rest.starts_with('s');
                let op = match rest.get(1..4) {
                    Some("add") => "add",
                    Some("sub") => "sub",
                    Some("mul") => "mul",
                    _ => continue,
                };
                let ty = Ty::parse(g.rsplit('.').next().unwrap_or("i64"));
                pairs.insert(
                    i.dest.clone().unwrap(),
                    (op, args[0].clone(), args[1].clone(), signed, ty),
                );
                // the pair itself is not a value in C: nothing is left of the call
                i.dest = None;
                i.ty = Ty::Void;
                i.op = Op::Dbg {
                    var: String::new(),
                    v: Value::Undef,
                };
            }
            Op::Other(t) => {
                let Some(t) = t.strip_prefix("extractvalue ") else {
                    continue;
                };
                let Some((head, idx)) = t.rsplit_once(',') else {
                    continue;
                };
                let Some(name) = head
                    .rsplit_once(' ')
                    .map(|(_, n)| n.trim().trim_start_matches('%'))
                else {
                    continue;
                };
                let Some((op, a, b, signed, ty)) = pairs.get(&unquote(name)).cloned() else {
                    continue;
                };
                match idx.trim() {
                    "0" => {
                        i.ty = ty.clone();
                        i.opty = ty;
                        i.op = Op::Bin {
                            op: op.to_string(),
                            a,
                            b,
                        };
                    }
                    "1" => {
                        i.ty = Ty::Bool;
                        i.opty = Ty::Bool;
                        i.op = Op::Call {
                            callee: Value::Global(format!(
                                "__overflow_{}{op}_i{}",
                                if signed { "s" } else { "u" },
                                ty.bits()
                            )),
                            args: vec![a, b],
                        };
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

/// `or disjoint`, until [`lower_disjoint`] has seen the whole function.
const DISJOINT: &str = "or disjoint";

/// LLVM turns an addition to an address into `or disjoint` where the alignment of the frame or of
/// the variable leaves the low bits clear. The variable that C declares need not be aligned like
/// that, so it is an addition again.
fn lower_disjoint(f: &mut Func) {
    let mut addresses = std::collections::HashSet::new();
    let mut left = true;
    while std::mem::take(&mut left) {
        for i in f.blocks.iter_mut().flat_map(|b| &mut b.insts) {
            let address = |v: &Value| match v {
                Value::Local(n) => addresses.contains(n),
                Value::Global(_) | Value::GlobalOff(..) => true,
                _ => false,
            };
            let is = match &mut i.op {
                Op::Cast { op, .. } => op == "ptrtoint",
                Op::Bin { op, a, b } if matches!(op.as_str(), "add" | "sub" | DISJOINT) => {
                    let is = address(a) || op != "sub" && address(b);
                    if is && op == DISJOINT {
                        *op = "add".into();
                    }
                    is
                }
                Op::Phi { incoming } => incoming.iter().any(|(v, _)| address(v)),
                Op::Select { a, b, .. } => address(a) || address(b),
                _ => false,
            };
            if is && let Some(d) = &i.dest {
                left |= addresses.insert(d.clone());
            }
        }
    }
    for i in f.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Op::Bin { op, .. } = &mut i.op
            && op == DISJOINT
        {
            *op = "or".into();
        }
    }
}

/// `phi { iN, i1 }` of what `cmpxchg` gives on each path: a `phi` of each part.
fn split_pairs(f: &mut Func) -> Result<(), String> {
    use std::collections::{HashMap, HashSet};
    // the pairs that `phi`s make, with the type of the first part
    let mut joined: HashMap<String, Ty> = HashMap::new();
    let mut parts: HashSet<String> = HashSet::new();
    let mut exchanges: HashSet<String> = HashSet::new();
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        let Some(d) = &i.dest else { continue };
        match (&i.op, &i.ty) {
            (Op::Phi { incoming }, Ty::Other(t)) if t.starts_with('{') => {
                let first = t.trim_start_matches('{').split(',').next();
                joined.insert(d.clone(), Ty::parse(first.unwrap_or_default().trim()));
                for (v, _) in incoming {
                    match v {
                        Value::Local(n) => drop(parts.insert(n.clone())),
                        Value::Undef => {}
                        _ => return Err(format!("`%{d}` joins an unknown pair")),
                    }
                }
            }
            (Op::Other(t), _) if t.starts_with("cmpxchg ") => drop(exchanges.insert(d.clone())),
            _ => {}
        }
    }
    if joined.is_empty() {
        return Ok(());
    }
    if let Some(n) = parts
        .iter()
        .find(|n| !joined.contains_key(*n) && !exchanges.contains(*n))
    {
        return Err(format!(
            "a `phi` joins `%{n}`, which is no compare-exchange"
        ));
    }
    let name = |d: &str, part: &str| format!("{d}.part{part}");
    for b in &mut f.blocks {
        for mut i in std::mem::take(&mut b.insts) {
            let of = |dest: String, ty: Ty, op: Op| Inst {
                dest: Some(dest),
                opty: ty.clone(),
                ty,
                op,
                loc: i.loc,
            };
            if let Op::Phi { incoming } = &i.op
                && let Some((d, ty)) = i.dest.as_ref().and_then(|d| joined.get_key_value(d))
            {
                for (part, ty) in [("0", ty.clone()), ("1", Ty::Bool)] {
                    let incoming = incoming.iter().map(|(v, l)| match v {
                        Value::Local(n) => (Value::Local(name(n, part)), l.clone()),
                        v => (v.clone(), l.clone()),
                    });
                    let incoming = incoming.collect();
                    b.insts.push(of(name(d, part), ty, Op::Phi { incoming }));
                }
                continue;
            }
            if let Some(d) = i.dest.clone().filter(|d| exchanges.contains(d))
                && parts.contains(&d)
            {
                let taken = ["0", "1"].map(|part| {
                    let op = Op::Other(format!("extractvalue {{ ?, i1 }} %{d}, {part}"));
                    of(name(&d, part), Ty::Other("?".into()), op)
                });
                b.insts.push(i);
                b.insts.extend(taken);
                continue;
            }
            if let Op::Other(t) = &i.op
                && let Some((head, part)) = t
                    .strip_prefix("extractvalue ")
                    .and_then(|t| t.rsplit_once(','))
                && let Some((_, from)) = head.rsplit_once(' ')
                && let from = unquote(from.trim().trim_start_matches('%'))
                && let Some(ty) = joined.get(&from)
            {
                let part = part.trim();
                i.ty = if part == "0" { ty.clone() } else { Ty::Bool };
                i.opty = i.ty.clone();
                i.op = Op::Copy(Value::Local(name(&from, part)));
            }
            b.insts.push(i);
        }
    }
    Ok(())
}

/// `cmpxchg ptr %p, iN %cmp, iN %new ...` + `extractvalue`: rewrite into atomic compare-exchange calls.
fn lower_cmpxchg(f: &mut Func) {
    use std::collections::{HashMap, HashSet};
    let mut pairs: HashMap<String, (Ty, Vec<Value>)> = HashMap::new();
    for i in f.blocks.iter_mut().flat_map(|b| b.insts.iter_mut()) {
        if let Op::Other(t) = &i.op
            && let Some(rest) = t.strip_prefix("cmpxchg ")
            && let Some(d) = &i.dest
        {
            let rest = rest
                .trim_start()
                .strip_prefix("weak ")
                .unwrap_or(rest.trim_start())
                .trim_start();
            let rest = rest.strip_prefix("volatile ").unwrap_or(rest).trim_start();
            let p = split_top(rest, ',');
            if p.len() >= 3 {
                let ptr = typed(p[0]).1;
                let (ty, cmp) = typed(p[1]);
                let new_v = typed(strip_atomic_ptr_suffix(p[2])).1;
                pairs.insert(d.clone(), (ty, vec![ptr, cmp, new_v]));
            }
        }
    }
    if pairs.is_empty() {
        return;
    }
    // which parts of the result are used
    let part = |i: &Inst| -> Option<(String, bool)> {
        let Op::Other(t) = &i.op else { return None };
        let (head, idx) = t.strip_prefix("extractvalue ")?.rsplit_once(',')?;
        let name = head.rsplit_once(' ')?.1.trim().trim_start_matches('%');
        Some((unquote(name), idx.trim() == "0"))
    };
    let old_used: HashSet<String> = f
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(part)
        .filter(|p| p.1)
        .map(|p| p.0)
        .collect();
    let referenced: HashSet<String> = f
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter_map(part)
        .map(|p| p.0)
        .collect();
    for i in f.blocks.iter_mut().flat_map(|b| b.insts.iter_mut()) {
        // the exchange happens once, where the instruction is; it gives the old value, or only
        // whether it was the expected one
        if let Some((d, args)) = i.dest.as_ref().and_then(|d| Some((d, pairs.get(d)?))) {
            let (ty, args) = args.clone();
            let only_ok = referenced.contains(d) && !old_used.contains(d);
            let name = if only_ok {
                "atomic_compare_exchange_ok"
            } else {
                "atomic_compare_exchange"
            };
            i.op = Op::Call {
                callee: Value::Global(format!("{name}_i{}", ty.bits())),
                args,
            };
            i.ty = if only_ok { Ty::Bool } else { ty };
            i.opty = i.ty.clone();
            continue;
        }
        let Some((d, old)) = part(i) else { continue };
        let Some((ty, args)) = pairs.get(&d) else {
            continue;
        };
        if old || !old_used.contains(&d) {
            i.ty = if old { ty.clone() } else { Ty::Bool };
            i.opty = i.ty.clone();
            i.op = Op::Copy(Value::Local(d));
        } else {
            i.ty = Ty::Bool;
            i.opty = ty.clone();
            i.op = Op::Icmp {
                pred: "eq".into(),
                a: Value::Local(d),
                b: args[1].clone(),
            };
        }
    }
}

fn inst(dest: Option<String>, ty: Ty, opty: Ty, op: Op) -> Result<Item, String> {
    Ok(Item::Inst(Inst {
        dest,
        ty,
        opty,
        op,
        loc: None,
    }))
}

fn parse_line(line: &str) -> Result<Item, String> {
    // metadata (`, !prof !3`) is irrelevant
    let line = line.find(", !").map_or(line, |i| &line[..i]);
    let (dest, body) = match line.strip_prefix('%') {
        Some(_) => {
            let i = line.find(" = ").ok_or("expected `=`")?;
            (Some(unquote(&line[1..i])), line[i + 3..].trim())
        }
        None => (None, line),
    };
    let (opc, rest) = split_word(body);
    match opc {
        "ret" => {
            let (t, v) = split_word(rest);
            return Ok(Item::Term(Term::Ret(
                (t != "void" && !v.is_empty()).then(|| parse_value(v)),
            )));
        }
        "unreachable" => return Ok(Item::Term(Term::Unreachable)),
        "br" => {
            let parts = split_top(rest, ',');
            return Ok(Item::Term(match parts.as_slice() {
                [l] => Term::Br(label(l)),
                [c, t, f] => Term::CondBr(typed(c).1, label(t), label(f)),
                _ => return Err("bad br".into()),
            }));
        }
        "switch" => {
            let open = rest.find('[').ok_or("switch without cases")?;
            let head = split_top(&rest[..open], ',');
            let [v, d] = head.as_slice() else {
                return Err("bad switch".into());
            };
            let toks: Vec<&str> = rest[open + 1..]
                .trim_end_matches(']')
                .split_whitespace()
                .collect();
            let mut cases = vec![];
            for ch in toks.chunks(4) {
                if let [_, v, _, l] = ch {
                    let v = v.trim_end_matches(',');
                    let n = match v {
                        "true" => 1,
                        "false" => 0,
                        v => v.parse::<i128>().map_err(|_| "bad case value")?,
                    };
                    cases.push((n, label(l)));
                }
            }
            return Ok(Item::Term(Term::Switch {
                v: typed(v).1,
                default: label(d),
                cases,
            }));
        }
        _ => {}
    }
    // `zext nneg` extends a value that is not negative: sign and zero extension agree, and
    // reading it as signed keeps `(unsigned int)` casts out of the code
    let opc = if opc == "zext" && split_word(rest).0 == "nneg" {
        "sext"
    } else {
        opc
    };
    let disjoint = opc == "or" && split_word(rest).0 == "disjoint";
    let rest = strip_flags(rest);
    match opc {
        "add" | "sub" | "mul" | "and" | "or" | "xor" | "shl" | "lshr" | "ashr" | "sdiv"
        | "udiv" | "srem" | "urem" | "fadd" | "fsub" | "fmul" | "fdiv" | "frem" => {
            let (t, r) = split_type(rest);
            let p = split_top(r, ',');
            let [a, b] = p.as_slice() else {
                return Err("bad binary operation".into());
            };
            let ty = Ty::parse(t);
            inst(
                dest,
                ty.clone(),
                ty,
                Op::Bin {
                    op: if disjoint { DISJOINT } else { opc }.into(),
                    a: parse_value(a),
                    b: parse_value(b),
                },
            )
        }
        "fneg" => {
            let (ty, v) = typed(rest);
            inst(
                dest,
                ty.clone(),
                ty,
                Op::Bin {
                    op: "fsub".into(),
                    a: Value::Float("-0.0".into()),
                    b: v,
                },
            )
        }
        "icmp" | "fcmp" => {
            let (pred, r) = split_word(rest);
            let (t, r) = split_type(r);
            let p = split_top(r, ',');
            let [a, b] = p.as_slice() else {
                return Err("bad cmp".into());
            };
            let op = if opc == "fcmp" {
                Op::Fcmp {
                    pred: pred.into(),
                    a: parse_value(a),
                    b: parse_value(b),
                }
            } else {
                Op::Icmp {
                    pred: pred.into(),
                    a: parse_value(a),
                    b: parse_value(b),
                }
            };
            inst(dest, Ty::Bool, Ty::parse(t), op)
        }
        "zext" | "sext" | "trunc" | "ptrtoint" | "inttoptr" | "bitcast" | "addrspacecast"
        | "fpext" | "fptrunc" | "fptosi" | "fptoui" | "sitofp" | "uitofp" => {
            let (l, to) = rest.rsplit_once(" to ").ok_or("cast without `to`")?;
            let (from, v) = typed(l);
            inst(dest, Ty::parse(to), from, Op::Cast { op: opc.into(), v })
        }
        "select" => {
            let p = split_top(rest, ',');
            let [c, a, b] = p.as_slice() else {
                return Err("bad select".into());
            };
            let (ty, a) = typed(a);
            inst(
                dest,
                ty.clone(),
                ty,
                Op::Select {
                    c: typed(c).1,
                    a,
                    b: typed(b).1,
                },
            )
        }
        "freeze" => {
            let (ty, v) = typed(rest);
            inst(dest, ty.clone(), ty, Op::Copy(v))
        }
        "load" => {
            let p = split_top(rest, ',');
            let ty = Ty::parse(p.first().copied().unwrap_or("i64"));
            let ptr = typed(strip_atomic_ptr_suffix(p.get(1).ok_or("bad load")?)).1;
            inst(dest, ty.clone(), ty, Op::Load { ptr })
        }
        "store" => {
            let p = split_top(rest, ',');
            let [v, ptr, ..] = p.as_slice() else {
                return Err("bad store".into());
            };
            let (ty, val) = typed(v);
            inst(
                None,
                Ty::Void,
                ty,
                Op::Store {
                    val,
                    ptr: typed(strip_atomic_ptr_suffix(ptr)).1,
                },
            )
        }
        "fence" => inst(
            None,
            Ty::Void,
            Ty::Void,
            Op::Dbg {
                var: String::new(),
                v: Value::Undef,
            },
        ),
        "atomicrmw" => {
            let (op_word, tail) = split_word(rest);
            let p = split_top(tail, ',');
            if p.len() >= 2 {
                let ptr = typed(p[0]).1;
                let (ty, val) = typed(strip_atomic_ptr_suffix(p[1]));
                let callee = match op_word {
                    "xchg" => format!("atomic_exchange_i{}", ty.bits()),
                    other => format!("atomic_fetch_{other}_i{}", ty.bits()),
                };
                inst(
                    dest,
                    ty.clone(),
                    ty,
                    Op::Call {
                        callee: Value::Global(callee),
                        args: vec![ptr, val],
                    },
                )
            } else {
                inst(
                    dest,
                    Ty::Other("?".into()),
                    Ty::Other("?".into()),
                    Op::Other(body.to_string()),
                )
            }
        }
        "getelementptr" => {
            let p = split_top(rest, ',');
            if p.len() < 2 {
                return Err("bad getelementptr".into());
            }
            inst(
                dest,
                Ty::Ptr,
                Ty::parse(p[0]),
                Op::Gep {
                    ptr: typed(p[1]).1,
                    idx: p[2..].iter().map(|x| typed(x).1).collect(),
                },
            )
        }
        "phi" => {
            let (t, r) = split_type(rest);
            let mut incoming = vec![];
            for g in split_top(r, ',') {
                let inner = g.trim().trim_start_matches('[').trim_end_matches(']');
                let p = split_top(inner, ',');
                let [v, l] = p.as_slice() else {
                    return Err("bad phi".into());
                };
                incoming.push((parse_value(v), label(l)));
            }
            inst(dest, Ty::parse(t), Ty::parse(t), Op::Phi { incoming })
        }
        "call" | "tail" | "musttail" | "notail" => parse_call(dest, body),
        _ => inst(
            dest,
            Ty::Other("?".into()),
            Ty::Other("?".into()),
            Op::Other(body.to_string()),
        ),
    }
}

const ARG_ATTRS: &[&str] = &[
    "noundef",
    "signext",
    "zeroext",
    "inreg",
    "nonnull",
    "nocapture",
    "readonly",
    "writeonly",
    "noalias",
    "returned",
    "readnone",
    "nofree",
];

fn matching_open_quote(s: &str, close_idx: usize) -> Option<usize> {
    s[..close_idx].rfind('"')
}

fn matching_open_delim(s: &str, close_idx: usize, open_ch: char, close_ch: char) -> Option<usize> {
    let mut depth = 0i32;
    let mut quoted = false;
    for (i, c) in s[..=close_idx].char_indices().rev() {
        if c == '"' {
            quoted = !quoted;
            continue;
        }
        if quoted {
            continue;
        }
        if c == close_ch {
            depth += 1;
        } else if c == open_ch {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

fn prefix_ends_with_callee(prefix: &str) -> bool {
    if prefix.ends_with(')') {
        return true;
    }
    if prefix.ends_with('"')
        && let Some(q) = matching_open_quote(prefix, prefix.len() - 1)
    {
        return q > 0 && matches!(prefix.as_bytes()[q - 1], b'@' | b'%');
    }
    let tok = prefix.split_whitespace().next_back().unwrap_or("");
    tok.starts_with('@') || tok.starts_with('%') || matches!(tok, "null" | "undef" | "poison")
}

fn split_call_prefix(prefix: &str) -> Result<(&str, &str), String> {
    let prefix = prefix.trim_end();
    if prefix.ends_with('"')
        && let Some(q) = matching_open_quote(prefix, prefix.len() - 1)
    {
        let start = if q > 0 && matches!(prefix.as_bytes()[q - 1], b'@' | b'%') {
            q - 1
        } else {
            q
        };
        return Ok((prefix[..start].trim_end(), &prefix[start..]));
    }
    if prefix.ends_with(')')
        && let Some(lp) = matching_open_delim(prefix, prefix.len() - 1, '(', ')')
    {
        let before = prefix[..lp].trim_end();
        let start = before.rfind(char::is_whitespace).map_or(0, |k| k + 1);
        return Ok((prefix[..start].trim_end(), &prefix[start..]));
    }
    let (head, callee) = prefix
        .rsplit_once(char::is_whitespace)
        .ok_or("call without callee")?;
    Ok((head.trim_end(), callee))
}

fn call_return_type(mut head: &str) -> Result<&str, String> {
    head = head.trim_end();
    if head.ends_with(')')
        && let Some(lp) = matching_open_delim(head, head.len() - 1, '(', ')')
    {
        let before = head[..lp].trim_end();
        let prev_word = before.split_whitespace().next_back().unwrap_or("");
        if !matches!(
            prev_word,
            "range" | "dereferenceable" | "dereferenceable_or_null" | "align"
        ) {
            head = before;
        }
    }
    if head.ends_with('}')
        && let Some(lb) = matching_open_delim(head, head.len() - 1, '{', '}')
    {
        return Ok(&head[lb..]);
    }
    if head.ends_with('>')
        && let Some(la) = matching_open_delim(head, head.len() - 1, '<', '>')
    {
        return Ok(&head[la..]);
    }
    head.split_whitespace()
        .next_back()
        .ok_or_else(|| "call without return type".to_string())
}

fn parse_call(dest: Option<String>, body: &str) -> Result<Item, String> {
    // Find the `(` of the call argument list, skipping attribute parens such as `range(...)`
    // and constant-expression parens inside `inttoptr (...)(...)` / `bitcast (...)(...)`.
    let mut quoted = false;
    let mut depth = 0i32;
    let mut open = None;
    for (i, c) in body.char_indices() {
        if c == '"' {
            quoted = !quoted;
            continue;
        }
        if quoted {
            continue;
        }
        match c {
            '(' if depth == 0 => {
                if prefix_ends_with_callee(body[..i].trim_end()) {
                    open = Some(i);
                    break;
                }
                depth += 1;
            }
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            _ => {}
        }
    }
    let open = open.ok_or("call without arguments")?;
    let (head, callee) = split_call_prefix(&body[..open])?;
    let ret = call_return_type(head)?;
    let mut depth = 0;
    let mut close = body.len();
    let mut quoted = false;
    for (i, c) in body[open..].char_indices() {
        match c {
            '"' => quoted = !quoted,
            _ if quoted => {}
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = open + i;
                    break;
                }
            }
            _ => {}
        }
    }
    let mut args = vec![];
    for a in split_top(&body[open + 1..close], ',') {
        if a.is_empty() {
            continue;
        }
        let mut rest = split_word(a).1;
        loop {
            let (w, r) = split_word(rest);
            if ARG_ATTRS.contains(&w) {
                rest = r;
            } else if w == "align" {
                rest = split_word(r).1;
            } else if w.starts_with("dereferenceable(") {
                rest = r;
            } else {
                break;
            }
        }
        args.push(parse_value(rest));
    }
    let ty = Ty::parse(ret);
    inst(
        if ty == Ty::Void { None } else { dest },
        ty.clone(),
        ty,
        Op::Call {
            callee: parse_value(callee),
            args,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_first_result_register_as_the_call_result() {
        let ir = r#"
define i64 @f(i64 %a) {
entry:
  %c = call i64 @g(i64 %a)
  %c0 = call i64 @__bunkai_ret0(i64 %c)
  %c1 = call i64 @__bunkai_ret1(i64 %c)
  %t = icmp eq i64 %c0, 0
  br i1 %t, label %x, label %y
x:
  %p = phi i64 [ %c0, %entry ]
  ret i64 %p
y:
  ret i64 %c1
}
"#;
        let m = parse_module(ir).unwrap();
        let entry = &m[0].blocks[0];
        assert_eq!(entry.insts.len(), 3, "{entry:?}");
        assert!(
            matches!(&entry.insts[2].op, Op::Icmp { .. }),
            "{:?}",
            entry.insts[2]
        );
        let Op::Phi { incoming } = &m[0].blocks[1].insts[0].op else {
            panic!("phi")
        };
        assert_eq!(incoming[0].0, Value::Local("c".into()));
    }

    #[test]
    fn reads_debug_records_and_ignores_zero_lines() {
        let ir = r#"
define i32 @f(i32 %arg) {
entry:
    #dbg_value(i32 %arg, !1, !DIExpression(), !2)
    %result = add i32 %arg, 1, !dbg !2
    ret i32 %result, !dbg !3
}
!1 = !DILocalVariable(name: "sp-0x4", scope: !4)
!2 = !DILocation(line: 5, column: 1, scope: !4)
!3 = !DILocation(line: 0, scope: !4)
"#;
        let module = parse_module(ir).unwrap();
        let entry = &module[0].blocks[0];
        assert!(matches!(
            &entry.insts[0].op,
            Op::Dbg { var, v: Value::Local(v) } if var == "sp-0x4" && v == "arg"
        ));
        assert_eq!(entry.insts[1].loc, Some(5));
        assert_eq!(entry.term_loc, None);
    }

    #[test]
    fn a_disjoint_or_with_an_address_is_an_addition() {
        let ir = r#"
define i64 @f(i64 %x) {
entry:
  %frame = alloca [64 x i8], align 16
  %a = ptrtoint ptr %frame to i64
  %b = or disjoint i64 %a, 8
  %c = or disjoint i64 %x, 8
  %d = or i64 %b, %c
  ret i64 %d
}
"#;
        let module = parse_module(ir).unwrap();
        let ops: Vec<&str> = module[0].blocks[0]
            .insts
            .iter()
            .filter_map(|i| match &i.op {
                Op::Bin { op, .. } => Some(op.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(ops, ["add", "or", "or"]);
    }

    #[test]
    fn parses_lifter_output() {
        let m = parse_module(
            r#"
@"s_x" = external global i8 ; 0x2004
declare i64 @"puts"(i64, i64)
define i64 @"main"(i64 %arg_rdi, i64 %arg_rsi) local_unnamed_addr {
entry:
  %t4 = trunc i64 %arg_rdi to i32
  %t13 = icmp slt i32 %t4, 2
  br i1 %t13, label %bb_120a, label %bb_11c5

bb_11c5:                                          ; preds = %entry
  %t93 = call i64 @puts(i64 ptrtoint (ptr @s_x to i64), i64 %arg_rsi)
  %x = add nuw nsw i64 %t93, 1
  %v = load i8, ptr %p, align 1
  store i32 5, ptr %p, align 4
  switch i32 %t4, label %bb_120a [
    i32 1, label %bb_11c5
    i32 2, label %bb_11c5
  ]

bb_120a:
  %r = phi i64 [ 1, %entry ], [ %x, %bb_11c5 ]
  ret i64 %r
}
"#,
        )
        .unwrap();
        let f = &m[0];
        assert_eq!(
            (f.name.as_str(), f.params.len(), f.blocks.len()),
            ("main", 2, 3)
        );
        let b = &f.blocks[1];
        let Op::Call { callee, args } = &b.insts[0].op else {
            panic!()
        };
        assert_eq!(callee, &Value::Global("puts".into()));
        assert_eq!(args[0], Value::Global("s_x".into()));
        assert!(
            matches!(b.insts[2].op, Op::Load { .. }) && matches!(b.insts[3].op, Op::Store { .. })
        );
        let Term::Switch { cases, default, .. } = &b.term else {
            panic!()
        };
        assert_eq!((cases.len(), default.as_str()), (2, "bb_120a"));
        let Op::Phi { incoming } = &f.blocks[2].insts[0].op else {
            panic!()
        };
        assert_eq!(incoming[1], (Value::Local("x".into()), "bb_11c5".into()));
    }

    #[test]
    fn parses_float_atomic_cmpxchg_range_and_inttoptr_calls() {
        let ir = r#"
declare i64 @llvm.ctpop.i64(i64)
define i64 @test(ptr %p, i32 %old, i32 %new, i64 %x) {
entry:
  %d0 = sitofp i64 %x to double
  %d1 = fadd double %d0, 0x3FF8000000000000
  %cmp = fcmp olt double %d1, 2.500000e+00
  %n = fptosi double %d1 to i64
  %pop = call range(i64 0, 65) i64 @llvm.ctpop.i64(i64 %n)
  %old_rmw = atomicrmw add ptr %p, i64 1 seq_cst, align 8
  %cas = cmpxchg ptr %p, i32 %old, i32 %new seq_cst seq_cst, align 4
  %ok = extractvalue { i32, i1 } %cas, 1
  %ind = call i64 inttoptr (i64 491392 to ptr)(i64 %pop)
  %res = select i1 %cmp, i64 %ind, i64 %old_rmw
  %ok_z = zext i1 %ok to i64
  %out = add i64 %res, %ok_z
  ret i64 %out
}
"#;
        let funcs = crate::decompile(ir, &Default::default()).unwrap();
        assert_eq!(funcs.len(), 1);
        let c = funcs[0].to_c();
        assert!(crate::undefined_vars(&funcs[0]).is_empty(), "{c}");
        assert!(c.contains("atomic_fetch_add_i64("), "{c}");
        assert!(c.contains("atomic_compare_exchange_ok_i32("), "{c}");
    }

    #[test]
    fn joins_what_two_compare_exchanges_give() {
        let ir = r#"
define i32 @test(ptr %p, ptr %q, i32 %x) {
entry:
  %c = icmp eq i32 %x, 0
  br i1 %c, label %a, label %b

a:
  %m = cmpxchg ptr %p, i32 0, i32 1 seq_cst seq_cst, align 4
  br label %end

b:
  %n = cmpxchg ptr %q, i32 2, i32 3 seq_cst seq_cst, align 4
  br label %end

end:
  %pn = phi { i32, i1 } [ %m, %a ], [ %n, %b ]
  %ok = extractvalue { i32, i1 } %pn, 1
  %old = extractvalue { i32, i1 } %pn, 0
  %r = select i1 %ok, i32 7, i32 %old
  ret i32 %r
}
"#;
        let funcs = crate::decompile(ir, &Default::default()).unwrap();
        let c = funcs[0].to_c();
        assert!(crate::undefined_vars(&funcs[0]).is_empty(), "{c}");
        assert_eq!(c.matches("atomic_compare_exchange_i32(").count(), 2, "{c}");
        assert!(!c.contains("extractvalue"), "{c}");
        assert!(c.contains("== 0") && c.contains("== 2"), "{c}");
    }
}
