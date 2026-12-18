//! Print a decompiled method as Java.

use crate::Method;
use bunkai_decomp::ast::{BinOp, Expr, Stmt, UnOp};
use std::fmt::Write;

fn symbol(op: BinOp) -> &'static str {
    match op {
        // `>>` keeps the sign in Java, `>>>` does not
        BinOp::LShr => ">>>",
        op => op.sym(),
    }
}

fn precedence(e: &Expr) -> u8 {
    match e {
        Expr::Int(v) if *v < 0 => 14,
        Expr::Un(..) | Expr::Cast { .. } => 14,
        Expr::Bin(BinOp::Xor, _, b) if matches!(**b, Expr::Int(-1)) => 14,
        Expr::Bin(op, ..) => op.prec(),
        Expr::InstanceOf(..) => 10,
        Expr::Cond(..) => 3,
        Expr::Assign(..) => 2,
        _ => 20,
    }
}

fn quoted(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            '\r' => o.push_str("\\r"),
            c if c.is_control() => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn list(args: &[Expr]) -> String {
    args.iter()
        .map(|a| expr(a, 3))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn expr(e: &Expr, min: u8) -> String {
    let s = match e {
        Expr::Var(v) | Expr::Name(v) | Expr::Global(v) | Expr::Raw(v) => v.clone(),
        Expr::Int(v) => v.to_string(),
        Expr::Bool(b) => b.to_string(),
        Expr::Str(s) => quoted(s),
        Expr::Un(op, a) => {
            let o = match op {
                UnOp::Neg => "-",
                UnOp::Not => "~",
                UnOp::LNot => "!",
            };
            let a = expr(a, 14);
            // `--x` would be a decrement
            if o == "-" && a.starts_with('-') {
                format!("-({a})")
            } else {
                format!("{o}{a}")
            }
        }
        // `javac` writes `~x` as `x ^ -1`
        Expr::Bin(BinOp::Xor, a, b) if matches!(**b, Expr::Int(-1)) => {
            format!("~{}", expr(a, 14))
        }
        Expr::Bin(op, a, b) => {
            let p = op.prec();
            format!("{} {} {}", expr(a, p), symbol(*op), expr(b, p + 1))
        }
        Expr::Cast { ty, e, .. } => format!("({}) {}", ty.c(true), expr(e, 14)),
        Expr::Member(base, name) => format!("{}.{name}", expr(base, 16)),
        Expr::InstanceOf(e, ty) => format!("{} instanceof {ty}", expr(e, 11)),
        Expr::Assign(v, e) => format!("{v} = {}", expr(e, 2)),
        Expr::Index(a, i) => format!("{}[{}]", expr(a, 16), expr(i, 0)),
        Expr::Call { callee, args } => format!("{}({})", expr(callee, 16), list(args)),
        Expr::Cond(c, a, b) => format!("{} ? {} : {}", expr(c, 4), expr(a, 4), expr(b, 3)),
        // not produced for Java
        Expr::Deref { ptr, .. } | Expr::Field(ptr, _) | Expr::AddrOf(ptr) | Expr::Pointee(ptr) => {
            expr(ptr, 14)
        }
        Expr::PtrAdd(a, b) => format!("{} + {}", expr(a, 12), expr(b, 13)),
        Expr::ObjcMessage { .. } => bunkai_decomp::ast::expr(e, 0),
        Expr::Undef => "null".into(),
    };
    if precedence(e) < min {
        format!("({s})")
    } else {
        s
    }
}

/// Operators that have an assignment form (`+=`, `<<=`, ..).
fn compounds(op: BinOp) -> bool {
    use BinOp::*;
    matches!(
        op,
        Add | Sub | Mul | SDiv | UDiv | SRem | URem | And | Or | Xor | Shl | LShr | AShr
    )
}

/// `x = x + 1` reads as `x++`, `x = x * 2` as `x *= 2`.
fn assignment(v: &str, e: &Expr) -> String {
    if let Expr::Bin(op, a, b) = e
        && matches!(&**a, Expr::Var(x) if x == v)
        && compounds(*op)
    {
        return match (op, &**b) {
            (BinOp::Add, Expr::Int(1)) => format!("{v}++"),
            (BinOp::Sub, Expr::Int(1)) => format!("{v}--"),
            _ => format!("{v} {}= {}", symbol(*op), expr(b, 0)),
        };
    }
    format!("{v} = {}", expr(e, 0))
}

/// Like [`assignment`], for a field or an array element.
fn store(place: &Expr, value: &Expr) -> String {
    let place_text = expr(place, 0);
    if let Expr::Bin(op, a, b) = value
        && **a == *place
        && !place.has_call()
        && compounds(*op)
    {
        return match (op, &**b) {
            (BinOp::Add, Expr::Int(1)) => format!("{place_text}++"),
            (BinOp::Sub, Expr::Int(1)) => format!("{place_text}--"),
            _ => format!("{place_text} {}= {}", symbol(*op), expr(b, 0)),
        };
    }
    format!("{place_text} = {}", expr(value, 0))
}

/// Whether control cannot get past the statements: Java rejects code after them.
fn leaves(body: &[Stmt]) -> bool {
    match body.iter().rev().find(|s| !matches!(s, Stmt::Loc(_))) {
        Some(Stmt::If { then, els, .. }) => leaves(then) && leaves(els),
        Some(Stmt::Try {
            body,
            catches,
            finally,
        }) => leaves(finally) || leaves(body) && catches.iter().all(|c| leaves(&c.body)),
        Some(Stmt::Synchronized { body, .. }) => leaves(body),
        last => last.is_some_and(Stmt::is_terminator),
    }
}

#[derive(Default)]
struct Printer {
    text: String,
    /// for each line, the source location it comes from
    lines: Vec<Option<u32>>,
    loc: Option<u32>,
}

impl Printer {
    fn line(&mut self, indent: usize, text: &str, loc: Option<u32>) {
        for _ in 0..indent {
            self.text.push_str("    ");
        }
        self.text.push_str(text);
        self.text.push('\n');
        self.lines.push(loc);
    }

    fn block(&mut self, body: &[Stmt], indent: usize) {
        for s in body {
            self.stmt(s, indent);
        }
    }

    fn stmt(&mut self, s: &Stmt, indent: usize) {
        if let Stmt::Loc(l) = s {
            self.loc = Some(*l);
            return;
        }
        let loc = self.loc;
        let simple = match s {
            Stmt::Assign(v, e) => Some(format!("{};", assignment(v, e))),
            Stmt::Results(v, e) => Some(format!("{} = {};", v.join(", "), expr(e, 0))),
            Stmt::Store { ptr, val, .. } => Some(format!("{};", store(ptr, val))),
            Stmt::Expr(e) => Some(format!("{};", expr(e, 0))),
            Stmt::Break => Some("break;".into()),
            Stmt::Continue => Some("continue;".into()),
            Stmt::Return(None) => Some("return;".into()),
            Stmt::Return(Some(e)) => Some(format!("return {};", expr(e, 0))),
            Stmt::Throw(e) => Some(format!("throw {};", expr(e, 0))),
            // Java has no `goto`: kept where the control flow fits no statement
            Stmt::Goto(l) => Some(format!("goto {l};")),
            Stmt::Comment(c) => Some(format!("// {c}")),
            Stmt::Unreachable => Some("// unreachable".into()),
            _ => None,
        };
        if let Some(text) = simple {
            let loc = loc.filter(|_| !matches!(s, Stmt::Comment(_)));
            self.line(indent, &text, loc);
            return;
        }
        match s {
            Stmt::Label(l) => self.line(indent.saturating_sub(1), &format!("{l}:"), None),
            Stmt::If { cond, then, els } => self.conditional("if", cond, then, els, indent),
            Stmt::While { cond, body } => {
                self.line(indent, &format!("while ({}) {{", expr(cond, 0)), loc);
                self.block(body, indent + 1);
                self.line(indent, "}", None);
            }
            Stmt::Loop(body) => {
                self.line(indent, "while (true) {", None);
                self.block(body, indent + 1);
                self.line(indent, "}", None);
            }
            Stmt::DoWhile { body, cond } => {
                self.line(indent, "do {", None);
                self.block(body, indent + 1);
                let text = format!("}} while ({});", expr(cond, 0));
                self.line(indent, &text, self.loc);
            }
            Stmt::Try {
                body,
                catches,
                finally,
            } => {
                self.line(indent, "try {", None);
                self.block(body, indent + 1);
                for c in catches {
                    let head = format!("}} catch ({} {}) {{", c.types.join(" | "), c.var);
                    self.line(indent, &head, None);
                    self.block(&c.body, indent + 1);
                }
                if !finally.is_empty() {
                    self.line(indent, "} finally {", None);
                    self.block(finally, indent + 1);
                }
                self.line(indent, "}", None);
            }
            Stmt::Synchronized { lock, body } => {
                self.line(indent, &format!("synchronized ({}) {{", expr(lock, 0)), loc);
                self.block(body, indent + 1);
                self.line(indent, "}", None);
            }
            Stmt::Switch { value, cases } => {
                self.line(indent, &format!("switch ({}) {{", expr(value, 0)), loc);
                for c in cases {
                    for v in &c.values {
                        self.line(indent + 1, &format!("case {v}:"), None);
                    }
                    if c.default {
                        self.line(indent + 1, "default:", None);
                    }
                    self.block(&c.body, indent + 2);
                    if !leaves(&c.body) {
                        self.line(indent + 2, "break;", None);
                    }
                }
                self.line(indent, "}", None);
            }
            _ => {}
        }
    }

    fn conditional(&mut self, word: &str, cond: &Expr, then: &[Stmt], els: &[Stmt], indent: usize) {
        let loc = self.loc;
        self.line(indent, &format!("{word} ({}) {{", expr(cond, 0)), loc);
        self.block(then, indent + 1);
        let mut real = els.iter().filter(|s| !matches!(s, Stmt::Loc(_)));
        match (real.next(), real.next()) {
            (None, _) => self.line(indent, "}", None),
            (Some(Stmt::If { cond, then, els: e }), None) => {
                for s in els {
                    if let Stmt::Loc(l) = s {
                        self.loc = Some(*l);
                    }
                }
                self.conditional("} else if", cond, then, e, indent);
            }
            _ => {
                self.line(indent, "} else {", None);
                self.block(els, indent + 1);
                self.line(indent, "}", None);
            }
        }
    }
}

/// The method as text and, for each line, the location (code offset + 1) it comes from.
pub fn print(m: &Method) -> (String, Vec<Option<u32>>) {
    let f = &m.function;
    let params: Vec<String> = f
        .params
        .iter()
        .map(|(n, t)| format!("{} {n}", t.c(true)))
        .collect();
    let mut header = m.modifiers.clone();
    let mut word = |w: &str| {
        if !w.is_empty() {
            if !header.is_empty() {
                header.push(' ');
            }
            header.push_str(w);
        }
    };
    // the static initializer is written as a block
    let initializer = f.name == "<clinit>";
    if !initializer {
        word(&f.ret.c(true));
        word(&format!("{}({})", f.name, params.join(", ")));
        if !m.exceptions.is_empty() {
            word("throws");
            word(&m.exceptions.join(", "));
        }
    }
    let mut p = Printer::default();
    p.line(0, &format!("{header} {{"), None);
    let mut types: Vec<(String, Vec<&str>)> = vec![];
    for (n, t) in &f.locals {
        let t = t.c(true);
        match types.iter_mut().find(|x| x.0 == t) {
            Some(x) => x.1.push(n),
            None => types.push((t, vec![n])),
        }
    }
    for (t, names) in &types {
        p.line(1, &format!("{t} {};", names.join(", ")), None);
    }
    if !types.is_empty() {
        p.line(0, "", None);
    }
    p.block(&f.body, 1);
    p.line(0, "}", None);
    (p.text, p.lines)
}

/// A lambda on one line: `(a, b) -> body`. `None` if the body cannot be written like that.
pub(crate) fn lambda(
    params: &[String],
    locals: &[(String, bunkai_decomp::ast::Ty)],
    body: &[Stmt],
) -> Option<String> {
    let mut body: Vec<&Stmt> = body.iter().filter(|s| !matches!(s, Stmt::Loc(_))).collect();
    if matches!(body.last(), Some(Stmt::Return(None))) {
        body.pop();
    }
    let head = format!("({}) ->", params.join(", "));
    if locals.is_empty()
        && let [only] = body[..]
    {
        match only {
            Stmt::Return(Some(e)) | Stmt::Expr(e) => return Some(format!("{head} {}", expr(e, 0))),
            _ => {}
        }
    }
    // a local is declared where it is first set, if that is a statement of the body itself
    let mut declared: Vec<&str> = vec![];
    let mut first: Vec<Option<usize>> = vec![];
    for (n, _) in locals {
        let at = body.iter().position(|s| {
            let mut mentions = matches!(s, Stmt::Assign(v, _) if v == n);
            s.walk(&mut |x| {
                x.each_expr_shallow(&mut |e| {
                    e.walk(&mut |y| mentions |= matches!(y, Expr::Var(v) if v == n));
                });
                mentions |= x.defines().any(|v| v == n);
            });
            mentions
        });
        first.push(
            at.filter(|&k| matches!(body[k], Stmt::Assign(v, e) if v == n && !mentions_var(e, n))),
        );
    }
    let mut p = Printer::default();
    for ((n, t), at) in locals.iter().zip(&first) {
        if at.is_none() {
            p.line(0, &format!("{} {n};", t.c(true)), None);
            declared.push(n);
        }
    }
    for (k, s) in body.into_iter().enumerate() {
        match (s, locals.iter().zip(&first).find(|(_, at)| **at == Some(k))) {
            (Stmt::Assign(n, e), Some(((_, t), _))) => {
                p.line(0, &format!("{} {n} = {};", t.c(true), expr(e, 0)), None);
            }
            _ => p.stmt(s, 0),
        }
    }
    let lines: Vec<&str> = p.text.lines().map(str::trim).collect();
    // a comment would swallow the rest of the line, and `goto` is not Java
    if lines
        .iter()
        .any(|l| l.starts_with("//") || l.starts_with("goto "))
    {
        return None;
    }
    Some(format!("{head} {{ {} }}", lines.join(" ")))
}

fn mentions_var(e: &Expr, name: &str) -> bool {
    let mut m = false;
    e.walk(&mut |y| m |= matches!(y, Expr::Var(v) if v == name));
    m
}
