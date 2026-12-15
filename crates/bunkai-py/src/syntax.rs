//! Checks that need only the syntax tree, not the flow of values (ADR-0029): a secret
//! written into the code, a weak random number generator for a secret, a function that returns a secret
//! made by the `random` module. They run on the tree that tree-sitter makes (ADR-0030).

use crate::Source;
use bunkai_flow::{Severity, Span};
use tree_sitter::{Node, Parser};

/// What a rule is: the same facts as the catalog gives for a rule of the taint analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntaxRule {
    pub id: &'static str,
    pub name: &'static str,
    pub cwe: u32,
    pub severity: Severity,
    pub description: &'static str,
}

pub const HARDCODED_CREDENTIAL: SyntaxRule = SyntaxRule {
    id: "hardcoded-credential",
    name: "HardcodedCredential",
    cwe: 798,
    severity: Severity::High,
    description: "A password, key or token is written into the source",
};
pub const WEAK_RANDOM_SECRET: SyntaxRule = SyntaxRule {
    id: "weak-random-secret",
    name: "WeakRandomSecret",
    cwe: 338,
    severity: Severity::High,
    description: "A secret is made with the `random` module, which is not a cryptographic generator",
};
/// Every rule of the syntax checks.
pub fn syntax_rules() -> &'static [SyntaxRule] {
    &[HARDCODED_CREDENTIAL, WEAK_RANDOM_SECRET]
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyntaxFinding {
    pub rule: SyntaxRule,
    pub confidence: f32,
    pub message: String,
    pub span: Span,
    /// the name of the function that the code is in
    pub function: Option<String>,
}

/// Runs the rules in `only` (all of them when it is empty) on every file.
pub fn scan_syntax(files: &[Source], only: &[&str]) -> Vec<SyntaxFinding> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("the bundled Python grammar matches the tree-sitter version");
    let on = |r: SyntaxRule| only.is_empty() || only.contains(&r.id);
    let mut out = vec![];
    for (i, src) in files.iter().enumerate() {
        let Some(tree) = parser.parse(&src.text, None) else {
            continue;
        };
        let mut c = Checker {
            src: src.text.as_bytes(),
            file: i as u32,
            on_credential: on(HARDCODED_CREDENTIAL),
            on_random: on(WEAK_RANDOM_SECRET),
            out: &mut out,
        };
        c.walk(tree.root_node(), None);
    }
    out.sort_by_key(|f| (f.span.file, f.span.line, f.span.col));
    out
}

struct Checker<'a> {
    src: &'a [u8],
    file: u32,
    on_credential: bool,
    on_random: bool,
    out: &'a mut Vec<SyntaxFinding>,
}

fn span_of(file: u32, n: Node) -> Span {
    let (s, e) = (n.start_position(), n.end_position());
    Span {
        file,
        line: s.row as u32 + 1,
        col: s.column as u32 + 1,
        end_line: e.row as u32 + 1,
        end_col: e.column as u32 + 1,
    }
}

/// The words of an identifier: `apiKey`, `API_KEY` and `api-key` are `api`, `key`.
fn words(name: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in name.chars() {
        if !ch.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if ch.is_uppercase() && prev_lower && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        prev_lower = ch.is_lowercase();
        cur.extend(ch.to_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Does the name say that its value is a secret?
fn is_secret_name(name: &str) -> bool {
    const SECRET: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "apikey",
        "credential",
        "credentials",
    ];
    // a name for something about a secret, not the secret itself
    const ABOUT: &[&str] = &[
        "url",
        "uri",
        "path",
        "file",
        "env",
        "name",
        "field",
        "header",
        "prompt",
        "label",
        "type",
        "endpoint",
        "id",
        "length",
        "len",
        "size",
        "expiry",
        "ttl",
        "format",
        "regex",
        "pattern",
        "param",
        "arg",
        "key_name",
        "var",
        "hash",
        "algorithm",
        "alg",
        "dir",
    ];
    let w = words(name);
    let Some(last) = w.last() else {
        return false;
    };
    if ABOUT.contains(&last.as_str()) && !SECRET.contains(&last.as_str()) {
        return false;
    }
    if w.iter().any(|x| SECRET.contains(&x.as_str())) {
        return true;
    }
    // a bare `token` is as often a piece of text that a parser reads as a credential; it
    // counts when a word says what it is a token for
    if w.iter().any(|x| x == "token")
        && w.iter().any(|x| {
            [
                "auth",
                "api",
                "access",
                "secret",
                "bearer",
                "session",
                "csrf",
                "jwt",
                "refresh",
                "reset",
                "bot",
                "otp",
                "verification",
                "activation",
                "login",
            ]
            .contains(&x.as_str())
        })
    {
        return true;
    }
    w.windows(2).any(|p| {
        p[1] == "key"
            && [
                "api",
                "private",
                "secret",
                "auth",
                "access",
                "encryption",
                "signing",
            ]
            .contains(&p[0].as_str())
    })
}

/// The text of a string without a `{}` part, with its quotes and prefix taken off.
fn literal(n: Node, src: &[u8]) -> Option<String> {
    if n.kind() != "string" {
        return None;
    }
    let mut cur = n.walk();
    if n.children(&mut cur).any(|c| c.kind() == "interpolation") {
        return None;
    }
    let text = n.utf8_text(src).ok()?;
    let body = text.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let q = if body.starts_with("\"\"\"") || body.starts_with("'''") {
        3
    } else {
        1
    };
    (body.len() >= 2 * q).then(|| body[q..body.len() - q].to_string())
}

/// Does the value look like a secret that someone wrote, rather than a name, a message or a placeholder?
fn is_plausible_secret(v: &str) -> bool {
    let t = v.trim();
    if t.len() < 3 || t.chars().any(char::is_whitespace) {
        return false;
    }
    // a variable's name (`DB_PASSWORD`), a path, an address, a template or a format
    if t.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
        return false;
    }
    let low = t.to_ascii_lowercase();
    !(low.contains("://")
        || low.starts_with('/')
        || low.starts_with("${")
        || low.starts_with("{{")
        || low.starts_with('<')
        || low.starts_with('%')
        || low.starts_with("$(")
        || low.contains("your")
        || low.contains("xxx")
        || low == "none"
        || low == "null"
        || low == "true"
        || low == "false")
}

/// The name that a target or operand gives: `x`, `self.x`, `cfg["x"]`.
fn name_of<'t>(n: Node<'t>, src: &[u8]) -> Option<String> {
    match n.kind() {
        "identifier" => n.utf8_text(src).ok().map(str::to_string),
        "attribute" => n
            .child_by_field_name("attribute")
            .and_then(|a| a.utf8_text(src).ok())
            .map(str::to_string),
        "subscript" => n
            .child_by_field_name("subscript")
            .and_then(|s| literal(s, src)),
        _ => None,
    }
}

/// Is this a call of the `random` module (`random.choice`, `random.randint` ...)?
fn is_random_call(n: Node, src: &[u8]) -> bool {
    if n.kind() != "call" {
        return false;
    }
    let Some(f) = n.child_by_field_name("function") else {
        return false;
    };
    let t = f.utf8_text(src).unwrap_or("");
    t.starts_with("random.") && !t.starts_with("random.SystemRandom")
}

fn contains_random_call(n: Node, src: &[u8]) -> bool {
    if is_random_call(n, src) {
        return true;
    }
    let mut cur = n.walk();
    n.children(&mut cur).any(|c| contains_random_call(c, src))
}

impl Checker<'_> {
    fn add(
        &mut self,
        rule: SyntaxRule,
        confidence: f32,
        message: String,
        n: Node,
        f: Option<&str>,
    ) {
        self.out.push(SyntaxFinding {
            rule,
            confidence,
            message,
            span: span_of(self.file, n),
            function: f.map(str::to_string),
        });
    }

    fn walk(&mut self, n: Node, function: Option<&str>) {
        let own_name;
        let function = if n.kind() == "function_definition" {
            own_name = n
                .child_by_field_name("name")
                .and_then(|x| x.utf8_text(self.src).ok())
                .map(str::to_string);
            own_name.as_deref().or(function)
        } else {
            function
        };
        self.check(n, function);
        let mut cur = n.walk();
        for c in n.children(&mut cur) {
            self.walk(c, function);
        }
    }

    fn check(&mut self, n: Node, function: Option<&str>) {
        let src = self.src;
        match n.kind() {
            // name = "secret", self.name = "secret"
            "assignment" if self.on_credential => {
                if let (Some(l), Some(r)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) && let Some(name) = name_of(l, src)
                    && is_secret_name(&name)
                    && let Some(v) = literal(r, src)
                    && is_plausible_secret(&v)
                {
                    self.add(
                        HARDCODED_CREDENTIAL,
                        0.7,
                        format!("`{name}` is given a value that is written in the source"),
                        n,
                        function,
                    );
                }
            }
            // f(password="secret")
            "keyword_argument" if self.on_credential => {
                if let (Some(k), Some(v)) = (
                    n.child_by_field_name("name"),
                    n.child_by_field_name("value"),
                ) && let Ok(name) = k.utf8_text(src)
                    && is_secret_name(name)
                    && let Some(v) = literal(v, src)
                    && is_plausible_secret(&v)
                {
                    self.add(
                        HARDCODED_CREDENTIAL,
                        0.75,
                        format!("the argument `{name}` is a value that is written in the source"),
                        n,
                        function,
                    );
                }
            }
            // {"password": "secret"}
            "pair" if self.on_credential => {
                if let (Some(k), Some(v)) =
                    (n.child_by_field_name("key"), n.child_by_field_name("value"))
                    && let Some(name) = literal(k, src)
                    && is_secret_name(&name)
                    && let Some(v) = literal(v, src)
                    && is_plausible_secret(&v)
                {
                    self.add(
                        HARDCODED_CREDENTIAL,
                        0.7,
                        format!("the entry `{name}` is a value that is written in the source"),
                        n,
                        function,
                    );
                }
            }
            // if password == "secret"
            "comparison_operator" if self.on_credential => {
                let mut cur = n.walk();
                let parts: Vec<Node> = n.named_children(&mut cur).collect();
                let is_eq = {
                    let mut c2 = n.walk();
                    n.children(&mut c2).any(|c| c.kind() == "==")
                };
                if is_eq && parts.len() == 2 {
                    for (a, b) in [(parts[0], parts[1]), (parts[1], parts[0])] {
                        if let Some(name) = name_of(a, src)
                            && is_secret_name(&name)
                            && let Some(v) = literal(b, src)
                            && is_plausible_secret(&v)
                        {
                            self.add(
                                HARDCODED_CREDENTIAL,
                                0.8,
                                format!("`{name}` is compared with a value that is written in the source"),
                                n,
                                function,
                            );
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
        match n.kind() {
            // token = "".join(random.choice(...) ...)
            "assignment" if self.on_random => {
                if let (Some(l), Some(r)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) && let Some(name) = name_of(l, src)
                    && is_secret_name(&name)
                    && contains_random_call(r, src)
                {
                    self.add(
                        WEAK_RANDOM_SECRET,
                        0.8,
                        format!("`{name}` is made with the `random` module"),
                        n,
                        function,
                    );
                }
            }
            _ => {}
        }
        // a return of the random module in a function that makes a secret
        if self.on_random
            && n.kind() == "return_statement"
            && let Some(f) = function
            && is_secret_name(f)
            && contains_random_call(n, src)
        {
            self.add(
                WEAK_RANDOM_SECRET,
                0.7,
                format!("`{f}` returns a value made with the `random` module"),
                n,
                Some(f),
            );
        }
    }
}
