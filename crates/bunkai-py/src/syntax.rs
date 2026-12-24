//! Checks that need only the syntax tree, not the flow of values (ADR-0029): a secret
//! written into the code, a weak random number generator for a secret, a function that returns a secret
//! made by the `random` module, a check that is an `assert`, a secret compared with `==`,
//! and a server that listens on every interface. They run on the tree that tree-sitter makes (ADR-0030).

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
pub const ASSERT_SECURITY_CHECK: SyntaxRule = SyntaxRule {
    id: "assert-security-check",
    name: "AssertSecurityCheck",
    cwe: 703,
    severity: Severity::Medium,
    description: "An access check is an `assert`, which `python -O` removes",
};
pub const TIMING_UNSAFE_COMPARISON: SyntaxRule = SyntaxRule {
    id: "timing-unsafe-comparison",
    name: "TimingUnsafeComparison",
    cwe: 208,
    severity: Severity::Low,
    description: "A secret is compared with `==`, whose time tells how much of it matches",
};
pub const BIND_ALL_INTERFACES: SyntaxRule = SyntaxRule {
    id: "bind-all-interfaces",
    name: "BindAllInterfaces",
    cwe: 1327,
    severity: Severity::Low,
    description: "A server listens on every network interface",
};
/// Every rule of the syntax checks.
pub fn syntax_rules() -> &'static [SyntaxRule] {
    &[
        HARDCODED_CREDENTIAL,
        WEAK_RANDOM_SECRET,
        ASSERT_SECURITY_CHECK,
        TIMING_UNSAFE_COMPARISON,
        BIND_ALL_INTERFACES,
    ]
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
    let mut out = vec![];
    for (i, src) in files.iter().enumerate() {
        let Some(tree) = parser.parse(&src.text, None).filter(crate::is_walkable) else {
            continue;
        };
        let mut c = Checker {
            src: src.text.as_bytes(),
            file: i as u32,
            is_test: is_test_file(&src.path),
            only,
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
    is_test: bool,
    only: &'a [&'a str],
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
        "title",
        "description",
        "scheme",
        "marker",
        "placeholder",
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

/// Is the value long, with letters and digits, as a generated key is?
fn is_random(v: &str) -> bool {
    v.len() >= 16
        && v.contains(|c: char| c.is_ascii_digit())
        && v.contains(|c: char| c.is_ascii_alphabetic())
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

/// `"".join(..)`. A `token` is often a word of a text (`token = random.choice(words)`), but
/// one that is put together from random characters is a secret.
fn is_joined(n: Node, src: &[u8]) -> bool {
    n.kind() == "call"
        && n.child_by_field_name("function").is_some_and(|f| {
            f.kind() == "attribute"
                && f.child_by_field_name("object")
                    .and_then(|o| literal(o, src))
                    .is_some_and(|s| s.is_empty())
                && callee_name(n, src) == Some("join")
        })
}

/// Is this a file of tests? There an `assert` is the way to check, and secrets and
/// servers are not real.
fn is_test_file(path: &str) -> bool {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
    name.starts_with("test_")
        || name.ends_with("_test.py")
        || matches!(name, "conftest.py" | "tests.py" | "test.py")
        || dir.split('/').any(|d| matches!(d, "test" | "tests"))
}

/// The last name of the function that a call calls: `run` for `app.run(..)`.
fn callee_name<'s>(call: Node, src: &'s [u8]) -> Option<&'s str> {
    let f = call.child_by_field_name("function")?;
    let last = match f.kind() {
        "attribute" => f.child_by_field_name("attribute")?,
        _ => f,
    };
    last.utf8_text(src).ok()
}

/// Is the name one of a check of who may do something (`is_admin`, `has_perm`,
/// `verify_signature`)?
fn is_access_check(name: &str) -> bool {
    let w = words(name);
    let (Some(first), Some(last)) = (w.first(), w.last()) else {
        return false;
    };
    let in_list = |list: &[&str], x: &String| list.contains(&x.as_str());
    in_list(&["authenticated", "authorized", "authorised"], last)
        // `admin` alone is an object, `is_admin` a check
        || (w.len() > 1
            && in_list(&["is", "has", "check", "user", "can"], first)
            && in_list(
                &[
                    "admin",
                    "superuser",
                    "staff",
                    "perm",
                    "perms",
                    "permission",
                    "permissions",
                ],
                last,
            ))
        || (in_list(&["check", "verify", "validate"], first)
            && in_list(
                &["password", "token", "signature", "hmac", "csrf", "credentials"],
                last,
            ))
}

/// The two operands of `a == b` or `a != b`.
fn equality(n: Node) -> Option<(Node, Node)> {
    if n.kind() != "comparison_operator" || n.named_child_count() != 2 {
        return None;
    }
    let mut cur = n.walk();
    n.children(&mut cur)
        .any(|c| matches!(c.kind(), "==" | "!="))
        .then_some(())?;
    Some((n.named_child(0)?, n.named_child(1)?))
}

/// The name of the access check that the condition of an `assert` makes.
fn asserted_check(n: Node, src: &[u8]) -> Option<String> {
    match n.kind() {
        "identifier" => {
            let name = n.utf8_text(src).ok()?;
            return is_access_check(name).then(|| name.to_string());
        }
        "comparison_operator" => {
            // `x is not None` tells a type checker what x is
            let mut cur = n.walk();
            if n.children(&mut cur).any(|c| c.kind() == "none") {
                return None;
            }
            if let Some((a, b)) = equality(n) {
                let secret = [a, b]
                    .into_iter()
                    .filter_map(|x| name_of(x, src))
                    .find(|x| is_secret_name(x));
                if secret.is_some() {
                    return secret;
                }
            }
        }
        // what a call is given is not what is checked
        "call" => return asserted_check(n.child_by_field_name("function")?, src),
        "attribute" => return asserted_check(n.child_by_field_name("attribute")?, src),
        _ => {}
    }
    let mut cur = n.walk();
    n.children(&mut cur).find_map(|c| asserted_check(c, src))
}

/// Is one of the names the second copy of the other, as in a form that asks
/// for a new password twice?
fn is_confirmation(name: &str) -> bool {
    words(name).iter().any(|w| {
        w.ends_with(|c: char| c.is_ascii_digit())
            || w.starts_with("confirm")
            || ["repeat", "repeated", "again", "retype", "old", "new"].contains(&w.as_str())
    })
}

/// The secret that `a == b` compares with a value that is not written there.
fn compared_secret(n: Node, src: &[u8]) -> Option<String> {
    let (a, b) = equality(n)?;
    let is_value = |x: Node| matches!(x.kind(), "identifier" | "attribute" | "subscript" | "call");
    if !is_value(a) || !is_value(b) {
        return None;
    }
    let names = [name_of(a, src), name_of(b, src)];
    if names.iter().flatten().any(|x| is_confirmation(x)) {
        return None;
    }
    names.into_iter().flatten().find(|x| {
        is_secret_name(x)
            || words(x)
                .iter()
                .any(|w| matches!(w.as_str(), "hmac" | "csrf"))
    })
}

/// The address of every interface that a call is given to listen on.
fn listens_everywhere<'t>(call: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let name = callee_name(call, src)?;
    let is_server = name.ends_with("Server")
        || matches!(
            name,
            "bind" | "create_server" | "start_server" | "run" | "run_simple" | "serve" | "listen"
        );
    let everywhere = |v: &str| {
        let host = v.strip_prefix("0.0.0.0").or(v.strip_prefix("[::]"));
        v == "::" || host.is_some_and(|port| port.is_empty() || port.starts_with(':'))
    };
    let args = call.child_by_field_name("arguments")?;
    let mut cur = args.walk();
    args.named_children(&mut cur).find(|a| match a.kind() {
        // f(host="0.0.0.0"), whatever starts the server
        "keyword_argument" => {
            let field = |k| a.child_by_field_name(k);
            field("name")
                .and_then(|k| k.utf8_text(src).ok())
                .is_some_and(|k| matches!(k, "host" | "hostname" | "bind" | "address"))
                && field("value")
                    .and_then(|v| literal(v, src))
                    .is_some_and(|v| everywhere(&v))
        }
        // s.bind(("", 80)); port 0 is any free one, which a client asks for
        "tuple" if is_server => {
            let host = a.named_child(0).and_then(|h| literal(h, src));
            let port = a.named_child(1).and_then(|p| p.utf8_text(src).ok());
            port != Some("0") && host.is_some_and(|h| h.is_empty() || everywhere(&h))
        }
        "string" if is_server => literal(*a, src).is_some_and(|v| everywhere(&v)),
        _ => false,
    })
}

impl Checker<'_> {
    fn on(&self, rule: SyntaxRule) -> bool {
        self.only.is_empty() || self.only.contains(&rule.id)
    }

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

    /// A test logs in with a password of its own; only what looks like a real key counts there.
    fn is_secret_value(&self, v: &str) -> bool {
        is_plausible_secret(v) && (!self.is_test || is_random(v))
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
            "assignment" if self.on(HARDCODED_CREDENTIAL) => {
                if let (Some(l), Some(r)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) && let Some(name) = name_of(l, src)
                    && is_secret_name(&name)
                    && let Some(v) = literal(r, src)
                    && self.is_secret_value(&v)
                    // RESET_PASSWORD = "reset_password" is the name of an action
                    && !(words(&v).len() > 1 && words(&v) == words(&name))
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
            "keyword_argument" if self.on(HARDCODED_CREDENTIAL) => {
                if let (Some(k), Some(v)) = (
                    n.child_by_field_name("name"),
                    n.child_by_field_name("value"),
                ) && let Ok(name) = k.utf8_text(src)
                    && is_secret_name(name)
                    && let Some(v) = literal(v, src)
                    && self.is_secret_value(&v)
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
            "pair" if self.on(HARDCODED_CREDENTIAL) => {
                if let (Some(k), Some(v)) =
                    (n.child_by_field_name("key"), n.child_by_field_name("value"))
                    && let Some(name) = literal(k, src)
                    && is_secret_name(&name)
                    && let Some(v) = literal(v, src)
                    && self.is_secret_value(&v)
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
            "comparison_operator" if self.on(HARDCODED_CREDENTIAL) => {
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
                            && self.is_secret_value(&v)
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
            "assignment" if self.on(WEAK_RANDOM_SECRET) => {
                if let (Some(l), Some(r)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) && let Some(name) = name_of(l, src)
                    && (is_secret_name(&name)
                        || name.eq_ignore_ascii_case("token") && is_joined(r, src))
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
        self.check_calls_and_tests(n, function);
        // a return of the random module in a function that makes a secret
        if self.on(WEAK_RANDOM_SECRET)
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

    fn check_calls_and_tests(&mut self, n: Node, function: Option<&str>) {
        let src = self.src;
        match n.kind() {
            // assert user.is_admin
            "assert_statement" if !self.is_test && self.on(ASSERT_SECURITY_CHECK) => {
                // the second child is the message
                if let Some(name) = n.named_child(0).and_then(|c| asserted_check(c, src)) {
                    self.add(
                        ASSERT_SECURITY_CHECK,
                        0.6,
                        format!("`{name}` is checked with `assert`, which `python -O` removes"),
                        n,
                        function,
                    );
                }
            }
            // if token == expected
            // two objects compared field by field are not a guess against a secret
            "comparison_operator"
                if !self.is_test
                    && !matches!(function, Some("__eq__" | "__ne__"))
                    && self.on(TIMING_UNSAFE_COMPARISON) =>
            {
                if let Some(name) = compared_secret(n, src) {
                    self.add(
                        TIMING_UNSAFE_COMPARISON,
                        0.5,
                        format!("`{name}` is compared in a time that depends on its value; use `hmac.compare_digest`"),
                        n,
                        function,
                    );
                }
            }
            "call" if !self.is_test && self.on(BIND_ALL_INTERFACES) => {
                if let Some(arg) = listens_everywhere(n, src) {
                    self.add(
                        BIND_ALL_INTERFACES,
                        0.6,
                        "the server listens on every network interface".into(),
                        arg,
                        function,
                    );
                }
            }
            _ => {}
        }
    }
}
