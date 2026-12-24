//! What an `if` proves about a variable: `if name in ALLOWED:` leaves only the values of a
//! list in `name`, and `if not re.fullmatch(r"[a-z]+", name): abort(400)` only letters after it.

use tree_sitter::Node;

/// The functions that never come back, as `raise` does.
pub const NO_RETURN: &[&str] = &[
    "sys.exit",
    "os._exit",
    "os.abort",
    "exit",
    "quit",
    "flask.abort",
    "bottle.abort",
    "werkzeug.exceptions.abort",
];

/// The variables that hold only harmless values when `cond` is `truth`.
pub fn checked<'s>(cond: Node, truth: bool, src: &'s str) -> Vec<&'s str> {
    let mut out = vec![];
    collect(cond, truth, src, &mut out);
    out
}

fn children(n: Node) -> Vec<Node> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|k| k.kind() != "comment")
        .collect()
}

fn text<'s>(n: Node, src: &'s str) -> &'s str {
    &src[n.byte_range()]
}

fn collect<'s>(n: Node, truth: bool, src: &'s str, out: &mut Vec<&'s str>) {
    match n.kind() {
        "parenthesized_expression" => {
            if let [inner] = children(n)[..] {
                collect(inner, truth, src, out);
            }
        }
        "not_operator" => {
            if let Some(a) = n.child_by_field_name("argument") {
                collect(a, !truth, src, out);
            }
        }
        // both sides of a true `and` hold, and neither of a false `or`
        "boolean_operator" => {
            let op = n.child_by_field_name("operator").map(|o| text(o, src));
            if op == Some(if truth { "and" } else { "or" }) {
                for k in ["left", "right"] {
                    if let Some(k) = n.child_by_field_name(k) {
                        collect(k, truth, src, out);
                    }
                }
            }
        }
        "comparison_operator" => comparison(n, truth, src, out),
        "call" if truth => out.extend(call(n, src)),
        _ => {}
    }
}

fn comparison<'s>(n: Node, truth: bool, src: &'s str, out: &mut Vec<&'s str>) {
    let [a, b] = children(n)[..] else {
        return;
    };
    let op = src[a.end_byte()..b.start_byte()]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let name = |n: Node| (n.kind() == "identifier").then(|| text(n, src));
    match (op.as_str(), truth) {
        ("in", true) | ("not in", false) if is_fixed_list(b, src) => out.extend(name(a)),
        ("==", true) | ("!=", false) => {
            if is_constant(b) {
                out.extend(name(a));
            } else if is_constant(a) {
                out.extend(name(b));
            }
        }
        // re.fullmatch(..) is not None
        ("is not", true) | ("is", false) if b.kind() == "none" => collect(a, true, src, out),
        _ => {}
    }
}

fn is_constant(n: Node) -> bool {
    match n.kind() {
        "string" => !children(n).iter().any(|k| k.kind() == "interpolation"),
        "integer" | "float" | "true" | "false" | "none" => true,
        _ => false,
    }
}

/// A list whose values the program chose: one that is written out, a constant (`COMMANDS`), or
/// one with a name that says so (`self.allowed_hosts`).
fn is_fixed_list(n: Node, src: &str) -> bool {
    match n.kind() {
        "list" | "tuple" | "set" => children(n).into_iter().all(is_constant),
        "dictionary" => children(n)
            .into_iter()
            .all(|p| p.child_by_field_name("key").is_some_and(is_constant)),
        "identifier" | "attribute" => {
            let name = text(n, src).rsplit('.').next().unwrap_or("");
            let lower = name.to_ascii_lowercase();
            name.len() > 1 && !name.contains(|c: char| c.is_ascii_lowercase())
                || ["allow", "whitelist", "permitted", "valid"]
                    .iter()
                    .any(|w| lower.starts_with(w))
        }
        _ => false,
    }
}

/// The variable that a true `name.isdigit()` or `re.fullmatch(.., name)` is about.
fn call<'s>(n: Node, src: &'s str) -> Option<&'s str> {
    let f = n.child_by_field_name("function")?;
    let object = f.child_by_field_name("object")?;
    let method = text(f.child_by_field_name("attribute")?, src);
    let args = children(n.child_by_field_name("arguments")?);
    let name = |n: &Node| (n.kind() == "identifier").then(|| text(*n, src));
    match (method, &args[..]) {
        ("isdigit" | "isdecimal" | "isnumeric" | "isalpha" | "isalnum" | "isidentifier", []) => {
            name(&object)
        }
        ("fullmatch" | "match", [pattern, value, ..]) if text(object, src) == "re" => {
            is_narrow(*pattern, method == "fullmatch", src).then(|| name(value))?
        }
        // a pattern that was compiled elsewhere
        ("fullmatch", [value]) => name(value),
        _ => None,
    }
}

/// Does the pattern say which characters the whole value may have?
fn is_narrow(pattern: Node, whole: bool, src: &str) -> bool {
    if pattern.kind() != "string" {
        return whole && matches!(pattern.kind(), "identifier" | "attribute");
    }
    let p = text(pattern, src).trim_end_matches(['"', '\'']);
    (whole || p.ends_with('$') || p.ends_with("\\Z"))
        && ![".*", ".+", "\\S", "\\W", "\\D", "[^"]
            .iter()
            .any(|any| p.contains(any))
}
