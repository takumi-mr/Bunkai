//! The parameters that a web framework fills from the request: a view of Flask gets the parts
//! of the URL, and one of FastAPI everything that it declares.

use tree_sitter::Node;

/// Who fills a parameter: the prefix of its origin in the catalog (`url:name`).
const URL: &str = "url";
const FASTAPI: &str = "fastapi";

/// Takes back the inputs of FastAPI when no file imports it: another library may have a
/// decorator that looks the same, and gives its functions something else.
pub fn drop_unused(unit: &mut bunkai_flow::Unit) {
    let used = unit
        .symbols
        .iter()
        .filter_map(|s| s.origin.as_deref())
        .any(|o| o.split('.').next() == Some(FASTAPI));
    if !used {
        for f in &mut unit.functions {
            f.inputs
                .retain(|(_, o)| o.split(':').next() != Some(FASTAPI));
        }
    }
}

/// The decorators that make a function a view (`@app.route(..)`, `@router.get(..)`).
const ROUTES: &[&str] = &[
    "route",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "websocket",
    "api_route",
];

/// The origins of the parameters of the function `def` that hold input: (name, origin).
pub fn inputs(def: Node, src: &str) -> Vec<(String, String)> {
    let Some(outer) = def.parent().filter(|p| p.kind() == "decorated_definition") else {
        return vec![];
    };
    let Some(params) = def.child_by_field_name("parameters") else {
        return vec![];
    };
    let mut out: Vec<(String, String)> = vec![];
    for route in children(outer).iter().filter_map(|d| route_of(*d, src)) {
        // `/<name>` is the way of Flask, Bottle and Sanic: what is not in the URL is not from
        // the request, and an annotation changes nothing
        let from_url = route.contains('<').then(|| url_parts(&route));
        for p in children(params) {
            let Some(name) = param_name(p, src) else {
                continue;
            };
            let origin = match &from_url {
                Some(parts) if parts.contains(&name) => format!("{URL}:{name}"),
                None if is_request_data(p, name, src) => format!("{FASTAPI}:{name}"),
                _ => continue,
            };
            if !out.iter().any(|(n, _)| n == name) {
                out.push((name.to_string(), origin));
            }
        }
    }
    out
}

fn children(n: Node) -> Vec<Node> {
    let mut c = n.walk();
    n.named_children(&mut c).collect()
}

fn text<'s>(n: Node, src: &'s str) -> &'s str {
    &src[n.byte_range()]
}

/// The path of a decorator that is a route with a path that is written out.
fn route_of(decorator: Node, src: &str) -> Option<String> {
    if decorator.kind() != "decorator" {
        return None;
    }
    let call = children(decorator)
        .into_iter()
        .find(|n| n.kind() == "call")?;
    let f = call.child_by_field_name("function")?;
    let method = text(f.child_by_field_name("attribute")?, src);
    if !ROUTES.contains(&method) {
        return None;
    }
    let args = children(call.child_by_field_name("arguments")?);
    let path = args
        .iter()
        .find(|a| a.kind() != "keyword_argument" && a.kind() != "comment")
        .copied()
        .or_else(|| {
            args.iter()
                .find(|a| {
                    a.child_by_field_name("name")
                        .is_some_and(|n| matches!(text(n, src), "path" | "rule"))
                })
                .and_then(|a| a.child_by_field_name("value"))
        })?;
    // the text of the string, without what is computed in it
    let s: String = children(path)
        .into_iter()
        .filter(|p| p.kind() == "string_content")
        .map(|p| text(p, src))
        .collect();
    (path.kind() == "string" && (s.is_empty() || s.starts_with('/'))).then_some(s)
}

/// The names in `/<name>/<path:rest>` that hold text. The other converters (`int`, `uuid`)
/// leave nothing to inject.
fn url_parts(route: &str) -> Vec<&str> {
    route
        .split('<')
        .skip(1)
        .filter_map(|p| p.split_once('>'))
        .filter_map(|(part, _)| match part.split_once(':') {
            None => Some(part),
            // Flask and Bottle say `<path:name>`, Sanic `<name:path>`
            Some((c, name)) if is_text(c) => Some(name),
            Some((name, c)) if is_text(c) => Some(name),
            Some(_) => None,
        })
        .collect()
}

fn is_text(converter: &str) -> bool {
    let name = converter.split('(').next().unwrap_or("");
    matches!(name, "string" | "str" | "path")
}

fn param_name<'s>(p: Node, src: &'s str) -> Option<&'s str> {
    match p.kind() {
        "identifier" => Some(text(p, src)),
        "default_parameter" | "typed_default_parameter" => {
            p.child_by_field_name("name").map(|n| text(n, src))
        }
        "typed_parameter" => children(p)
            .into_iter()
            .find(|k| k.kind() == "identifier")
            .map(|n| text(n, src)),
        _ => None,
    }
}

/// Does FastAPI fill the parameter with data of the request that can hold any text? A type
/// such as `int` is checked before the function runs, and `Depends` calls another function.
fn is_request_data(p: Node, name: &str, src: &str) -> bool {
    // the request itself is an entry of the catalog
    if matches!(name, "self" | "cls" | "request" | "req") {
        return false;
    }
    let mut names = vec![];
    if let Some(t) = p.child_by_field_name("type")
        && !type_names(t, src, &mut names)
    {
        return false;
    }
    if let Some(v) = p.child_by_field_name("value")
        && v.kind() == "call"
        && !is_open_field(v, src)
    {
        return false;
    }
    names.is_empty() || !names.iter().all(|n| is_closed_type(p, n, src))
}

/// Collects the types that an annotation names, without the ones that only wrap others.
/// False when it says that the value is not from the request, or that it is checked.
fn type_names<'s>(n: Node, src: &'s str, out: &mut Vec<&'s str>) -> bool {
    match n.kind() {
        // Annotated[str, Query(..)]
        "call" => is_open_field(n, src),
        "attribute" => {
            if let Some(a) = n.child_by_field_name("attribute") {
                push_type(text(a, src), out);
            }
            true
        }
        "identifier" => {
            push_type(text(n, src), out);
            true
        }
        "string" | "none" => true,
        _ => children(n).into_iter().all(|c| type_names(c, src, out)),
    }
}

fn push_type<'s>(name: &'s str, out: &mut Vec<&'s str>) {
    const WRAPPERS: &[&str] = &[
        "Optional",
        "Union",
        "Annotated",
        "List",
        "list",
        "Set",
        "set",
        "Tuple",
        "tuple",
        "Sequence",
        "None",
    ];
    if !WRAPPERS.contains(&name) {
        out.push(name);
    }
}

/// `Query(..)`, `Form(..)` and the like, unless they come with a pattern for the value;
/// `Depends(..)` and `Security(..)` are not fields.
fn is_open_field(call: Node, src: &str) -> bool {
    let Some(f) = call.child_by_field_name("function") else {
        return true;
    };
    if matches!(
        text(f, src).rsplit('.').next(),
        Some("Depends" | "Security")
    ) {
        return false;
    }
    let args = call.child_by_field_name("arguments");
    !args.map(children).unwrap_or_default().iter().any(|a| {
        a.child_by_field_name("name")
            .is_some_and(|n| matches!(text(n, src), "pattern" | "regex"))
    })
}

/// A type whose values cannot hold any text, or an object of the framework.
fn is_closed_type(at: Node, name: &str, src: &str) -> bool {
    matches!(
        name,
        "int"
            | "float"
            | "bool"
            | "Decimal"
            | "UUID"
            | "UUID1"
            | "UUID3"
            | "UUID4"
            | "UUID5"
            | "date"
            | "datetime"
            | "time"
            | "timedelta"
            | "Literal"
            | "PositiveInt"
            | "NonNegativeInt"
            | "IPv4Address"
            | "IPv6Address"
            | "Request"
            | "Response"
            | "WebSocket"
            | "HTTPConnection"
            | "BackgroundTasks"
            | "SecurityScopes"
    ) || is_enum(at, name, src)
}

/// Is `name` a class of this file that lists its values?
fn is_enum(at: Node, name: &str, src: &str) -> bool {
    let mut root = at;
    while let Some(p) = root.parent() {
        root = p;
    }
    children(root).into_iter().any(|c| {
        c.kind() == "class_definition"
            && c.child_by_field_name("name")
                .is_some_and(|n| text(n, src) == name)
            && c.child_by_field_name("superclasses").is_some_and(|b| {
                children(b)
                    .into_iter()
                    .any(|b| text(b, src).ends_with("Enum"))
            })
    })
}
