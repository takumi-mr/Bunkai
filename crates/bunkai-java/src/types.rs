//! Types as class files write them: descriptors.

/// The type of `null`.
pub const NULL: &str = "N";
pub const OBJECT: &str = "Ljava/lang/Object;";
pub const STRING: &str = "Ljava/lang/String;";

/// What the verifier tells apart: `boolean` to `int` are one kind, references another.
pub fn kind(t: &str) -> char {
    match t.chars().next() {
        Some('Z' | 'B' | 'C' | 'S' | 'I') => 'I',
        Some(c @ ('J' | 'F' | 'D' | 'V')) => c,
        _ => 'A',
    }
}

/// Stack words a value takes.
pub fn width(t: &str) -> usize {
    if matches!(kind(t), 'J' | 'D') { 2 } else { 1 }
}

/// A type that can hold both.
pub fn join(a: &str, b: &str) -> String {
    if a == b || b == NULL {
        a.into()
    } else if a == NULL {
        b.into()
    } else if kind(a) == 'I' {
        "I".into()
    } else {
        OBJECT.into()
    }
}

/// The simple name of a class given by its internal name (`java/util/Map$Entry` -> `Map.Entry`).
pub fn class_name(internal: &str) -> String {
    if internal.starts_with('[') {
        return name(internal);
    }
    let simple = internal.rsplit('/').next().unwrap_or(internal);
    // `$1` (anonymous classes) stays, nested classes read with a dot
    let mut out = String::new();
    let mut chars = simple.chars().peekable();
    while let Some(c) = chars.next() {
        let nested = c == '$'
            && !out.is_empty()
            && chars
                .peek()
                .is_some_and(|n| n.is_alphabetic() && n.is_uppercase());
        out.push(if nested { '.' } else { c });
    }
    out
}

/// The Java spelling of a descriptor.
pub fn name(t: &str) -> String {
    let dims = t.chars().take_while(|&c| c == '[').count();
    let rest = &t[dims..];
    let base = match rest.chars().next() {
        Some('B') => "byte".into(),
        Some('C') => "char".into(),
        Some('D') => "double".into(),
        Some('F') => "float".into(),
        Some('I') => "int".into(),
        Some('J') => "long".into(),
        Some('S') => "short".into(),
        Some('Z') => "boolean".into(),
        Some('V') => "void".into(),
        Some('L') => class_name(rest[1..].trim_end_matches(';')),
        _ => "Object".into(),
    };
    base + &"[]".repeat(dims)
}

/// The descriptor of a class given by its internal name, which may be an array.
pub fn of_class(internal: &str) -> String {
    if internal.starts_with('[') {
        internal.into()
    } else {
        format!("L{internal};")
    }
}

/// Parameter and return descriptors of a method descriptor.
pub fn method(descriptor: &str) -> Option<(Vec<String>, String)> {
    let mut rest = descriptor.strip_prefix('(')?;
    let mut params = vec![];
    while !rest.starts_with(')') {
        let dims = rest.chars().take_while(|&c| c == '[').count();
        let end = match rest[dims..].chars().next()? {
            'L' => rest.find(';')? + 1,
            c => dims + c.len_utf8(),
        };
        params.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    Some((params, rest[1..].to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors() {
        let (params, ret) = method("(I[JLjava/util/Map$Entry;)V").unwrap();
        let names: Vec<String> = params.iter().map(|p| name(p)).collect();
        assert_eq!(names, ["int", "long[]", "Map.Entry"]);
        assert_eq!(ret, "V");
        assert_eq!(class_name("a/B$1"), "B$1");
        assert!(method("(L").is_none());
    }
}
