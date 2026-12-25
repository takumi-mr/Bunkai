//! Rules for the decompiled code of a binary ([ADR-0037]).
//!
//! The decompiler's AST is incomplete source: it keeps the calls and the strings of the
//! program but not its names or its types. These rules look at what survives, and the
//! findings say so: they are located by the machine address of the statement, and the
//! line of the decompiled text is added by the caller that has the text.
//!
//! [ADR-0037]: ../../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md

use crate::{Evidence, Finding, Location, Provenance, RuleMeta, Severity};
use bunkai_decomp::ast::{Expr, Function, Stmt};

/// The rules of this module, as a report lists them.
pub fn rules() -> Vec<RuleMeta> {
    vec![
        RuleMeta {
            id: "hardcoded-credential".into(),
            name: "HardcodedCredential".into(),
            cwe: 798,
            severity: Severity::High,
            description: "A password is written into the code, as the argument of a login call or as the value that an input is compared with".into(),
        },
        RuleMeta {
            id: "predictable-seed".into(),
            name: "PredictableSeed".into(),
            cwe: 337,
            severity: Severity::Medium,
            description: "A random number generator is seeded with the time or the process id".into(),
        },
    ]
}

/// The name that a call goes to.
fn callee_name(callee: &Expr) -> Option<&str> {
    match callee {
        Expr::Global(n) | Expr::Name(n) | Expr::Var(n) => Some(n),
        Expr::Cast { e, .. } => callee_name(e),
        _ => None,
    }
}

fn strip(e: &Expr) -> &Expr {
    match e {
        Expr::Cast { e, .. } => strip(e),
        e => e,
    }
}

fn string_of(e: &Expr) -> Option<&str> {
    match strip(e) {
        Expr::Str(s) => Some(s),
        _ => None,
    }
}

/// Is the text one that someone chose as a password, rather than a keyword, an option, a
/// name or a message? A word of a program is made of letters and separators (`_` `-` `.` `:`),
/// at most with a number (`secp256r1`, `base64`, `PKCS12`). A password that is worth the name
/// has no separator and mixes at least three of lower case, upper case, digits and symbols.
/// This leaves out the many weak passwords (`admin123`), for the sake of a few false alarms.
fn looks_like_secret(s: &str) -> bool {
    const SYMBOLS: &str = "!@#$%^&*";
    let classes = [
        s.chars().any(|c| c.is_ascii_lowercase()),
        s.chars().any(|c| c.is_ascii_uppercase()),
        s.chars().any(|c| c.is_ascii_digit()),
        s.chars().any(|c| SYMBOLS.contains(c)),
    ];
    (6..=32).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || SYMBOLS.contains(c))
        && classes.iter().filter(|c| **c).count() >= 3
}

/// Library calls that take a password, and which argument it is.
const LOGIN: &[(&str, usize)] = &[
    ("mysql_real_connect", 3),
    ("ssh_userauth_password", 2),
    ("PQsetdbLogin", 5),
];

const COMPARE: &[&str] = &["strcmp", "strncmp", "strcasecmp", "strncasecmp", "memcmp"];
const SEED: &[&str] = &["srand", "srandom", "srand48"];
const CHANGING: &[&str] = &["time", "getpid", "clock", "gettimeofday", "clock_gettime"];

/// Checks one decompiled function. `base` is the address that its `Loc` markers count from
/// (the first byte of the function), `addr` the address of the function.
pub fn check(f: &Function, addr: u64, base: u64) -> Vec<Finding> {
    let mut out = vec![];
    let mut loc: Option<u32> = None;
    for s in &f.body {
        s.walk(&mut |st| {
            if let Stmt::Loc(n) = st {
                loc = Some(*n);
                return;
            }
            let at = loc.map_or(addr, |n| base + u64::from(n) - 1);
            st.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| {
                    if let Expr::Call { callee, args } = x
                        && let Some(name) = callee_name(callee)
                    {
                        check_call(name, args, &Site { f, addr, at }, &mut out);
                    }
                });
            });
        });
    }
    out
}

/// Where a call is: the function, its address, and the address of the statement.
struct Site<'a> {
    f: &'a Function,
    addr: u64,
    at: u64,
}

fn finding(
    (rule, cwe, severity): (&str, u32, Severity),
    confidence: f32,
    message: String,
    site: &Site,
) -> Finding {
    let (f, addr, at) = (site.f, site.addr, site.at);
    Finding {
        rule: rule.into(),
        cwe,
        severity,
        confidence: Provenance::Recovered.adjust(confidence),
        message: message.clone(),
        location: Location {
            addr: Some(at),
            func: Some(addr),
            func_name: Some(f.name.clone()),
            span: None,
        },
        evidence: Evidence {
            note: format!("{message} (in the decompiled code)"),
            ..Evidence::default()
        },
        provenance: Provenance::Recovered,
    }
}

fn check_call(name: &str, args: &[Expr], site: &Site, out: &mut Vec<Finding>) {
    if let Some((_, i)) = LOGIN.iter().find(|(n, _)| *n == name)
        && let Some(s) = args.get(*i).and_then(string_of)
        && !s.is_empty()
    {
        out.push(finding(
            ("hardcoded-credential", 798, Severity::High),
            0.8,
            format!("`{name}` is given a password that is written in the code"),
            site,
        ));
    }
    if COMPARE.contains(&name) {
        let literal = args.iter().take(2).find_map(string_of);
        let other_is_literal = args
            .iter()
            .take(2)
            .filter(|a| string_of(a).is_some())
            .count()
            > 1;
        if let Some(s) = literal
            && !other_is_literal
            && looks_like_secret(s)
        {
            out.push(finding(
                ("hardcoded-credential", 798, Severity::High),
                0.4,
                format!(
                    "`{name}` compares a value with the text \"{s}\", which looks like a password"
                ),
                site,
            ));
        }
    }
    if SEED.contains(&name)
        && let Some(arg) = args.first()
    {
        let mut changing = None;
        arg.walk(&mut |x| {
            if let Expr::Call { callee, .. } = x
                && let Some(n) = callee_name(callee)
                && CHANGING.contains(&n)
            {
                changing = Some(n.to_string());
            }
        });
        if let Some(c) = changing {
            out.push(finding(
                ("predictable-seed", 337, Severity::Medium),
                if c == "time" { 0.75 } else { 0.6 },
                format!("`{name}` is seeded with `{c}`, which an attacker can guess"),
                site,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bunkai_decomp::ast::Ty;

    fn call(name: &str, args: Vec<Expr>) -> Expr {
        Expr::Call {
            callee: Box::new(Expr::Global(name.into())),
            args,
        }
    }

    fn func(body: Vec<Stmt>) -> Function {
        Function {
            name: "check".into(),
            ret: Ty::Int(32),
            params: vec![],
            variadic: false,
            locals: vec![],
            slots: vec![],
            body,
            structs: vec![],
            reaches: Default::default(),
        }
    }

    fn rules_of(body: Vec<Stmt>) -> Vec<(String, u64)> {
        check(&func(body), 0x1000, 0x1000)
            .into_iter()
            .map(|f| (f.rule, f.location.addr.unwrap()))
            .collect()
    }

    #[test]
    fn a_password_that_an_input_is_compared_with_is_found_at_its_statement() {
        let cmp = call(
            "strcmp",
            vec![Expr::Var("v1".into()), Expr::Str("S3cretPass".into())],
        );
        let r = rules_of(vec![
            Stmt::Loc(1),
            Stmt::Expr(call("puts", vec![Expr::Str("hello".into())])),
            Stmt::Loc(17),
            Stmt::If {
                cond: Expr::Un(bunkai_decomp::ast::UnOp::Not, Box::new(cmp)),
                then: vec![],
                els: vec![],
            },
        ]);
        assert_eq!(r, [("hardcoded-credential".to_string(), 0x1000 + 16)]);
    }

    #[test]
    fn options_messages_and_two_literals_are_not_passwords() {
        for (a, b) in [
            (Expr::Var("v".into()), Expr::Str("--help".into())),
            (Expr::Var("v".into()), Expr::Str("start".into())),
            (Expr::Var("v".into()), Expr::Str("hello world!".into())),
            (Expr::Var("v".into()), Expr::Str("iso_8859_1".into())),
            (Expr::Var("v".into()), Expr::Str("secp256r1".into())),
            (Expr::Var("v".into()), Expr::Str("PKCS12".into())),
            (Expr::Var("v".into()), Expr::Str("base64".into())),
            (Expr::Var("v".into()), Expr::Str("255.255.255.255".into())),
            (Expr::Var("v".into()), Expr::Str("ACCEPT".into())),
            (
                Expr::Var("v".into()),
                Expr::Str("positive_lookahead:".into()),
            ),
            (Expr::Str("Left1234".into()), Expr::Str("Right1234".into())),
        ] {
            let r = rules_of(vec![Stmt::Expr(call("strcmp", vec![a, b]))]);
            assert!(r.is_empty(), "{r:?}");
        }
    }

    #[test]
    fn a_login_call_with_a_literal_password_is_found() {
        let c = call(
            "mysql_real_connect",
            vec![
                Expr::Var("c".into()),
                Expr::Str("localhost".into()),
                Expr::Str("root".into()),
                Expr::Str("toor".into()),
            ],
        );
        assert_eq!(rules_of(vec![Stmt::Expr(c)]).len(), 1);
        let none = call(
            "mysql_real_connect",
            vec![
                Expr::Var("c".into()),
                Expr::Str("localhost".into()),
                Expr::Str("root".into()),
                Expr::Var("pw".into()),
            ],
        );
        assert!(rules_of(vec![Stmt::Expr(none)]).is_empty());
    }

    #[test]
    fn a_generator_seeded_with_the_time_is_found() {
        let seed = call("srand", vec![call("time", vec![Expr::Int(0)])]);
        let r = rules_of(vec![Stmt::Expr(seed)]);
        assert_eq!(r, [("predictable-seed".to_string(), 0x1000)]);
        let f = &check(
            &func(vec![Stmt::Expr(call(
                "srand",
                vec![call("time", vec![Expr::Int(0)])],
            ))]),
            0x1000,
            0x1000,
        )[0];
        assert_eq!(f.provenance, Provenance::Recovered);
        assert!((f.confidence - 0.675).abs() < 1e-6);
        let fixed = call("srand", vec![Expr::Int(42)]);
        assert!(rules_of(vec![Stmt::Expr(fixed)]).is_empty());
    }
}
