//! Taint analysis: the catalog of sources, sinks and sanitizers of a
//! language, and the findings where a value from a source reaches a sink.
//!
//! The data flow itself is [`crate::summary`], which follows values through
//! functions without knowing what is dangerous. The [`Catalog`] says what is:
//! it is a [`Policy`] for that analysis (sanitizers, argument conditions,
//! parameters that hold input), and [`scan`] reads the flows it produced.
//!
//! # The catalog text
//!
//! One entry per line; `#` starts a comment. Names are qualified names of
//! functions outside the unit (`os.system`), `.name` for a method whose
//! receiver is unknown, and may end in `*` to match every name with that
//! prefix. Keywords are `key=value` words after the name.
//!
//! ```text
//! source    input
//! source    flask.request.*
//! source    param:request                      # a parameter named `request`
//! sanitizer shlex.quote
//! sink      os.system         arg=0  cwe=78  rule=command-injection  severity=high
//! sink      subprocess.run    arg=0  cwe=78  when=shell=true
//! check     requests.get      cwe=295  when=verify=false  rule=tls-verify-disabled
//! ```
//!
//! - `sink`: a finding when a source's value reaches the argument. `arg` is
//!   `0` (a position), `kw:name`, `recv`, `*` (any), or several joined with
//!   `|`; the default is `*`.
//! - `check`: a finding for every call that matches, whatever its arguments
//!   hold. Use it for calls that are wrong by themselves.
//! - `when`: conditions on the arguments, joined with `,`. `name=value`
//!   holds when the keyword argument is that constant (`true`, `false`,
//!   `none`, a number or a string); `!name` when it is absent;
//!   `args<N` when there are fewer than N positional arguments.
//! - `cwe`, `rule`, `severity` (`info`, `low`, `medium`, `high`,
//!   `critical`), `confidence` (0 to 1): the finding's fields.

use crate::callgraph::CallSite;
use crate::ir::{Const, FuncId, Operand, Span, Unit};
use crate::summary::{ArgPos, CallShape, Label, Policy, ProgramFlows};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq)]
struct Pattern {
    text: String,
    prefix: bool,
}

impl Pattern {
    fn new(s: &str) -> Pattern {
        match s.strip_suffix('*') {
            Some(p) => Pattern {
                text: p.to_string(),
                prefix: true,
            },
            None => Pattern {
                text: s.to_string(),
                prefix: false,
            },
        }
    }

    fn matches(&self, name: &str) -> bool {
        if self.prefix {
            name.starts_with(&self.text)
        } else {
            name == self.text
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Atom {
    KwIs(String, Const),
    KwAbsent(String),
    FewerArgs(usize),
}

#[derive(Debug, Clone, PartialEq)]
struct When {
    /// The condition as written: it tags the call's name.
    text: String,
    atoms: Vec<Atom>,
}

impl When {
    fn parse(text: &str) -> Result<When, String> {
        let mut atoms = Vec::new();
        for part in text.split(',') {
            let part = part.trim();
            if let Some(n) = part.strip_prefix('!') {
                atoms.push(Atom::KwAbsent(n.to_string()));
            } else if let Some(n) = part.strip_prefix("args<") {
                let n = n
                    .parse()
                    .map_err(|_| format!("bad argument count in `{part}`"))?;
                atoms.push(Atom::FewerArgs(n));
            } else if let Some((k, v)) = part.split_once('=') {
                let c = match v {
                    "true" => Const::Bool(true),
                    "false" => Const::Bool(false),
                    "none" => Const::None,
                    _ => match v.parse::<i64>() {
                        Ok(i) => Const::Int(i),
                        Err(_) => Const::Str(v.to_string()),
                    },
                };
                atoms.push(Atom::KwIs(k.to_string(), c));
            } else {
                return Err(format!("bad condition `{part}`"));
            }
        }
        Ok(When {
            text: text.to_string(),
            atoms,
        })
    }

    fn holds(&self, call: &CallShape) -> bool {
        // `**mapping` may hold any keyword
        let spread = call.kwargs.iter().any(|(n, _)| n == "**");
        self.atoms.iter().all(|a| match a {
            Atom::KwIs(k, c) => call
                .kwargs
                .iter()
                .any(|(n, v)| n == k && *v == Operand::Const(c.clone())),
            Atom::KwAbsent(k) => !spread && !call.kwargs.iter().any(|(n, _)| n == k),
            Atom::FewerArgs(n) => call.args.len() < *n,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
enum ArgSel {
    Any,
    Pos(u32),
    Kw(String),
    Recv,
}

impl ArgSel {
    fn matches(&self, p: &ArgPos) -> bool {
        match (self, p) {
            (ArgSel::Any, _) => true,
            (ArgSel::Pos(a), ArgPos::Pos(b)) => a == b,
            (ArgSel::Kw(a), ArgPos::Kw(b)) => a == b,
            (ArgSel::Recv, ArgPos::Recv) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Rule {
    pattern: Pattern,
    when: Option<When>,
    args: Vec<ArgSel>,
    rule: String,
    cwe: u32,
    severity: Severity,
    confidence: f32,
}

impl Rule {
    /// Whether a (possibly tagged) callee name matches.
    fn matches(&self, name: &str) -> bool {
        let (base, tags) = split_tag(name);
        self.pattern.matches(base)
            && self
                .when
                .as_ref()
                .is_none_or(|w| tags.split(';').any(|t| t == w.text))
    }
}

/// `name[tag;tag]` into the name and the tags.
fn split_tag(name: &str) -> (&str, &str) {
    match name.split_once('[') {
        Some((base, rest)) => (base, rest.trim_end_matches(']')),
        None => (name, ""),
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Catalog {
    sources: Vec<Pattern>,
    sanitizers: Vec<Pattern>,
    sinks: Vec<Rule>,
    checks: Vec<Rule>,
}

/// A rule of a catalog, as far as a report needs to say.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleInfo {
    pub rule: String,
    pub cwe: u32,
    pub severity: Severity,
}

impl Catalog {
    /// The rules that the sinks and checks of the catalog give, once each, in the order of the catalog.
    pub fn rules(&self) -> Vec<RuleInfo> {
        let mut out: Vec<RuleInfo> = vec![];
        for r in self.sinks.iter().chain(&self.checks) {
            if !out.iter().any(|o| o.rule == r.rule) {
                out.push(RuleInfo {
                    rule: r.rule.clone(),
                    cwe: r.cwe,
                    severity: r.severity,
                });
            }
        }
        out
    }

    /// Reads the catalog text; an error names the line.
    pub fn parse(text: &str) -> Result<Catalog, String> {
        let mut c = Catalog::default();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let err = |m: String| format!("line {}: {m}", i + 1);
            let mut words = line.split_whitespace();
            let kind = words.next().unwrap_or("");
            let Some(name) = words.next() else {
                return Err(err(format!("`{kind}` needs a name")));
            };
            let rest: Vec<&str> = words.collect();
            match kind {
                "source" => c.sources.push(Pattern::new(name)),
                "sanitizer" => c.sanitizers.push(Pattern::new(name)),
                "sink" | "check" => {
                    let rule = parse_rule(name, &rest).map_err(err)?;
                    if kind == "sink" {
                        c.sinks.push(rule);
                    } else {
                        c.checks.push(rule);
                    }
                }
                _ => return Err(err(format!("unknown entry `{kind}`"))),
            }
        }
        Ok(c)
    }

    fn is_source(&self, origin: &str) -> bool {
        let (base, _) = split_tag(origin);
        self.sources.iter().any(|p| p.matches(base))
    }
}

fn parse_rule(name: &str, words: &[&str]) -> Result<Rule, String> {
    let mut r = Rule {
        pattern: Pattern::new(name),
        when: None,
        args: vec![ArgSel::Any],
        rule: name.to_string(),
        cwe: 0,
        severity: Severity::Medium,
        confidence: 0.8,
    };
    for w in words {
        let Some((k, v)) = w.split_once('=') else {
            return Err(format!("expected key=value, found `{w}`"));
        };
        match k {
            "arg" => {
                r.args = v
                    .split('|')
                    .map(|a| match a {
                        "*" => Ok(ArgSel::Any),
                        "recv" => Ok(ArgSel::Recv),
                        _ => {
                            if let Some(n) = a.strip_prefix("kw:") {
                                Ok(ArgSel::Kw(n.to_string()))
                            } else {
                                a.parse()
                                    .map(ArgSel::Pos)
                                    .map_err(|_| format!("bad argument `{a}`"))
                            }
                        }
                    })
                    .collect::<Result<_, _>>()?;
            }
            "cwe" => r.cwe = v.parse().map_err(|_| format!("bad cwe `{v}`"))?,
            "rule" => r.rule = v.to_string(),
            "severity" => {
                r.severity = match v {
                    "info" => Severity::Info,
                    "low" => Severity::Low,
                    "medium" => Severity::Medium,
                    "high" => Severity::High,
                    "critical" => Severity::Critical,
                    _ => return Err(format!("bad severity `{v}`")),
                }
            }
            "confidence" => {
                r.confidence = v
                    .parse()
                    .ok()
                    .filter(|c| (0.0..=1.0).contains(c))
                    .ok_or_else(|| format!("bad confidence `{v}`"))?;
            }
            "when" => r.when = Some(When::parse(v)?),
            _ => return Err(format!("unknown key `{k}`")),
        }
    }
    Ok(r)
}

impl Policy for Catalog {
    fn is_sanitizer(&self, callee: &str) -> bool {
        self.sanitizers.iter().any(|p| p.matches(callee))
    }

    fn refine(&self, callee: &str, call: &CallShape) -> Option<String> {
        let tags: BTreeSet<&str> = self
            .sinks
            .iter()
            .chain(&self.checks)
            .filter(|r| r.pattern.matches(callee))
            .filter_map(|r| r.when.as_ref())
            .filter(|w| w.holds(call))
            .map(|w| w.text.as_str())
            .collect();
        if tags.is_empty() {
            None
        } else {
            let list: Vec<&str> = tags.into_iter().collect();
            Some(format!("{callee}[{}]", list.join(";")))
        }
    }

    fn param_origin(&self, param: &str) -> Option<String> {
        let o = format!("param:{param}");
        self.sources.iter().any(|p| p.matches(&o)).then_some(o)
    }
}

/// A dangerous call, with where its value came from.
#[derive(Debug, Clone, PartialEq)]
pub struct TaintFinding {
    pub rule: String,
    pub cwe: u32,
    pub severity: Severity,
    pub confidence: f32,
    pub message: String,
    /// The function the call is in.
    pub function: FuncId,
    pub site: CallSite,
    pub span: Option<Span>,
    /// The source whose value reaches the sink (`None` for a `check`).
    pub source: Option<String>,
    /// The function outside the unit that is called.
    pub sink: String,
    /// When the value reaches the sink through a function of the unit, the
    /// first one.
    pub via: Option<FuncId>,
}

/// Finds the calls where a source's value reaches a sink, and the calls the
/// catalog flags by themselves. The flows come from [`crate::analyze_with_policy`]
/// run with the same catalog.
pub fn scan(unit: &Unit, flows: &ProgramFlows, catalog: &Catalog) -> Vec<TaintFinding> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<(u32, CallSite, String, String)> = BTreeSet::new();
    for (fi, ff) in flows.flows.iter().enumerate() {
        let function = FuncId(fi as u32);
        let f = &unit.functions[fi];
        let span_of = |site: CallSite| {
            f.block(site.block)
                .stmts
                .get(site.stmt)
                .and_then(|s| s.span)
        };
        for call in &ff.calls {
            let (base, _) = split_tag(&call.callee);
            for rule in catalog.sinks.iter().filter(|r| r.matches(&call.callee)) {
                for (pos, labels) in &call.args {
                    if !rule.args.iter().any(|a| a.matches(pos)) {
                        continue;
                    }
                    for l in labels {
                        let Label::Origin(o) = l else {
                            continue;
                        };
                        if !catalog.is_source(o) {
                            continue;
                        }
                        let source = split_tag(o).0.to_string();
                        if !seen.insert((function.0, call.site, rule.rule.clone(), source.clone()))
                        {
                            continue;
                        }
                        out.push(TaintFinding {
                            rule: rule.rule.clone(),
                            cwe: rule.cwe,
                            severity: rule.severity,
                            confidence: rule.confidence,
                            message: format!("a value from `{source}` reaches `{base}`"),
                            function,
                            site: call.site,
                            span: span_of(call.site),
                            source: Some(source),
                            sink: base.to_string(),
                            via: call.via,
                        });
                    }
                }
            }
            if call.via.is_none() {
                for rule in catalog.checks.iter().filter(|r| r.matches(&call.callee)) {
                    if !seen.insert((function.0, call.site, rule.rule.clone(), String::new())) {
                        continue;
                    }
                    out.push(TaintFinding {
                        rule: rule.rule.clone(),
                        cwe: rule.cwe,
                        severity: rule.severity,
                        confidence: rule.confidence,
                        message: format!("call to `{base}`"),
                        function,
                        site: call.site,
                        span: span_of(call.site),
                        source: None,
                        sink: base.to_string(),
                        via: None,
                    });
                }
            }
        }
    }
    out
}
