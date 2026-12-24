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
//! source    url:*                              # an origin in `Function::inputs`
//! source    field:rfile                        # a field named `rfile`, of any object
//! lookup    .get                               # the first argument only selects the result
//! sanitizer shlex.quote
//! sink      os.system         arg=0  cwe=78  rule=command-injection  severity=high
//! sink      subprocess.run    arg=0  cwe=78  when=shell=true
//! check     requests.get      cwe=295  when=verify=false  rule=tls-verify-disabled
//! source    param:request     pkg=django|flask
//! sink      yaml.load         arg=0  cwe=502  pkg=pyyaml<5.4
//! ```
//!
//! - `sink`: a finding when a source's value reaches the argument. `arg` is
//!   `0` (a position), `1+` (that and all after it), `kw:name`, `recv`, `*` (any), or several joined with
//!   `|`; the default is `*`.
//!   `except` names sources that do not matter to this sink (the address of the
//!   request itself, for a redirect), and `unless` functions whose result it
//!   takes safely (`io.BytesIO` is no path), joined with `|`.
//! - `flow`: what a function does with values, for languages with pointers.
//!   `to` is the argument whose memory it writes, or `ret`; `from` is `input`
//!   (the outside: the function is then a source too), an argument, or `2+`
//!   for that one and all after it. `append` keeps what the memory held. A
//!   function with `flow` entries does nothing else: without a `to=ret`, its
//!   result is clean.
//!   `flow snprintf to=0 from=2+`, `flow read to=1 from=input`
//! - `check`: a finding for every call that matches, whatever its arguments
//!   hold. Use it for calls that are wrong by themselves.
//! - `when`: conditions on the arguments, joined with `,`. `name=value`
//!   holds when the keyword argument is that constant (`true`, `false`,
//!   `none`, a number or a string); `!name` when it is absent,
//!   `?name` when it is given;
//!   A name with a dot is an entry of a dictionary (`options.verify=false`
//!   for `options={"verify": False}`), a number is a positional argument
//!   (`1=yaml.Loader`), and a value may be an outside name. A value that is
//!   not written in the call is looked up in the code just before it;
//!   `args<N` and `args>N` when there are fewer or more than N positional
//!   arguments.
//! - `cwe`, `rule`, `severity` (`info`, `low`, `medium`, `high`,
//!   `critical`), `confidence` (0 to 1): the finding's fields.
//! - `pkg`: on a sink or check, the versions of a package for which the call
//!   is dangerous; on a source, the packages (joined with `|`) that supply
//!   it. [`Catalog::for_packages`] applies them to a program.

use crate::callgraph::CallSite;
use crate::ir::{Const, FuncId, Operand, Span, Unit};
use crate::packages::{Packages, Range, Verdict};
use crate::summary::{ArgPos, CallShape, Effect, EffectFrom, Known, Label, Policy, ProgramFlows};
use std::collections::{BTreeMap, BTreeSet};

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
    KwGiven(String),
    FewerArgs(usize),
    MoreArgs(usize),
}

#[derive(Debug, Clone, PartialEq)]
struct When {
    /// The condition as written: it tags the call's name.
    text: String,
    atoms: Vec<Atom>,
}

impl When {
    fn parse(text: &str) -> Result<When, String> {
        let count = |n: &str| {
            n.parse()
                .map_err(|_| format!("bad argument count in `{text}`"))
        };
        let mut atoms = Vec::new();
        for part in text.split(',') {
            let part = part.trim();
            if let Some(n) = part.strip_prefix('!') {
                atoms.push(Atom::KwAbsent(n.to_string()));
            } else if let Some(n) = part.strip_prefix('?') {
                atoms.push(Atom::KwGiven(n.to_string()));
            } else if let Some(n) = part.strip_prefix("args<") {
                atoms.push(Atom::FewerArgs(count(n)?));
            } else if let Some(n) = part.strip_prefix("args>") {
                atoms.push(Atom::MoreArgs(count(n)?));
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
            Atom::KwIs(k, c) => argument(call, k).is_some_and(|v| match (v, c) {
                (Known::Const(v), c) => v == c,
                (Known::Name(n), Const::Str(c)) => n == c,
                _ => false,
            }),
            Atom::KwAbsent(k) => !spread && !call.kwargs.iter().any(|(n, _)| n == k),
            Atom::KwGiven(k) => call.kwargs.iter().any(|(n, _)| n == k),
            Atom::FewerArgs(n) => call.args.len() < *n,
            Atom::MoreArgs(n) => call.args.len() > *n,
        })
    }
}

/// What the argument that a condition names holds: `shell`, `1`, `options.verify`.
fn argument<'a>(call: &CallShape<'a>, key: &str) -> Option<Known<'a>> {
    let named = |list: &'a [(String, Operand)], key: &str| {
        list.iter().find(|(n, _)| n == key).map(|(_, v)| v)
    };
    let find = |key: &str| match key.parse::<usize>() {
        Ok(i) => call.args.get(i),
        Err(_) => named(call.kwargs, key),
    };
    let Some((dict, entry)) = key.split_once('.') else {
        return call.known(find(key)?);
    };
    match call.known(find(dict)?)? {
        Known::Dict(entries) => call.known(named(entries, entry)?),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
enum ArgSel {
    Any,
    Pos(u32),
    /// This position and all after it.
    Rest(u32),
    Kw(String),
    Recv,
}

impl ArgSel {
    fn matches(&self, p: &ArgPos) -> bool {
        match (self, p) {
            (ArgSel::Any, _) => true,
            (ArgSel::Pos(a), ArgPos::Pos(b)) => a == b,
            (ArgSel::Rest(a), ArgPos::Pos(b)) => a <= b,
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
    /// Sources that do not matter to a sink.
    except: Vec<Pattern>,
    /// Functions whose result the sink takes safely.
    unless: Vec<Pattern>,
    rule: String,
    cwe: u32,
    severity: Severity,
    confidence: f32,
    package: Option<Affected>,
    /// What [`Catalog::for_packages`] found out about `package`.
    note: Option<String>,
}

/// The versions of a package that an entry is for.
#[derive(Debug, Clone, PartialEq)]
struct Affected {
    name: String,
    /// The range as written.
    text: String,
    range: Range,
}

impl Affected {
    fn parse(text: &str) -> Result<Affected, String> {
        let bad = || format!("bad package `{text}`");
        let at = text.find(['<', '>', '=', '~', '!']).ok_or_else(bad)?;
        let (name, spec) = text.split_at(at);
        let range = Range::parse(spec).filter(|_| !name.is_empty());
        Ok(Affected {
            name: name.to_string(),
            text: spec.to_string(),
            range: range.ok_or_else(bad)?,
        })
    }
}

/// What is left of the confidence of an entry for some versions of a package
/// when the version the program runs with is not known.
const UNKNOWN_VERSION: f32 = 0.7;

#[derive(Debug, Clone, PartialEq)]
struct Source {
    pattern: Pattern,
    /// The packages that supply it; empty when it does not depend on one.
    packages: Vec<String>,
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
    sources: Vec<Source>,
    sanitizers: Vec<Pattern>,
    lookups: Vec<Pattern>,
    sinks: Vec<Rule>,
    checks: Vec<Rule>,
    effects: BTreeMap<String, Vec<Effect>>,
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

    /// The catalog as it applies to a program with these packages.
    ///
    /// An entry for some versions of a package goes away when the program
    /// declares only other versions, and loses confidence when the version is
    /// not known. A source of some packages goes away when the program has
    /// manifests, and neither declares nor imports any of them.
    pub fn for_packages(&self, packages: &Packages) -> Catalog {
        let rules = |all: &[Rule]| -> Vec<Rule> {
            all.iter()
                .filter_map(|r| {
                    let mut r = r.clone();
                    let Some(a) = &r.package else {
                        return Some(r);
                    };
                    let affected = format!("affects {}{}", a.name, a.text);
                    let (found, unsure) = match packages.check(&a.name, &a.range) {
                        Verdict::No => return None,
                        Verdict::Yes(d) => (Some(d), false),
                        Verdict::Maybe(d) => (d, true),
                    };
                    r.note = Some(match found {
                        Some(d) if d.spec.is_empty() => {
                            format!("{affected}; {} declares no version", d.from)
                        }
                        Some(d) => format!("{affected}; {} declares {}", d.from, d.spec),
                        None => format!("{affected}; the version is not declared"),
                    });
                    if unsure {
                        r.confidence *= UNKNOWN_VERSION;
                    }
                    Some(r)
                })
                .collect()
        };
        let applies = |s: &&Source| {
            packages.is_empty()
                || s.packages.is_empty()
                || s.packages.iter().any(|p| packages.uses(p))
        };
        Catalog {
            sources: self.sources.iter().filter(applies).cloned().collect(),
            sanitizers: self.sanitizers.clone(),
            lookups: self.lookups.clone(),
            sinks: rules(&self.sinks),
            checks: rules(&self.checks),
            effects: self.effects.clone(),
        }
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
                "source" => {
                    let mut packages = vec![];
                    for w in &rest {
                        let Some(p) = w.strip_prefix("pkg=") else {
                            return Err(err(format!("expected pkg=names, found `{w}`")));
                        };
                        packages.extend(p.split('|').map(str::to_string));
                    }
                    c.sources.push(Source {
                        pattern: Pattern::new(name),
                        packages,
                    });
                }
                "sanitizer" => c.sanitizers.push(Pattern::new(name)),
                "flow" => {
                    let effect = parse_effect(&rest).map_err(err)?;
                    if effect.from == EffectFrom::Input {
                        c.sources.push(Source {
                            pattern: Pattern::new(name),
                            packages: vec![],
                        });
                    }
                    c.effects.entry(name.to_string()).or_default().push(effect);
                }
                "lookup" => c.lookups.push(Pattern::new(name)),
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

    /// Whether the catalog says anything about a function.
    pub fn knows(&self, name: &str) -> bool {
        self.effects.contains_key(name)
            || self.sources.iter().any(|s| s.pattern.matches(name))
            || self.sanitizers.iter().any(|p| p.matches(name))
            || self.is_watched(name)
    }

    /// Whether a value in this argument of `callee` matters to `rule`.
    pub fn is_sink(&self, rule: &str, callee: &str, pos: &ArgPos) -> bool {
        self.sinks
            .iter()
            .any(|r| r.rule == rule && r.matches(callee) && r.args.iter().any(|a| a.matches(pos)))
    }

    /// Whether a value of this origin comes from outside.
    pub fn is_source(&self, origin: &str) -> bool {
        let (base, _) = split_tag(origin);
        self.sources.iter().any(|s| s.pattern.matches(base))
    }

    /// `kind:name` when that is a source.
    fn origin_of(&self, kind: &str, name: &str) -> Option<String> {
        let is = |s: &Source| {
            let rest = s.pattern.text.strip_prefix(kind);
            rest.and_then(|r| r.strip_prefix(':'))
                .is_some_and(|t| t == name || s.pattern.prefix && name.starts_with(t))
        };
        self.sources
            .iter()
            .any(is)
            .then(|| format!("{kind}:{name}"))
    }
}

fn parse_effect(words: &[&str]) -> Result<Effect, String> {
    let number = |v: &str| v.parse().map_err(|_| format!("bad argument `{v}`"));
    let (mut to, mut from, mut append) = (None, None, false);
    for w in words {
        match w.split_once('=') {
            Some(("to", "ret")) => to = Some(None),
            Some(("to", v)) => to = Some(Some(number(v)?)),
            Some(("from", "input")) => from = Some(EffectFrom::Input),
            Some(("from", v)) => {
                from = Some(match v.strip_suffix('+') {
                    Some(n) => EffectFrom::Rest(number(n)?),
                    None => EffectFrom::Arg(number(v)?),
                });
            }
            None if *w == "append" => append = true,
            _ => return Err(format!("unknown word `{w}`")),
        }
    }
    Ok(Effect {
        to: to.ok_or("`flow` needs `to`")?,
        from: from.ok_or("`flow` needs `from`")?,
        append,
    })
}

fn parse_rule(name: &str, words: &[&str]) -> Result<Rule, String> {
    let mut r = Rule {
        pattern: Pattern::new(name),
        when: None,
        args: vec![ArgSel::Any],
        except: vec![],
        unless: vec![],
        rule: name.to_string(),
        cwe: 0,
        severity: Severity::Medium,
        confidence: 0.8,
        package: None,
        note: None,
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
                            } else if let Some(n) = a.strip_suffix('+') {
                                n.parse()
                                    .map(ArgSel::Rest)
                                    .map_err(|_| format!("bad argument `{a}`"))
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
            "pkg" => r.package = Some(Affected::parse(v)?),
            "except" => r.except = v.split('|').map(Pattern::new).collect(),
            "unless" => r.unless = v.split('|').map(Pattern::new).collect(),
            "when" => r.when = Some(When::parse(v)?),
            _ => return Err(format!("unknown key `{k}`")),
        }
    }
    Ok(r)
}

impl Policy for Catalog {
    fn is_sanitizer(&self, callee: &str) -> bool {
        let (base, _) = split_tag(callee);
        self.sanitizers.iter().any(|p| p.matches(base))
    }

    fn effects(&self, callee: &str) -> Option<&[Effect]> {
        self.effects.get(split_tag(callee).0).map(Vec::as_slice)
    }

    fn is_watched(&self, callee: &str) -> bool {
        self.sinks
            .iter()
            .chain(&self.checks)
            .any(|r| r.pattern.matches(split_tag(callee).0))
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
        self.origin_of("param", param)
    }

    fn field_origin(&self, field: &str) -> Option<String> {
        self.origin_of("field", field)
    }

    fn is_lookup(&self, callee: &str) -> bool {
        self.lookups.iter().any(|p| p.matches(callee))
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
    /// For a call that only some versions of a package make dangerous, those
    /// versions and what the program declares.
    pub package: Option<String>,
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
                    let came_from = |list: &[Pattern], l: &Label| match l {
                        Label::Origin(o) => list.iter().any(|p| p.matches(split_tag(o).0)),
                        Label::Param(_) => false,
                    };
                    if labels.iter().any(|l| came_from(&rule.unless, l)) {
                        continue;
                    }
                    for l in labels {
                        let Label::Origin(o) = l else {
                            continue;
                        };
                        if !catalog.is_source(o) || came_from(&rule.except, l) {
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
                            package: rule.note.clone(),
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
                        package: rule.note.clone(),
                    });
                }
            }
        }
    }
    out
}
