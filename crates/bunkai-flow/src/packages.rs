//! The packages a program declares, with the versions it allows, and whether
//! a catalog entry for some versions of a package applies to it (ADR-0029).
//!
//! Versions are ordered like PEP 440: numbers, then a pre-release below the
//! release and a post-release above it. A [`Range`] is one interval; `!=` is
//! ignored, so a range may allow more than the program does.

use std::collections::{BTreeMap, BTreeSet};

/// A release version. The order of the fields is the order of versions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    epoch: u32,
    /// without trailing zeros: `1.0` is `1`
    release: Vec<u32>,
    /// dev, alpha, beta, candidate, final or post, and its number
    phase: (Phase, u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Dev,
    Alpha,
    Beta,
    Candidate,
    Final,
    Post,
}

impl Version {
    fn of(epoch: u32, mut release: Vec<u32>, phase: (Phase, u32)) -> Version {
        while release.last() == Some(&0) {
            release.pop();
        }
        Version {
            epoch,
            release,
            phase,
        }
    }

    pub fn parse(text: &str) -> Option<Version> {
        let (epoch, release, phase) = parts(text)?;
        Some(Version::of(epoch, release, phase))
    }
}

/// The epoch, the release numbers as written, and the phase.
fn parts(text: &str) -> Option<(u32, Vec<u32>, (Phase, u32))> {
    let t = text.trim().to_ascii_lowercase();
    let t = t.strip_prefix('v').unwrap_or(&t);
    // a local version (`1.0+cu121`) is the same release
    let t = t.split('+').next()?;
    let (epoch, t) = match t.split_once('!') {
        Some((e, rest)) => (e.parse().ok()?, rest),
        None => (0, t),
    };
    let end = t
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(t.len());
    let (numbers, suffix) = t.split_at(end);
    let release = numbers
        .trim_end_matches('.')
        .split('.')
        .map(|n| n.parse().ok())
        .collect::<Option<Vec<u32>>>()?;
    let suffix = suffix.trim_start_matches(['-', '_', '.']);
    let word_end = suffix
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(suffix.len());
    let (word, number) = suffix.split_at(word_end);
    let phase = match word {
        "" if number.is_empty() => Phase::Final,
        // `1.0-1` is a post-release
        "" | "post" | "rev" | "r" => Phase::Post,
        "dev" => Phase::Dev,
        "a" | "alpha" => Phase::Alpha,
        "b" | "beta" => Phase::Beta,
        "c" | "rc" | "pre" | "preview" => Phase::Candidate,
        _ => return None,
    };
    // what follows the number (`1.0a1.dev2`) is not told apart
    let number: String = number
        .trim_start_matches(['-', '_', '.'])
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let number = if number.is_empty() {
        0
    } else {
        number.parse().ok()?
    };
    Some((epoch, release, (phase, number)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Bound {
    version: Version,
    inclusive: bool,
}

/// An interval of versions; a missing bound is open.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Range {
    low: Option<Bound>,
    high: Option<Bound>,
}

impl Range {
    /// Reads comma-separated specifiers: those of PEP 440 (`==1.2`, `>=1,<2`,
    /// `~=1.4`, `==1.2.*`) and those of Poetry (`^1.2`, `~1.2`, `1.2`, `*`).
    /// `None` when a part is something else.
    pub fn parse(text: &str) -> Option<Range> {
        let mut r = Range::default();
        for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            r = r.and(Range::one(part)?);
        }
        Some(r)
    }

    fn one(part: &str) -> Option<Range> {
        const OPERATORS: &[&str] = &["===", "==", "~=", "!=", ">=", "<=", ">", "<", "^", "~", "="];
        let op = OPERATORS
            .iter()
            .copied()
            .find(|o| part.starts_with(o))
            .unwrap_or("");
        let text = part[op.len()..].trim();
        if op == "!=" {
            return Some(Range::default());
        }
        let exact = matches!(op, "" | "=" | "==" | "===");
        if exact && text == "*" {
            return Some(Range::default());
        }
        if let Some(prefix) = text.strip_suffix(".*") {
            let (epoch, release, _) = parts(prefix)?;
            let last = release.len() - 1;
            return exact.then(|| Range::up_to_bump(epoch, &release, last, None));
        }
        let (epoch, release, phase) = parts(text)?;
        let version = Version::of(epoch, release.clone(), phase);
        let bound = |inclusive| {
            Some(Bound {
                version: version.clone(),
                inclusive,
            })
        };
        Some(match op {
            ">=" => Range {
                low: bound(true),
                high: None,
            },
            ">" => Range {
                low: bound(false),
                high: None,
            },
            "<=" => Range {
                low: None,
                high: bound(true),
            },
            "<" => Range {
                low: None,
                high: bound(false),
            },
            // the last number may grow
            "~=" => {
                let at = release.len().checked_sub(2)?;
                Range::up_to_bump(epoch, &release, at, Some(version))
            }
            // the first number that is not zero stays
            "^" => {
                let at = release
                    .iter()
                    .position(|n| *n != 0)
                    .unwrap_or(release.len() - 1);
                Range::up_to_bump(epoch, &release, at, Some(version))
            }
            // the minor number stays
            "~" => {
                let at = 1.min(release.len() - 1);
                Range::up_to_bump(epoch, &release, at, Some(version))
            }
            _ => Range {
                low: bound(true),
                high: bound(true),
            },
        })
    }

    /// From `low` (or `release` itself) to before the version where the
    /// number at `at` is one higher.
    fn up_to_bump(epoch: u32, release: &[u32], at: usize, low: Option<Version>) -> Range {
        let mut next = release[..=at].to_vec();
        next[at] = next[at].saturating_add(1);
        let fin = (Phase::Final, 0);
        Range {
            low: Some(Bound {
                version: low.unwrap_or_else(|| Version::of(epoch, release.to_vec(), fin)),
                inclusive: true,
            }),
            high: Some(Bound {
                version: Version::of(epoch, next, fin),
                inclusive: false,
            }),
        }
    }

    fn and(self, o: Range) -> Range {
        let low = if low_within(&self, &o) {
            self.low
        } else {
            o.low
        };
        let high = if high_within(&self.high, &o.high) {
            self.high
        } else {
            o.high
        };
        Range { low, high }
    }

    /// Exactly one version.
    fn is_pin(&self) -> bool {
        self.low.is_some() && self.low == self.high
    }

    fn within(&self, o: &Range) -> bool {
        low_within(self, o) && high_within(&self.high, &o.high)
    }

    fn is_apart(&self, o: &Range) -> bool {
        let before = |high: &Option<Bound>, low: &Option<Bound>| match (high, low) {
            (Some(h), Some(l)) => {
                h.version < l.version || (h.version == l.version && !(h.inclusive && l.inclusive))
            }
            _ => false,
        };
        before(&self.high, &o.low) || before(&o.high, &self.low)
    }
}

/// Whether the low end of `a` is no lower than that of `b`.
fn low_within(a: &Range, b: &Range) -> bool {
    match (&a.low, &b.low) {
        (_, None) => true,
        (None, _) => false,
        (Some(a), Some(b)) => {
            a.version > b.version || (a.version == b.version && (b.inclusive || !a.inclusive))
        }
    }
}

/// Whether the high end `a` is no higher than `b`.
fn high_within(a: &Option<Bound>, b: &Option<Bound>) -> bool {
    match (a, b) {
        (_, None) => true,
        (None, _) => false,
        (Some(a), Some(b)) => {
            a.version < b.version || (a.version == b.version && (b.inclusive || !a.inclusive))
        }
    }
}

/// One line of a manifest: a package and the versions it allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// The version part as written (`==5.3.1`); empty when there is none.
    pub spec: String,
    /// `None` when there is no version, or one that cannot be read.
    pub range: Option<Range>,
    /// The manifest file.
    pub from: String,
}

/// Whether the declared versions of a package are in a range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every declared version is; the declaration that says so.
    Yes(Declared),
    /// No declared version is.
    No,
    /// Some are, with a declaration; or nothing is known about the version.
    Maybe(Option<Declared>),
}

/// The packages of a program.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Packages {
    declared: BTreeMap<String, Vec<Declared>>,
    imported: BTreeSet<String>,
}

/// The name of a package as PyPI compares it: `Flask_Login` is `flask-login`.
pub fn normalize(name: &str) -> String {
    name.split(['-', '_', '.'])
        .filter(|p| !p.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("-")
}

impl Packages {
    /// Records a package with its version specifiers, as `from` declares it.
    pub fn declare(&mut self, name: &str, spec: &str, from: &str) {
        let spec = spec.trim();
        let range = if spec.is_empty() {
            None
        } else {
            Range::parse(spec)
        };
        self.declared
            .entry(normalize(name))
            .or_default()
            .push(Declared {
                spec: spec.to_string(),
                range,
                from: from.to_string(),
            });
    }

    /// Records that the program imports a module of this name. That says the
    /// package is used, and nothing about its version.
    pub fn import(&mut self, module: &str) {
        self.imported.insert(normalize(module));
    }

    /// Whether no manifest declared anything.
    pub fn is_empty(&self) -> bool {
        self.declared.is_empty()
    }

    pub fn declarations(&self, name: &str) -> &[Declared] {
        self.declared
            .get(&normalize(name))
            .map_or(&[], Vec::as_slice)
    }

    /// Whether the program declares or imports the package.
    pub fn uses(&self, name: &str) -> bool {
        let n = normalize(name);
        self.declared.contains_key(&n) || self.imported.contains(&n)
    }

    /// Whether the program runs with a version of `name` in `range`. A pinned
    /// version (a lock file) decides over a loose one.
    pub fn check(&self, name: &str, range: &Range) -> Verdict {
        let all = self.declarations(name);
        let is_pin = |d: &&Declared| d.range.as_ref().is_some_and(Range::is_pin);
        let pins: Vec<&Declared> = all.iter().filter(is_pin).collect();
        let used: Vec<&Declared> = if pins.is_empty() {
            all.iter().collect()
        } else {
            pins
        };
        let within = |d: &Declared| d.range.as_ref().is_some_and(|r| r.within(range));
        let apart = |d: &Declared| d.range.as_ref().is_some_and(|r| r.is_apart(range));
        match used.first() {
            Some(first) if used.iter().all(|d| within(d)) => Verdict::Yes((*first).clone()),
            Some(_) if used.iter().all(|d| apart(d)) => Verdict::No,
            _ => Verdict::Maybe(used.iter().find(|d| !apart(d)).map(|d| (*d).clone())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(t: &str) -> Version {
        Version::parse(t).unwrap_or_else(|| panic!("{t}"))
    }

    #[test]
    fn versions_are_ordered() {
        let order = [
            "1.0.dev1",
            "1.0a1",
            "1.0a2",
            "1.0b1",
            "1.0rc1",
            "1.0",
            "1.0.post1",
            "1.0.1",
            "1.2",
            "1.10",
            "2",
            "1!0.1",
        ];
        for w in order.windows(2) {
            assert!(v(w[0]) < v(w[1]), "{w:?}");
        }
        assert_eq!(v("1.0.0"), v("v1"));
        assert_eq!(v("2.1.0+cu121"), v("2.1"));
        assert_eq!(Version::parse("latest"), None);
        assert_eq!(Version::parse(""), None);
        assert_eq!(Version::parse("$VERSION"), None);
    }

    fn check(spec: &str, affected: &str) -> char {
        let mut p = Packages::default();
        p.declare("x", spec, "requirements.txt");
        match p.check("x", &Range::parse(affected).unwrap()) {
            Verdict::Yes(_) => 'y',
            Verdict::No => 'n',
            Verdict::Maybe(_) => '?',
        }
    }

    #[test]
    fn a_declared_range_is_inside_outside_or_across_the_affected_one() {
        for (spec, want) in [
            ("==5.3.1", 'y'),
            ("==5.4", 'n'),
            ("==5.4.0", 'n'),
            ("<5.4", 'y'),
            ("<=5.4", '?'),
            (">=5.4", 'n'),
            (">5.3,<5.4", 'y'),
            (">=5.1", '?'),
            (">=5.1,!=5.2", '?'),
            ("~=5.3", '?'),
            ("~=5.3.0", 'y'),
            ("~=6.0", 'n'),
            ("==5.3.*", 'y'),
            ("==5.*", '?'),
            ("^5.1", '?'),
            ("^6", 'n'),
            ("~5.3", 'y'),
            ("5.3.1", 'y'),
            ("*", '?'),
            ("", '?'),
            ("$PIN", '?'),
            ("^5 || ^6", '?'),
        ] {
            assert_eq!(check(spec, "<5.4"), want, "{spec}");
        }
        assert_eq!(check("^0.2.3", "<0.3"), 'y');
        assert_eq!(check("^0.0.3", ">=0.0.4"), 'n');
        assert_eq!(check("==1.9", ">=2,<3"), 'n');
        assert_eq!(check("==2.5", ">=2,<3"), 'y');
    }

    #[test]
    fn a_pin_decides_over_a_loose_declaration() {
        let affected = Range::parse("<5.4").unwrap();
        let mut p = Packages::default();
        p.declare("PyYAML", ">=5", "requirements.txt");
        assert!(matches!(p.check("pyyaml", &affected), Verdict::Maybe(_)));
        p.declare("pyyaml", "==6.0.1", "poetry.lock");
        assert_eq!(p.check("pyyaml", &affected), Verdict::No);
        // two pins that disagree: two programs in one tree
        p.declare("pyyaml", "==5.3", "old/requirements.txt");
        let Verdict::Maybe(Some(d)) = p.check("pyyaml", &affected) else {
            panic!()
        };
        assert_eq!(d.from, "old/requirements.txt");
        assert_eq!(p.check("other", &affected), Verdict::Maybe(None));
    }

    #[test]
    fn names_are_compared_like_pypi() {
        let mut p = Packages::default();
        p.declare("Flask_Login", "", "requirements.txt");
        p.import("rest_framework");
        assert!(p.uses("flask-login") && p.uses("flask.login"));
        assert!(p.uses("rest-framework"));
        assert!(!p.uses("flask"));
    }
}
