//! Scoring of the detectors against a labelled suite of test cases.
//!
//! The suites follow the layout of the NIST Juliet test suite: a test case is a source file named
//! `CWE<n>_<name>_<variant>.c`; its functions with `bad` in the name hold the defect, and those
//! with `good` in the name are the same code made safe. A bad function the scan flags with the
//! CWE (or a CWE below it) is detected; a good function it flags is a false alarm.

use serde::Serialize;
use std::collections::BTreeMap;

/// Which kind of function a test case holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Bad,
    Good,
}

/// `bad` / `good` in the name of a function of a test case (`..._bad`, `badSink`, `goodG2B`).
pub fn role(function: &str) -> Option<Role> {
    let lower = function.to_ascii_lowercase();
    if lower.contains("bad") {
        Some(Role::Bad)
    } else if lower.contains("good") {
        Some(Role::Good)
    } else {
        None
    }
}

/// The `..._good` function of a test case calls the good variants and has no code of its own.
pub fn is_wrapper(function: &str) -> bool {
    function.to_ascii_lowercase().ends_with("_good")
}

/// The CWE a test case is about, from its file name (`CWE134_...c` is 134).
pub fn expected_cwe(file_name: &str) -> Option<u32> {
    let rest = file_name.strip_prefix("CWE")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok().filter(|&n| n > 0)
}

/// Does a finding of `found` count for a test case about `expected`? The more general weakness
/// covers the ones below it (a stack-based overflow is a buffer copy without a bound).
pub fn covers(found: u32, expected: u32) -> bool {
    found == expected
        || matches!(
            (found, expected),
            // classic buffer overflow: stack-based, heap-based, under-write, over-read, under-read
            (120, 121 | 122 | 124 | 126 | 127)
        )
}

/// One function of a test case and what the scan found in it.
#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    /// the test case's file
    pub file: String,
    pub function: String,
    /// the CWE the test case is about
    pub cwe: u32,
    pub role: Role,
    /// the findings in the function: (CWE, confidence)
    pub findings: Vec<(u32, f32)>,
}

/// Counts of test cases (bad: files, good: variants), at one confidence threshold.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Score {
    pub min_confidence: f32,
    pub bad_total: usize,
    pub bad_detected: usize,
    pub good_total: usize,
    pub good_flagged: usize,
    /// `bad_detected / bad_total`
    pub detection_rate: Option<f64>,
    /// `good_flagged / good_total`
    pub false_positive_rate: Option<f64>,
    /// `bad_detected / (bad_detected + good_flagged)`
    pub precision: Option<f64>,
}

/// The scores of one CWE, at each threshold.
#[derive(Debug, Clone, Serialize)]
pub struct CweScore {
    pub cwe: u32,
    pub scores: Vec<Score>,
}

fn ratio(a: usize, b: usize) -> Option<f64> {
    (b > 0).then_some(a as f64 / b as f64)
}

/// Score the observations, per CWE (ordered by CWE), at each confidence threshold.
pub fn score(observations: &[Observation], thresholds: &[f32]) -> Vec<CweScore> {
    let mut cwes: Vec<u32> = observations.iter().map(|o| o.cwe).collect();
    cwes.sort_unstable();
    cwes.dedup();
    cwes.into_iter()
        .map(|cwe| {
            let of_cwe: Vec<&Observation> = observations.iter().filter(|o| o.cwe == cwe).collect();
            let scores = thresholds
                .iter()
                .map(|&min| {
                    let flagged = |o: &Observation| {
                        o.findings
                            .iter()
                            .any(|&(found, c)| c >= min && covers(found, cwe))
                    };
                    let mut score = Score {
                        min_confidence: min,
                        ..Score::default()
                    };
                    // a test case is detected when any of its bad functions (`..._bad` and the
                    // sinks it calls) is; each good variant is a case of its own, and the
                    // `..._good` function that only calls them is no variant
                    let mut bad_files: BTreeMap<&str, bool> = BTreeMap::new();
                    for o in &of_cwe {
                        match o.role {
                            Role::Bad => {
                                *bad_files.entry(&o.file).or_default() |= flagged(o);
                            }
                            Role::Good if is_wrapper(&o.function) => {}
                            Role::Good => {
                                score.good_total += 1;
                                score.good_flagged += usize::from(flagged(o));
                            }
                        }
                    }
                    score.bad_total = bad_files.len();
                    score.bad_detected = bad_files.values().filter(|d| **d).count();
                    score.detection_rate = ratio(score.bad_detected, score.bad_total);
                    score.false_positive_rate = ratio(score.good_flagged, score.good_total);
                    score.precision =
                        ratio(score.bad_detected, score.bad_detected + score.good_flagged);
                    score
                })
                .collect();
            CweScore { cwe, scores }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(file: &str, cwe: u32, role: Role, findings: &[(u32, f32)]) -> Observation {
        Observation {
            file: file.into(),
            function: match role {
                Role::Bad => "x_bad".into(),
                Role::Good => "goodG2B".into(),
            },
            cwe,
            role,
            findings: findings.to_vec(),
        }
    }

    #[test]
    fn names_say_what_a_function_is() {
        assert_eq!(role("CWE134_x_01_bad"), Some(Role::Bad));
        assert_eq!(role("badSink"), Some(Role::Bad));
        assert_eq!(role("goodG2B"), Some(Role::Good));
        assert_eq!(role("CWE134_x_01_good"), Some(Role::Good));
        assert_eq!(role("main"), None);
    }

    #[test]
    fn the_cwe_is_in_the_file_name() {
        assert_eq!(expected_cwe("CWE134_Uncontrolled__a_01.c"), Some(134));
        assert_eq!(expected_cwe("CWE242_x.c"), Some(242));
        assert_eq!(expected_cwe("hello.c"), None);
        assert_eq!(expected_cwe("CWE_x.c"), None);
    }

    #[test]
    fn a_general_weakness_covers_the_ones_below_it() {
        assert!(covers(120, 121));
        assert!(covers(134, 134));
        assert!(!covers(121, 120));
        assert!(!covers(120, 134));
    }

    #[test]
    fn rates_follow_the_threshold() {
        let all = [
            obs("a.c", 134, Role::Bad, &[(134, 0.9)]),
            obs("b.c", 134, Role::Bad, &[(134, 0.5)]),
            obs("c.c", 134, Role::Bad, &[]),
            obs("a.c", 134, Role::Good, &[(134, 0.5)]),
            obs("b.c", 134, Role::Good, &[(120, 0.9)]),
            obs("c.c", 134, Role::Good, &[]),
            obs("d.c", 134, Role::Good, &[]),
        ];
        let s = score(&all, &[0.0, 0.6]);
        assert_eq!(s.len(), 1);
        let at0 = &s[0].scores[0];
        assert_eq!((at0.bad_total, at0.bad_detected), (3, 2));
        // the finding of another CWE is not a false alarm of this one
        assert_eq!((at0.good_total, at0.good_flagged), (4, 1));
        assert_eq!(at0.detection_rate, Some(2.0 / 3.0));
        assert_eq!(at0.false_positive_rate, Some(0.25));
        assert_eq!(at0.precision, Some(2.0 / 3.0));
        let at6 = &s[0].scores[1];
        assert_eq!((at6.bad_detected, at6.good_flagged), (1, 0));
        assert_eq!(at6.precision, Some(1.0));
    }

    #[test]
    fn a_case_is_detected_by_any_of_its_bad_functions() {
        let mut sink = obs("a.c", 134, Role::Bad, &[(134, 0.8)]);
        sink.function = "badSink".into();
        let all = [obs("a.c", 134, Role::Bad, &[]), sink];
        let s = score(&all, &[0.0]);
        assert_eq!(
            (s[0].scores[0].bad_total, s[0].scores[0].bad_detected),
            (1, 1)
        );
    }

    #[test]
    fn the_good_function_that_only_calls_the_variants_is_not_one() {
        let mut wrapper = obs("a.c", 134, Role::Good, &[]);
        wrapper.function = "CWE134_x_01_good".into();
        let all = [wrapper, obs("a.c", 134, Role::Good, &[(134, 0.5)])];
        let s = score(&all, &[0.0]);
        assert_eq!(
            (s[0].scores[0].good_total, s[0].scores[0].good_flagged),
            (1, 1)
        );
    }

    #[test]
    fn nothing_to_divide_is_not_a_rate() {
        let s = score(&[obs("a.c", 242, Role::Bad, &[])], &[0.0]);
        assert_eq!(s[0].scores[0].false_positive_rate, None);
        assert_eq!(s[0].scores[0].precision, None);
        assert_eq!(s[0].scores[0].detection_rate, Some(0.0));
    }
}
