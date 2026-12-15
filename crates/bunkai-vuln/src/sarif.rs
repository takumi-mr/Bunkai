//! OASIS SARIF v2.1.0 output for vulnerability findings.

use crate::{Finding, Report, RuleMeta, SourceSpan, StepKind};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const SARIF_SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

fn normalize_uri(path: &str) -> String {
    path.replace('\\', "/")
}

fn cwe_id(cwe: u32) -> String {
    format!("CWE-{cwe}")
}

fn cwe_uri(cwe: u32) -> String {
    format!("https://cwe.mitre.org/data/definitions/{cwe}.html")
}

fn step_kind_str(k: StepKind) -> &'static str {
    match k {
        StepKind::Source => "source",
        StepKind::Propagate => "propagate",
        StepKind::Branch => "branch",
        StepKind::Call => "call",
        StepKind::Return => "return",
        StepKind::Sink => "sink",
    }
}

fn sarif_location(
    uri: &str,
    addr: Option<u64>,
    func_addr: Option<u64>,
    func_name: Option<&str>,
    span: Option<&SourceSpan>,
    message: Option<String>,
) -> Value {
    let mut loc = serde_json::Map::new();
    let mut phys = serde_json::Map::new();
    // the text of decompiled code is not a file: such a finding stays at its address in the binary
    let span = span.filter(|s| !s.file.starts_with(crate::DECOMPILED));
    if let Some(sp) = span {
        // a finding in a source: the file, and the region of it
        phys.insert(
            "artifactLocation".into(),
            json!({ "uri": normalize_uri(&sp.file) }),
        );
        phys.insert(
            "region".into(),
            json!({
                "startLine": sp.line,
                "startColumn": sp.col,
                "endLine": sp.end_line,
                "endColumn": sp.end_col,
            }),
        );
    } else {
        phys.insert(
            "artifactLocation".into(),
            json!({
                "uri": uri,
                "index": 0,
            }),
        );
    }
    if let Some(a) = addr {
        phys.insert(
            "address".into(),
            json!({
                "absoluteAddress": a,
                "kind": "instruction",
            }),
        );
    }
    loc.insert("physicalLocation".into(), Value::Object(phys));

    if func_name.is_some() || func_addr.is_some() {
        let name = match (func_name, func_addr) {
            (Some(n), _) => n.to_string(),
            (None, Some(a)) => format!("0x{a:x}"),
            (None, None) => unreachable!(),
        };
        let mut logical = serde_json::Map::new();
        logical.insert("name".into(), Value::String(name));
        logical.insert("kind".into(), Value::String("function".into()));
        if let Some(a) = func_addr {
            logical.insert(
                "properties".into(),
                json!({ "address": format!("0x{a:x}") }),
            );
        }
        loc.insert("logicalLocations".into(), json!([Value::Object(logical)]));
    }

    if let Some(msg) = message.filter(|m| !m.is_empty()) {
        loc.insert("message".into(), json!({ "text": msg }));
    }
    Value::Object(loc)
}

fn rule_entry(rule: &RuleMeta) -> Value {
    let cwe = cwe_id(rule.cwe);
    json!({
        "id": rule.id,
        "name": rule.name,
        "shortDescription": { "text": rule.description },
        "helpUri": cwe_uri(rule.cwe),
        "defaultConfiguration": {
            "level": rule.severity.sarif_level(),
        },
        "relationships": [
            {
                "target": {
                    "id": cwe,
                    "toolComponent": { "name": "CWE" },
                },
                "kinds": ["relevant"],
            }
        ],
        "properties": {
            "tags": ["security", format!("external/cwe/cwe-{}", rule.cwe)],
            "security-severity": rule.severity.security_severity(),
        },
    })
}

fn result_entry(f: &Finding, rule_index: Option<usize>, uri: &str) -> Value {
    let text = if f.evidence.note.is_empty() || f.evidence.note == f.message {
        f.message.clone()
    } else {
        format!("{} ({})", f.message, f.evidence.note)
    };
    let mut res = serde_json::Map::new();
    res.insert("ruleId".into(), Value::String(f.rule.clone()));
    if let Some(idx) = rule_index {
        res.insert("ruleIndex".into(), json!(idx));
    }
    res.insert(
        "level".into(),
        Value::String(f.severity.sarif_level().into()),
    );
    res.insert("message".into(), json!({ "text": text }));
    res.insert(
        "locations".into(),
        json!([sarif_location(
            uri,
            f.location.addr,
            f.location.func,
            f.location.func_name.as_deref(),
            f.location.span.as_ref(),
            None,
        )]),
    );
    res.insert(
        "taxa".into(),
        json!([
            {
                "id": cwe_id(f.cwe),
                "toolComponent": { "name": "CWE" },
            }
        ]),
    );

    if !f.evidence.path.is_empty() {
        let thread_locs: Vec<Value> = f
            .evidence
            .path
            .iter()
            .map(|step| {
                let msg = match (&step.ir, step.note.is_empty()) {
                    (Some(ir), false) => format!("{}: `{ir}`", step.note),
                    (Some(ir), true) => format!("`{ir}`"),
                    (None, _) => step.note.clone(),
                };
                json!({
                    "kinds": [step_kind_str(step.kind)],
                    "location": sarif_location(
                        uri,
                        step.addr,
                        step.func,
                        step.func_name.as_deref(),
                        None,
                        Some(msg),
                    ),
                })
            })
            .collect();
        res.insert(
            "codeFlows".into(),
            json!([
                {
                    "threadFlows": [
                        {
                            "locations": thread_locs,
                        }
                    ]
                }
            ]),
        );
    }

    let mut props = serde_json::Map::new();
    props.insert("cwe".into(), Value::String(cwe_id(f.cwe)));
    props.insert("severity".into(), Value::String(f.severity.as_str().into()));
    props.insert("confidence".into(), json!(f.confidence));
    props.insert("provenance".into(), json!(f.provenance.as_str()));
    if let Some(ir) = &f.evidence.ir {
        props.insert("ir".into(), Value::String(ir.clone()));
    }
    if let Some(insn) = &f.evidence.insn {
        props.insert("insn".into(), Value::String(insn.clone()));
    }
    res.insert("properties".into(), Value::Object(props));
    Value::Object(res)
}

/// Convert a [`Report`] into a SARIF 2.1.0 JSON document.
pub fn to_sarif(report: &Report, binary_path: &str) -> Value {
    let uri = normalize_uri(binary_path);
    let mut rules_by_id: BTreeMap<String, RuleMeta> = report
        .rules
        .iter()
        .map(|r| (r.id.clone(), r.clone()))
        .collect();
    for f in &report.findings {
        rules_by_id
            .entry(f.rule.clone())
            .or_insert_with(|| RuleMeta {
                id: f.rule.clone(),
                name: f.rule.clone(),
                cwe: f.cwe,
                severity: f.severity,
                description: f.message.clone(),
            });
    }
    let rules_vec: Vec<RuleMeta> = rules_by_id.into_values().collect();
    let rule_indices: BTreeMap<&str, usize> = rules_vec
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.as_str(), i))
        .collect();

    let mut cwes: BTreeSet<u32> = rules_vec.iter().map(|r| r.cwe).collect();
    cwes.extend(report.findings.iter().map(|f| f.cwe));
    let taxa: Vec<Value> = cwes
        .into_iter()
        .map(|cwe| {
            json!({
                "id": cwe_id(cwe),
                "helpUri": cwe_uri(cwe),
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| result_entry(f, rule_indices.get(f.rule.as_str()).copied(), &uri))
        .collect();

    // the binary, or the source files that the findings are in
    let files: BTreeSet<String> = report
        .findings
        .iter()
        .filter_map(|f| f.location.span.as_ref())
        .filter(|s| !s.file.starts_with(crate::DECOMPILED))
        .map(|s| normalize_uri(&s.file))
        .collect();
    let artifacts: Vec<Value> = if files.is_empty() {
        vec![json!({ "location": { "uri": uri } })]
    } else {
        files
            .into_iter()
            .map(|f| json!({ "location": { "uri": f } }))
            .collect()
    };

    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Bunkai",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/takumi-mr/Bunkai",
                        "rules": rules_vec.iter().map(rule_entry).collect::<Vec<_>>(),
                    }
                },
                "taxonomies": [
                    {
                        "name": "CWE",
                        "informationUri": "https://cwe.mitre.org/",
                        "taxa": taxa,
                    }
                ],
                "artifacts": artifacts,
                "results": results,
            }
        ]
    })
}

/// Pretty-printed SARIF 2.1.0 JSON string.
pub fn to_sarif_string(report: &Report, binary_path: &str) -> String {
    serde_json::to_string_pretty(&to_sarif(report, binary_path)).unwrap_or_else(|_| "{}".into())
}
