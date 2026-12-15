use bunkai_mcp::{Options, Server};
use bunkai_service::{RawOptions, Service};
use serde_json::{Value, json};

const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_arm64.elf");

fn server(allow_hw: bool) -> Server {
    let svc = Service::new();
    // open from bytes so no sidecar file is written next to the sample
    svc.open_bytes(
        "hello_arm64.elf",
        std::fs::read(SAMPLE).unwrap(),
        &RawOptions::default(),
    )
    .unwrap();
    Server::new(
        svc,
        Options {
            allow_hw,
            ..Options::default()
        },
    )
}

fn req(s: &mut Server, id: u64, method: &str, params: Value) -> Value {
    s.handle(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
        .unwrap()
}

fn call(s: &mut Server, name: &str, args: Value) -> (String, bool) {
    let r = req(
        s,
        99,
        "tools/call",
        json!({ "name": name, "arguments": args }),
    );
    let r = &r["result"];
    (
        r["content"][0]["text"].as_str().unwrap().to_string(),
        r["isError"].as_bool().unwrap(),
    )
}

#[test]
fn initialize_and_list() {
    let mut s = server(false);
    let r = req(
        &mut s,
        1,
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": {} }),
    );
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    assert!(
        r["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("debug")
    );
    // notifications get no reply
    assert!(
        s.handle(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .is_none()
    );
    let tools = req(&mut s, 2, "tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"disasm"));
    assert!(
        !names
            .iter()
            .any(|n| n.starts_with("debug_") || n.starts_with("uart_")),
        "hw tools hidden by default"
    );
    let hw = server(true)
        .handle(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
        .unwrap();
    assert!(
        hw["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "debug_connect")
    );
    let unknown = req(&mut s, 4, "nope", json!({}));
    assert_eq!(unknown["error"]["code"], -32601);
}

#[test]
fn analysis_tools() {
    let mut s = server(false);
    let (t, err) = call(&mut s, "disasm", json!({ "target": "main" }));
    assert!(!err, "{t}");
    assert!(t.contains("main @") && t.contains("puts"), "{t}");
    let (t, _) = call(&mut s, "strings", json!({ "filter": "password" }));
    assert!(t.contains("Correct password!"), "{t}");
    let (_, err) = call(
        &mut s,
        "rename",
        json!({ "target": "main", "name": "entry_main" }),
    );
    assert!(!err);
    let (t, _) = call(&mut s, "functions", json!({ "filter": "entry_main" }));
    assert!(t.contains("entry_main"), "{t}");
    let (t, err) = call(
        &mut s,
        "debug_connect",
        json!({ "endpoint": "127.0.0.1:1" }),
    );
    assert!(err && t.contains("--allow-hw"), "{t}");
    let (t, _) = call(&mut s, "journal", json!({}));
    assert!(t.contains("5 calls"), "{t}");
}

#[test]
fn naming_tools() {
    let mut s = server(false);
    let (t, err) = call(&mut s, "naming_context", json!({ "target": "main" }));
    assert!(!err, "{t}");
    assert!(
        t.contains("Correct password!") && t.contains("bl fib") && t.contains("b.gt B2"),
        "{t}"
    );
    let (q, _) = call(&mut s, "naming_queue", json!({}));
    assert!(q.contains("every function has a name"), "{q}");
    let (q, _) = call(&mut s, "naming_queue", json!({ "all": true }));
    // callees first
    assert!(q.find(" fib ").unwrap() < q.find(" main ").unwrap(), "{q}");
    let (_, err) = call(
        &mut s,
        "suggest_name",
        json!({ "target": "fib", "name": "fibonacci number", "confidence": 0.8, "reason": "f(n-1) + f(n-2)" }),
    );
    assert!(!err);
    let (_, err) = call(
        &mut s,
        "suggest_name",
        json!({ "target": "main", "slot": "w0", "name": "argc", "confidence": 0.9 }),
    );
    assert!(!err);
    let (t, _) = call(&mut s, "suggestions", json!({}));
    assert!(t.contains("fibonacci_number") && t.contains("argc"), "{t}");
}

#[test]
fn the_vulns_tool_reports_in_three_formats() {
    let mut s = server(false);
    let (text, err) = call(&mut s, "vulns", json!({}));
    assert!(!err, "{text}");
    assert!(text.contains("findings in"), "{text}");

    let (json_text, err) = call(&mut s, "vulns", json!({ "format": "json" }));
    assert!(!err, "{json_text}");
    let v: Value = serde_json::from_str(&json_text).unwrap();
    assert!(v["findings"].is_array());

    let (sarif, err) = call(&mut s, "vulns", json!({ "format": "sarif" }));
    assert!(!err, "{sarif}");
    let v: Value = serde_json::from_str(&sarif).unwrap();
    assert_eq!(v["version"], "2.1.0");

    let (text, err) = call(&mut s, "vulns", json!({ "format": "xml" }));
    assert!(err && text.contains("unknown format"), "{text}");
    let (_, err) = call(&mut s, "vulns", json!({ "min_confidence": 3 }));
    assert!(err);
}

#[test]
fn the_protections_tool_reports_what_checksec_does() {
    let mut s = server(false);
    let (text, err) = call(&mut s, "protections", json!({}));
    assert!(!err, "{text}");
    assert!(text.starts_with("elf\n"), "{text}");
    assert!(text.contains("Stack canary: disabled"), "{text}");
    assert!(text.contains("PIE: enabled"), "{text}");

    let (json_text, err) = call(&mut s, "protections", json!({ "format": "json" }));
    assert!(!err, "{json_text}");
    let v: Value = serde_json::from_str(&json_text).unwrap();
    let relro = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "relro")
        .unwrap();
    // hello_arm64.elf is linked without BIND_NOW
    assert_eq!(relro["status"], "partial");

    let (text, err) = call(&mut s, "protections", json!({ "format": "xml" }));
    assert!(err && text.contains("unknown format"), "{text}");
}
