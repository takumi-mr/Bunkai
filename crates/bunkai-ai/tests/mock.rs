//! End-to-end labeling against a mock Messages API server.

use bunkai_ai::{Claude, Options, label};
use bunkai_service::{RawOptions, Service};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// Serves `answer(request_body)` for every request; records the requests.
type Log = Arc<Mutex<Vec<(Vec<String>, Value)>>>;

fn mock(answer: fn(&Value) -> Value) -> (String, Log) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let log = Arc::new(Mutex::new(vec![]));
    let log2 = log.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut headers = vec![];
            let mut len = 0;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                if line.is_empty() {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                headers.push(line);
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let req: Value = serde_json::from_slice(&body).unwrap();
            let resp = answer(&req).to_string();
            log2.lock().unwrap().push((headers, req));
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp}",
                resp.len()
            );
        }
    });
    (base, log)
}

fn reply(answer: Value) -> Value {
    json!({
        "id": "msg_test", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
        "stop_reason": "end_turn",
        "content": [{"type": "thinking", "thinking": "", "signature": "x"}, {"type": "text", "text": answer.to_string()}],
        "usage": {"input_tokens": 1000, "output_tokens": 50, "cache_read_input_tokens": 200}
    })
}

/// A plausible "model": names by evidence in the context.
fn namer(req: &Value) -> Value {
    let ctx = req["messages"][0]["content"].as_str().unwrap();
    let a = if ctx.contains("Correct password") {
        json!({"function": {"name": "main", "confidence": 0.9, "reason": "checks argv[1] and prints the password verdict"},
               "variables": [{"slot": "edi", "name": "argc", "confidence": 0.9}], "globals": []})
    } else if ctx.contains("recursive") {
        json!({"function": {"name": "fib", "confidence": 0.8, "reason": "f(n-1)+f(n-2) recursion"},
               "variables": [{"slot": "edi", "name": "n", "confidence": 0.8}], "globals": []})
    } else {
        json!({"function": {"name": "unknown_helper", "confidence": 0.2, "reason": "no evidence"}, "variables": [], "globals": []})
    };
    reply(a)
}

/// Responses are compared in the JSON form the UI receives.
fn json<T: serde::Serialize>(r: bunkai_service::Result<T>) -> serde_json::Value {
    serde_json::to_value(r.unwrap()).unwrap()
}

fn sample() -> Service {
    let svc = Service::new();
    let data = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../samples/hello_x64.elf"
    ))
    .unwrap();
    svc.open_bytes("hello_x64.elf", data, &RawOptions::default())
        .unwrap();
    svc
}

#[test]
fn labels_bottom_up_with_hidden_symbols() {
    let (base, log) = mock(namer);
    let svc = sample();
    let ai = Claude::new(&base, "test-key");
    let opts = Options {
        hide_symbols: true,
        ..Options::default()
    };
    let (res, usage) = label(&svc, &ai, &opts, |_| {}).unwrap();

    let by_sym = |s: &str| res.iter().find(|r| r.symbol == s).unwrap();
    assert_eq!(by_sym("fib").name, "fib");
    assert_eq!(by_sym("main").name, "main");
    assert!(
        !res.iter()
            .any(|r| r.stored && r.confidence < opts.min_confidence)
    );
    // callee first, and the caller sees the callee's provisional name
    let pos = |s: &str| res.iter().position(|r| r.symbol == s).unwrap();
    assert!(pos("fib") < pos("main"));
    let reqs = log.lock().unwrap();
    let main_ctx = reqs
        .iter()
        .map(|(_, r)| r["messages"][0]["content"].as_str().unwrap().to_string())
        .find(|c| c.contains("Correct password"))
        .unwrap();
    assert!(main_ctx.contains("call fib?"), "{main_ctx}");
    assert!(
        !main_ctx.contains("Function main"),
        "symbol leaked: {main_ctx}"
    );
    assert_eq!(usage.calls as usize, res.len());

    // request shape
    let (headers, req) = &reqs[0];
    let has = |h: &str| headers.iter().any(|x| x.to_ascii_lowercase() == h);
    assert!(has("x-api-key: test-key"));
    assert!(has("anthropic-version: 2026-10-21"));
    assert!(has("anthropic-beta: server-side-fallback-2026-07-01"));
    assert_eq!(req["model"], "claude-opus-5-5");
    assert_eq!(req["fallbacks"], "default");
    assert_eq!(req["output_config"]["effort"], "medium");
    assert_eq!(req["output_config"]["format"]["type"], "json_schema");
    assert!(req.get("thinking").is_none());
    assert_eq!(req["system"][1]["cache_control"]["type"], "ephemeral");

    // stored as provisional suggestions, variables included
    let sugs = json(svc.suggestions()).to_string();
    assert!(
        sugs.contains("\"fib\"") && sugs.contains("\"argc\""),
        "{sugs}"
    );
    assert!(!sugs.contains("unknown_helper"));
}

#[test]
fn refusal_and_errors_are_reported_per_function() {
    let (base, _) = mock(|_| {
        json!({"type": "message", "role": "assistant", "content": [], "stop_reason": "refusal",
               "usage": {"input_tokens": 1, "output_tokens": 0}})
    });
    let svc = sample();
    let ai = Claude::new(&base, "k");
    let opts = Options {
        hide_symbols: true,
        limit: 2,
        ..Options::default()
    };
    let (res, _) = label(&svc, &ai, &opts, |_| {}).unwrap();
    assert_eq!(res.len(), 2);
    assert!(
        res.iter()
            .all(|r| r.error.as_deref() == Some("the model declined to answer"))
    );
}
