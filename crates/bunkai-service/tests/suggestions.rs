use bunkai_service::{RawOptions, Service, Suggestion};

fn sug(name: &str, confidence: f32) -> Suggestion {
    Suggestion {
        name: name.into(),
        confidence,
        reason: "test".into(),
        source: "test".into(),
    }
}

/// Responses are compared in the JSON form the UI receives.
fn json<T: serde::Serialize>(r: bunkai_service::Result<T>) -> serde_json::Value {
    serde_json::to_value(r.unwrap()).unwrap()
}

#[test]
fn suggestions_are_provisional_until_accepted() {
    let svc = Service::new();
    let data = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../samples/hello_x64.elf"
    ))
    .unwrap();
    svc.open_bytes("hello_x64.elf", data, &RawOptions::default())
        .unwrap();

    // a suggestion never hides a real symbol
    svc.suggest("0x11bb", None, sug("not_main", 0.9)).unwrap();
    let f = json(svc.function("0x11bb"));
    assert_eq!(f["name"], "main");
    assert!(f["prov"].is_null());

    // ...but names an auto-named function, marked provisional
    svc.suggest("0x1020", None, sug("plt-resolver", 7.0))
        .unwrap();
    let f = json(svc.function("0x1020"));
    assert_eq!(f["name"], "plt_resolver");
    assert_eq!(f["prov"]["confidence"], 1.0);

    // variables
    svc.suggest("0x11bb", Some("edi"), sug("argc", 0.8))
        .unwrap();
    assert_eq!(json(svc.function("0x11bb"))["vars"][0]["name"], "argc");

    // accept turns it into a user name; reject drops it
    svc.resolve_suggestion("0x1020", None, true).unwrap();
    let f = json(svc.function("0x1020"));
    assert_eq!(f["name"], "plt_resolver");
    assert!(f["prov"].is_null());
    svc.resolve_suggestion("0x11bb", Some("edi"), false)
        .unwrap();
    assert_eq!(
        json(svc.function("0x11bb"))["vars"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert!(svc.resolve_suggestion("0x11bb", Some("edi"), true).is_err());

    // hidden view (evaluation): symbols are gone, imports stay
    let ctx = svc.naming_context("0x11bb", true).unwrap();
    let text = ctx["context"].as_str().unwrap();
    assert_eq!(ctx["symbol"], "main");
    // symbol hidden, the suggestion made above shows as provisional
    assert!(text.starts_with("Function not_main? @"), "{text}");
    assert!(
        text.contains("call puts") && !text.contains("call fib"),
        "{text}"
    );
}
