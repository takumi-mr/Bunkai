use axum::http::{Method, Request, StatusCode};
use bunkai_api::{Desktop, respond};
use bunkai_service::Service;
use serde_json::{Value, json};
use std::sync::Arc;

const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");

fn request(method: Method, uri: &str, body: Vec<u8>) -> Request<Vec<u8>> {
    let json = body.first() == Some(&b'{');
    let mut r = Request::builder().method(method).uri(uri);
    if json {
        r = r.header("content-type", "application/json");
    }
    r.body(body).unwrap()
}

async fn call(
    router: &axum::Router,
    method: Method,
    uri: &str,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let r = respond(router.clone(), request(method, uri, body)).await;
    assert_eq!(r.headers()["access-control-allow-origin"], "*");
    (
        r.status(),
        serde_json::from_slice(r.body()).unwrap_or(Value::Null),
    )
}

#[test]
fn committed_document_is_current() {
    let committed = include_str!("../../../app/openapi.json").replace("\r\n", "\n");
    assert!(
        committed == bunkai_api::openapi_json(),
        "app/openapi.json is out of date: run `task api`"
    );
}

#[tokio::test]
async fn upload_then_read() {
    let router = bunkai_api::router(Arc::new(Service::new()), None);
    let (status, body) = call(&router, Method::GET, "/api/info", vec![]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "no file loaded");

    let data = std::fs::read(SAMPLE).unwrap();
    let (status, body) = call(&router, Method::POST, "/api/upload?name=a.elf", data).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["path"], "a.elf");

    let (_, info) = call(&router, Method::GET, "/api/info", vec![]).await;
    assert_eq!(info.get("compiler"), Some(&Value::Null));
    assert_eq!(info["decompile_abi"], "sysv");

    let (status, _) = call(
        &router,
        Method::POST,
        "/api/lang",
        json!({"name": "go"}).to_string().into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, info) = call(&router, Method::GET, "/api/info", vec![]).await;
    assert_eq!(info.get("compiler"), Some(&Value::Null));
    assert_eq!(info["decompile_abi"], "go");

    let rename = json!({"addr": "0x1189", "name": "renamed"});
    let (status, body) = call(
        &router,
        Method::POST,
        "/api/rename",
        rename.to_string().into_bytes(),
    )
    .await;
    assert_eq!((status, body), (StatusCode::OK, json!({"ok": true})));
    let (_, f) = call(&router, Method::GET, "/api/function/0x1189", vec![]).await;
    assert_eq!(f["name"], "renamed");
}

#[tokio::test]
async fn files_are_reachable_by_path_only_on_the_desktop() {
    let open = || json!({ "path": SAMPLE }).to_string().into_bytes();
    let browser = bunkai_api::router(Arc::new(Service::new()), None);
    let (status, _) = call(&browser, Method::POST, "/api/open_path", open()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let desktop = bunkai_api::router(
        Arc::new(Service::new()),
        Some(Desktop {
            startup_file: Some("x".into()),
            ..Desktop::default()
        }),
    );
    let (status, body) = call(&desktop, Method::POST, "/api/open_path", open()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = call(&desktop, Method::GET, "/api/startup_file", vec![]).await;
    assert_eq!(body["path"], "x");
}

#[tokio::test]
async fn annotations_are_saved_and_loaded_by_path() {
    let router = bunkai_api::router(Arc::new(Service::new()), Some(Desktop::default()));
    let data = std::fs::read(SAMPLE).unwrap();
    call(&router, Method::POST, "/api/upload", data).await;
    let rename = |name: &str| json!({"addr": "0x1189", "name": name}).to_string();
    call(&router, Method::POST, "/api/rename", rename("kept").into()).await;

    let file = std::env::temp_dir().join(format!("bunkai-api-{}.json", std::process::id()));
    let path = || json!({ "path": file }).to_string().into_bytes();
    let (status, _) = call(&router, Method::POST, "/api/project_save", path()).await;
    assert_eq!(status, StatusCode::OK);
    call(&router, Method::POST, "/api/rename", rename("lost").into()).await;
    let (status, _) = call(&router, Method::POST, "/api/project_load", path()).await;
    assert_eq!(status, StatusCode::OK);
    let (_, f) = call(&router, Method::GET, "/api/function/0x1189", vec![]).await;
    assert_eq!(f["name"], "kept");
    std::fs::remove_file(file).unwrap();
}

#[tokio::test]
async fn preflight_is_answered() {
    let router = bunkai_api::router(Arc::new(Service::new()), None);
    let r = respond(router, request(Method::OPTIONS, "/api/rename", vec![])).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(r.headers()["access-control-allow-headers"], "content-type");
}

#[tokio::test]
async fn a_workspace_holds_the_files_that_are_added() {
    let dir = std::env::temp_dir().join(format!("bunkai-api-ws-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let router = bunkai_api::router(Arc::new(Service::new()), Some(Desktop::default()));
    let post = |path: &'static str, body: serde_json::Value| {
        call(&router, Method::POST, path, body.to_string().into_bytes())
    };

    let (_, state) = call(&router, Method::GET, "/api/workspace", vec![]).await;
    assert!(state["workspace"].is_null());

    let (status, ws) = post("/api/workspace/create", json!({ "path": dir })).await;
    assert_eq!(status, StatusCode::OK, "{ws}");
    let (status, ws) = post("/api/workspace/add", json!({ "path": SAMPLE })).await;
    assert_eq!(status, StatusCode::OK, "{ws}");
    assert_eq!(ws["files"][0]["role"], "binary");
    // the file now lives in the workspace, and is the one that is analysed
    let name = std::path::Path::new(SAMPLE).file_name().unwrap();
    assert!(dir.join(name).is_file());
    let (_, info) = call(&router, Method::GET, "/api/info", vec![]).await;
    assert!(info["path"].as_str().unwrap().contains("bunkai-api-ws-"));

    // a second app opens the same workspace again
    let again = bunkai_api::router(Arc::new(Service::new()), Some(Desktop::default()));
    let (status, _) = call(
        &again,
        Method::POST,
        "/api/workspace/open",
        json!({ "path": dir }).to_string().into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&again, Method::GET, "/api/info", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn files_of_a_workspace_can_be_switched() {
    let samples = std::path::Path::new(SAMPLE).parent().unwrap();
    let dir = std::env::temp_dir().join(format!("bunkai-api-sw-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let router = bunkai_api::router(Arc::new(Service::new()), Some(Desktop::default()));
    let post = |path: &'static str, body: serde_json::Value| {
        call(&router, Method::POST, path, body.to_string().into_bytes())
    };
    post("/api/workspace/create", json!({ "path": dir })).await;
    let lib = samples.join("libgreet.so");
    let app = samples.join("app_dyn.elf");
    let (_, ws) = post("/api/workspace/add", json!({ "path": lib })).await;
    assert_eq!(ws["files"][0]["role"], "library");
    assert!(ws["current"].is_null()); // a library is only registered
    let (_, ws) = post("/api/workspace/add", json!({ "path": app })).await;
    assert_eq!(ws["current"], "app_dyn.elf");

    // the binary's imports reach the library of the workspace
    let (_, syms) = call(&router, Method::GET, "/api/symbols", vec![]).await;
    let add = syms["imports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "greet_add");
    assert!(!add.unwrap()["linked"].is_null());

    let (status, ws) = post("/api/workspace/select", json!({ "id": "libgreet.so" })).await;
    assert_eq!(status, StatusCode::OK, "{ws}");
    assert_eq!(ws["current"], "libgreet.so");
    let (_, info) = call(&router, Method::GET, "/api/info", vec![]).await;
    assert!(info["path"].as_str().unwrap().ends_with("libgreet.so"));
    let (status, _) = post("/api/workspace/select", json!({ "id": "nothing" })).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn the_memory_image_is_what_an_emulator_loads() {
    let router = bunkai_api::router(Arc::new(Service::new()), None);
    let (status, _) = call(&router, Method::GET, "/api/image", vec![]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/emu_rv32.elf");
    let data = std::fs::read(path).unwrap();
    call(&router, Method::POST, "/api/upload?name=e.elf", data).await;
    let (status, image) = call(&router, Method::GET, "/api/image", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(image["arch"], "riscv32");
    assert_eq!(image["entry"], "0x10000");
    let segments = image["segments"].as_array().unwrap();
    let text = segments.iter().find(|s| s["name"] == ".text").unwrap();
    assert_eq!(text["addr"], "0x10000");
    assert_eq!(text["exec"], true);
    // two hex digits per byte, all of them present
    assert_eq!(
        text["bytes"].as_str().unwrap().len() as u64,
        text["size"].as_u64().unwrap() * 2
    );
    // what the file does not hold is described by its size only
    let bss = segments.iter().find(|s| s["name"] == ".bss").unwrap();
    assert_eq!(bss["bytes"], "");
    assert!(bss["size"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn vulnerability_scan_is_a_report_and_a_sarif_document() {
    let router = bunkai_api::router(Arc::new(Service::new()), None);
    let data = std::fs::read(SAMPLE).unwrap();
    call(&router, Method::POST, "/api/upload?name=a.elf", data).await;

    let (status, body) = call(&router, Method::GET, "/api/vulns", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["findings"].is_array(), "{body}");
    assert!(body["analyzed_functions"].as_u64().unwrap() > 0, "{body}");

    let (status, body) = call(&router, Method::GET, "/api/vulns/sarif", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["version"], "2.1.0", "{body}");

    // a bad filter is the caller's mistake
    let (status, body) = call(&router, Method::GET, "/api/vulns?min_confidence=2", vec![]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = call(&router, Method::GET, "/api/vulns?cwe=abc", vec![]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn protections_of_the_opened_executable() {
    let router = bunkai_api::router(Arc::new(Service::new()), None);
    let (status, body) = call(&router, Method::GET, "/api/protections", vec![]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "no file loaded");

    let data = std::fs::read(SAMPLE).unwrap();
    call(&router, Method::POST, "/api/upload?name=a.elf", data).await;
    let (status, body) = call(&router, Method::GET, "/api/protections", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["format"], "elf");
    let check = |id: &str| {
        body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("no check {id}"))
            .clone()
    };
    assert_eq!(check("relro")["status"], "enabled");
    assert_eq!(check("canary")["status"], "disabled");
    assert!(
        check("nx")["detail"]
            .as_str()
            .unwrap()
            .contains("PT_GNU_STACK")
    );

    // raw code has no such notion
    let raw = vec![0x90u8; 16];
    let (status, _) = call(
        &router,
        Method::POST,
        "/api/upload?name=a.bin&arch=x86_64",
        raw,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(&router, Method::GET, "/api/protections", vec![]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("ELF, PE and Mach-O")
    );
}

#[tokio::test]
async fn files_of_a_workspace_can_be_replaced_and_removed() {
    let samples = std::path::Path::new(SAMPLE).parent().unwrap();
    let dir = std::env::temp_dir().join(format!("bunkai-api-rm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let router = bunkai_api::router(Arc::new(Service::new()), Some(Desktop::default()));
    let post = |path: &'static str, body: serde_json::Value| {
        call(&router, Method::POST, path, body.to_string().into_bytes())
    };
    post("/api/workspace/create", json!({ "path": dir })).await;
    let lib = samples.join("libgreet.so");
    let (_, ws) = post("/api/workspace/add", json!({ "path": lib })).await;
    assert_eq!(ws["files"][0]["id"], "libgreet.so");
    let (_, ws) = post("/api/workspace/add", json!({ "path": SAMPLE })).await;
    let app = ws["current"].as_str().unwrap().to_string();

    // replacing keeps the entry and puts the new bytes in the workspace's copy
    let other = samples.join("app_dyn.elf");
    let (status, ws) = post(
        "/api/workspace/replace",
        json!({ "id": app, "path": other }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ws}");
    assert_eq!(ws["current"], app.as_str());
    assert_eq!(
        std::fs::read(dir.join(&app)).unwrap(),
        std::fs::read(&other).unwrap()
    );
    let (status, _) = post(
        "/api/workspace/replace",
        json!({ "id": "x", "path": other }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // removing the open file closes it, and deletes the workspace's copy
    let (status, ws) = post("/api/workspace/remove", json!({ "id": app })).await;
    assert_eq!(status, StatusCode::OK, "{ws}");
    assert!(ws["current"].is_null());
    assert_eq!(ws["files"].as_array().unwrap().len(), 1);
    assert!(!dir.join(&app).exists());
    assert!(dir.join("libgreet.so").is_file());
    let (status, _) = call(&router, Method::GET, "/api/info", vec![]).await;
    assert_ne!(status, StatusCode::OK);
    let (status, _) = post("/api/workspace/remove", json!({ "id": app })).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn settings_remember_the_workspaces_that_were_opened() {
    let dir = tempfile::tempdir().unwrap();
    let router = bunkai_api::router(
        Arc::new(Service::new()),
        Some(Desktop {
            settings: Some(dir.path().join("config").join("settings.json")),
            ..Desktop::default()
        }),
    );
    let (_, s) = call(&router, Method::GET, "/api/settings", vec![]).await;
    assert_eq!(s["recent_workspaces"], json!([]));

    let one = dir.path().join("one");
    let two = dir.path().join("two");
    for (route, w) in [("create", &one), ("create", &two), ("open", &one)] {
        let body = json!({ "path": w }).to_string().into_bytes();
        let uri = format!("/api/workspace/{route}");
        let (status, _) = call(&router, Method::POST, &uri, body).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (_, s) = call(&router, Method::GET, "/api/settings", vec![]).await;
    let recent: Vec<&str> = s["recent_workspaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(recent.len(), 2);
    assert!(recent[0].ends_with("one") && recent[1].ends_with("two"));

    // a client edits the list; the answer is what was kept
    let edit = json!({ "recent_workspaces": [recent[1], recent[1]], "recent_limit": 1 });
    let (status, kept) = call(
        &router,
        Method::PUT,
        "/api/settings",
        edit.to_string().into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{kept}");
    assert_eq!(kept["recent_workspaces"], json!([recent[1]]));
    let (_, s) = call(&router, Method::GET, "/api/settings", vec![]).await;
    assert_eq!(s, kept);

    // a server without a settings file reports the defaults and refuses to save
    let bare = bunkai_api::router(Arc::new(Service::new()), Some(Desktop::default()));
    let (_, s) = call(&bare, Method::GET, "/api/settings", vec![]).await;
    assert_eq!(s["recent_limit"], 8);
    let (status, _) = call(
        &bare,
        Method::PUT,
        "/api/settings",
        edit.to_string().into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // and it is not offered to browsers at all
    let browser = bunkai_api::router(Arc::new(Service::new()), None);
    let (status, _) = call(&browser, Method::GET, "/api/settings", vec![]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn protections_of_every_library_of_an_apk() {
    let router = bunkai_api::router(Arc::new(Service::new()), None);
    let (status, _) = call(&router, Method::GET, "/api/package/protections", vec![]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let apk = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../samples/android/sample.apk"
    ))
    .unwrap();
    call(&router, Method::POST, "/api/upload?name=a.apk", apk).await;
    let (status, body) = call(&router, Method::GET, "/api/package/protections", vec![]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let libs = body.as_array().unwrap();
    assert_eq!(libs.len(), 1);
    assert_eq!(libs[0]["name"], "lib/x86_64/libgreet.so");
    assert_eq!(libs[0]["abi"], "x86_64");
    assert_eq!(libs[0]["protections"]["format"], "elf");
    assert!(libs[0]["error"].is_null());
}

#[tokio::test]
async fn an_uploaded_script_opens_as_a_source_tree() {
    let router = bunkai_api::router(Arc::new(Service::new()), None);
    let get = |uri: &'static str| call(&router, Method::GET, uri, vec![]);
    let (status, body) = get("/api/target").await;
    assert_eq!((status, &body["kind"]), (StatusCode::OK, &json!("none")));
    assert_eq!(get("/api/sources").await.0, StatusCode::NOT_FOUND);

    let text = "import os\nos.system(input())\n";
    let (status, _) = call(&router, Method::POST, "/api/upload?name=a.py", text.into()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(get("/api/target").await.1["kind"], "sources");
    let tree = get("/api/sources").await.1;
    assert_eq!(
        tree["files"],
        json!([{ "path": "a.py", "kind": "script", "lines": 2 }])
    );
    let file = get("/api/sources/text?path=a.py").await.1;
    assert_eq!(file["text"], text);
    let report = get("/api/vulns").await.1;
    assert_eq!(report["findings"][0]["location"]["span"]["line"], 2);
    assert_eq!(report["revision"], file["revision"]);

    // nothing but the tree can be read, and there is no program
    let (status, _) = get("/api/sources/text?path=../Cargo.toml").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = get("/api/functions").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("source tree"));
}
