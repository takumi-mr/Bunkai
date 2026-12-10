//! Browser mode: serves the React UI (app/dist, embedded at build time) and
//! exposes bunkai-service over a small JSON HTTP API.

use anyhow::Result;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bunkai_service::{ErrorKind, RawOptions, Service};
use rust_embed::Embed;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

#[derive(Embed)]
#[folder = "../../app/dist"]
#[allow_missing = true]
struct Assets;

type St = Arc<Service>;

fn reply(r: bunkai_service::Result<Value>) -> Response {
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            let code = match e.kind {
                ErrorKind::BadRequest => StatusCode::BAD_REQUEST,
                ErrorKind::NotFound => StatusCode::NOT_FOUND,
                ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (code, Json(serde_json::json!({ "error": e.message }))).into_response()
        }
    }
}

pub async fn run(
    file: Option<String>,
    raw: RawOptions,
    host: String,
    port: u16,
    open: bool,
) -> Result<()> {
    let svc: St = Arc::new(Service::new());
    if let Some(f) = file {
        eprintln!("[*] analyzing {f} ...");
        let t = std::time::Instant::now();
        let s = svc.clone();
        let summary = tokio::task::spawn_blocking(move || s.open_path(&f, &raw)).await??;
        eprintln!(
            "[*] {} functions ({:.2?})",
            summary["functions"],
            t.elapsed()
        );
    }

    let api = Router::new()
        .route("/info", get(|State(s): State<St>| async move { reply(s.info()) }))
        .route("/functions", get(|State(s): State<St>| async move { reply(s.functions()) }))
        .route("/function/{addr}", get(|State(s): State<St>, Path(a): Path<String>| async move { reply(s.function(&a)) }))
        .route("/symbols", get(|State(s): State<St>| async move { reply(s.symbols()) }))
        .route("/strings", get(|State(s): State<St>| async move { reply(s.strings()) }))
        .route("/xrefs/{addr}", get(|State(s): State<St>, Path(a): Path<String>| async move { reply(s.xrefs(&a)) }))
        .route("/callgraph/{addr}", get(|State(s): State<St>, Path(a): Path<String>| async move { reply(s.callgraph(&a)) }))
        .route("/hex", get(|State(s): State<St>, Query(q): Query<HexQ>| async move { reply(s.hex(&q.addr, q.len)) }))
        .route("/resolve", get(|State(s): State<St>, Query(q): Query<ResolveQ>| async move { reply(s.resolve(&q.q)) }))
        .route("/rename", post(|State(s): State<St>, Json(r): Json<RenameReq>| async move { reply(s.rename(&r.addr, &r.name)) }))
        .route("/data_model", post(|State(s): State<St>, Json(r): Json<DataModelReq>| async move { reply(s.set_data_model(&r.name)) }))
        .route("/lang", post(|State(s): State<St>, Json(r): Json<DataModelReq>| async move { reply(s.set_lang(&r.name)) }))
        .route("/rename_var", post(|State(s): State<St>, Json(r): Json<RenameVarReq>| async move { reply(s.rename_var(&r.addr, &r.slot, &r.name)) }))
        .route(
            "/decompile/{addr}",
            get(|State(s): State<St>, Path(a): Path<String>| async move {
                match tokio::task::spawn_blocking(move || s.decompile(&a)).await {
                    Ok(r) => reply(r),
                    Err(e) => reply(Err(bunkai_service::Error { kind: ErrorKind::Internal, message: e.to_string() })),
                }
            }),
        )
        .route("/suggestions", get(|State(s): State<St>| async move { reply(s.suggestions()) }))
        .route("/suggestion", post(|State(s): State<St>, Json(r): Json<SuggestionReq>| async move { reply(s.resolve_suggestion(&r.addr, r.slot.as_deref(), r.accept)) }))
        .route("/comment", post(|State(s): State<St>, Json(r): Json<CommentReq>| async move { reply(s.comment(&r.addr, &r.comment)) }))
        .route(
            "/project",
            get(|State(s): State<St>| async move {
                let mut r = reply(s.project_export());
                r.headers_mut().insert(header::CONTENT_DISPOSITION, "attachment; filename=\"project.bunkai.json\"".parse().unwrap());
                r
            })
            .post(|State(s): State<St>, Json(v): Json<Value>| async move { reply(s.project_import(v)) }),
        )
        .route("/upload", post(upload));

    let app = Router::new()
        .nest("/api", api)
        .fallback(static_file)
        .layer(DefaultBodyLimit::max(1 << 30))
        .with_state(svc);

    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    let url = format!("http://{addr}/");
    eprintln!("[*] Bunkai UI: {url}");
    if Assets::get("index.html").is_none() {
        eprintln!("[!] UI assets were not embedded: run `bun run build` in app/ and rebuild");
    }
    if open {
        open_browser(&url);
    }
    axum::serve(listener, app).await?;
    Ok(())
}

async fn static_file(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    match Assets::get(path).or_else(|| Assets::get("index.html")) {
        Some(f) => {
            let mime = mime_guess::from_path(if Assets::get(path).is_some() {
                path
            } else {
                "index.html"
            })
            .first_or_octet_stream();
            (
                [(header::CONTENT_TYPE, mime.as_ref().to_string())],
                f.data.into_owned(),
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "UI not built").into_response(),
    }
}

fn open_browser(url: &str) {
    let r = if cfg!(target_os = "windows") {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if let Err(e) = r {
        eprintln!("[!] could not open browser: {e}");
    }
}

#[derive(Deserialize)]
struct HexQ {
    addr: String,
    len: Option<usize>,
}
#[derive(Deserialize)]
struct ResolveQ {
    q: String,
}
#[derive(Deserialize)]
struct SuggestionReq {
    addr: String,
    slot: Option<String>,
    accept: bool,
}
#[derive(Deserialize)]
struct RenameReq {
    addr: String,
    name: String,
}
#[derive(Deserialize)]
struct DataModelReq {
    name: String,
}
#[derive(Deserialize)]
struct RenameVarReq {
    addr: String,
    slot: String,
    name: String,
}
#[derive(Deserialize)]
struct CommentReq {
    addr: String,
    comment: String,
}
#[derive(Deserialize)]
struct UploadQ {
    name: Option<String>,
    arch: Option<String>,
    base: Option<String>,
    big_endian: Option<String>,
}

async fn upload(State(s): State<St>, Query(q): Query<UploadQ>, body: Bytes) -> Response {
    let name = q.name.unwrap_or_else(|| "upload.bin".into());
    let data = body.to_vec();
    let raw = RawOptions {
        arch: q.arch,
        base: q.base,
        big_endian: q.big_endian.as_deref() == Some("true"),
    };
    match tokio::task::spawn_blocking(move || s.open_bytes(&name, data, &raw)).await {
        Ok(r) => reply(r),
        Err(e) => reply(Err(bunkai_service::Error {
            kind: ErrorKind::Internal,
            message: e.to_string(),
        })),
    }
}
