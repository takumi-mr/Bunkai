//! Browser mode: serves the React UI (app/dist, embedded at build time) and
//! exposes the API of bunkai-api over HTTP.

use anyhow::Result;
use axum::{
    Router,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use bunkai_service::{RawOptions, Service};
use rust_embed::Embed;
use std::sync::Arc;

#[derive(Embed)]
#[folder = "../../app/dist"]
#[allow_missing = true]
struct Assets;

pub async fn run(
    file: Option<String>,
    raw: RawOptions,
    host: String,
    port: u16,
    open: bool,
) -> Result<()> {
    let svc = Arc::new(Service::with_background_decompile());
    if let Some(f) = file {
        eprintln!("[*] analyzing {f} ...");
        let t = std::time::Instant::now();
        let s = svc.clone();
        let summary = tokio::task::spawn_blocking(move || s.open_path(&f, &raw)).await??;
        eprintln!("[*] {} functions ({:.2?})", summary.functions, t.elapsed());
    }

    let app = Router::new()
        .merge(bunkai_api::router(svc, None))
        .fallback(static_file);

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
