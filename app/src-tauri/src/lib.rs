//! Bunkai desktop app: Tauri commands are thin wrappers over bunkai-service,
//! the same API the browser mode reaches over HTTP.

use bunkai_service::{Error, RawOptions, Service};
use serde_json::Value;
use std::sync::Arc;
use tauri::State;

type Svc<'a> = State<'a, Arc<Service>>;
type R = Result<Value, Error>;

async fn blocking<F: FnOnce() -> R + Send + 'static>(f: F) -> R {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| {
            Err(Error {
                kind: bunkai_service::ErrorKind::Internal,
                message: e.to_string(),
            })
        })
}

#[tauri::command]
async fn open_path(svc: Svc<'_>, path: String, raw: Option<RawOptions>) -> R {
    let s = svc.inner().clone();
    blocking(move || s.open_path(&path, &raw.unwrap_or_default())).await
}
#[tauri::command]
async fn open_bytes(svc: Svc<'_>, name: String, data: Vec<u8>, raw: Option<RawOptions>) -> R {
    let s = svc.inner().clone();
    blocking(move || s.open_bytes(&name, data, &raw.unwrap_or_default())).await
}
#[tauri::command]
fn info(svc: Svc<'_>) -> R {
    svc.info()
}
#[tauri::command]
fn functions(svc: Svc<'_>) -> R {
    svc.functions()
}
#[tauri::command]
fn function(svc: Svc<'_>, addr: String) -> R {
    svc.function(&addr)
}
#[tauri::command]
async fn decompile(svc: Svc<'_>, addr: String) -> R {
    let s = svc.inner().clone();
    blocking(move || s.decompile(&addr)).await
}
#[tauri::command]
fn symbols(svc: Svc<'_>) -> R {
    svc.symbols()
}
#[tauri::command]
fn strings(svc: Svc<'_>) -> R {
    svc.strings()
}
#[tauri::command]
fn xrefs(svc: Svc<'_>, addr: String) -> R {
    svc.xrefs(&addr)
}
#[tauri::command]
fn callgraph(svc: Svc<'_>, addr: String) -> R {
    svc.callgraph(&addr)
}
#[tauri::command]
fn hex(svc: Svc<'_>, addr: String, len: Option<usize>) -> R {
    svc.hex(&addr, len)
}
#[tauri::command]
fn resolve(svc: Svc<'_>, q: String) -> R {
    svc.resolve(&q)
}
#[tauri::command]
fn rename(svc: Svc<'_>, addr: String, name: String) -> R {
    svc.rename(&addr, &name)
}
#[tauri::command]
fn set_data_model(svc: Svc<'_>, name: String) -> R {
    svc.set_data_model(&name)
}
#[tauri::command]
fn set_lang(svc: Svc<'_>, name: String) -> R {
    svc.set_lang(&name)
}
#[tauri::command]
fn rename_var(svc: Svc<'_>, addr: String, slot: String, name: String) -> R {
    svc.rename_var(&addr, &slot, &name)
}
#[tauri::command]
fn suggestions(svc: Svc<'_>) -> R {
    svc.suggestions()
}
#[tauri::command]
fn resolve_suggestion(svc: Svc<'_>, addr: String, slot: Option<String>, accept: bool) -> R {
    svc.resolve_suggestion(&addr, slot.as_deref(), accept)
}
#[tauri::command]
fn comment(svc: Svc<'_>, addr: String, comment: String) -> R {
    svc.comment(&addr, &comment)
}
#[tauri::command]
fn project_save(svc: Svc<'_>, path: String) -> R {
    let v = svc.project_export()?;
    std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap()).map_err(|e| Error {
        kind: bunkai_service::ErrorKind::Internal,
        message: e.to_string(),
    })?;
    Ok(serde_json::json!({ "ok": true }))
}
#[tauri::command]
fn project_load(svc: Svc<'_>, path: String) -> R {
    let text = std::fs::read_to_string(&path).map_err(|e| Error {
        kind: bunkai_service::ErrorKind::NotFound,
        message: e.to_string(),
    })?;
    let v: Value = serde_json::from_str(&text).map_err(|e| Error {
        kind: bunkai_service::ErrorKind::BadRequest,
        message: e.to_string(),
    })?;
    svc.project_import(v)
}
/// File passed on the command line (`bunkai-app <file>`), opened at startup.
#[tauri::command]
fn startup_file() -> Option<String> {
    std::env::args().skip(1).find(|a| !a.starts_with('-'))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Arc::new(Service::new()))
        .invoke_handler(tauri::generate_handler![
            open_path,
            open_bytes,
            info,
            functions,
            function,
            decompile,
            symbols,
            strings,
            xrefs,
            callgraph,
            hex,
            resolve,
            rename,
            rename_var,
            set_data_model,
            set_lang,
            comment,
            suggestions,
            resolve_suggestion,
            project_save,
            project_load,
            startup_file
        ])
        .run(tauri::generate_context!())
        .expect("error while running Bunkai");
}
