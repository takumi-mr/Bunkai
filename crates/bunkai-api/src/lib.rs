//! The HTTP API of Bunkai. Browser mode serves it over TCP; the desktop app
//! hands requests of its own URL scheme to the same router (see [`respond`]),
//! so the UI has one client for both. `app/openapi.json` describes it.

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderValue, Method, Request, Response, StatusCode, header},
    response::IntoResponse,
};
use bunkai_service::settings::{self, Settings};
use bunkai_service::types::*;
use bunkai_service::{Error, ErrorKind, RawOptions, Service};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;
use utoipa::{IntoParams, OpenApi, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

/// Largest file that can be uploaded.
const MAX_BODY: usize = 1 << 30;

/// What only the desktop app may offer: access to files by path. A server
/// reachable over the network must not have these.
#[derive(Debug, Clone, Default)]
pub struct Desktop {
    /// file given on the command line
    pub startup_file: Option<String>,
    /// where the app's settings are kept; none: they are not kept, and the API gives the defaults
    pub settings: Option<std::path::PathBuf>,
}

#[derive(Clone)]
struct St {
    svc: Arc<Service>,
    desktop: Arc<Desktop>,
}

#[derive(OpenApi)]
// a fixed version: the crate version changes with every release
#[openapi(info(title = "Bunkai API", version = "1"))]
struct Doc;

// ------------------------------------------------------------------ errors

#[derive(Serialize, ToSchema)]
pub struct ErrorBody {
    pub error: String,
}

struct ApiError(Error);

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let code = match self.0.kind {
            ErrorKind::BadRequest => StatusCode::BAD_REQUEST,
            ErrorKind::NotFound => StatusCode::NOT_FOUND,
            ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            code,
            Json(ErrorBody {
                error: self.0.message,
            }),
        )
            .into_response()
    }
}

type Reply<T> = Result<Json<T>, ApiError>;

fn reply<T>(r: bunkai_service::Result<T>) -> Reply<T> {
    r.map(Json).map_err(ApiError)
}

fn internal(message: impl ToString) -> Error {
    Error {
        kind: ErrorKind::Internal,
        message: message.to_string(),
    }
}

/// Run slow work off the async threads.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> bunkai_service::Result<T> + Send + 'static,
) -> Reply<T> {
    reply(run_blocking(f).await)
}

async fn run_blocking<T: Send + 'static>(
    f: impl FnOnce() -> bunkai_service::Result<T> + Send + 'static,
) -> bunkai_service::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(internal(e)))
}

// ------------------------------------------------------------------ requests

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct HexQuery {
    addr: String,
    len: Option<usize>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct ResolveQuery {
    /// address or name
    q: String,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct SourceQuery {
    /// a file of the open source tree, as `/api/sources` lists it
    path: String,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct VulnQuery {
    /// scan only this function (name or address); default: every function
    target: Option<String>,
    /// hide findings below this confidence (0.0 to 1.0)
    min_confidence: Option<f32>,
    /// keep only this CWE (`134` or `CWE-134`)
    cwe: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct UploadQuery {
    name: Option<String>,
    /// architecture of a headerless file
    arch: Option<String>,
    base: Option<String>,
    big_endian: Option<bool>,
}

#[derive(Deserialize, ToSchema)]
struct FunctionRequest {
    addr: String,
}

#[derive(Deserialize, ToSchema)]
struct RenameRequest {
    addr: String,
    /// empty restores the default name
    name: String,
}

#[derive(Deserialize, ToSchema)]
struct RenameVarRequest {
    addr: String,
    /// stack slot, e.g. `rbp-0x14`
    slot: String,
    name: String,
}

/// A change to a recovered structure. A value left out stays, an empty one is restored.
#[derive(Deserialize, ToSchema)]
struct StructRequest {
    /// a function whose pseudo-C declares the structure
    addr: String,
    /// the structure's current name
    #[serde(rename = "struct")]
    structure: String,
    /// offset of the field to change; left out: the structure itself
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    name: Option<String>,
    /// field type: a C number type or a pointer. Editing preserves the field width.
    #[serde(default, rename = "type")]
    ty: Option<String>,
    /// Add a field at an unused offset. Requires offset, name and type.
    #[serde(default)]
    add: bool,
}

#[derive(Deserialize, ToSchema)]
struct ChoiceRequest {
    name: String,
}

#[derive(Deserialize, ToSchema)]
struct CommentRequest {
    addr: String,
    /// empty deletes the comment
    comment: String,
}

#[derive(Deserialize, ToSchema)]
struct SuggestionRequest {
    addr: String,
    /// set for a stack variable
    slot: Option<String>,
    /// true makes it a user name, false drops it
    accept: bool,
}

#[derive(Deserialize, ToSchema)]
struct OpenPathRequest {
    path: String,
    raw: Option<RawOptions>,
}

#[derive(Deserialize, ToSchema)]
struct PathRequest {
    path: String,
}

#[derive(Deserialize, ToSchema)]
struct PackageSelectRequest {
    /// a DEX file or native library of the package; none for the whole package
    #[schema(required)]
    entry: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct PackageState {
    /// the open Android package (`null` when the file is not an APK)
    #[schema(required)]
    package: Option<PackageInfo>,
}

#[derive(Deserialize, ToSchema)]
struct IdRequest {
    id: String,
}

#[derive(Deserialize, ToSchema)]
struct ReplaceRequest {
    id: String,
    /// the file that takes its place
    path: String,
}

#[derive(Serialize, ToSchema)]
struct StartupFile {
    #[schema(required)]
    path: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct WorkspaceState {
    #[schema(required)]
    workspace: Option<Workspace>,
}

// ------------------------------------------------------------------ handlers

#[utoipa::path(get, path = "/api/info", operation_id = "info",
    responses((status = 200, body = Info), (status = "default", body = ErrorBody)))]
async fn info(State(s): State<St>) -> Reply<Info> {
    blocking(move || s.svc.info()).await
}

/// The protections of every native library of the open APK.
#[utoipa::path(get, path = "/api/package/protections", operation_id = "packageProtections",
    responses((status = 200, body = Vec<LibraryProtections>), (status = "default", body = ErrorBody)))]
async fn package_protections(State(s): State<St>) -> Reply<Vec<LibraryProtections>> {
    reply(s.svc.package_protections())
}

#[utoipa::path(get, path = "/api/protections", operation_id = "protections",
    responses((status = 200, body = Protections), (status = "default", body = ErrorBody)))]
async fn protections(State(s): State<St>) -> Reply<Protections> {
    reply(s.svc.protections())
}

#[utoipa::path(get, path = "/api/pipeline", operation_id = "pipeline",
    responses((status = 200, body = PipelineState), (status = "default", body = ErrorBody)))]
async fn pipeline(State(s): State<St>) -> Reply<PipelineState> {
    Ok(Json(s.svc.pipeline()))
}

#[utoipa::path(post, path = "/api/pipeline/cancel", operation_id = "cancelPipeline",
    responses((status = 200, body = PipelineState), (status = "default", body = ErrorBody)))]
async fn cancel_pipeline(State(s): State<St>) -> Reply<PipelineState> {
    Ok(Json(s.svc.cancel()))
}

#[utoipa::path(get, path = "/api/functions", operation_id = "functions",
    responses((status = 200, body = Vec<FuncSummary>), (status = "default", body = ErrorBody)))]
async fn functions(State(s): State<St>) -> Reply<Vec<FuncSummary>> {
    reply(s.svc.functions())
}

#[utoipa::path(get, path = "/api/function/{addr}", operation_id = "function",
    params(("addr" = String, Path)),
    responses((status = 200, body = Func), (status = "default", body = ErrorBody)))]
async fn function(State(s): State<St>, Path(addr): Path<String>) -> Reply<Func> {
    reply(s.svc.function(&addr))
}

#[utoipa::path(get, path = "/api/decompile/{addr}", operation_id = "decompile",
    params(("addr" = String, Path)),
    responses((status = 200, body = Decompiled), (status = "default", body = ErrorBody)))]
async fn decompile(State(s): State<St>, Path(addr): Path<String>) -> Reply<Decompiled> {
    blocking(move || s.svc.decompile(&addr)).await
}

/// Which kind of target is open. The routes for functions, addresses and symbols need a
/// program; `/api/sources` needs a source tree.
#[utoipa::path(get, path = "/api/target", operation_id = "target",
    responses((status = 200, body = TargetInfo)))]
async fn target(State(s): State<St>) -> Json<TargetInfo> {
    Json(s.svc.target())
}

/// The files of the open source tree.
#[utoipa::path(get, path = "/api/sources", operation_id = "sources",
    responses((status = 200, body = SourceTree), (status = "default", body = ErrorBody)))]
async fn sources(State(s): State<St>) -> Reply<SourceTree> {
    reply(s.svc.sources())
}

/// The text of a file of the open source tree.
#[utoipa::path(get, path = "/api/sources/text", operation_id = "sourceText", params(SourceQuery),
    responses((status = 200, body = SourceText), (status = "default", body = ErrorBody)))]
async fn source_text(State(s): State<St>, Query(q): Query<SourceQuery>) -> Reply<SourceText> {
    reply(s.svc.source_text(&q.path))
}

#[utoipa::path(get, path = "/api/vulns", operation_id = "vulns", params(VulnQuery),
    responses((status = 200, body = VulnReport), (status = "default", body = ErrorBody)))]
async fn vulns(State(s): State<St>, Query(q): Query<VulnQuery>) -> Reply<VulnReport> {
    blocking(move || {
        s.svc
            .vulns(q.target.as_deref(), q.min_confidence, q.cwe.as_deref())
    })
    .await
}

/// The same scan as an OASIS SARIF 2.1.0 document.
#[utoipa::path(get, path = "/api/vulns/sarif", operation_id = "vulns_sarif", params(VulnQuery),
    responses((status = 200, body = serde_json::Value), (status = "default", body = ErrorBody)))]
async fn vulns_sarif(State(s): State<St>, Query(q): Query<VulnQuery>) -> Reply<serde_json::Value> {
    blocking(move || {
        s.svc
            .vulns_sarif(q.target.as_deref(), q.min_confidence, q.cwe.as_deref())
    })
    .await
}

#[utoipa::path(get, path = "/api/symbols", operation_id = "symbols",
    responses((status = 200, body = Symbols), (status = "default", body = ErrorBody)))]
async fn symbols(State(s): State<St>) -> Reply<Symbols> {
    reply(s.svc.symbols())
}

#[utoipa::path(get, path = "/api/strings", operation_id = "strings",
    responses((status = 200, body = Vec<StringEntry>), (status = "default", body = ErrorBody)))]
async fn strings(State(s): State<St>) -> Reply<Vec<StringEntry>> {
    reply(s.svc.strings())
}

#[utoipa::path(get, path = "/api/xrefs/{addr}", operation_id = "xrefs",
    params(("addr" = String, Path)),
    responses((status = 200, body = Xrefs), (status = "default", body = ErrorBody)))]
async fn xrefs(State(s): State<St>, Path(addr): Path<String>) -> Reply<Xrefs> {
    reply(s.svc.xrefs(&addr))
}

#[utoipa::path(get, path = "/api/callgraph/{addr}", operation_id = "callgraph",
    params(("addr" = String, Path)),
    responses((status = 200, body = CallGraph), (status = "default", body = ErrorBody)))]
async fn callgraph(State(s): State<St>, Path(addr): Path<String>) -> Reply<CallGraph> {
    reply(s.svc.callgraph(&addr))
}

#[utoipa::path(get, path = "/api/hex", operation_id = "hex", params(HexQuery),
    responses((status = 200, body = HexDump), (status = "default", body = ErrorBody)))]
async fn hex(State(s): State<St>, Query(q): Query<HexQuery>) -> Reply<HexDump> {
    reply(s.svc.hex(&q.addr, q.len))
}

#[utoipa::path(get, path = "/api/image", operation_id = "image",
    responses((status = 200, body = Image), (status = "default", body = ErrorBody)))]
async fn image(State(s): State<St>) -> Reply<Image> {
    blocking(move || s.svc.image()).await
}

#[utoipa::path(get, path = "/api/resolve", operation_id = "resolve", params(ResolveQuery),
    responses((status = 200, body = Resolved), (status = "default", body = ErrorBody)))]
async fn resolve(State(s): State<St>, Query(q): Query<ResolveQuery>) -> Reply<Resolved> {
    reply(s.svc.resolve(&q.q))
}

#[utoipa::path(post, path = "/api/function/define", operation_id = "defineFunction",
    request_body = FunctionRequest,
    responses((status = 200, body = FunctionEdited), (status = "default", body = ErrorBody)))]
async fn define_function(
    State(s): State<St>,
    Json(r): Json<FunctionRequest>,
) -> Reply<FunctionEdited> {
    blocking(move || s.svc.define_function(&r.addr)).await
}

#[utoipa::path(post, path = "/api/function/undefine", operation_id = "undefineFunction",
    request_body = FunctionRequest,
    responses((status = 200, body = FunctionEdited), (status = "default", body = ErrorBody)))]
async fn undefine_function(
    State(s): State<St>,
    Json(r): Json<FunctionRequest>,
) -> Reply<FunctionEdited> {
    blocking(move || s.svc.undefine_function(&r.addr)).await
}

#[utoipa::path(post, path = "/api/rename", operation_id = "rename", request_body = RenameRequest,
    responses((status = 200, body = Ack), (status = "default", body = ErrorBody)))]
async fn rename(State(s): State<St>, Json(r): Json<RenameRequest>) -> Reply<Ack> {
    reply(s.svc.rename(&r.addr, &r.name))
}

#[utoipa::path(post, path = "/api/rename_var", operation_id = "renameVar",
    request_body = RenameVarRequest,
    responses((status = 200, body = Ack), (status = "default", body = ErrorBody)))]
async fn rename_var(State(s): State<St>, Json(r): Json<RenameVarRequest>) -> Reply<Ack> {
    reply(s.svc.rename_var(&r.addr, &r.slot, &r.name))
}

#[utoipa::path(post, path = "/api/struct", operation_id = "editStruct", request_body = StructRequest,
    responses((status = 200, body = Ack), (status = "default", body = ErrorBody)))]
async fn edit_struct(State(s): State<St>, Json(r): Json<StructRequest>) -> Reply<Ack> {
    blocking(move || {
        if r.add {
            let (Some(offset), Some(name), Some(ty)) =
                (r.offset, r.name.as_deref(), r.ty.as_deref())
            else {
                return Err(Error {
                    kind: ErrorKind::BadRequest,
                    message: "adding a field requires an offset, name and type".into(),
                });
            };
            return s
                .svc
                .add_struct_field(&r.addr, &r.structure, offset, name, ty);
        }
        s.svc.edit_struct(
            &r.addr,
            &r.structure,
            r.offset,
            r.name.as_deref(),
            r.ty.as_deref(),
        )
    })
    .await
}

#[utoipa::path(post, path = "/api/comment", operation_id = "comment", request_body = CommentRequest,
    responses((status = 200, body = Ack), (status = "default", body = ErrorBody)))]
async fn comment(State(s): State<St>, Json(r): Json<CommentRequest>) -> Reply<Ack> {
    reply(s.svc.comment(&r.addr, &r.comment))
}

/// How decompiled integer types are spelled: auto, fixed, lp64, llp64, ilp32, ip16l32.
#[utoipa::path(post, path = "/api/data_model", operation_id = "setDataModel",
    request_body = ChoiceRequest,
    responses((status = 200, body = Ack), (status = "default", body = ErrorBody)))]
async fn data_model(State(s): State<St>, Json(r): Json<ChoiceRequest>) -> Reply<Ack> {
    reply(s.svc.set_data_model(&r.name))
}

/// Source language profile: auto, or an id from `Decompiled.langs`.
#[utoipa::path(post, path = "/api/lang", operation_id = "setLang", request_body = ChoiceRequest,
    responses((status = 200, body = Ack), (status = "default", body = ErrorBody)))]
async fn lang(State(s): State<St>, Json(r): Json<ChoiceRequest>) -> Reply<Ack> {
    reply(s.svc.set_lang(&r.name))
}

#[utoipa::path(get, path = "/api/suggestions", operation_id = "suggestions",
    responses((status = 200, body = Suggestions), (status = "default", body = ErrorBody)))]
async fn suggestions(State(s): State<St>) -> Reply<Suggestions> {
    reply(s.svc.suggestions())
}

#[utoipa::path(post, path = "/api/suggestion", operation_id = "resolveSuggestion",
    request_body = SuggestionRequest,
    responses((status = 200, body = Ack), (status = "default", body = ErrorBody)))]
async fn suggestion(State(s): State<St>, Json(r): Json<SuggestionRequest>) -> Reply<Ack> {
    reply(
        s.svc
            .resolve_suggestion(&r.addr, r.slot.as_deref(), r.accept),
    )
}

/// The annotations (names, comments) of the open file, as a download.
#[utoipa::path(get, path = "/api/project", operation_id = "exportAnnotations",
    responses((status = 200, body = Object), (status = "default", body = ErrorBody)))]
async fn export_annotations(State(s): State<St>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"project.bunkai.json\"",
        )],
        reply(s.svc.project_export()),
    )
}

#[utoipa::path(post, path = "/api/project", operation_id = "importAnnotations",
    request_body = Object,
    responses((status = 200, body = Ack), (status = "default", body = ErrorBody)))]
async fn import_annotations(State(s): State<St>, Json(v): Json<Value>) -> Reply<Ack> {
    reply(s.svc.project_import(v))
}

/// The open Android package: its entries and decoded manifest.
#[utoipa::path(get, path = "/api/package", operation_id = "package",
    responses((status = 200, body = PackageState)))]
async fn package(State(s): State<St>) -> Json<PackageState> {
    Json(PackageState {
        package: s.svc.package(),
    })
}

/// Analyse a part of the open package: a DEX file, a native library, or all of it.
#[utoipa::path(post, path = "/api/package/select", operation_id = "selectPackageEntry",
    request_body = PackageSelectRequest,
    responses((status = 200, body = Opened), (status = "default", body = ErrorBody)))]
async fn package_select(State(s): State<St>, Json(r): Json<PackageSelectRequest>) -> Reply<Opened> {
    blocking(move || s.svc.package_select(r.entry.as_deref())).await
}

/// Analyse the file sent as the request body.
#[utoipa::path(post, path = "/api/upload", operation_id = "upload", params(UploadQuery),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses((status = 200, body = Opened), (status = "default", body = ErrorBody)))]
async fn upload(State(s): State<St>, Query(q): Query<UploadQuery>, body: Bytes) -> Reply<Opened> {
    let name = q.name.unwrap_or_else(|| "upload.bin".into());
    let raw = RawOptions {
        arch: q.arch,
        base: q.base,
        big_endian: q.big_endian.unwrap_or(false),
    };
    blocking(move || s.svc.open_bytes(&name, body.to_vec(), &raw)).await
}

/// Desktop only: analyse a file (or project) on disk.
#[utoipa::path(post, path = "/api/open_path", operation_id = "openPath",
    request_body = OpenPathRequest,
    responses((status = 200, body = Opened), (status = "default", body = ErrorBody)))]
async fn open_path(State(s): State<St>, Json(r): Json<OpenPathRequest>) -> Reply<Opened> {
    blocking(move || s.svc.open_path(&r.path, &r.raw.unwrap_or_default())).await
}

/// Desktop only: write the annotations to a file.
#[utoipa::path(post, path = "/api/project_save", operation_id = "saveAnnotations",
    request_body = PathRequest,
    responses((status = 200, body = Ack), (status = "default", body = ErrorBody)))]
async fn project_save(State(s): State<St>, Json(r): Json<PathRequest>) -> Reply<Ack> {
    reply(s.svc.project_export().and_then(|v| {
        let text = serde_json::to_string_pretty(&v).map_err(internal)?;
        std::fs::write(&r.path, text).map_err(internal)?;
        Ok(Ack { ok: true })
    }))
}

/// Desktop only: read annotations from a file.
#[utoipa::path(post, path = "/api/project_load", operation_id = "loadAnnotations",
    request_body = PathRequest,
    responses((status = 200, body = Ack), (status = "default", body = ErrorBody)))]
async fn project_load(State(s): State<St>, Json(r): Json<PathRequest>) -> Reply<Ack> {
    let read = || {
        let text = std::fs::read_to_string(&r.path).map_err(|e| Error {
            kind: ErrorKind::NotFound,
            message: e.to_string(),
        })?;
        serde_json::from_str(&text).map_err(|e| Error {
            kind: ErrorKind::BadRequest,
            message: e.to_string(),
        })
    };
    reply(read().and_then(|v| s.svc.project_import(v)))
}

/// Desktop only: the open workspace (`null` when there is none).
#[utoipa::path(get, path = "/api/workspace", operation_id = "workspace",
    responses((status = 200, body = WorkspaceState)))]
async fn workspace(State(s): State<St>) -> Json<WorkspaceState> {
    Json(WorkspaceState {
        workspace: s.svc.workspace(),
    })
}

/// Desktop only: make a directory a new workspace and open it.
#[utoipa::path(post, path = "/api/workspace/create", operation_id = "createWorkspace",
    request_body = PathRequest,
    responses((status = 200, body = Workspace), (status = "default", body = ErrorBody)))]
async fn workspace_create(State(s): State<St>, Json(r): Json<PathRequest>) -> Reply<Workspace> {
    let s2 = s.clone();
    let w = run_blocking(move || s.svc.workspace_create(&r.path)).await;
    remembered(&s2, w)
}

/// Desktop only: open an existing workspace and its main binary.
#[utoipa::path(post, path = "/api/workspace/open", operation_id = "openWorkspace",
    request_body = PathRequest,
    responses((status = 200, body = Workspace), (status = "default", body = ErrorBody)))]
async fn workspace_open(State(s): State<St>, Json(r): Json<PathRequest>) -> Reply<Workspace> {
    let s2 = s.clone();
    let w = run_blocking(move || s.svc.workspace_open(&r.path)).await;
    remembered(&s2, w)
}

/// Keep a workspace that was entered at the front of the recent list.
fn remembered(s: &St, w: bunkai_service::Result<Workspace>) -> Reply<Workspace> {
    if let (Ok(w), Some(path)) = (&w, &s.desktop.settings) {
        let mut settings = settings::load(path);
        settings.remember(&w.path);
        // a settings file that cannot be written must not stop the workspace from opening
        let _ = settings::save(path, settings);
    }
    reply(w)
}

/// Desktop only: the app's settings.
#[utoipa::path(get, path = "/api/settings", operation_id = "settings",
    responses((status = 200, body = Settings)))]
async fn get_settings(State(s): State<St>) -> Json<Settings> {
    Json(match &s.desktop.settings {
        Some(path) => settings::load(path),
        None => Settings::default(),
    })
}

/// Desktop only: replace the app's settings. The answer is what was kept.
#[utoipa::path(put, path = "/api/settings", operation_id = "saveSettings",
    request_body = Settings,
    responses((status = 200, body = Settings), (status = "default", body = ErrorBody)))]
async fn put_settings(State(s): State<St>, Json(r): Json<Settings>) -> Reply<Settings> {
    match &s.desktop.settings {
        Some(path) => reply(settings::save(path, r)),
        None => reply(Err(Error {
            kind: ErrorKind::BadRequest,
            message: "this app keeps no settings file".into(),
        })),
    }
}

/// Desktop only: take a file out of the open workspace.
#[utoipa::path(post, path = "/api/workspace/remove", operation_id = "removeFromWorkspace",
    request_body = IdRequest,
    responses((status = 200, body = Workspace), (status = "default", body = ErrorBody)))]
async fn workspace_remove(State(s): State<St>, Json(r): Json<IdRequest>) -> Reply<Workspace> {
    blocking(move || s.svc.workspace_remove(&r.id)).await
}

/// Desktop only: put a new version of a workspace file in its place.
#[utoipa::path(post, path = "/api/workspace/replace", operation_id = "replaceInWorkspace",
    request_body = ReplaceRequest,
    responses((status = 200, body = Workspace), (status = "default", body = ErrorBody)))]
async fn workspace_replace(State(s): State<St>, Json(r): Json<ReplaceRequest>) -> Reply<Workspace> {
    blocking(move || s.svc.workspace_replace(&r.id, &r.path)).await
}

/// Desktop only: open another file of the open workspace.
#[utoipa::path(post, path = "/api/workspace/select", operation_id = "selectWorkspaceFile",
    request_body = IdRequest,
    responses((status = 200, body = Workspace), (status = "default", body = ErrorBody)))]
async fn workspace_select(State(s): State<St>, Json(r): Json<IdRequest>) -> Reply<Workspace> {
    blocking(move || s.svc.workspace_select(&r.id)).await
}

/// Desktop only: copy a file into the open workspace and analyse it.
#[utoipa::path(post, path = "/api/workspace/add", operation_id = "addToWorkspace",
    request_body = OpenPathRequest,
    responses((status = 200, body = Workspace), (status = "default", body = ErrorBody)))]
async fn workspace_add(State(s): State<St>, Json(r): Json<OpenPathRequest>) -> Reply<Workspace> {
    blocking(move || s.svc.workspace_add(&r.path, &r.raw.unwrap_or_default())).await
}

/// Desktop only: the file given on the command line (`bunkai-app <file>`).
#[utoipa::path(get, path = "/api/startup_file", operation_id = "startupFile",
    responses((status = 200, body = StartupFile)))]
async fn startup_file(State(s): State<St>) -> Json<StartupFile> {
    Json(StartupFile {
        path: s.desktop.startup_file.clone(),
    })
}

// ------------------------------------------------------------------ router

fn routes(desktop: bool) -> OpenApiRouter<St> {
    let router = OpenApiRouter::with_openapi(Doc::openapi())
        .routes(routes!(info))
        .routes(routes!(functions))
        .routes(routes!(function))
        .routes(routes!(decompile))
        .routes(routes!(protections))
        .routes(routes!(package_protections))
        .routes(routes!(pipeline))
        .routes(routes!(cancel_pipeline))
        .routes(routes!(define_function))
        .routes(routes!(undefine_function))
        .routes(routes!(target))
        .routes(routes!(sources))
        .routes(routes!(source_text))
        .routes(routes!(vulns))
        .routes(routes!(vulns_sarif))
        .routes(routes!(symbols))
        .routes(routes!(strings))
        .routes(routes!(xrefs))
        .routes(routes!(callgraph))
        .routes(routes!(hex))
        .routes(routes!(image))
        .routes(routes!(resolve))
        .routes(routes!(rename))
        .routes(routes!(rename_var))
        .routes(routes!(edit_struct))
        .routes(routes!(comment))
        .routes(routes!(data_model))
        .routes(routes!(lang))
        .routes(routes!(suggestions))
        .routes(routes!(suggestion))
        .routes(routes!(export_annotations, import_annotations))
        .routes(routes!(package))
        .routes(routes!(package_select))
        .routes(routes!(upload));
    if !desktop {
        return router;
    }
    router
        .routes(routes!(open_path))
        .routes(routes!(project_save))
        .routes(routes!(project_load))
        .routes(routes!(startup_file))
        .routes(routes!(workspace))
        .routes(routes!(workspace_create))
        .routes(routes!(workspace_open))
        .routes(routes!(workspace_add))
        .routes(routes!(workspace_select))
        .routes(routes!(workspace_remove))
        .routes(routes!(workspace_replace))
        .routes(routes!(get_settings, put_settings))
}

/// The `/api/...` routes. `desktop` adds the ones that read and write files by path.
pub fn router(svc: Arc<Service>, desktop: Option<Desktop>) -> Router {
    let (router, _) = routes(desktop.is_some()).split_for_parts();
    router
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(St {
            svc,
            desktop: Arc::new(desktop.unwrap_or_default()),
        })
}

/// The OpenAPI document of every route, as committed in `app/openapi.json`.
pub fn openapi_json() -> String {
    let (_, doc) = routes(true).split_for_parts();
    let mut text = doc.to_pretty_json().expect("serializable document");
    text.push('\n');
    text
}

/// Answer one request without a network, for the desktop app's URL scheme.
/// Its page has another origin than the scheme, hence the CORS headers; only
/// the app's own webview can reach the scheme.
pub async fn respond(router: Router, request: Request<Vec<u8>>) -> Response<Vec<u8>> {
    let mut response = if request.method() == Method::OPTIONS {
        let mut preflight = Response::new(Vec::new());
        *preflight.status_mut() = StatusCode::NO_CONTENT;
        let headers = preflight.headers_mut();
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("content-type"),
        );
        preflight
    } else {
        let answer = match router.oneshot(request.map(Body::from)).await {
            Ok(answer) => answer,
            Err(never) => match never {},
        };
        let (parts, body) = answer.into_parts();
        match axum::body::to_bytes(body, usize::MAX).await {
            Ok(bytes) => Response::from_parts(parts, bytes.to_vec()),
            Err(e) => {
                let mut failed = Response::new(e.to_string().into_bytes());
                *failed.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                failed
            }
        }
    };
    response.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response
}
