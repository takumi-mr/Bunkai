//! Local HTTP server: JSON API + embedded single-page GUI.

use crate::{analyze_file, load_options, parse_addr};
use anyhow::Result;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use kaiseki_core::{Binary, Function, LoadOptions, Program, XrefKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

const INDEX_HTML: &str = include_str!("../ui/index.html");

#[derive(Default, Serialize, Deserialize)]
struct Annotations {
    #[serde(default)]
    names: BTreeMap<u64, String>,
    #[serde(default)]
    comments: BTreeMap<u64, String>,
}

struct Session {
    prog: Program,
    ann: Annotations,
    /// where annotations are persisted (`<file>.kaiseki.json`); None for uploads
    sidecar: Option<PathBuf>,
}

impl Session {
    fn new(prog: Program, sidecar: Option<PathBuf>) -> Session {
        let ann = sidecar
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Session { prog, ann, sidecar }
    }

    fn name_of(&self, a: u64) -> Option<String> {
        self.ann.names.get(&a).cloned().or_else(|| self.prog.labels.get(&a).cloned())
    }

    fn func_name(&self, f: &Function) -> String {
        self.ann.names.get(&f.addr).cloned().unwrap_or_else(|| f.name.clone())
    }

    fn save(&self) -> std::io::Result<()> {
        if let Some(p) = &self.sidecar {
            std::fs::write(p, serde_json::to_string_pretty(&self.ann).unwrap())?;
        }
        Ok(())
    }
}

type AppState = Arc<RwLock<Option<Session>>>;

fn h(a: u64) -> String {
    format!("0x{a:x}")
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

macro_rules! session {
    ($st:expr) => {{
        match $st.read() {
            Ok(g) => g,
            Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"),
        }
    }};
}
macro_rules! need {
    ($g:expr) => {
        match $g.as_ref() {
            Some(s) => s,
            None => return err(StatusCode::NOT_FOUND, "no file loaded"),
        }
    };
}

pub async fn run(file: Option<String>, opts: LoadOptions, host: String, port: u16, open: bool) -> Result<()> {
    let state: AppState = Arc::new(RwLock::new(None));
    if let Some(f) = file {
        eprintln!("[*] analyzing {f} ...");
        let t = std::time::Instant::now();
        let prog = analyze_file(&f, &opts)?;
        eprintln!("[*] {} functions, {} strings ({:.2?})", prog.functions.len(), prog.strings.len(), t.elapsed());
        let sidecar = PathBuf::from(format!("{f}.kaiseki.json"));
        *state.write().unwrap() = Some(Session::new(prog, Some(sidecar)));
    }

    let app = Router::new()
        .route("/", get(|| async { Html(INDEX_HTML) }))
        .route("/api/info", get(info))
        .route("/api/functions", get(functions))
        .route("/api/function/{addr}", get(function))
        .route("/api/symbols", get(symbols))
        .route("/api/strings", get(strings))
        .route("/api/xrefs/{addr}", get(xrefs))
        .route("/api/hex", get(hex))
        .route("/api/resolve", get(resolve))
        .route("/api/callgraph/{addr}", get(callgraph))
        .route("/api/rename", post(rename))
        .route("/api/comment", post(comment))
        .route("/api/project", get(project_export).post(project_import))
        .route("/api/upload", post(upload))
        .layer(DefaultBodyLimit::max(1 << 30))
        .with_state(state);

    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    let url = format!("http://{addr}/");
    eprintln!("[*] Kaiseki UI: {url}");
    if open {
        open_browser(&url);
    }
    axum::serve(listener, app).await?;
    Ok(())
}

fn open_browser(url: &str) {
    let r = if cfg!(target_os = "windows") {
        std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if let Err(e) = r {
        eprintln!("[!] could not open browser: {e}");
    }
}

// ------------------------------------------------------------------ handlers

async fn info(State(st): State<AppState>) -> Response {
    let g = session!(st);
    let s = need!(g);
    let p = &s.prog;
    let i = &p.bin.info;
    Json(json!({
        "path": i.path, "format": i.format, "arch": i.arch, "bits": i.bits, "endian": i.endian,
        "entry": h(i.entry), "base": h(i.base), "file_size": i.file_size, "libraries": i.libraries,
        "persistent": s.sidecar.is_some(),
        "counts": { "functions": p.functions.len(), "imports": p.bin.imports.len(), "exports": p.bin.exports.len(),
                    "symbols": p.bin.symbols.len(), "strings": p.strings.len() },
        "sections": p.bin.sections.iter().map(|s| json!({
            "name": s.name, "addr": h(s.addr), "size": s.size, "offset": h(s.file_offset), "file_size": s.file_size,
            "perm": format!("{}{}{}", if s.read {'r'} else {'-'}, if s.write {'w'} else {'-'}, if s.exec {'x'} else {'-'}),
        })).collect::<Vec<_>>(),
    }))
    .into_response()
}

async fn functions(State(st): State<AppState>) -> Response {
    let g = session!(st);
    let s = need!(g);
    let v: Vec<Value> = s
        .prog
        .functions
        .values()
        .map(|f| {
            json!({
                "addr": h(f.addr), "name": s.func_name(f), "size": f.size, "blocks": f.blocks.len(),
                "insns": f.insn_count(), "thunk": f.thunk_of,
                "xrefs": s.prog.xrefs_to.get(&f.addr).map(|v| v.len()).unwrap_or(0),
            })
        })
        .collect();
    Json(v).into_response()
}

async fn function(State(st): State<AppState>, Path(addr): Path<String>) -> Response {
    let g = session!(st);
    let s = need!(g);
    let Some(a) = parse_addr(&addr) else { return err(StatusCode::BAD_REQUEST, "bad address") };
    let Some(f) = s.prog.function_containing(a) else { return err(StatusCode::NOT_FOUND, format!("no function at {addr}")) };
    let name_of = |x: u64| s.name_of(x);
    let blocks: Vec<Value> = f
        .blocks
        .iter()
        .map(|b| {
            json!({
                "start": h(b.start), "end": h(b.end),
                "succs": b.succs.iter().map(|x| h(*x)).collect::<Vec<_>>(),
                "insns": b.insns.iter().map(|i| json!({
                    "a": h(i.addr),
                    "b": i.bytes.iter().map(|x| format!("{x:02x}")).collect::<String>(),
                    "m": i.mnemonic, "o": i.op_str, "f": i.flow,
                    "t": i.target.map(h),
                    "tn": i.target.and_then(|t| s.name_of(t)),
                    "lbl": if i.addr != f.addr { s.ann.names.get(&i.addr).cloned() } else { None },
                    "ac": s.prog.auto_comment_with(i, &name_of),
                    "c": s.ann.comments.get(&i.addr),
                    "x": s.prog.xrefs_to.get(&i.addr).map(|v| v.len()).unwrap_or(0),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let callers: Vec<Value> = s
        .prog
        .xrefs_to
        .get(&f.addr)
        .into_iter()
        .flatten()
        .filter(|x| x.kind == XrefKind::Call)
        .filter_map(|x| x.func)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(|c| json!({ "addr": h(c), "name": s.name_of(c) }))
        .collect();
    let callees: Vec<Value> = f.calls.iter().map(|c| json!({ "addr": h(*c), "name": s.name_of(*c) })).collect();
    Json(json!({
        "addr": h(f.addr), "name": s.func_name(f), "size": f.size, "thunk": f.thunk_of,
        "comment": s.ann.comments.get(&f.addr),
        "blocks": blocks, "callers": callers, "callees": callees,
    }))
    .into_response()
}

async fn symbols(State(st): State<AppState>) -> Response {
    let g = session!(st);
    let s = need!(g);
    let b = &s.prog.bin;
    Json(json!({
        "imports": b.imports.iter().map(|i| {
            let thunk = s.prog.functions.values().find(|f| f.thunk_of.as_deref() == Some(i.name.as_str())).map(|f| h(f.addr));
            json!({"name": i.name, "library": i.library, "slot": h(i.slot), "stub": i.stub.map(h), "thunk": thunk})
        }).collect::<Vec<_>>(),
        "exports": b.exports.iter().map(|e| json!({"name": e.name, "addr": h(e.addr)})).collect::<Vec<_>>(),
        "symbols": b.symbols.iter().map(|x| json!({"name": x.name, "addr": h(x.addr), "size": x.size, "kind": x.kind})).collect::<Vec<_>>(),
    }))
    .into_response()
}

async fn strings(State(st): State<AppState>) -> Response {
    let g = session!(st);
    let s = need!(g);
    let v: Vec<Value> = s
        .prog
        .strings
        .iter()
        .map(|x| json!({"addr": h(x.addr), "enc": x.encoding, "value": x.value, "section": x.section,
                        "xrefs": s.prog.xrefs_to.get(&x.addr).map(|v| v.len()).unwrap_or(0)}))
        .collect();
    Json(v).into_response()
}

async fn xrefs(State(st): State<AppState>, Path(addr): Path<String>) -> Response {
    let g = session!(st);
    let s = need!(g);
    let Some(a) = parse_addr(&addr) else { return err(StatusCode::BAD_REQUEST, "bad address") };
    let v: Vec<Value> = s
        .prog
        .xrefs_to
        .get(&a)
        .into_iter()
        .flatten()
        .map(|x| {
            let insn = x.func.and_then(|f| s.prog.functions.get(&f)).and_then(|f| f.insns().find(|i| i.addr == x.from));
            json!({
                "from": h(x.from), "kind": x.kind,
                "func": x.func.map(h), "func_name": x.func.and_then(|f| s.name_of(f)),
                "text": insn.map(|i| format!("{} {}", i.mnemonic, i.op_str)),
            })
        })
        .collect();
    Json(json!({ "addr": h(a), "name": s.name_of(a), "xrefs": v })).into_response()
}

#[derive(Deserialize)]
struct HexQ {
    addr: String,
    len: Option<usize>,
}

async fn hex(State(st): State<AppState>, Query(q): Query<HexQ>) -> Response {
    let g = session!(st);
    let s = need!(g);
    let Some(a) = parse_addr(&q.addr) else { return err(StatusCode::BAD_REQUEST, "bad address") };
    let b: &Binary = &s.prog.bin;
    let Some(sec) = b.section_at(a) else { return err(StatusCode::NOT_FOUND, "address not mapped") };
    let len = q.len.unwrap_or(1024).min(1 << 16);
    let bytes = b.read(a, len).unwrap_or(&[]);
    Json(json!({
        "addr": h(a), "section": sec.name, "sec_start": h(sec.addr), "sec_end": h(sec.addr + sec.size),
        "bytes": bytes.iter().map(|x| format!("{x:02x}")).collect::<String>(),
        "func": s.prog.function_containing(a).map(|f| h(f.addr)),
        "name": s.name_of(a),
        "string": s.prog.string_at(a).map(|x| &x.value),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ResolveQ {
    q: String,
}

async fn resolve(State(st): State<AppState>, Query(q): Query<ResolveQ>) -> Response {
    let g = session!(st);
    let s = need!(g);
    let t = q.q.trim();
    let found = s
        .ann
        .names
        .iter()
        .find(|(_, n)| n.as_str() == t)
        .map(|(a, _)| *a)
        .or_else(|| s.prog.functions.values().find(|f| f.name == t).map(|f| f.addr))
        .or_else(|| s.prog.labels.iter().find(|(_, n)| n.as_str() == t).map(|(a, _)| *a))
        .or_else(|| parse_addr(t));
    match found {
        Some(a) => Json(json!({
            "addr": h(a),
            "func": s.prog.function_containing(a).map(|f| h(f.addr)),
            "mapped": s.prog.bin.is_mapped(a),
        }))
        .into_response(),
        None => err(StatusCode::NOT_FOUND, format!("cannot resolve '{t}'")),
    }
}

async fn callgraph(State(st): State<AppState>, Path(addr): Path<String>) -> Response {
    let g = session!(st);
    let s = need!(g);
    let Some(a) = parse_addr(&addr) else { return err(StatusCode::BAD_REQUEST, "bad address") };
    // two levels of callees and one level of callers
    let mut nodes = std::collections::BTreeSet::from([a]);
    let mut edges = std::collections::BTreeSet::new();
    let mut frontier = vec![a];
    for _ in 0..2 {
        let mut next = vec![];
        for f in frontier {
            if let Some(func) = s.prog.functions.get(&f) {
                for &c in &func.calls {
                    edges.insert((f, c));
                    if nodes.insert(c) {
                        next.push(c);
                    }
                }
            }
        }
        frontier = next;
    }
    for x in s.prog.xrefs_to.get(&a).into_iter().flatten() {
        if let (XrefKind::Call, Some(f)) = (x.kind, x.func) {
            nodes.insert(f);
            edges.insert((f, a));
        }
    }
    Json(json!({
        "root": h(a),
        "nodes": nodes.iter().map(|n| json!({"addr": h(*n), "name": s.name_of(*n).unwrap_or_else(|| h(*n))})).collect::<Vec<_>>(),
        "edges": edges.iter().map(|(x, y)| json!([h(*x), h(*y)])).collect::<Vec<_>>(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RenameReq {
    addr: String,
    name: String,
}

async fn rename(State(st): State<AppState>, Json(r): Json<RenameReq>) -> Response {
    let mut g = st.write().unwrap();
    let Some(s) = g.as_mut() else { return err(StatusCode::NOT_FOUND, "no file loaded") };
    let Some(a) = parse_addr(&r.addr) else { return err(StatusCode::BAD_REQUEST, "bad address") };
    let name = r.name.trim().to_string();
    if name.is_empty() {
        s.ann.names.remove(&a);
    } else {
        if name.chars().any(|c| c.is_whitespace()) {
            return err(StatusCode::BAD_REQUEST, "names cannot contain whitespace");
        }
        s.ann.names.insert(a, name);
    }
    if let Err(e) = s.save() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct CommentReq {
    addr: String,
    comment: String,
}

async fn comment(State(st): State<AppState>, Json(r): Json<CommentReq>) -> Response {
    let mut g = st.write().unwrap();
    let Some(s) = g.as_mut() else { return err(StatusCode::NOT_FOUND, "no file loaded") };
    let Some(a) = parse_addr(&r.addr) else { return err(StatusCode::BAD_REQUEST, "bad address") };
    if r.comment.trim().is_empty() {
        s.ann.comments.remove(&a);
    } else {
        s.ann.comments.insert(a, r.comment);
    }
    if let Err(e) = s.save() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    Json(json!({"ok": true})).into_response()
}

async fn project_export(State(st): State<AppState>) -> Response {
    let g = session!(st);
    let s = need!(g);
    (
        [(header::CONTENT_DISPOSITION, "attachment; filename=\"project.kaiseki.json\"")],
        Json(serde_json::to_value(&s.ann).unwrap()),
    )
        .into_response()
}

async fn project_import(State(st): State<AppState>, Json(a): Json<Annotations>) -> Response {
    let mut g = st.write().unwrap();
    let Some(s) = g.as_mut() else { return err(StatusCode::NOT_FOUND, "no file loaded") };
    s.ann = a;
    let _ = s.save();
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct UploadQ {
    name: Option<String>,
    raw: Option<String>,
    base: Option<String>,
    big_endian: Option<bool>,
}

async fn upload(State(st): State<AppState>, Query(q): Query<UploadQ>, body: Bytes) -> Response {
    let opts = match load_options(q.raw.as_deref().filter(|s| !s.is_empty()), q.base.as_deref().unwrap_or("0"), q.big_endian.unwrap_or(false)) {
        Ok(o) => o,
        Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let name = q.name.unwrap_or_else(|| "upload.bin".into());
    let data = body.to_vec();
    let res = tokio::task::spawn_blocking(move || -> Result<Program, String> {
        let bin = Binary::load(&name, data, &opts).map_err(|e| e.to_string())?;
        Program::analyze(bin)
    })
    .await;
    match res {
        Ok(Ok(prog)) => {
            let n = prog.functions.len();
            *st.write().unwrap() = Some(Session::new(prog, None));
            Json(json!({"ok": true, "functions": n})).into_response()
        }
        Ok(Err(e)) => err(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
