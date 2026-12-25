//! bunkai-service: the frontend-facing API shared by the HTTP server (browser
//! mode) and the Tauri desktop app. Every call returns JSON so both transports
//! hand the same payloads to the React UI.

use bunkai_core::{Arch, Binary, Flow, Function, LoadOptions, Program};
use bunkai_decomp::structs;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use types::*;
use utoipa::ToSchema;

pub mod config;
pub mod decompile;
pub mod deep;
pub mod link;
pub mod naming;
mod package;
pub mod profile;
pub mod progress;
pub mod project;
pub mod settings;
pub mod signatures;
mod sources;
pub mod types;
pub mod vuln_eval;
pub mod vuln_route;
mod wasm_decompile;
mod wasm_flow;
mod wasm_frame;
mod wasm_simplify;
pub use naming::Suggestion;

// ------------------------------------------------------------------ errors

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    BadRequest,
    NotFound,
    Internal,
}

#[derive(Debug, Clone, Serialize)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}

impl Error {
    fn bad(m: impl Into<String>) -> Error {
        Error {
            kind: ErrorKind::BadRequest,
            message: m.into(),
        }
    }
    fn not_found(m: impl Into<String>) -> Error {
        Error {
            kind: ErrorKind::NotFound,
            message: m.into(),
        }
    }
    fn internal(m: impl Into<String>) -> Error {
        Error {
            kind: ErrorKind::Internal,
            message: m.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

// ------------------------------------------------------------------ helpers

pub fn parse_addr(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else if !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit()) {
        u64::from_str_radix(s, 16).ok()
    } else {
        None
    }
}

/// Options for files without a recognised header.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RawOptions {
    /// architecture name (x86, x86_64, arm, thumb, arm64, mips, mips64, ppc, ppc64, riscv32, riscv64)
    pub arch: Option<String>,
    pub base: Option<String>,
    #[serde(default)]
    pub big_endian: bool,
}

impl RawOptions {
    fn is_default(&self) -> bool {
        *self == RawOptions::default()
    }

    /// No architecture is given (a form sends an empty one), so the file says what it is.
    pub fn is_detected(&self) -> bool {
        self.arch.as_deref().is_none_or(str::is_empty)
    }

    pub fn to_load_options(&self) -> Result<LoadOptions> {
        let raw_arch = match self.arch.as_deref().filter(|a| !a.is_empty()) {
            Some(a) => Some(Arch::parse(a).ok_or_else(|| Error::bad(format!("unknown arch {a}")))?),
            None => None,
        };
        let base = self.base.as_deref().unwrap_or("0");
        let raw_base =
            parse_addr(base).ok_or_else(|| Error::bad(format!("bad base address {base}")))?;
        Ok(LoadOptions {
            raw_arch,
            raw_base,
            raw_big_endian: self.big_endian,
        })
    }
}

fn load_binary(name: &str, data: Vec<u8>, opts: &LoadOptions) -> Result<Binary> {
    let load = || {
        let mut bin = Binary::load(name, data, opts).map_err(|e| e.to_string())?;
        bunkai_lang::recover_symbols(&mut bin);
        Ok(bin)
    };
    match progress::current() {
        Some(pr) => pr.step(progress::LOAD, load),
        None => load(),
    }
    .map_err(Error::bad)
}

/// Tells nothing of the passes.
struct Quiet;
impl bunkai_core::PassObserver for Quiet {}

fn analyze_binary(bin: Binary) -> Result<Program> {
    let registry = bunkai_core::PluginRegistry::global();
    let job = progress::current();
    let pipeline = config::pipeline();
    let goals = pipeline.goals(registry).map_err(Error::bad)?;
    let goals: Option<Vec<&str>> = goals
        .as_ref()
        .map(|g| g.iter().map(String::as_str).collect());
    let analyzed = match &job {
        Some(pr) => Program::analyze_goals(bin, registry, goals.as_deref(), pr.as_ref()),
        None => Program::analyze_goals(bin, registry, goals.as_deref(), &Quiet),
    };
    let mut p = analyzed.map_err(|e| {
        if let Some(pr) = &job {
            pr.fail(&e);
        }
        Error::bad(e)
    })?;
    let identify = |p: &mut Program| signatures::identify_builtin(p);
    if !pipeline.signatures {
        // left out by the settings
    } else if let Some(pr) = &job {
        pr.step(progress::SIGNATURES, || {
            identify(&mut p);
            Ok(())
        })
        .map_err(Error::bad)?;
    } else {
        identify(&mut p);
    }
    Ok(p)
}

pub fn analyze_bytes(name: &str, data: Vec<u8>, opts: &LoadOptions) -> Result<Program> {
    analyze_binary(load_binary(name, data, opts)?)
}

/// Analyze a file. `app.apk!/lib/arm64-v8a/libx.so` names an entry of an APK (or other zip).
pub fn analyze_file(path: &str, opts: &LoadOptions) -> Result<Program> {
    if !std::path::Path::new(path).exists()
        && let Some((archive, entry)) = bunkai_core::android::split_entry(path)
    {
        let data = std::fs::read(archive)
            .map_err(|e| Error::not_found(format!("reading {archive}: {e}")))?;
        let inner = bunkai_core::android::extract(&data, entry).map_err(Error::bad)?;
        return analyze_bytes(path, inner, opts);
    }
    let data = std::fs::read(path).map_err(|e| Error::not_found(format!("reading {path}: {e}")))?;
    analyze_bytes(path, data, opts)
}

pub(crate) fn h(a: u64) -> String {
    format!("0x{a:x}")
}

fn addr(s: &str) -> Result<u64> {
    parse_addr(s).ok_or_else(|| Error::bad(format!("bad address '{s}'")))
}

/// Extension of the annotation file stored next to an analysed binary.
pub const SIDECAR_EXT: &str = "bunkai.json";

fn decompile_failed(e: String) -> Error {
    Error::internal(format!(
        "decompile failed: {}",
        e.lines().next().unwrap_or("")
    ))
}

/// Is `name` usable as the name of a structure or a field?
fn identifier(name: &str) -> Result<()> {
    const KEYWORDS: &[&str] = &[
        "auto", "bool", "break", "case", "char", "const", "continue", "default", "do", "double",
        "else", "enum", "extern", "float", "for", "goto", "if", "int", "long", "return", "short",
        "signed", "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void",
        "volatile", "while",
    ];
    let valid = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid || KEYWORDS.contains(&name) {
        return Err(Error::bad(format!("`{name}` is not a C identifier")));
    }
    Ok(())
}

/// Is `name` one the decompiler makes up (`prefix` and a number)?
fn generated(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_hexdigit()))
}

/// `names`: those of all structures; `own` is the one being renamed.
fn set_struct_name(
    edit: &mut structs::Edit,
    name: Option<&str>,
    names: &[String],
    own: usize,
) -> Result<()> {
    let Some(name) = name.map(str::trim) else {
        return Ok(());
    };
    if name.is_empty() || name == format!("s{}", own + 1) {
        edit.name = None;
        return Ok(());
    }
    identifier(name)?;
    if generated(name, "s") {
        return Err(Error::bad("names like `s1` are the decompiler's"));
    }
    if names.iter().enumerate().any(|(k, n)| k != own && n == name) {
        return Err(Error::bad(format!("there is a struct {name} already")));
    }
    edit.name = Some(name.to_string());
    Ok(())
}

fn field_name(
    shown: &bunkai_decomp::ast::Struct,
    offset: u64,
    name: &str,
) -> Result<Option<String>> {
    let name = name.trim();
    if name.is_empty() || name == format!("field_{offset:x}") {
        return Ok(None);
    }
    identifier(name)?;
    if generated(name, "field_") || generated(name, "gap_") {
        return Err(Error::bad("names like `field_8` are the decompiler's"));
    }
    if shown
        .fields
        .iter()
        .any(|f| f.offset != offset && f.name == name)
    {
        return Err(Error::bad(format!("there is a field {name} already")));
    }
    Ok(Some(name.to_string()))
}

fn edit_field(
    edit: &mut structs::Edit,
    shown: &bunkai_decomp::ast::Struct,
    offset: u64,
    name: Option<&str>,
    ty: Option<&str>,
    model: &bunkai_decomp::DataModel,
) -> Result<()> {
    if ty.is_some_and(|ty| ty.trim().is_empty())
        && edit.fields.get(&offset).is_some_and(|e| e.added)
    {
        edit.fields.remove(&offset);
        return Ok(());
    }
    let field = shown
        .fields
        .iter()
        .find(|f| f.offset == offset)
        .ok_or_else(|| Error::not_found(format!("no field at offset {offset:#x}")))?;
    let mut said = edit.fields.remove(&offset).unwrap_or_default();
    if let Some(name) = name {
        said.name = field_name(shown, offset, name)?;
    }
    if let Some(ty) = ty.map(str::trim) {
        if ty.is_empty() {
            said.ty = None;
        } else {
            let (text, bits, _) = structs::field_type_of(ty, model).map_err(Error::bad)?;
            if bits != field.bits {
                return Err(Error::bad(format!(
                    "`{text}` is {bits} bits wide, the field is {}",
                    field.bits
                )));
            }
            said.ty = Some(text);
        }
    }
    if said != structs::FieldEdit::default() {
        edit.fields.insert(offset, said);
    }
    Ok(())
}

// ------------------------------------------------------------------ session

#[derive(Default, Serialize, Deserialize)]
pub struct Annotations {
    #[serde(default)]
    pub names: BTreeMap<u64, String>,
    #[serde(default)]
    pub comments: BTreeMap<u64, String>,
    /// provisional names for functions / global data, proposed by AI
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub suggested: BTreeMap<u64, Suggestion>,
    /// provisional names for stack slots: function -> slot (`rbp-0x14`) -> name
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub suggested_vars: BTreeMap<u64, BTreeMap<String, Suggestion>>,
    /// names of stack variables set (or accepted) by the user: function -> slot -> name
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub var_names: BTreeMap<u64, BTreeMap<String, String>>,
    /// names and field types the user gave to recovered structures
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structs: Vec<structs::Edit>,
    /// how the decompiler spells integer types: `fixed`, or a data model name; absent = detect
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_model: Option<String>,
    /// source language profile chosen by the user (`None`: detect)
    #[serde(default)]
    pub lang: Option<String>,
    /// where the user said a function starts (`true`) or does not (`false`), in the order
    /// the edits were made; made again when the file is opened
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_edits: Vec<(u64, bool)>,
    /// where indirect jumps and calls went in runs of the emulator: instruction -> targets.
    /// Hints that the CFG and the listing show as observed, never as proof (ADR-0052).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub observed: BTreeMap<u64, BTreeSet<u64>>,
}

pub struct Session {
    pub prog: Program,
    pub ann: Annotations,
    /// where annotations are persisted; None for in-memory (uploaded) files
    pub sidecar: Option<PathBuf>,
    /// imports found in the libraries next to the file, by import slot
    pub links: BTreeMap<u64, link::Link>,
}

impl Session {
    pub fn new(prog: Program, sidecar: Option<PathBuf>) -> Session {
        let ann = sidecar
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Session {
            prog,
            ann,
            sidecar,
            links: BTreeMap::new(),
        }
    }

    pub fn name_of(&self, a: u64) -> Option<String> {
        self.name_ex(a).map(|(n, _)| n)
    }

    fn func_name(&self, f: &Function) -> String {
        self.name_of(f.addr).unwrap_or_else(|| f.name.clone())
    }

    fn display_lang(&self) -> &'static dyn bunkai_lang::Lang {
        bunkai_lang::select(&self.prog, self.ann.lang.as_deref())
            .unwrap_or_else(|_| bunkai_lang::detect(&self.prog).0)
    }

    fn display_name(&self, a: u64, lang: &dyn bunkai_lang::Lang) -> Option<(String, bool)> {
        let (name, provisional) = self.name_ex(a)?;
        let name = if provisional || self.ann.names.contains_key(&a) {
            name
        } else {
            lang.demangle(&name).unwrap_or(name)
        };
        Some((name, provisional))
    }

    fn provisional(&self, a: u64) -> Option<&Suggestion> {
        match self.name_ex(a) {
            Some((_, true)) => self.ann.suggested.get(&a),
            _ => None,
        }
    }

    fn save(&self) -> Result<()> {
        if let Some(p) = &self.sidecar {
            std::fs::write(p, serde_json::to_string_pretty(&self.ann).unwrap())
                .map_err(|e| Error::internal(e.to_string()))?;
        }
        Ok(())
    }

    fn summary(&self) -> Opened {
        Opened {
            functions: self.prog.functions.len(),
            path: self.prog.bin.info.path.clone(),
        }
    }
}

// ------------------------------------------------------------------ service

/// What is open: one of two kinds (ADR-0068).
enum Target {
    Program(Box<Session>),
    Sources(sources::Sources),
}

/// The open program, for what works on a program only.
fn program(open: &Option<Target>) -> Option<&Session> {
    match open {
        Some(Target::Program(s)) => Some(s),
        _ => None,
    }
}

/// Why there is no program to work on.
fn no_program(open: &Option<Target>) -> Error {
    match open {
        Some(Target::Sources(_)) => {
            Error::bad("a source tree is open: this needs a program (a binary or bytecode)")
        }
        _ => Error::not_found("no file loaded"),
    }
}

/// Thread-safe holder of the currently open program or source tree.
#[derive(Default)]
pub struct Service {
    inner: Arc<RwLock<Option<Target>>>,
    /// the directory of the open workspace (a project), if any
    workspace: RwLock<Option<PathBuf>>,
    /// the id of the workspace file that is open
    current: RwLock<Option<String>>,
    /// the Android package that is open (see [`package`])
    package: RwLock<Option<package::Package>>,
    /// what the engine is doing, which can be read while it works
    progress: std::sync::Arc<progress::Progress>,
    /// prepare the decompiler for the whole program in the background after a file is open
    background: bool,
}

impl Service {
    pub fn new() -> Service {
        Service::default()
    }

    /// A service that prepares the decompiler for the whole program in the background
    /// once a file is open, so that the first function shown does not wait for all of them.
    pub fn with_background_decompile() -> Service {
        Service {
            background: true,
            ..Service::default()
        }
    }

    /// The settings say that the decompiler does not work out what all functions share: each
    /// function is decompiled alone.
    fn leave_decompiler_alone(&self) {
        let g = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(s) = program(&g)
            && !decompile::is_java(&s.prog)
            && s.prog.bin.wasm.is_none()
            && let Ok(lang) = bunkai_lang::select(&s.prog, s.ann.lang.as_deref())
        {
            decompile::begin_background(&s.prog, lang);
        }
    }

    /// The settings say that the decompiler is prepared before the file is shown: it is the last
    /// step of opening it, and a request to stop ends it (the functions are then decompiled alone).
    fn prepare_decompiler_now(&self) {
        let lang = {
            let g = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(s) = program(&g) else { return };
            if decompile::is_java(&s.prog) || s.prog.bin.wasm.is_some() {
                self.progress.skip(progress::DECOMPILE);
                return;
            }
            match bunkai_lang::select(&s.prog, s.ann.lang.as_deref()) {
                Ok(l) => l,
                Err(_) => return,
            }
        };
        self.progress.start(progress::DECOMPILE);
        let started = std::time::Instant::now();
        loop {
            if self.progress.is_cancelled() {
                // not worked out: each function is decompiled alone from now on
                self.progress.fail(bunkai_core::CANCELLED);
                let g = self
                    .inner
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(s) = program(&g) {
                    decompile::begin_background(&s.prog, lang);
                }
                return;
            }
            let step = {
                let g = self
                    .inner
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(s) = program(&g) else { return };
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    decompile::advance(&s.prog, lang)
                }))
            };
            match step {
                Ok(decompile::Advance::More(done, total)) => {
                    self.progress
                        .progress(progress::DECOMPILE, done as u64, total as u64);
                }
                _ => {
                    self.progress.finish(progress::DECOMPILE, started.elapsed());
                    return;
                }
            }
        }
    }

    /// Work the decompiler's whole-program analysis out, chunk after chunk, on a thread of
    /// its own that holds the program only for one chunk at a time. Requests that come
    /// before it is ready decompile the function alone.
    fn start_background(&self) {
        match config::pipeline().decompile {
            config::Decompile::Off => return self.leave_decompiler_alone(),
            config::Decompile::Lazy => return,
            config::Decompile::Background | config::Decompile::Eager => {}
        }
        if !self.background {
            return;
        }
        let inner = Arc::clone(&self.inner);
        let progress = Arc::clone(&self.progress);
        let (lang, epoch) = {
            let g = inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(s) = program(&g) else { return };
            if decompile::is_java(&s.prog) || s.prog.bin.wasm.is_some() {
                return;
            }
            let Ok(lang) = bunkai_lang::select(&s.prog, s.ann.lang.as_deref()) else {
                return;
            };
            decompile::begin_background(&s.prog, lang);
            (lang, progress.begin_background("decompiler"))
        };
        std::thread::spawn(move || {
            loop {
                let step = {
                    let g = inner
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let Some(s) = program(&g) else { return };
                    if !progress.background_goes_on(epoch) {
                        return;
                    }
                    // a panic in the decompiler must not take the service with it
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        decompile::advance(&s.prog, lang)
                    }))
                };
                match step {
                    Ok(decompile::Advance::More(done, total)) => {
                        if !progress.background_progress(epoch, done as u64, total as u64) {
                            return;
                        }
                        // let a request that waits for the program in
                        std::thread::yield_now();
                    }
                    _ => {
                        progress.end_background(epoch);
                        return;
                    }
                }
            }
        });
    }

    fn read<T>(&self, f: impl FnOnce(&Session) -> Result<T>) -> Result<T> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::internal("lock poisoned"))?;
        f(program(&g).ok_or_else(|| no_program(&g))?)
    }

    fn write<T>(&self, f: impl FnOnce(&mut Session) -> Result<T>) -> Result<T> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::internal("lock poisoned"))?;
        match g.as_mut() {
            Some(Target::Program(s)) => f(s),
            _ => Err(no_program(&g)),
        }
    }

    /// Begin the job of opening `label`, on this thread (see [`progress`]).
    pub(crate) fn open_job(&self, label: &str) -> progress::Job {
        self.progress.begin(
            label,
            progress::opening_nodes(bunkai_core::PluginRegistry::global(), &config::pipeline()),
        )
    }

    /// What the engine is doing, or did last, with the time of each step.
    pub fn pipeline(&self) -> types::PipelineState {
        self.progress.snapshot()
    }

    /// Ask the job that runs to stop at its next step.
    pub fn cancel(&self) -> types::PipelineState {
        self.progress.request_cancel();
        self.progress.snapshot()
    }

    pub fn set_program(&self, prog: Program, sidecar: Option<PathBuf>) -> Opened {
        self.set_linked(prog, sidecar, None)
    }

    /// Like [`Service::set_program`], and connects the imports to the exports
    /// of the libraries that `libs` finds.
    pub fn set_linked(
        &self,
        prog: Program,
        sidecar: Option<PathBuf>,
        libs: Option<&link::Libraries>,
    ) -> Opened {
        let mut s = Session::new(prog, sidecar);
        if let Some(libs) = libs {
            s.links = link::link(&s.prog.bin, libs);
        }
        if !s.ann.function_edits.is_empty() {
            let _ = s.prog.replay_function_edits(
                bunkai_core::PluginRegistry::global(),
                &s.ann.function_edits,
                &progress::NoCancel(&self.progress),
            );
        }
        let v = s.summary();
        *self.inner.write().unwrap() = Some(Target::Program(Box::new(s)));
        if config::pipeline().decompile == config::Decompile::Eager {
            self.prepare_decompiler_now();
        } else {
            self.start_background();
        }
        // the caller sets the package again when the file is one
        self.set_package(None);
        v
    }

    /// Analyse a file on disk; annotations are persisted next to it.
    /// A project directory (or its manifest) opens the project's main binary; a script, or
    /// another directory, opens as a source tree.
    pub fn open_path(&self, path: &str, raw: &RawOptions) -> Result<Opened> {
        let _job = self.open_job(path);
        if project::Project::find(std::path::Path::new(path)).is_some() {
            let p = project::Project::open(std::path::Path::new(path))?;
            let opened = self.open_entry(&p, p.main_entry()?)?;
            self.set_workspace(Some(p.dir()));
            return Ok(opened);
        }
        // with an architecture, the file is code whatever its name says
        if raw.is_detected() && vuln_route::is_source_target(std::path::Path::new(path)) {
            let opened = self.set_sources(sources::Sources::open(path)?);
            self.set_workspace(None);
            return Ok(opened);
        }
        self.set_workspace(None);
        let prog = analyze_file(path, &raw.to_load_options()?)?;
        let libs = link::Libraries::beside(std::path::Path::new(path));
        let opened = self.set_linked(
            prog,
            Some(PathBuf::from(format!("{path}.{SIDECAR_EXT}"))),
            Some(&libs),
        );
        self.set_package(package::Package::detect_path(path));
        Ok(opened)
    }

    /// Replaces what is open with a source tree.
    fn set_sources(&self, sources: sources::Sources) -> Opened {
        let opened = Opened {
            functions: 0,
            path: sources.path.clone(),
        };
        *self.inner.write().unwrap() = Some(Target::Sources(sources));
        self.set_package(None);
        opened
    }

    /// Which kind of target is open.
    pub fn target(&self) -> TargetInfo {
        let g = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (kind, path) = match g.as_ref() {
            None => (TargetKind::None, None),
            Some(Target::Program(s)) => (TargetKind::Program, Some(s.prog.bin.info.path.clone())),
            Some(Target::Sources(s)) => (TargetKind::Sources, Some(s.path.clone())),
        };
        TargetInfo { kind, path }
    }

    /// The open source tree; `None` when something else, or nothing, is open.
    fn open_sources(&self) -> Option<sources::Sources> {
        match self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            Some(Target::Sources(s)) => Some(s.clone()),
            _ => None,
        }
    }

    /// The files of the open source tree.
    pub fn sources(&self) -> Result<SourceTree> {
        self.open_sources()
            .map(|s| s.tree())
            .ok_or_else(|| Error::not_found("no source tree is open"))
    }

    /// The text of one file of the open source tree, named as [`Service::sources`] lists it.
    pub fn source_text(&self, path: &str) -> Result<SourceText> {
        self.open_sources()
            .ok_or_else(|| Error::not_found("no source tree is open"))?
            .text(path)
    }

    /// Reads the open tree again, and scans what it read.
    fn scan_sources(
        &self,
        open: &sources::Sources,
        opts: &vuln_route::SourceScan,
    ) -> Result<Scanned> {
        let _job = self
            .progress
            .begin("vulnerability scan", progress::scan_nodes());
        let mut scanned = None;
        self.progress
            .step(progress::SCAN, || {
                // the files are read, and scanned, without holding the lock
                let now = open.read_again().map_err(|e| e.message)?;
                {
                    let mut g = self.inner.write().map_err(|_| "lock poisoned")?;
                    match g.as_mut() {
                        Some(Target::Sources(s)) if s.is_same_tree(&now) => *s = now.clone(),
                        _ => return Err("another file was opened".to_string()),
                    }
                }
                let report = vuln_route::scan_files(now.files.to_vec(), opts)?;
                scanned = Some(Scanned {
                    report,
                    path: now.path,
                    revision: Some(now.revision),
                });
                Ok(())
            })
            .map_err(Error::bad)?;
        scanned.ok_or_else(|| Error::internal("the scan gave no report"))
    }

    fn set_workspace(&self, dir: Option<PathBuf>) {
        if dir.is_none() {
            *self.current.write().unwrap() = None;
        }
        *self.workspace.write().unwrap() = dir;
    }

    fn workspace_project(&self) -> Result<project::Project> {
        let dir = self
            .workspace
            .read()
            .map_err(|_| Error::internal("lock poisoned"))?
            .clone()
            .ok_or_else(|| Error::not_found("no workspace is open"))?;
        project::Project::open(&dir)
    }

    fn workspace_info(&self, p: &project::Project) -> Workspace {
        Workspace {
            current: self.current.read().unwrap().clone(),
            path: p.dir().to_string_lossy().into_owned(),
            files: p
                .files()
                .iter()
                .map(|e| WorkspaceFile {
                    id: e.id.clone(),
                    path: p.file_path(e).to_string_lossy().into_owned(),
                    role: format!("{:?}", e.role).to_lowercase(),
                    member: e.member.clone(),
                })
                .collect(),
        }
    }

    /// The open workspace, if there is one.
    pub fn workspace(&self) -> Option<Workspace> {
        self.workspace_project()
            .ok()
            .map(|p| self.workspace_info(&p))
    }

    /// Make a directory a workspace (it is created when missing) and open it.
    pub fn workspace_create(&self, dir: &str) -> Result<Workspace> {
        let dir = std::path::Path::new(dir);
        std::fs::create_dir_all(dir).map_err(|e| Error::bad(format!("{}: {e}", dir.display())))?;
        let p = project::Project::create(dir)?;
        self.set_workspace(Some(p.dir()));
        *self.inner.write().unwrap() = None;
        *self.current.write().unwrap() = None;
        Ok(self.workspace_info(&p))
    }

    /// Open a workspace; its main binary is analysed when it has one. Sources that were moved
    /// away leave nothing open, so that their entry can still be removed.
    pub fn workspace_open(&self, dir: &str) -> Result<Workspace> {
        let p = project::Project::open(std::path::Path::new(dir))?;
        *self.inner.write().unwrap() = None;
        *self.current.write().unwrap() = None;
        if let Ok(main) = p.main_entry() {
            let opened = self.open_entry(&p, main);
            if main.role != project::Role::Source {
                opened?;
            }
        }
        self.set_workspace(Some(p.dir()));
        Ok(self.workspace_info(&p))
    }

    /// Put a file into the open workspace. A binary is analysed right away. A script or a
    /// directory is opened as a source tree, and stays where it is.
    pub fn workspace_add(&self, path: &str, raw: &RawOptions) -> Result<Workspace> {
        let mut p = self.workspace_project()?;
        let sources = raw.is_detected() && vuln_route::is_source_target(std::path::Path::new(path));
        let (id, role) = {
            let e = if sources {
                let kind = Some(project::Role::Source);
                p.import(std::path::Path::new(path), kind, RawOptions::default())?
            } else {
                p.import(std::path::Path::new(path), None, raw.clone())?
            };
            (e.id.clone(), e.role)
        };
        if matches!(role, project::Role::Binary | project::Role::Source) {
            let e = p.entry(&id)?.clone();
            self.open_entry(&p, &e)?;
        }
        Ok(self.workspace_info(&p))
    }

    /// Switch to another file of the open workspace.
    pub fn workspace_select(&self, id: &str) -> Result<Workspace> {
        let p = self.workspace_project()?;
        let e = p.entry(id)?.clone();
        if e.role == project::Role::Debug {
            return Err(Error::bad("a debug file cannot be opened"));
        }
        self.open_entry(&p, &e)?;
        Ok(self.workspace_info(&p))
    }

    /// Take a file out of the open workspace. When it was the open file, nothing is open
    /// afterwards, and the screen goes back to the workspace's file list.
    pub fn workspace_remove(&self, id: &str) -> Result<Workspace> {
        let mut p = self.workspace_project()?;
        let gone = p.remove(id)?;
        let open = self.current.read().unwrap().clone();
        if open.is_some_and(|c| gone.contains(&c)) {
            *self.inner.write().unwrap() = None;
            *self.current.write().unwrap() = None;
        }
        Ok(self.workspace_info(&p))
    }

    /// Put a new version of a workspace file in its place. An open file is analysed again.
    pub fn workspace_replace(&self, id: &str, path: &str) -> Result<Workspace> {
        let p = self.workspace_project()?;
        let e = p.replace(id, std::path::Path::new(path))?.clone();
        let open = self.current.read().unwrap().clone();
        if open.as_deref() == Some(id) && e.role != project::Role::Debug {
            self.open_entry(&p, &e)?;
        }
        Ok(self.workspace_info(&p))
    }

    /// Analyse one file of a project; annotations are persisted in the project. A source tree
    /// is read where it is.
    pub fn open_entry(&self, p: &project::Project, e: &project::Entry) -> Result<Opened> {
        let _job = self.open_job(&e.id);
        if e.role == project::Role::Source {
            let tree = sources::Sources::open(&p.file_path(e).to_string_lossy())?;
            let opened = self.set_sources(tree);
            *self.current.write().unwrap() = Some(e.id.clone());
            return Ok(opened);
        }
        let prog = p.open_program(e)?;
        let opened = self.set_linked(prog, Some(p.annotations_path(e)), Some(&p.libraries()));
        *self.current.write().unwrap() = Some(e.id.clone());
        // an APK, or a library of one, keeps its package open next to it
        let mut package = package::Package::detect_path(&p.file_path(e).to_string_lossy());
        if let Some(pk) = &mut package {
            pk.select(e.member.as_deref());
        }
        self.set_package(package);
        Ok(opened)
    }

    /// Analyse bytes (uploads); annotations live in memory. A script opens as a source tree
    /// of one file.
    pub fn open_bytes(&self, name: &str, data: Vec<u8>, raw: &RawOptions) -> Result<Opened> {
        if raw.is_detected() && bunkai_vuln::source::language_of(name).is_some() {
            let opened = self.set_sources(sources::Sources::from_bytes(name, data)?);
            self.set_workspace(None);
            return Ok(opened);
        }
        let _job = self.open_job(name);
        let package = package::Package::detect(name, &data);
        let prog = analyze_bytes(name, data, &raw.to_load_options()?)?;
        let opened = self.set_program(prog, None);
        self.set_package(package);
        Ok(opened)
    }

    pub fn is_loaded(&self) -> bool {
        self.inner.read().map(|g| g.is_some()).unwrap_or(false)
    }

    /// The exploit mitigations (`checksec`) of the opened executable, read from its headers
    /// and symbols. A file without that notion (raw code, Java, DEX, WebAssembly) is an
    /// error.
    pub fn protections(&self) -> Result<Protections> {
        self.read(|s| {
            bunkai_core::protections::scan(&s.prog.bin.data)
                .map(Protections::from)
                .map_err(|e| Error::bad(e.to_string()))
        })
    }

    pub fn info(&self) -> Result<Info> {
        self.read(|s| {
            let p = &s.prog;
            let i = &p.bin.info;
            let perm = |x: &bunkai_core::loader::Section| {
                format!(
                    "{}{}{}",
                    if x.read { 'r' } else { '-' },
                    if x.write { 'w' } else { '-' },
                    if x.exec { 'x' } else { '-' }
                )
            };
            Ok(Info {
                path: i.path.clone(),
                format: i.format,
                arch: i.arch,
                bits: i.bits,
                endian: i.endian,
                entry: h(i.entry),
                base: h(i.base),
                file_size: i.file_size,
                libraries: i.libraries.clone(),
                compiler: bunkai_lang::detect(p)
                    .0
                    .compiler_metadata(p)
                    .map(Into::into),
                decompile_abi: s.display_lang().abi(p).name_for_arch(i.arch),
                persistent: s.sidecar.is_some(),
                counts: Counts {
                    functions: p.functions.len(),
                    imports: p.bin.imports.len(),
                    exports: p.bin.exports.len(),
                    symbols: p.bin.symbols.len(),
                    strings: p.strings.len(),
                },
                sections: p
                    .bin
                    .sections
                    .iter()
                    .map(|x| Section {
                        name: x.name.clone(),
                        addr: h(x.addr),
                        size: x.size,
                        offset: h(x.file_offset),
                        file_size: x.file_size,
                        perm: perm(x),
                    })
                    .collect(),
            })
        })
    }

    pub fn functions(&self) -> Result<Vec<FuncSummary>> {
        self.read(|s| {
            let lang = s.display_lang();
            Ok(s.prog
                .functions
                .values()
                .map(|f| FuncSummary {
                    addr: h(f.addr),
                    name: s.display_name(f.addr, lang).map(|(n, _)| n),
                    size: f.size,
                    blocks: f.blocks.len(),
                    insns: f.insn_count(),
                    thunk: f.thunk_of.clone(),
                    prov: s.provisional(f.addr).cloned(),
                    xrefs: s.prog.xrefs_to.get(&f.addr).map(|v| v.len()).unwrap_or(0),
                })
                .collect())
        })
    }

    pub fn function(&self, at: &str) -> Result<Func> {
        let a = addr(at)?;
        self.read(|s| {
            let f = s
                .prog
                .function_containing(a)
                .ok_or_else(|| Error::not_found(format!("no function at {at}")))?;
            let lang = s.display_lang();
            let name_of = |x: u64| s.display_name(x, lang).map(|(n, _)| n);
            let named = |x: u64| NamedAddr {
                addr: h(x),
                name: name_of(x),
            };
            let blocks = f
                .blocks
                .iter()
                .map(|b| Block {
                    start: h(b.start),
                    end: h(b.end),
                    succs: b.succs.iter().map(|x| h(*x)).collect(),
                    // where an indirect jump of the block went in a run, to blocks of this
                    // function that the analysis does not list as successors
                    observed: b
                        .insns
                        .iter()
                        .filter(|i| i.flow == Flow::IndirectJump)
                        .filter_map(|i| s.ann.observed.get(&i.addr))
                        .flatten()
                        .filter(|t| {
                            f.blocks.iter().any(|x| x.start == **t) && !b.succs.contains(*t)
                        })
                        .map(|t| h(*t))
                        .collect(),
                    handlers: b.handlers.iter().map(|x| h(*x)).collect(),
                    insns: b
                        .insns
                        .iter()
                        .map(|i| Insn {
                            a: h(i.addr),
                            b: i.bytes.iter().map(|x| format!("{x:02x}")).collect(),
                            m: i.mnemonic.clone(),
                            o: i.op_str.clone(),
                            f: i.flow,
                            t: i.target.map(h),
                            tn: i.target.and_then(name_of),
                            tp: i.target.is_some_and(|t| s.provisional(t).is_some()),
                            vn: s.var_notes(f.addr, i),
                            lbl: if i.addr != f.addr {
                                s.ann.names.get(&i.addr).cloned()
                            } else {
                                None
                            },
                            ac: s.prog.auto_comment_with(i, &name_of),
                            ob: s
                                .ann
                                .observed
                                .get(&i.addr)
                                .map(|to| to.iter().map(|t| named(*t)).collect())
                                .unwrap_or_default(),
                            c: s.ann.comments.get(&i.addr).cloned(),
                            x: s.prog.xrefs_to.get(&i.addr).map(|v| v.len()).unwrap_or(0),
                        })
                        .collect(),
                })
                .collect();
            let callers = s.prog.callers_of(f.addr).into_iter().map(named).collect();
            Ok(Func {
                addr: h(f.addr),
                name: name_of(f.addr),
                size: f.size,
                thunk: f.thunk_of.clone(),
                prov: s.provisional(f.addr).cloned(),
                vars: s
                    .ann
                    .suggested_vars
                    .get(&f.addr)
                    .into_iter()
                    .flatten()
                    .map(|(k, v)| VarSuggestion {
                        slot: k.clone(),
                        name: v.name.clone(),
                        confidence: v.confidence,
                        reason: v.reason.clone(),
                    })
                    .collect(),
                comment: s.ann.comments.get(&f.addr).cloned(),
                blocks,
                callers,
                callees: f.calls.iter().map(|c| named(*c)).collect(),
            })
        })
    }

    pub fn symbols(&self) -> Result<Symbols> {
        self.read(|s| {
            let b = &s.prog.bin;
            let thunks: BTreeMap<&str, u64> = s
                .prog
                .functions
                .values()
                .filter_map(|f| f.thunk_of.as_deref().map(|t| (t, f.addr)))
                .collect();
            Ok(Symbols {
                imports: b
                    .imports
                    .iter()
                    .map(|i| Import {
                        name: i.name.clone(),
                        library: i.library.clone(),
                        slot: h(i.slot),
                        stub: i.stub.map(h),
                        thunk: thunks.get(i.name.as_str()).map(|a| h(*a)),
                        linked: s.links.get(&i.slot).map(|l| Linked {
                            file: l.file.clone(),
                            addr: h(l.addr),
                        }),
                    })
                    .collect(),
                exports: b
                    .exports
                    .iter()
                    .map(|e| Export {
                        name: e.name.clone(),
                        addr: h(e.addr),
                        forwarder: e.forwarder.clone(),
                    })
                    .collect(),
                symbols: b
                    .symbols
                    .iter()
                    .map(|x| Symbol {
                        name: x.name.clone(),
                        addr: h(x.addr),
                        size: x.size,
                        kind: x.kind,
                    })
                    .collect(),
            })
        })
    }

    pub fn strings(&self) -> Result<Vec<StringEntry>> {
        self.read(|s| {
            Ok(s.prog
                .strings
                .iter()
                .map(|x| StringEntry {
                    addr: h(x.addr),
                    enc: x.encoding.to_string(),
                    value: x.value.clone(),
                    section: x.section.clone(),
                    xrefs: s.prog.xrefs_to.get(&x.addr).map(|v| v.len()).unwrap_or(0),
                })
                .collect())
        })
    }

    pub fn xrefs(&self, at: &str) -> Result<Xrefs> {
        let a = addr(at)?;
        self.read(|s| {
            let xrefs = s
                .prog
                .xrefs_to
                .get(&a)
                .into_iter()
                .flatten()
                .map(|x| {
                    let insn = x
                        .func
                        .and_then(|f| s.prog.functions.get(&f))
                        .and_then(|f| f.insns().find(|i| i.addr == x.from));
                    Xref {
                        from: h(x.from),
                        kind: x.kind.into(),
                        func: x.func.map(h),
                        func_name: x.func.and_then(|f| s.name_of(f)),
                        text: insn.map(|i| format!("{} {}", i.mnemonic, i.op_str)),
                    }
                })
                .collect();
            Ok(Xrefs {
                addr: h(a),
                name: s.name_of(a),
                xrefs,
            })
        })
    }

    pub fn hex(&self, at: &str, len: Option<usize>) -> Result<HexDump> {
        let a = addr(at)?;
        self.read(|s| {
            let b = &s.prog.bin;
            let sec = b
                .section_at(a)
                .ok_or_else(|| Error::not_found("address not mapped"))?;
            let len = len.unwrap_or(1024).min(1 << 16);
            let bytes = b.read(a, len).unwrap_or(&[]);
            Ok(HexDump {
                addr: h(a),
                section: sec.name.clone(),
                sec_start: h(sec.addr),
                sec_end: h(sec.addr + sec.size),
                bytes: bytes.iter().map(|x| format!("{x:02x}")).collect(),
                func: s.prog.function_containing(a).map(|f| h(f.addr)),
                name: s.name_of(a),
                string: s.prog.string_at(a).map(|x| x.value.clone()),
            })
        })
    }

    /// The memory image of the program, for emulating it.
    pub fn image(&self) -> Result<Image> {
        /// Most memory an image may take (the emulator limits itself too).
        const LIMIT: u64 = 64 << 20;
        self.read(|s| {
            let b = &s.prog.bin;
            let mut total = 0u64;
            let mut segments = Vec::new();
            for sec in b
                .sections
                .iter()
                .filter(|x| x.read && x.addr != 0 && x.size > 0)
            {
                total = total.saturating_add(sec.size);
                if total > LIMIT {
                    return Err(Error::bad("the program is too large to emulate"));
                }
                let bytes = b.read(sec.addr, sec.file_size as usize).unwrap_or(&[]);
                segments.push(Segment {
                    name: sec.name.clone(),
                    addr: h(sec.addr),
                    size: sec.size,
                    bytes: bytes.iter().map(|x| format!("{x:02x}")).collect(),
                    write: sec.write,
                    exec: sec.exec,
                });
            }
            Ok(Image {
                arch: b.info.arch,
                endian: b.info.endian,
                bits: b.info.bits,
                entry: h(b.info.entry),
                segments,
            })
        })
    }

    /// The pointers the program calls its imports through, for an emulator that
    /// replaces them: `(name, slot, stub)`, as in the binary's own imports.
    pub fn import_slots(&self) -> Result<Vec<(String, u64, Option<u64>)>> {
        self.read(|s| {
            Ok(s.prog
                .bin
                .imports
                .iter()
                .map(|i| (i.name.clone(), i.slot, i.stub))
                .collect())
        })
    }

    /// Keeps where indirect jumps and calls went in a run of the emulator, as `(instruction,
    /// target)`. An instruction that is not an indirect jump or call of a function, and a
    /// target that is not in executable memory, are ignored: they are no use as a hint.
    pub fn record_observed(&self, edges: &[(u64, u64)]) -> Result<ObservedSummary> {
        /// Targets kept for one instruction, so that a run in a loop cannot fill the project.
        const PER_SITE: usize = 256;
        self.write(|s| {
            let (mut added, mut ignored) = (0, 0);
            for &(site, target) in edges {
                let indirect = s.prog.function_containing(site).is_some_and(|f| {
                    f.blocks.iter().flat_map(|b| &b.insns).any(|i| {
                        i.addr == site && matches!(i.flow, Flow::IndirectJump | Flow::IndirectCall)
                    })
                });
                let executable =
                    s.prog.bin.sections.iter().any(|x| {
                        x.exec && (x.addr..x.addr.saturating_add(x.size)).contains(&target)
                    });
                let known = s.ann.observed.entry(site).or_default();
                if indirect && executable && (known.contains(&target) || known.len() < PER_SITE) {
                    added += usize::from(known.insert(target));
                } else {
                    ignored += 1;
                }
            }
            s.ann.observed.retain(|_, t| !t.is_empty());
            s.save()?;
            Ok(ObservedSummary { added, ignored })
        })
    }

    /// The observed targets, of the function that contains `at` or of all.
    pub fn observed(&self, at: Option<&str>) -> Result<Vec<(u64, Vec<u64>)>> {
        let within = at.map(addr).transpose()?;
        self.read(|s| {
            let range = match within {
                Some(a) => {
                    let f = s
                        .prog
                        .function_containing(a)
                        .ok_or_else(|| Error::not_found(format!("no function at 0x{a:x}")))?;
                    Some(f.addr..f.addr.saturating_add(f.size.max(1)))
                }
                None => None,
            };
            Ok(s.ann
                .observed
                .iter()
                .filter(|(site, _)| {
                    range.as_ref().is_none_or(|r| {
                        s.prog
                            .function_containing(**site)
                            .is_some_and(|f| r.contains(&f.addr))
                    })
                })
                .map(|(site, to)| (*site, to.iter().copied().collect()))
                .collect())
        })
    }

    /// Forgets the observed targets of the function that contains `at`, or of all. Returns how many
    /// instructions had some.
    pub fn clear_observed(&self, at: Option<&str>) -> Result<usize> {
        let sites: Vec<u64> = self.observed(at)?.into_iter().map(|(a, _)| a).collect();
        self.write(|s| {
            for site in &sites {
                s.ann.observed.remove(site);
            }
            s.save()?;
            Ok(sites.len())
        })
    }

    pub fn resolve(&self, q: &str) -> Result<Resolved> {
        let t = q.trim();
        self.read(|s| {
            let found = s
                .ann
                .names
                .iter()
                .find(|(_, n)| n.as_str() == t)
                .map(|(a, _)| *a)
                .or_else(|| {
                    s.prog
                        .functions
                        .values()
                        .find(|f| f.name == t)
                        .map(|f| f.addr)
                })
                .or_else(|| {
                    s.prog
                        .labels
                        .iter()
                        .find(|(_, n)| n.as_str() == t)
                        .map(|(a, _)| *a)
                })
                .or_else(|| {
                    // data symbols (global variables) are neither functions nor labels
                    s.prog
                        .bin
                        .symbols
                        .iter()
                        .find(|x| x.name == t && x.addr != 0)
                        .map(|x| x.addr)
                })
                .or_else(|| parse_addr(t));
            let found = match found {
                Some(a) => a,
                None => bunkai_lang::resolve_demangled(&s.prog, s.display_lang(), t)
                    .map_err(Error::bad)?
                    .ok_or_else(|| Error::not_found(format!("cannot resolve '{t}'")))?,
            };
            Ok(Resolved {
                addr: h(found),
                func: s.prog.function_containing(found).map(|f| h(f.addr)),
                mapped: s.prog.bin.is_mapped(found),
            })
        })
    }

    pub fn callgraph(&self, at: &str) -> Result<CallGraph> {
        let a = addr(at)?;
        self.read(|s| {
            // two levels of callees and one level of callers
            let mut nodes = BTreeSet::from([a]);
            let mut edges = BTreeSet::new();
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
            for f in s.prog.callers_of(a) {
                nodes.insert(f);
                edges.insert((f, a));
            }
            Ok(CallGraph {
                root: h(a),
                nodes: nodes
                    .iter()
                    .map(|n| GraphNode {
                        addr: h(*n),
                        name: s.name_of(*n).unwrap_or_else(|| h(*n)),
                    })
                    .collect(),
                edges: edges.iter().map(|(x, y)| [h(*x), h(*y)]).collect(),
            })
        })
    }

    pub fn rename(&self, at: &str, name: &str) -> Result<Ack> {
        let a = addr(at)?;
        let name = name.trim().to_string();
        self.write(|s| {
            if name.is_empty() {
                s.ann.names.remove(&a);
            } else {
                if name.chars().any(|c| c.is_whitespace()) {
                    return Err(Error::bad("names cannot contain whitespace"));
                }
                s.ann.names.insert(a, name);
            }
            s.save()?;
            Ok(Ack { ok: true })
        })
    }

    /// The user says a function starts at `at`. It is found again from there (the function that
    /// is there is replaced), and only the passes that depend on the functions run again.
    pub fn define_function(&self, at: &str) -> Result<FunctionEdited> {
        self.edit_function(at, true)
    }

    /// The user says no function starts at `at`; see [`Service::define_function`].
    pub fn undefine_function(&self, at: &str) -> Result<FunctionEdited> {
        self.edit_function(at, false)
    }

    fn edit_function(&self, at: &str, defined: bool) -> Result<FunctionEdited> {
        let a = addr(at)?;
        let registry = bunkai_core::PluginRegistry::global();
        let label = format!("{} 0x{a:x}", if defined { "define" } else { "undefine" });
        let edited = self.write(|s| {
            let nodes = progress::editing_nodes(registry, &label);
            let _job = self.progress.begin(&label, nodes);
            let observer = progress::NoCancel(&self.progress);
            self.progress.start(progress::EDIT);
            let t = std::time::Instant::now();
            let ran = if defined {
                s.prog.define_function(registry, a, &observer)
            } else {
                s.prog.undefine_function(registry, a, &observer)
            };
            let ran = match ran {
                Ok(r) => {
                    self.progress.finish(progress::EDIT, t.elapsed());
                    r
                }
                Err(e) => {
                    self.progress.fail(&e);
                    return Err(Error::bad(e));
                }
            };
            s.ann.function_edits.retain(|(x, _)| *x != a);
            s.ann.function_edits.push((a, defined));
            s.save()?;
            Ok(FunctionEdited {
                addr: format!("0x{a:x}"),
                functions: s.prog.functions.len(),
                reran: ran,
            })
        })?;
        // what the decompiler worked out from all functions is out of date
        self.start_background();
        Ok(edited)
    }

    /// Choose the source language the decompiler assumes: `auto` or a profile id (`c`, `rust`, `go`).
    pub fn set_lang(&self, id: &str) -> Result<Ack> {
        let id = id.trim().to_ascii_lowercase();
        self.write(|s| {
            bunkai_lang::select(&s.prog, Some(&id)).map_err(Error::bad)?;
            s.ann.lang = (id != "auto" && !id.is_empty()).then_some(id);
            s.save()?;
            Ok(Ack { ok: true })
        })
    }

    /// Choose how decompiled integer types are spelled: `auto`, `fixed` (`int32_t`) or a data
    /// model (`lp64`, `llp64`, `ilp32`, `ip16l32`).
    pub fn set_data_model(&self, name: &str) -> Result<Ack> {
        let name = name.trim().to_ascii_lowercase();
        self.write(|s| {
            decompile::style_for(&s.prog, Some(&name)).map_err(Error::bad)?;
            s.ann.data_model = (name != "auto" && !name.is_empty()).then_some(name);
            s.save()?;
            Ok(Ack { ok: true })
        })
    }

    /// Name (or, with an empty name, restore) the variable kept in stack slot `slot`
    /// (`rbp-0x14`) of the function containing `at`.
    pub fn rename_var(&self, at: &str, slot: &str, name: &str) -> Result<Ack> {
        let a = addr(at)?;
        let name = name.trim().to_string();
        if name.chars().any(|c| c.is_whitespace()) {
            return Err(Error::bad("names cannot contain whitespace"));
        }
        self.write(|s| {
            let f = s
                .prog
                .function_containing(a)
                .map(|f| f.addr)
                .ok_or_else(|| Error::not_found(format!("no function at {at}")))?;
            if name.is_empty() {
                if let Some(m) = s.ann.var_names.get_mut(&f) {
                    m.remove(slot);
                    if m.is_empty() {
                        s.ann.var_names.remove(&f);
                    }
                }
            } else {
                s.ann
                    .var_names
                    .entry(f)
                    .or_default()
                    .insert(slot.to_string(), name);
                // a provisional name for the same slot is settled
                if let Some(m) = s.ann.suggested_vars.get_mut(&f) {
                    m.remove(slot);
                    if m.is_empty() {
                        s.ann.suggested_vars.remove(&f);
                    }
                }
            }
            s.save()?;
            Ok(Ack { ok: true })
        })
    }

    /// Name a structure of the decompiled function at `at`, or with `offset` one of its
    /// fields and that field's type. `None` leaves a value as it is and an empty one
    /// restores it. The edit applies wherever the same structure shows up.
    pub fn edit_struct(
        &self,
        at: &str,
        structure: &str,
        offset: Option<u64>,
        name: Option<&str>,
        ty: Option<&str>,
    ) -> Result<Ack> {
        self.change_struct(at, structure, offset, name, ty, false)
    }

    pub fn add_struct_field(
        &self,
        at: &str,
        structure: &str,
        offset: u64,
        name: &str,
        ty: &str,
    ) -> Result<Ack> {
        self.change_struct(at, structure, Some(offset), Some(name), Some(ty), true)
    }

    fn change_struct(
        &self,
        at: &str,
        structure: &str,
        offset: Option<u64>,
        name: Option<&str>,
        ty: Option<&str>,
        add: bool,
    ) -> Result<Ack> {
        let a = addr(at)?;
        self.write(|s| {
            let f = s
                .prog
                .function_containing(a)
                .ok_or_else(|| Error::not_found(format!("no function at {at}")))?;
            let lang = bunkai_lang::select(&s.prog, s.ann.lang.as_deref()).map_err(Error::bad)?;
            let r = decompile::render(
                &s.prog,
                f,
                lang,
                Default::default(),
                &|_| None,
                &s.ann.structs,
            )
            .map_err(decompile_failed)?;
            let shown = r
                .functions
                .iter()
                .flat_map(|d| &d.structs)
                .find(|st| st.name == structure && st.id != bunkai_decomp::ast::Struct::FIXED)
                .ok_or_else(|| Error::not_found(format!("no struct {structure} at {at}")))?;

            // the edits that speak of this structure become one
            let mut edit = structs::Edit::default();
            let previous = s.ann.structs.clone();
            let (about, others): (Vec<_>, Vec<_>) = std::mem::take(&mut s.ann.structs)
                .into_iter()
                .partition(|e| {
                    e.sites
                        .iter()
                        .any(|(f, v)| r.structs.class_of(*f, v) == Some(shown.id))
                });
            for e in about {
                edit.name = edit.name.or(e.name);
                for (o, field) in e.fields {
                    edit.fields.entry(o).or_insert(field);
                }
                edit.sites.extend(e.sites);
            }
            edit.sites.extend(r.structs.sites(shown.id).iter().cloned());

            let model = decompile::model_for(&s.prog);
            let changed = match (offset, name, ty, add) {
                (Some(offset), Some(name), Some(ty), true) => (|| {
                    let name = field_name(shown, offset, name)?
                        .ok_or_else(|| Error::bad("adding a field requires a name"))?;
                    let (ty, bits, _) = structs::field_type_of(ty, &model).map_err(Error::bad)?;
                    if edit.fields.get(&offset).is_some_and(|field| field.added)
                        || !structs::field_fits(offset, bits, &shown.fields)
                    {
                        return Err(Error::bad(format!(
                            "field at {offset:#x} overlaps the layout or is out of range"
                        )));
                    }
                    edit.fields.insert(
                        offset,
                        structs::FieldEdit {
                            name: Some(name),
                            ty: Some(ty),
                            added: true,
                        },
                    );
                    Ok(())
                })(),
                (_, _, _, true) => Err(Error::bad(
                    "adding a field requires an offset, name and type",
                )),
                (Some(offset), _, _, false) => {
                    edit_field(&mut edit, shown, offset, name, ty, &model)
                }
                (None, _, Some(_), false) => Err(Error::bad("only fields have a type")),
                (None, _, None, false) => {
                    let names = r.structs.names(&others, &model);
                    set_struct_name(&mut edit, name, &names, shown.id)
                }
            };
            s.ann.structs = others;
            if let Err(e) = changed {
                s.ann.structs = previous;
                return Err(e);
            }
            let kept = edit.name.is_some() || !edit.fields.is_empty();
            // pointer fields that name this structure follow its new name
            if offset.is_none() {
                let new = edit
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("s{}", shown.id + 1));
                let (old, new) = (
                    format!("struct {} *", shown.name),
                    format!("struct {new} *"),
                );
                for field in s
                    .ann
                    .structs
                    .iter_mut()
                    .chain([&mut edit])
                    .flat_map(|e| e.fields.values_mut())
                {
                    if let Some(t) = &mut field.ty
                        && t.starts_with(&old)
                    {
                        *t = t.replacen(&old, &new, 1);
                    }
                }
            }
            if kept {
                s.ann.structs.push(edit);
            }
            if let Err(e) = s.save() {
                s.ann.structs = previous;
                return Err(e);
            }
            Ok(Ack { ok: true })
        })
    }

    pub fn comment(&self, at: &str, comment: &str) -> Result<Ack> {
        let a = addr(at)?;
        self.write(|s| {
            if comment.trim().is_empty() {
                s.ann.comments.remove(&a);
            } else {
                s.ann.comments.insert(a, comment.to_string());
            }
            s.save()?;
            Ok(Ack { ok: true })
        })
    }

    // ------------------------------------------------------------ AI naming

    /// Functions that still need a name, callees first (bottom-up).
    /// `all` also lists named functions (except thunks); `hide` treats symbol names as unknown.
    pub fn naming_queue(&self, limit: usize, all: bool, hide: bool) -> Result<Value> {
        self.read(|s| {
            let q: Vec<Value> = s
                .naming_order()
                .into_iter()
                .filter_map(|a| s.prog.functions.get(&a))
                .filter(|f| if all { f.thunk_of.is_none() } else { s.needs_name(f, hide) })
                .take(limit)
                .map(|f| json!({ "addr": h(f.addr), "name": s.func_name(f), "insns": f.insn_count(), "prov": s.provisional(f.addr) }))
                .collect();
            Ok(Value::Array(q))
        })
    }

    /// Pseudo-C of the function containing `at`, with the callees it names (for links in the UI).
    pub fn decompile(&self, at: &str) -> Result<Decompiled> {
        let a = addr(at)?;
        self.read(|s| {
            let f = s
                .prog
                .function_containing(a)
                .ok_or_else(|| Error::not_found(format!("no function at {at}")))?;
            if f.thunk_of.is_some() {
                return Err(Error::bad("a thunk has nothing to decompile"));
            }
            let lang = bunkai_lang::select(&s.prog, s.ann.lang.as_deref()).map_err(Error::bad)?;
            let style =
                decompile::style_for(&s.prog, s.ann.data_model.as_deref()).map_err(Error::bad)?;
            let renamed = |a: u64| {
                s.ann
                    .names
                    .get(&a)
                    .cloned()
                    .or_else(|| s.provisional(a).map(|g| g.name.clone()))
            };
            // the targets runs reached, at the jumps the analysis left unresolved (ADR-0062)
            let observed = s
                .prog
                .with_observed(f.addr, &s.ann.observed)
                .map_err(decompile_failed)?;
            let decompile::Rendered {
                functions: fs,
                structs: _,
                text: c,
                lines,
            } = decompile::render(
                &s.prog,
                observed.as_ref().unwrap_or(f),
                lang,
                style,
                &renamed,
                &s.ann.structs,
            )
            .map_err(decompile_failed)?;
            let java = decompile::is_java(&s.prog);
            // identifiers in the output that are functions of this binary
            let words: BTreeSet<&str> = c
                .split(|ch: char| {
                    !(ch.is_ascii_alphanumeric()
                        || ch == '_'
                        || (ch == ':' && lang.qualified_symbols()))
                })
                .map(|word| word.trim_matches(':'))
                .filter(|w| !w.is_empty())
                .collect();
            let mut links: BTreeMap<String, String> = BTreeMap::new();
            // Java output writes members by their simple names, with renames applied
            if java {
                let callees = f.calls.iter().filter_map(|a| s.prog.functions.get(a));
                // overloads share a name, which then says nothing about the target
                let mut ambiguous = BTreeSet::new();
                for g in callees {
                    let n = renamed(g.addr).unwrap_or_else(|| g.name.clone());
                    let n = n.split('(').next().unwrap_or(&n);
                    let n = n.rsplit('.').next().unwrap_or(n);
                    if words.contains(n) && links.insert(n.to_string(), h(g.addr)).is_some() {
                        ambiguous.insert(n.to_string());
                    }
                }
                links.retain(|n, _| !ambiguous.contains(n));
            }
            for g in s.prog.functions.values().filter(|_| !java) {
                let n = s
                    .prog
                    .labels
                    .get(&g.addr)
                    .cloned()
                    .unwrap_or_else(|| g.name.clone());
                let id = match lang.demangle(&n) {
                    Some(name) => decompile::display_ident(lang, &name),
                    None => decompile::c_ident(&n),
                };
                if words.contains(id.as_str()) {
                    links.insert(id, h(g.addr));
                }
            }
            // names the user or a model gave to the things the output mentions
            let mut names: BTreeMap<String, NameRef> = BTreeMap::new();
            let mut put = |id: &str, a: u64| {
                if let Some((n, prov)) = s.display_name(a, lang) {
                    names.insert(
                        id.to_string(),
                        NameRef {
                            addr: h(a),
                            name: n,
                            prov,
                        },
                    );
                }
            };
            for (id, a) in links
                .iter()
                .filter(|_| !java)
                .filter_map(|(k, v)| Some((k, addr(v).ok()?)))
            {
                put(id, a);
            }
            let mut by_label: Option<BTreeMap<String, u64>> = None;
            for w in words.iter().filter(|_| !java) {
                if let Some(a) = w
                    .strip_prefix("g_")
                    .and_then(|x| u64::from_str_radix(x, 16).ok())
                {
                    put(w, a);
                } else if !links.contains_key(*w)
                    && !w.starts_with("loc_")
                    && !w.starts_with('v')
                    && !w.starts_with("tmp")
                {
                    let map = by_label.get_or_insert_with(|| {
                        s.prog
                            .labels
                            .iter()
                            .map(|(a, l)| {
                                let id = match lang.demangle(l) {
                                    Some(name) => decompile::display_ident(lang, &name),
                                    None => decompile::c_ident(l),
                                };
                                (id, *a)
                            })
                            .collect()
                    });
                    if let Some(a) = map.get(*w) {
                        put(w, *a);
                    }
                }
            }
            // User names take precedence over compiler names and suggestions.
            let debug_names = bunkai_llvm::lift::debug_stack_names(&s.prog, f);
            let mut vars: BTreeMap<String, VarRef> = BTreeMap::new();
            for d in &fs {
                for (v, slot) in &d.slots {
                    let user = s.ann.var_names.get(&f.addr).and_then(|m| m.get(slot));
                    let sug = s.ann.suggested_vars.get(&f.addr).and_then(|m| m.get(slot));
                    let mut o = VarRef {
                        slot: slot.clone(),
                        name: None,
                        prov: None,
                        reason: None,
                    };
                    if let Some(n) = user {
                        o.name = Some(n.clone());
                        o.prov = Some(false);
                    } else if let Some(name) = debug_names.get(slot) {
                        o.name = Some(name.clone());
                        o.prov = Some(false);
                    } else if let Some(g) = sug {
                        o.name = Some(g.name.clone());
                        o.prov = Some(true);
                        o.reason = Some(g.reason.clone());
                    }
                    vars.insert(v.clone(), o);
                }
            }
            // the structures declared above the code, for the UI to edit
            let structs = bunkai_decomp::with_style(style, || {
                fs.iter()
                    .flat_map(|d| &d.structs)
                    .map(|st| StructRef {
                        name: st.name.clone(),
                        fields: st
                            .fields
                            .iter()
                            .map(|f| FieldRef {
                                offset: f.offset,
                                name: f.name.clone(),
                                ty: f.ty.c(true),
                            })
                            .collect(),
                    })
                    .collect()
            });
            let (detected_lang, score) = bunkai_lang::detect(&s.prog);
            Ok(Decompiled {
                structs,
                addr: h(f.addr),
                name: s.display_name(f.addr, lang).map(|(n, _)| n),
                names,
                vars,
                // the spelling in force, and what detection would pick
                types: s.ann.data_model.clone().unwrap_or_else(|| "auto".into()),
                detected: decompile::model_for(&s.prog).name.to_string(),
                // the language profile in force, what detection would pick, and the choices
                lang: s.ann.lang.clone().unwrap_or_else(|| "auto".into()),
                lang_used: if java { "java" } else { lang.id() }.to_string(),
                lang_detected: Detected {
                    id: detected_lang.id().to_string(),
                    score,
                },
                langs: bunkai_lang::all()
                    .iter()
                    .map(|l| LangChoice {
                        id: l.id().to_string(),
                        name: l.name().to_string(),
                    })
                    .collect(),
                gotos: c.matches("goto ").count(),
                c,
                // machine address each line was made from (null: none)
                lines: lines.iter().map(|a| a.map(h)).collect(),
                links,
            })
        })
    }

    /// Text context for naming the function at `at` (see [`Session::naming_context`]).
    pub fn naming_context(&self, at: &str, hide: bool) -> Result<Value> {
        let a = addr(at)?;
        self.read(|s| {
            let f = s
                .prog
                .function_containing(a)
                .ok_or_else(|| Error::not_found(format!("no function at {at}")))?;
            Ok(json!({
                "addr": h(f.addr),
                "name": s.func_name(f),
                // the analysis name: the real symbol when the binary has symbols
                "symbol": f.name,
                "binary": s.binary_summary(),
                "context": s.naming_context(f, hide),
            }))
        })
    }

    /// Record a provisional name. With `slot` (e.g. `rbp-0x14`) it names a stack
    /// variable of the function containing `at`; otherwise the function / data at `at`.
    pub fn suggest(&self, at: &str, slot: Option<&str>, sug: Suggestion) -> Result<Ack> {
        let a = addr(at)?;
        let name: String = sug
            .name
            .trim()
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if name.is_empty() {
            return Err(Error::bad("empty name"));
        }
        let sug = Suggestion {
            name,
            confidence: sug.confidence.clamp(0.0, 1.0),
            ..sug
        };
        self.write(|s| {
            match slot.map(str::trim).filter(|x| !x.is_empty()) {
                Some(slot) => {
                    let f = s
                        .prog
                        .function_containing(a)
                        .map(|f| f.addr)
                        .ok_or_else(|| Error::not_found(format!("no function at {at}")))?;
                    s.ann
                        .suggested_vars
                        .entry(f)
                        .or_default()
                        .insert(slot.to_string(), sug);
                }
                None => {
                    s.ann.suggested.insert(a, sug);
                }
            }
            s.save()?;
            Ok(Ack { ok: true })
        })
    }

    /// All provisional names (functions / data, then stack variables).
    pub fn suggestions(&self) -> Result<Suggestions> {
        self.read(|s| {
            let names = s
                .ann
                .suggested
                .iter()
                .map(|(a, v)| NamedSuggestion {
                    addr: h(*a),
                    current: s.name_of(*a),
                    active: s.provisional(*a).is_some(),
                    suggestion: v.clone(),
                })
                .collect();
            let vars = s
                .ann
                .suggested_vars
                .iter()
                .flat_map(|(f, m)| {
                    m.iter().map(move |(k, v)| SlotSuggestion {
                        func: h(*f),
                        slot: k.clone(),
                        suggestion: v.clone(),
                    })
                })
                .collect();
            Ok(Suggestions { names, vars })
        })
    }

    /// Turn a provisional name into a user name (`accept`) or drop it.
    pub fn resolve_suggestion(&self, at: &str, slot: Option<&str>, accept: bool) -> Result<Ack> {
        let a = addr(at)?;
        self.write(|s| {
            match slot.filter(|x| !x.is_empty()) {
                Some(slot) => {
                    let f = s.prog.function_containing(a).map(|f| f.addr).unwrap_or(a);
                    let m = s
                        .ann
                        .suggested_vars
                        .get_mut(&f)
                        .ok_or_else(|| Error::not_found("no variable suggestions"))?;
                    let v = m
                        .remove(slot)
                        .ok_or_else(|| Error::not_found(format!("no suggestion for {slot}")))?;
                    if m.is_empty() {
                        s.ann.suggested_vars.remove(&f);
                    }
                    if accept {
                        s.ann
                            .var_names
                            .entry(f)
                            .or_default()
                            .insert(slot.to_string(), v.name);
                    }
                }
                None => {
                    let v = s
                        .ann
                        .suggested
                        .remove(&a)
                        .ok_or_else(|| Error::not_found(format!("no suggestion at {at}")))?;
                    if accept {
                        s.ann.names.insert(a, v.name);
                    }
                }
            }
            s.save()?;
            Ok(Ack { ok: true })
        })
    }

    pub fn project_export(&self) -> Result<Value> {
        self.read(|s| Ok(serde_json::to_value(&s.ann).unwrap()))
    }

    pub fn project_import(&self, v: Value) -> Result<Ack> {
        let ann: Annotations = serde_json::from_value(v).map_err(|e| Error::bad(e.to_string()))?;
        self.write(|s| {
            s.ann = ann;
            s.save()?;
            Ok(Ack { ok: true })
        })
    }

    fn run_vuln_scan(
        &self,
        target: Option<&str>,
        min_confidence: Option<f32>,
        cwe: Option<&str>,
    ) -> Result<Scanned> {
        let cwe = match cwe.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(bunkai_vuln::parse_cwe(raw).map_err(Error::bad)?),
            None => None,
        };
        let min_confidence = match min_confidence {
            Some(c) if c.is_nan() || !(0.0..=1.0).contains(&c) => {
                return Err(Error::bad("min_confidence must be between 0.0 and 1.0"));
            }
            Some(c) => c,
            None => 0.0,
        };
        let target = target.map(str::trim).filter(|s| !s.is_empty());
        if let Some(sources) = self.open_sources() {
            if target.is_some() {
                return Err(Error::bad(
                    "a function cannot be named when a source tree is open",
                ));
            }
            let opts = vuln_route::SourceScan {
                min_confidence,
                cwe,
            };
            return self.scan_sources(&sources, &opts);
        }
        let target_addr = match target {
            Some(t) => Some(addr(&self.resolve(t)?.addr)?),
            None => None,
        };
        let scanned = self.read(|s| {
            let lang = s.display_lang();
            let _job = self
                .progress
                .begin("vulnerability scan", progress::scan_nodes());
            let opts = vuln_route::ProgramScan {
                target: target_addr,
                min_confidence,
                cwe,
                lang: s.ann.lang.clone(),
                raw_ir: false,
                decompiled: false,
                observer: Some(bunkai_vuln::Observer(Arc::new(progress::ScanWatch(
                    Arc::clone(&self.progress),
                )))),
            };
            self.progress.start(progress::SCAN);
            let started = std::time::Instant::now();
            let mut report = vuln_route::scan_program(&s.prog, &opts).map_err(|e| {
                self.progress.fail(&e);
                Error::internal(e)
            })?;
            if report.stopped {
                self.progress.fail(bunkai_core::CANCELLED);
            } else {
                self.progress.finish(progress::SCAN, started.elapsed());
            }
            for f in &mut report.findings {
                if let Some(fa) = f.location.func
                    && let Some((shown, _)) = s.display_name(fa, lang)
                {
                    f.location.func_name = Some(shown);
                }
                for step in &mut f.evidence.path {
                    if let Some(fa) = step.func
                        && let Some((shown, _)) = s.display_name(fa, lang)
                    {
                        step.func_name = Some(shown);
                    }
                }
            }
            Ok(Scanned {
                report,
                path: s.prog.bin.info.path.clone(),
                revision: None,
            })
        });
        // the job ended the work of the decompiler's preparation: it goes on
        self.start_background();
        scanned
    }

    /// Scan what is open for vulnerabilities: the lifted IR of a program (all of it, or the
    /// function at `target`), or the files of a source tree, which are read again first.
    pub fn vulns(
        &self,
        target: Option<&str>,
        min_confidence: Option<f32>,
        cwe: Option<&str>,
    ) -> Result<VulnReport> {
        let scanned = self.run_vuln_scan(target, min_confidence, cwe)?;
        Ok(VulnReport {
            revision: scanned.revision,
            ..vuln_report(scanned.report)
        })
    }

    /// Vulnerability scan results serialized as an OASIS SARIF 2.1.0 JSON document.
    pub fn vulns_sarif(
        &self,
        target: Option<&str>,
        min_confidence: Option<f32>,
        cwe: Option<&str>,
    ) -> Result<Value> {
        let scanned = self.run_vuln_scan(target, min_confidence, cwe)?;
        Ok(bunkai_vuln::to_sarif(&scanned.report, &scanned.path))
    }
}

/// What a scan found, and in what.
struct Scanned {
    report: bunkai_vuln::Report,
    path: String,
    /// the snapshot of the source tree that was scanned
    revision: Option<u64>,
}

/// A report of the scanner as the API gives it.
pub fn vuln_report(report: bunkai_vuln::Report) -> VulnReport {
    VulnReport {
        findings: report
            .findings
            .into_iter()
            .map(|f| {
                let cwe_tag = f.cwe_tag();
                let provenance = f.provenance;
                VulnFinding {
                    rule: f.rule,
                    cwe: cwe_tag,
                    severity: f.severity.into(),
                    confidence: f.confidence,
                    message: f.message,
                    location: VulnLocation {
                        addr: f.location.addr.map(h),
                        func: f.location.func.map(h),
                        func_name: f.location.func_name,
                        span: f.location.span.map(|s| VulnSpan {
                            file: s.file,
                            line: s.line,
                            col: s.col,
                            end_line: s.end_line,
                            end_col: s.end_col,
                        }),
                    },
                    evidence: VulnEvidence {
                        ir: f.evidence.ir,
                        insn: f.evidence.insn,
                        note: f.evidence.note,
                        path: f
                            .evidence
                            .path
                            .into_iter()
                            .map(|st| VulnStep {
                                kind: st.kind.into(),
                                addr: st.addr.map(h),
                                func: st.func.map(h),
                                func_name: st.func_name,
                                ir: st.ir,
                                note: st.note,
                            })
                            .collect(),
                    },
                    provenance: provenance.into(),
                }
            })
            .collect(),
        rules: report
            .rules
            .into_iter()
            .map(|r| VulnRule {
                id: r.id,
                name: r.name,
                cwe: format!("CWE-{}", r.cwe),
                severity: r.severity.into(),
                description: r.description,
            })
            .collect(),
        analyzed_functions: report.analyzed_functions,
        optimized_ir: report.optimized_ir,
        revision: None,
        stopped: report.stopped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Responses are compared in the JSON form the UI receives.
    fn json<T: serde::Serialize>(r: Result<T>) -> serde_json::Value {
        serde_json::to_value(r.unwrap()).unwrap()
    }

    #[test]
    fn structures_are_shared_and_edited() {
        if bunkai_llvm::opt::backend().is_none() {
            return;
        }
        let svc = Service::new();
        let raw = RawOptions {
            arch: Some("x86_64".into()),
            base: Some("0x1000".into()),
            big_endian: false,
        };
        // 0x1000: p->[0x10] = 5; callee(p)    0x100e: return p->[0] + p->[8]
        let code = vec![
            0x48, 0xc7, 0x47, 0x10, 0x05, 0, 0, 0, 0xe8, 0x01, 0, 0, 0, 0xc3, 0x48, 0x8b, 0x07,
            0x48, 0x8b, 0x4f, 0x08, 0x48, 0x01, 0xc8, 0xc3,
        ];
        svc.open_bytes("t.bin", code, &raw).unwrap();
        let c = |at: &str| svc.decompile(at).unwrap().c;
        for at in ["0x1000", "0x100e"] {
            let d = svc.decompile(at).unwrap();
            assert_eq!(d.structs[0].name, "s1", "{}", d.c);
            assert_eq!(d.structs[0].fields.len(), 3, "{}", d.c);
        }

        svc.edit_struct("0x100e", "s1", None, Some("Node"), None)
            .unwrap();
        svc.edit_struct(
            "0x100e",
            "Node",
            Some(8),
            Some("next"),
            Some("struct Node*"),
        )
        .unwrap();
        assert!(
            c("0x1000").contains("struct Node *next;"),
            "{}",
            c("0x1000")
        );

        svc.add_struct_field("0x100e", "Node", 0x19, "flags", "unsigned int")
            .unwrap();
        let saved = svc.project_export().unwrap();
        assert_eq!(saved["structs"][0]["fields"]["25"]["added"], true);
        svc.project_import(saved.clone()).unwrap();
        for at in ["0x1000", "0x100e"] {
            let d = svc.decompile(at).unwrap();
            assert!(d.c.contains("unsigned int flags;"), "{}", d.c);
            assert!(d.c.contains("#pragma pack(push, 1)"), "{}", d.c);
            assert!(
                d.structs[0]
                    .fields
                    .iter()
                    .any(|f| f.offset == 0x19 && f.name == "flags")
            );
        }
        for (offset, name) in [
            (4, "overlap"),
            (0x19, "same"),
            (0x1c, "overlap"),
            (0x20, "flags"),
            (u64::MAX, "overflow"),
        ] {
            assert!(
                svc.add_struct_field("0x1000", "Node", offset, name, "int")
                    .is_err()
            );
        }
        assert_eq!(saved, svc.project_export().unwrap());
        svc.edit_struct("0x1000", "Node", Some(0x19), None, Some(""))
            .unwrap();
        assert!(!c("0x100e").contains("flags"));

        // nothing changes when an edit is refused
        let before = serde_json::to_value(svc.project_export().unwrap()).unwrap();
        for (offset, name, ty) in [
            (None, Some("s7"), None),
            (None, Some("int"), None),
            (None, None, Some("int")),
            (Some(8), Some("field_10"), None),
            (Some(8), None, Some("int")),
            (Some(4), Some("x"), None),
        ] {
            assert!(
                svc.edit_struct("0x1000", "Node", offset, name, ty).is_err(),
                "{offset:?} {name:?} {ty:?}"
            );
        }
        assert_eq!(before, svc.project_export().unwrap());

        // renaming the structure keeps the pointers to it right
        svc.edit_struct("0x1000", "Node", None, Some("List"), None)
            .unwrap();
        assert!(
            c("0x100e").contains("struct List *next;"),
            "{}",
            c("0x100e")
        );

        // empty values restore, and an edit with nothing left goes away
        svc.edit_struct("0x1000", "List", Some(8), Some(""), Some(""))
            .unwrap();
        svc.edit_struct("0x1000", "List", None, Some(""), None)
            .unwrap();
        assert!(svc.project_export().unwrap().get("structs").is_none());
        assert!(c("0x1000").contains("field_8;"));
    }

    #[test]
    fn raw_roundtrip() {
        let svc = Service::new();
        assert!(svc.info().is_err());
        let raw = RawOptions {
            arch: Some("x86_64".into()),
            base: Some("0x1000".into()),
            big_endian: false,
        };
        svc.open_bytes("t.bin", vec![0xe8, 0x01, 0, 0, 0, 0xc3, 0xc3], &raw)
            .unwrap();
        assert_eq!(json(svc.functions()).as_array().unwrap().len(), 2);
        svc.rename("0x1006", "helper").unwrap();
        let f = json(svc.function("0x1000"));
        assert_eq!(f["callees"][0]["name"], "helper");
        assert_eq!(svc.resolve("helper").unwrap().addr, "0x1006");
    }

    #[test]
    fn listing_demangles_symbols_without_overriding_renames() {
        let svc = Service::new();
        let raw = RawOptions {
            arch: Some("x86_64".into()),
            base: Some("0x1000".into()),
            big_endian: false,
        };
        svc.open_bytes("t.bin", vec![0xe8, 1, 0, 0, 0, 0xc3, 0xc3], &raw)
            .unwrap();
        let addr = 0x1006;
        let target = "0x1006";
        let mangled = "_ZN3app6helper17h0123456789abcdefE";
        let readable = "app::helper";
        svc.write(|s| {
            s.prog.labels.insert(addr, mangled.into());
            s.prog.bin.symbols.push(bunkai_core::loader::Symbol {
                name: mangled.into(),
                addr,
                size: 1,
                kind: bunkai_core::loader::SymbolKind::Function,
            });
            Ok(())
        })
        .unwrap();

        assert_eq!(json(svc.functions())[1]["name"], readable);
        assert_eq!(json(svc.function(target))["name"], readable);
        let caller = json(svc.function("0x1000"));
        let call = &caller["blocks"][0]["insns"][0];
        assert_eq!(call["t"], target);
        assert_eq!(call["tn"], readable);
        assert_eq!(call["ac"], readable);
        assert_eq!(caller["callees"][0]["name"], readable);
        assert_eq!(svc.resolve(mangled).unwrap().addr, target);
        assert_eq!(svc.resolve(readable).unwrap().addr, target);

        svc.set_lang("c").unwrap();
        assert_eq!(json(svc.functions())[1]["name"], mangled);
        assert!(svc.resolve(readable).is_err());
        svc.set_lang("auto").unwrap();
        let user_name = "_ZN3app5named17h0123456789abcdefE";
        svc.rename(target, user_name).unwrap();
        assert_eq!(json(svc.functions())[1]["name"], user_name);
        svc.rename(target, "").unwrap();
        assert_eq!(json(svc.functions())[1]["name"], readable);

        svc.write(|s| {
            s.prog
                .labels
                .insert(0x1000, "_ZN3app6helper17hfedcba9876543210E".into());
            Ok(())
        })
        .unwrap();
        let err = svc.resolve(readable).unwrap_err();
        assert!(err.message.contains("ambiguous demangled name"));
    }
}

#[cfg(test)]
mod datamodel_tests {
    use super::*;
    use bunkai_core::{Binary, LoadOptions};

    fn program(sample: &str) -> Program {
        let path = format!("{}/../../samples/{sample}", env!("CARGO_MANIFEST_DIR"));
        let bin = Binary::load(
            &path,
            std::fs::read(&path).unwrap(),
            &LoadOptions::default(),
        )
        .unwrap();
        Program::analyze(bin).unwrap()
    }

    #[test]
    fn model_is_detected_from_the_binary() {
        let m = |s| decompile::model_for(&program(s));
        assert_eq!(m("hello_x64.elf").name, "lp64");
        assert_eq!(m("hello.exe").name, "llp64");
        assert_eq!(m("hello_thumb.elf").name, "ilp32");
        // plain char: signed on x86, unsigned on ARM Linux, signed on Apple ARM
        assert!(m("hello_x64.elf").char_signed);
        assert!(!m("hello_arm64.elf").char_signed);
        assert!(m("hello_arm64.macho").char_signed);
    }

    #[test]
    fn the_file_corrects_what_the_architecture_gets_wrong() {
        let model = |s: &str, edit: &dyn Fn(&mut Program)| {
            let mut p = program(s);
            edit(&mut p);
            decompile::model_for(&p)
        };
        // x32: x86-64 code in a 32-bit ELF class has 32-bit `long` and pointers
        let x32 = model("hello_x64.elf", &|p| p.bin.info.bits = 32);
        assert_eq!((x32.name, x32.pointer), ("ilp32", 32));
        // Cygwin and MSYS2: a 64-bit PE with a POSIX layer is LP64 (wchar_t stays 16 bits)
        let cyg = |dll: &'static str| {
            model("hello.exe", &move |p| {
                p.bin.info.libraries.push(dll.to_string());
            })
        };
        for dll in ["cygwin1.dll", "MSYS-2.0.dll"] {
            let m = cyg(dll);
            assert_eq!((m.name, m.wchar), ("lp64", 2), "{dll}");
        }
        // MinGW-w64 keeps the Windows ABI, so GNU ld changes nothing
        let mingw = model("hello.exe", &|p| p.bin.toolchain.linker = Some((2, 41)));
        assert_eq!(mingw.name, "llp64");
        // a file for another OS gets no names from the layouts of Linux libraries
        let linux = |abi| {
            model("hello_x64.elf", &move |p| {
                p.bin.info.libraries = vec!["libc.so.6".into()];
                p.bin.toolchain.os_abi = Some(abi);
            })
        };
        assert!(linux(3).layouts.is_some());
        assert!(linux(9).layouts.is_none());
    }

    #[test]
    fn language_is_detected_and_can_be_chosen() {
        let p = program("hello_x64.elf");
        // a plain C binary stays C; unknown names are refused; a choice wins over detection
        assert_eq!(bunkai_lang::select(&p, None).unwrap().id(), "c");
        assert_eq!(bunkai_lang::select(&p, Some("auto")).unwrap().id(), "c");
        assert_eq!(bunkai_lang::select(&p, Some("rust")).unwrap().id(), "rust");
        assert!(bunkai_lang::select(&p, Some("cobol")).is_err());
    }

    #[test]
    fn windows_calls_use_the_microsoft_convention() {
        if bunkai_llvm::opt::backend().is_none() {
            return;
        }
        let p = program("hello.exe");
        let f = p.function_containing(p.bin.info.entry).unwrap();
        let c = decompile::decompile(&p, f, bunkai_lang::by_id("c").unwrap())
            .unwrap()
            .iter()
            .map(|d| d.to_c())
            .collect::<String>();
        // rcx rdx r8 r9 carry MessageBoxA's four arguments
        assert!(c.contains("\"Hello from PE\", \"Kaiseki\", 0)"), "{c}");
    }

    #[test]
    fn style_can_be_overridden() {
        let p = program("hello_x64.elf");
        use bunkai_decomp::TypeStyle;
        assert!(
            matches!(decompile::style_for(&p, None), Ok(TypeStyle::Native(m)) if m.name == "lp64")
        );
        assert!(matches!(
            decompile::style_for(&p, Some("auto")),
            Ok(TypeStyle::Native(_))
        ));
        assert_eq!(
            decompile::style_for(&p, Some("fixed")),
            Ok(TypeStyle::Fixed)
        );
        assert!(
            matches!(decompile::style_for(&p, Some("LLP64")), Ok(TypeStyle::Native(m)) if m.name == "llp64")
        );
        assert!(decompile::style_for(&p, Some("nope")).is_err());
    }
}
