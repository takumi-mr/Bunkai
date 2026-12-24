//! What the UI-facing methods of [`crate::Service`] return. The OpenAPI
//! description of the HTTP API (and so the frontend's types) comes from these.
//!
//! Addresses are `0x...` strings: JavaScript numbers cannot hold 64 bits.
//! `#[schema(required)]` marks fields that are always present, even as `null`.

use crate::Suggestion;
use bunkai_core::loader::SymbolKind;
use bunkai_core::{Arch, Endian, Flow, Format, XrefKind};
use serde::Serialize;
use std::collections::BTreeMap;
use utoipa::ToSchema;

/// A change was applied.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Ack {
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Opened {
    pub functions: usize,
    pub path: String,
}

/// What kind of target is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    None,
    /// a binary or bytecode
    Program,
    /// script files
    Sources,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TargetInfo {
    pub kind: TargetKind,
    #[schema(required)]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Script,
    /// a dependency manifest (`requirements.txt` ...)
    Manifest,
}

/// A file of the open source tree.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SourceEntry {
    /// relative to the root of the tree, with `/`
    pub path: String,
    pub kind: SourceKind,
    pub lines: usize,
}

/// The open source tree: the files that the vulnerability scan reads.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SourceTree {
    pub path: String,
    /// changes when a scan reads files that are not the same any more
    pub revision: u64,
    pub files: Vec<SourceEntry>,
}

/// The text of one file of the open source tree.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SourceText {
    pub path: String,
    /// the snapshot that the text is of
    pub revision: u64,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Section {
    pub name: String,
    pub addr: String,
    pub size: u64,
    pub offset: String,
    pub file_size: u64,
    /// e.g. `r-x`
    pub perm: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Counts {
    pub functions: usize,
    pub imports: usize,
    pub exports: usize,
    pub symbols: usize,
    pub strings: usize,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompilerVersion {
    Exact {
        value: String,
    },
    Range {
        first: String,
        /// Exclusive upper bound.
        #[schema(required)]
        before: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CompilerInfo {
    pub toolchain: &'static str,
    #[schema(required)]
    pub version: Option<CompilerVersion>,
}

impl From<bunkai_lang::CompilerMetadata> for CompilerInfo {
    fn from(info: bunkai_lang::CompilerMetadata) -> Self {
        use bunkai_lang::VersionEvidence;
        let format = |bunkai_lang::Version {
                          major,
                          minor,
                          patch,
                      }| format!("{major}.{minor}.{patch}");
        Self {
            toolchain: info.toolchain,
            version: info.version.map(|version| match version {
                VersionEvidence::Exact(v) => CompilerVersion::Exact { value: format(v) },
                VersionEvidence::Range { first, before } => CompilerVersion::Range {
                    first: format(first),
                    before: before.map(format),
                },
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Info {
    pub path: String,
    #[schema(value_type = String)]
    pub format: Format,
    #[schema(value_type = String)]
    pub arch: Arch,
    pub bits: u32,
    #[schema(value_type = String)]
    pub endian: Endian,
    pub entry: String,
    pub base: String,
    pub file_size: u64,
    pub libraries: Vec<String>,
    /// Compiler evidence recovered from this file.
    #[schema(required)]
    pub compiler: Option<CompilerInfo>,
    /// Calling convention selected for native decompilation.
    #[schema(required)]
    pub decompile_abi: Option<&'static str>,
    /// annotations are saved to disk
    pub persistent: bool,
    pub counts: Counts,
    pub sections: Vec<Section>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FuncSummary {
    pub addr: String,
    #[schema(required)]
    pub name: Option<String>,
    pub size: u64,
    pub blocks: usize,
    pub insns: usize,
    #[schema(required)]
    pub thunk: Option<String>,
    /// set when the name is provisional
    #[schema(required)]
    pub prov: Option<Suggestion>,
    pub xrefs: usize,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Insn {
    /// address
    pub a: String,
    /// bytes, in hex
    pub b: String,
    /// mnemonic
    pub m: String,
    /// operands
    pub o: String,
    /// control flow kind
    #[schema(value_type = String)]
    pub f: Flow,
    /// branch / call target
    #[schema(required)]
    pub t: Option<String>,
    /// name of the target
    #[schema(required)]
    pub tn: Option<String>,
    /// the target name is provisional
    pub tp: bool,
    /// provisional variable names of stack slots used here, e.g. `rbp-0x14=count?`
    #[schema(required)]
    pub vn: Option<String>,
    /// user label on this instruction
    #[schema(required)]
    pub lbl: Option<String>,
    /// comment generated by the analysis
    #[schema(required)]
    pub ac: Option<String>,
    /// where this indirect jump or call went in runs of the emulator (a hint, not a proof)
    pub ob: Vec<NamedAddr>,
    /// user comment
    #[schema(required)]
    pub c: Option<String>,
    /// number of references to this address
    pub x: usize,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Block {
    pub start: String,
    pub end: String,
    pub succs: Vec<String>,
    /// Blocks of the function that an indirect jump in this block went to in a run of the
    /// emulator, and that are not in `succs`. A hint, not a proof.
    pub observed: Vec<String>,
    /// where an exception raised in the block continues
    pub handlers: Vec<String>,
    pub insns: Vec<Insn>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NamedAddr {
    pub addr: String,
    #[schema(required)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VarSuggestion {
    pub slot: String,
    pub name: String,
    pub confidence: f32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Func {
    pub addr: String,
    #[schema(required)]
    pub name: Option<String>,
    pub size: u64,
    #[schema(required)]
    pub thunk: Option<String>,
    #[schema(required)]
    pub prov: Option<Suggestion>,
    pub vars: Vec<VarSuggestion>,
    #[schema(required)]
    pub comment: Option<String>,
    pub blocks: Vec<Block>,
    pub callers: Vec<NamedAddr>,
    pub callees: Vec<NamedAddr>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Import {
    pub name: String,
    pub library: String,
    pub slot: String,
    #[schema(required)]
    pub stub: Option<String>,
    #[schema(required)]
    pub thunk: Option<String>,
    /// the export of a library file that the import resolves to
    #[schema(required)]
    pub linked: Option<Linked>,
}

/// An import's destination in a library file next to the analysed file.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Linked {
    pub file: String,
    pub addr: String,
}

/// A file of the open workspace.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WorkspaceFile {
    pub id: String,
    pub path: String,
    /// `binary`, `library`, `debug`, or `source`: a tree of scripts that is read where it is
    pub role: String,
    /// the file inside the archive at `path` that this entry is (a native library of an APK)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

/// The open workspace: a directory that holds the analysed files.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Workspace {
    pub path: String,
    /// the id of the file that is open
    #[schema(required)]
    pub current: Option<String>,
    pub files: Vec<WorkspaceFile>,
}

/// An Android package (APK) and what is analysed of it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PackageInfo {
    pub name: String,
    /// the entry that is open (a DEX file or a native library); none for the whole package
    #[schema(required)]
    pub current: Option<String>,
    /// the parts that matter: DEX files, native libraries, manifest, resources, signatures
    pub entries: Vec<PackageEntry>,
    #[schema(required)]
    pub manifest: Option<PackageManifest>,
    /// why the manifest could not be read
    #[schema(required)]
    pub manifest_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PackageEntry {
    pub name: String,
    /// `dex`, `native`, `manifest`, `resources`, `signature` or `other`
    pub kind: String,
    /// the ABI directory of a native library
    #[schema(required)]
    pub abi: Option<String>,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PackageManifest {
    pub package: String,
    #[schema(required)]
    pub version_code: Option<u32>,
    #[schema(required)]
    pub version_name: Option<String>,
    #[schema(required)]
    pub min_sdk: Option<u32>,
    #[schema(required)]
    pub target_sdk: Option<u32>,
    /// the `Application` class
    #[schema(required)]
    pub application: Option<String>,
    pub debuggable: bool,
    #[schema(required)]
    pub allow_backup: Option<bool>,
    #[schema(required)]
    pub uses_cleartext_traffic: Option<bool>,
    pub permissions: Vec<String>,
    /// permissions the app defines itself
    pub defined_permissions: Vec<String>,
    pub components: Vec<PackageComponent>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PackageComponent {
    /// `activity`, `service`, `receiver` or `provider`
    pub kind: String,
    /// the class, with its package
    pub name: String,
    /// other apps can start it
    pub exposed: bool,
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    #[schema(required)]
    pub permission: Option<String>,
    /// the activity the launcher starts
    pub launcher: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Export {
    pub name: String,
    pub addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Symbol {
    pub name: String,
    pub addr: String,
    pub size: u64,
    #[schema(value_type = String)]
    pub kind: SymbolKind,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Symbols {
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub symbols: Vec<Symbol>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StringEntry {
    pub addr: String,
    /// encoding
    pub enc: String,
    pub value: String,
    pub section: String,
    pub xrefs: usize,
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum RefKind {
    Call,
    Jump,
    Data,
}

impl From<XrefKind> for RefKind {
    fn from(k: XrefKind) -> RefKind {
        match k {
            XrefKind::Call => RefKind::Call,
            XrefKind::Jump => RefKind::Jump,
            XrefKind::Data => RefKind::Data,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Xref {
    pub from: String,
    pub kind: RefKind,
    #[schema(required)]
    pub func: Option<String>,
    #[schema(required)]
    pub func_name: Option<String>,
    #[schema(required)]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Xrefs {
    pub addr: String,
    #[schema(required)]
    pub name: Option<String>,
    pub xrefs: Vec<Xref>,
}

/// A piece of the memory image of a program.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Segment {
    pub name: String,
    pub addr: String,
    /// bytes in memory; what the file does not back (`.bss`) is zero
    pub size: u64,
    /// the bytes the file provides, as hex (shorter than `size` for `.bss`)
    pub bytes: String,
    pub write: bool,
    pub exec: bool,
}

/// What [`crate::Service::record_observed`] did with the edges it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedSummary {
    pub added: usize,
    pub ignored: usize,
}

/// What an emulator needs to start the program: where to put what, and where to begin.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Image {
    #[schema(value_type = String)]
    pub arch: Arch,
    #[schema(value_type = String)]
    pub endian: Endian,
    pub bits: u32,
    pub entry: String,
    pub segments: Vec<Segment>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct HexDump {
    pub addr: String,
    pub section: String,
    pub sec_start: String,
    pub sec_end: String,
    pub bytes: String,
    #[schema(required)]
    pub func: Option<String>,
    #[schema(required)]
    pub name: Option<String>,
    #[schema(required)]
    pub string: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Resolved {
    pub addr: String,
    #[schema(required)]
    pub func: Option<String>,
    pub mapped: bool,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GraphNode {
    pub addr: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CallGraph {
    pub root: String,
    pub nodes: Vec<GraphNode>,
    /// (caller, callee)
    #[schema(value_type = Vec<(String, String)>)]
    pub edges: Vec<[String; 2]>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NamedSuggestion {
    pub addr: String,
    #[schema(required)]
    pub current: Option<String>,
    /// the provisional name is the one being shown
    pub active: bool,
    pub suggestion: Suggestion,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SlotSuggestion {
    pub func: String,
    pub slot: String,
    pub suggestion: Suggestion,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Suggestions {
    pub names: Vec<NamedSuggestion>,
    pub vars: Vec<SlotSuggestion>,
}

/// A name given to a function or data item the pseudo-C mentions.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NameRef {
    pub addr: String,
    pub name: String,
    pub prov: bool,
}

/// A structure recovered by the decompiler, shared by the functions that use it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StructRef {
    pub name: String,
    pub fields: Vec<FieldRef>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FieldRef {
    /// offset in bytes
    pub offset: u64,
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
}

/// A variable that lived in a stack slot, and the name given to it, if any.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VarRef {
    pub slot: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prov: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Detected {
    pub id: String,
    pub score: u8,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LangChoice {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Decompiled {
    pub addr: String,
    #[schema(required)]
    pub name: Option<String>,
    /// pseudo-C
    pub c: String,
    /// number of `goto` the structuring could not avoid
    pub gotos: usize,
    /// identifiers in `c` that are functions of the binary -> address
    pub links: BTreeMap<String, String>,
    pub names: BTreeMap<String, NameRef>,
    /// C variable name -> stack slot
    pub vars: BTreeMap<String, VarRef>,
    /// the structures declared at the top of `c`
    pub structs: Vec<StructRef>,
    /// type spelling in force: auto, fixed, or a data model name
    pub types: String,
    /// what auto detects
    pub detected: String,
    /// language profile chosen: auto or an id
    pub lang: String,
    /// the one in force
    pub lang_used: String,
    pub lang_detected: Detected,
    pub langs: Vec<LangChoice>,
    /// per line of `c`: the machine address it was made from (null: none)
    pub lines: Vec<Option<String>>,
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum VulnSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl From<bunkai_vuln::Severity> for VulnSeverity {
    fn from(s: bunkai_vuln::Severity) -> Self {
        match s {
            bunkai_vuln::Severity::Low => Self::Low,
            bunkai_vuln::Severity::Medium => Self::Medium,
            bunkai_vuln::Severity::High => Self::High,
            bunkai_vuln::Severity::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VulnStepKind {
    Source,
    Propagate,
    Branch,
    Call,
    Return,
    Sink,
}

impl From<bunkai_vuln::StepKind> for VulnStepKind {
    fn from(k: bunkai_vuln::StepKind) -> Self {
        match k {
            bunkai_vuln::StepKind::Source => Self::Source,
            bunkai_vuln::StepKind::Propagate => Self::Propagate,
            bunkai_vuln::StepKind::Branch => Self::Branch,
            bunkai_vuln::StepKind::Call => Self::Call,
            bunkai_vuln::StepKind::Return => Self::Return,
            bunkai_vuln::StepKind::Sink => Self::Sink,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VulnStep {
    pub kind: VulnStepKind,
    #[schema(required)]
    pub addr: Option<String>,
    #[schema(required)]
    pub func: Option<String>,
    #[schema(required)]
    pub func_name: Option<String>,
    #[schema(required)]
    pub ir: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VulnEvidence {
    #[schema(required)]
    pub ir: Option<String>,
    #[schema(required)]
    pub insn: Option<String>,
    pub note: String,
    pub path: Vec<VulnStep>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VulnLocation {
    /// the address in a binary (`null` for a finding in a source)
    #[schema(required)]
    pub addr: Option<String>,
    #[schema(required)]
    pub func: Option<String>,
    #[schema(required)]
    pub func_name: Option<String>,
    /// the range in a source file (`null` for a finding in a binary)
    #[schema(required)]
    pub span: Option<VulnSpan>,
}

/// A range of a source file, with 1-based lines and columns.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VulnSpan {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VulnFinding {
    pub rule: String,
    /// e.g. `CWE-134`
    pub cwe: String,
    pub severity: VulnSeverity,
    pub confidence: f32,
    pub message: String,
    pub location: VulnLocation,
    pub evidence: VulnEvidence,
    /// what the finding was made from: the machine code of a binary, a source that was given,
    /// or source that a decompiler made (which is incomplete)
    pub provenance: VulnProvenance,
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VulnProvenance {
    Binary,
    Original,
    Recovered,
}

impl From<bunkai_vuln::Provenance> for VulnProvenance {
    fn from(p: bunkai_vuln::Provenance) -> Self {
        match p {
            bunkai_vuln::Provenance::Binary => VulnProvenance::Binary,
            bunkai_vuln::Provenance::Original => VulnProvenance::Original,
            bunkai_vuln::Provenance::Recovered => VulnProvenance::Recovered,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VulnRule {
    pub id: String,
    pub name: String,
    /// e.g. `CWE-134`
    pub cwe: String,
    pub severity: VulnSeverity,
    pub description: String,
}

/// How much of a protection a file has.
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionStatus {
    Enabled,
    Partial,
    Disabled,
    NotApplicable,
    Unknown,
}

/// One exploit mitigation (`nx`, `pie`, `relro`, `canary`, ...) and what the file says
/// about it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProtectionCheck {
    pub id: String,
    pub name: String,
    pub status: ProtectionStatus,
    /// what the status was read from
    pub detail: String,
}

/// The exploit mitigations of the opened executable (`checksec`).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Protections {
    /// `elf`, `pe` or `macho`
    pub format: String,
    pub checks: Vec<ProtectionCheck>,
}

impl From<bunkai_core::protections::Report> for Protections {
    fn from(r: bunkai_core::protections::Report) -> Self {
        use bunkai_core::protections::Status;
        Protections {
            format: r.format,
            checks: r
                .checks
                .into_iter()
                .map(|c| ProtectionCheck {
                    id: c.id,
                    name: c.name,
                    status: match c.status {
                        Status::Enabled => ProtectionStatus::Enabled,
                        Status::Partial => ProtectionStatus::Partial,
                        Status::Disabled => ProtectionStatus::Disabled,
                        Status::NotApplicable => ProtectionStatus::NotApplicable,
                        Status::Unknown => ProtectionStatus::Unknown,
                    },
                    detail: c.detail,
                })
                .collect(),
        }
    }
}

/// The protections of one native library of the open APK.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LibraryProtections {
    /// the entry name (`lib/arm64-v8a/libfoo.so`)
    pub name: String,
    #[schema(required)]
    pub abi: Option<String>,
    #[schema(required)]
    pub protections: Option<Protections>,
    /// why the library has no report
    #[schema(required)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VulnReport {
    pub findings: Vec<VulnFinding>,
    pub rules: Vec<VulnRule>,
    pub analyzed_functions: usize,
    pub optimized_ir: bool,
    /// the scan was stopped before every function was looked at
    pub stopped: bool,
    /// for a source tree, the snapshot that the lines of the findings are in
    #[schema(required)]
    pub revision: Option<u64>,
}

/// What kind of step a node of the pipeline is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PipelineKind {
    /// reading and parsing the file
    Load,
    /// an analysis pass (or the matching of library code)
    Pass,
    /// the decompiler's work on the whole program
    Decompile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStatus {
    Pending,
    Running,
    Done,
    /// its results were there already
    Skipped,
    Failed,
    Cancelled,
}

/// How far a step that has a known amount of work is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct PipelineProgress {
    pub done: u64,
    pub total: u64,
}

/// One step of the analysis.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PipelineNode {
    pub id: String,
    pub label: String,
    pub kind: PipelineKind,
    pub status: PipelineStatus,
    /// how long it took (for a step that runs: until now)
    #[schema(required)]
    pub elapsed_ms: Option<u64>,
    /// a note on the step: the error of a step that failed
    #[schema(required)]
    pub detail: Option<String>,
    #[schema(required)]
    pub progress: Option<PipelineProgress>,
    /// the ids of the steps whose results this one needs
    pub requires: Vec<String>,
}

/// What the engine is doing, or did last.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PipelineState {
    /// a job runs
    pub busy: bool,
    /// the job was asked to stop and has not yet
    pub cancelling: bool,
    /// what the job is for: the file that is opened
    pub label: String,
    pub nodes: Vec<PipelineNode>,
}

/// What editing a function changed.
#[derive(Debug, Serialize, ToSchema)]
pub struct FunctionEdited {
    pub addr: String,
    /// the functions of the program now
    pub functions: usize,
    /// the passes that ran again because of the edit; the others kept their results
    pub reran: Vec<String>,
}
