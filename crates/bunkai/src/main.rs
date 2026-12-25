mod server;

mod batch;
mod interrupt;
mod wasm_plugins;

use anyhow::{Result, anyhow};
use bunkai_core::{LoadOptions, Program};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "bunkai",
    version,
    about = "Multi-platform binary analysis toolkit"
)]
struct Cli {
    /// Load the file as raw code for this architecture
    /// (built-in architecture or a namespaced plugin ID such as acme:vm)
    #[arg(long, global = true)]
    raw: Option<String>,
    /// Base address for --raw (hex ok)
    #[arg(long, global = true, default_value = "0")]
    base: String,
    /// Big endian for --raw
    #[arg(long, global = true)]
    big_endian: bool,
    /// Settings file (default: bunkai.toml in the current directory, if there is one)
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show headers, sections, libraries
    Info { file: String },
    /// List the contents of an Android package (APK): DEX files, native libraries per ABI,
    /// and the decoded manifest (permissions, components, launcher)
    Apk {
        file: String,
        /// output: text or json
        #[arg(long, default_value = "text")]
        format: String,
        /// write this entry (`lib/arm64-v8a/libx.so`) to --out instead of listing. Other commands
        /// also take an entry directly: `bunkai funcs app.apk!/lib/arm64-v8a/libx.so`
        #[arg(long, requires = "out")]
        extract: Option<String>,
        #[arg(long)]
        out: Option<String>,
    },
    /// List the classes and methods of a DEX file (or of every classes*.dex in an APK), and
    /// disassemble their Dalvik bytecode
    Dex {
        file: String,
        /// keep only classes whose Java name contains this text
        #[arg(long)]
        class: Option<String>,
        /// keep only methods whose name contains this text
        #[arg(long)]
        method: Option<String>,
        /// print the bytecode of the methods
        #[arg(long)]
        disasm: bool,
        /// output: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// List discovered functions
    Funcs {
        file: String,
        /// source language profile: auto (detect), c, rust or go
        #[arg(long, default_value = "auto")]
        lang: String,
    },
    /// Print signatures of the named functions of an unstripped binary, to add to the
    /// catalog (`crates/bunkai-decomp/catalog/sigs/`)
    Sigs {
        file: String,
        /// library name written in the file
        #[arg(long)]
        name: String,
        /// one line description of the library build
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Disassemble a function (name or address) or the entry point
    Disasm {
        file: String,
        /// function name or address
        target: Option<String>,
        /// source language profile: auto (detect), c, rust or go
        #[arg(long, default_value = "auto")]
        lang: String,
    },
    /// Show the exploit mitigations of an executable, as `checksec` does: NX, PIE, RELRO,
    /// stack canary, FORTIFY_SOURCE, RPATH and CET / BTI for ELF; ASLR, DEP, CFG, /GS and
    /// SafeSEH for PE; PIE, NX, canary and code signature for Mach-O
    Checksec {
        file: String,
        /// output: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// List strings
    Strings {
        file: String,
        #[arg(short = 'n', long, default_value = "4")]
        min_len: usize,
    },
    /// List imports and exports
    Imports { file: String },
    /// Show cross references to an address or name
    Xrefs { file: String, target: String },
    /// Dump the whole analysis as JSON
    Export { file: String },
    /// List the registered loader / architecture / analysis-pass plugins
    Plugins,
    /// Show the pipeline that the settings (bunkai.toml) choose, and the passes it runs
    Pipeline,
    /// Group related files (binary, libraries, debug files) and cache their analysis
    ///
    /// `serve` and `mcp` accept a project directory and open its first binary.
    Project {
        #[command(subcommand)]
        cmd: ProjectCmd,
    },
    /// Serve the Model Context Protocol on stdin/stdout for AI agents
    Mcp {
        /// file to open at startup (agents can also call the `open` tool)
        file: Option<String>,
        /// enable serial (UART) and debugger tools; they touch real devices and processes
        #[arg(long)]
        allow_hw: bool,
        /// append every tool call to this JSONL file
        #[arg(long)]
        journal: Option<std::path::PathBuf>,
        /// refuse operations: a tool (`debug_write_memory`), a glob (`uart_*`), a group
        /// (`@hw`, `@destructive`, `@write`) or a tool with a command glob
        /// (`debug_monitor:flash*`, `uart_write:*erase*`); repeat or separate with commas
        #[arg(long, value_name = "RULE")]
        deny: Vec<String>,
    },
    /// Lift a function to LLVM IR and simplify it with LLVM (x86-64, AArch64, RISC-V)
    ///
    /// The optimizer runs in process when built with `--features llvm`,
    /// otherwise through `opt` from LLVM on PATH.
    Lift {
        file: String,
        /// function name or address (default: entry point)
        target: Option<String>,
        /// print the IR as lifted, without optimization
        #[arg(long)]
        raw_ir: bool,
        /// lift every function (on all cores) and report how much could not be lifted
        #[arg(long)]
        all: bool,
        /// with --all: report where the time went (stages, slowest functions, memory)
        #[arg(long)]
        profile: bool,
        /// source language profile: auto (detect), c, rust or go
        #[arg(long, default_value = "auto")]
        lang: String,
    },
    /// Scan for vulnerabilities (CWE, location, evidence, confidence): the lifted LLVM IR of a
    /// binary, or the source files of a `.py` file or a directory
    Vuln {
        file: String,
        /// scan only the function with this name or address (default: every function)
        target: Option<String>,
        /// hide findings below this confidence (0.0 to 1.0)
        #[arg(long, default_value_t = 0.0)]
        min_confidence: f32,
        /// keep only this CWE (`134` or `CWE-134`)
        #[arg(long)]
        cwe: Option<String>,
        /// output: text, json or sarif (SARIF 2.1.0)
        #[arg(long, default_value = "text")]
        format: String,
        /// scan the IR as lifted, without optimization
        #[arg(long)]
        raw_ir: bool,
        /// also run the rules for decompiled code (a password in the code, a seed from the time);
        /// each function is decompiled, so it takes longer
        #[arg(long)]
        decompiled: bool,
        /// source language profile: auto (detect), c, rust or go
        #[arg(long, default_value = "auto")]
        lang: String,
    },
    /// Measure the vulnerability detectors on a labelled suite (NIST Juliet layout): scan each
    /// `CWE<n>_*` case (C is built first, Python is scanned as it is), and report detection and
    /// false-alarm rates per CWE
    VulnEval {
        /// the suite's directory (`CWE<n>_*.c`, `CWE<n>_*.py` or directories of Python files
        /// named `CWE<n>_*`, at any depth, and `testcasesupport/`)
        dir: String,
        /// only the cases about this CWE (`134` or `CWE-134`; `120` includes 121, 122, ...)
        #[arg(long)]
        cwe: Option<String>,
        /// the C compiler (for the cases in C)
        #[arg(long, default_value = "gcc")]
        cc: String,
        /// the `-O` level of the build
        #[arg(long, default_value = "0")]
        opt: String,
        /// the support sources and headers (default: `<dir>/testcasesupport`)
        #[arg(long)]
        support: Option<String>,
        /// confidence thresholds the scores are given at, separated by commas
        #[arg(long, default_value = "0,0.5,0.7,0.9")]
        thresholds: String,
        /// output: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Decompile a function to pseudo-C (x86-64, AArch64, RISC-V) or Java
    Decompile {
        file: String,
        /// function name or address (default: entry point)
        target: Option<String>,
        /// print the AST instead of C
        #[arg(long)]
        ast: bool,
        /// decompile every function (on all cores) and report how many needed gotos
        #[arg(long)]
        all: bool,
        /// with --all: report where the time went (stages, slowest functions, memory)
        #[arg(long)]
        profile: bool,
        /// show the machine address each line was made from
        #[arg(long)]
        addrs: bool,
        /// integer type spelling: auto (from the binary), fixed (int32_t), or lp64 / llp64 / ilp32 / ip16l32
        #[arg(long, default_value = "auto")]
        types: String,
        /// source language profile: auto (detect), c, rust or go
        #[arg(long, default_value = "auto")]
        lang: String,
        /// print one C file that compiles on its own (every function, or the target);
        /// always uses the C profile
        #[arg(long)]
        standalone: bool,
    },
    /// Ask Claude for provisional names of functions, variables and globals
    ///
    /// Walks the call graph bottom-up and stores suggestions (with confidence)
    /// in the project file next to the binary; the GUI shows them as `name?`
    /// until accepted. Needs `ant auth login` or ANTHROPIC_API_KEY.
    Label {
        file: String,
        /// functions to name at most
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// suggestions below this confidence are shown but not stored
        #[arg(long, default_value_t = 0.3)]
        min_confidence: f32,
        /// model reasoning effort: low, medium, high, xhigh, max
        #[arg(long, default_value = "medium")]
        effort: String,
        #[arg(long, default_value = bunkai_ai::DEFAULT_MODEL)]
        model: String,
        /// also re-name functions that already have a (non-user) name
        #[arg(long)]
        all: bool,
        /// do not write the project file
        #[arg(long)]
        dry_run: bool,
        /// evaluate on an unstripped binary: hide symbols from the model and
        /// score the guesses against them (implies --dry-run)
        #[arg(long)]
        eval: bool,
        /// disable server-side model fallbacks (for gateways that reject them)
        #[arg(long)]
        no_fallbacks: bool,
        /// print results as JSON lines
        #[arg(long)]
        json: bool,
    },
    /// Start the GUI (web UI on localhost)
    Serve {
        /// file to open (optional: files can also be dropped into the UI)
        file: Option<String>,
        #[arg(short, long, default_value = "8765")]
        port: u16,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// open the browser automatically
        #[arg(long)]
        open: bool,
    },
}

#[derive(Subcommand)]
enum ProjectCmd {
    /// Create an empty project directory
    New { dir: PathBuf },
    /// Add a file; --raw / --base / --big-endian are remembered for it. A Python script or a
    /// directory is added as a source tree, which stays where it is
    Add {
        dir: PathBuf,
        file: PathBuf,
        /// the file is a dynamic library
        #[arg(long, conflicts_with = "debug_for")]
        library: bool,
        /// the file holds debug information of this file id (only recorded for now)
        #[arg(long, value_name = "ID")]
        debug_for: Option<String>,
    },
    /// List the files and what is cached about them
    Info { dir: PathBuf },
    /// Analyse the files whose cache is missing or stale
    Analyze { dir: PathBuf },
}

fn project(cmd: ProjectCmd, raw: RawOptions) -> Result<()> {
    match cmd {
        ProjectCmd::New { dir } => {
            Project::create(&dir)?;
            println!("created {}", dir.display());
        }
        ProjectCmd::Add {
            dir,
            file,
            library,
            debug_for,
        } => {
            let role = match (&debug_for, library) {
                (Some(_), _) => Role::Debug,
                (None, true) => Role::Library,
                (None, false)
                    if raw.is_detected() && bunkai_service::vuln_route::is_source_target(&file) =>
                {
                    Role::Source
                }
                (None, false) => Role::Binary,
            };
            // without --raw the format is detected, so nothing needs remembering
            let raw = if raw.arch.is_some() {
                raw
            } else {
                RawOptions::default()
            };
            let mut p = Project::open(&dir)?;
            let e = p.add(&file, role, debug_for.as_deref(), raw)?;
            println!("added {}", e.id);
        }
        ProjectCmd::Info { dir } => {
            let p = Project::open(&dir)?;
            for e in p.files() {
                let role = format!("{:?}", e.role).to_lowercase();
                println!("{}  [{role}]  {}", e.id, e.path);
                if let Some(of) = &e.of {
                    println!("    describes {of}");
                } else if e.role == Role::Source {
                    println!(
                        "    scanned where it is: bunkai vuln {}",
                        p.file_path(e).display()
                    );
                } else if let Some(c) = p.cached(e) {
                    println!(
                        "    {} {}: {} functions, {} imports, {} exports",
                        c.format, c.arch, c.functions, c.imports, c.exports
                    );
                    if !c.libraries.is_empty() {
                        println!("    needs {}", c.libraries.join(", "));
                    }
                } else {
                    println!("    not analysed");
                }
            }
        }
        ProjectCmd::Analyze { dir } => {
            let p = Project::open(&dir)?;
            let mut failed = 0;
            // sources have no analysis to keep
            let programs =
                |e: &&bunkai_service::project::Entry| !matches!(e.role, Role::Debug | Role::Source);
            for e in p.files().iter().filter(programs) {
                match p.analyze(&e.id) {
                    Ok(c) => println!("{}: {} functions", e.id, c.functions),
                    Err(err) => {
                        failed += 1;
                        eprintln!("{}: {err}", e.id);
                    }
                }
            }
            if failed > 0 {
                return Err(anyhow!("{failed} files failed"));
            }
        }
    }
    Ok(())
}

use bunkai_service::project::{Project, Role};
use bunkai_service::{RawOptions, parse_addr};
use std::path::PathBuf;

/// The pipeline the settings choose, and made the one that files are opened with: the file that
/// `--config` names, or `bunkai.toml` in the current directory.
fn load_settings(explicit: Option<&std::path::Path>) -> Result<bunkai_service::config::Pipeline> {
    use bunkai_service::config::{Config, FILE_NAME};
    let path = match explicit {
        Some(p) => Some(p.to_path_buf()),
        None => std::env::current_dir().ok().and_then(|d| Config::find(&d)),
    };
    let pipeline = match path {
        Some(p) => Config::read(&p)
            .and_then(|c| c.pipeline())
            .map_err(|e| anyhow!("{FILE_NAME}: {e}"))?,
        None => Default::default(),
    };
    bunkai_service::config::set(pipeline.clone());
    Ok(pipeline)
}

fn analyze_file(path: &str, opts: &LoadOptions) -> Result<Program> {
    if matches!(opts.raw_arch, Some(bunkai_core::Arch::External(_))) {
        let registry = wasm_plugins::registry()?;
        let data = std::fs::read(path).map_err(|error| anyhow!("reading {path}: {error}"))?;
        anyhow::ensure!(
            opts.raw_base.checked_add(data.len() as u64).is_some(),
            "raw image address overflow"
        );
        let bin = registry.load(path, data, opts)?;
        return Program::analyze_with(bin, &registry).map_err(anyhow::Error::msg);
    }
    bunkai_service::analyze_file(path, opts).map_err(|e| anyhow!(e))
}

fn print_vuln_eval(r: &bunkai_service::vuln_eval::EvalReport) {
    let pct = |v: Option<f64>| v.map_or("    -".to_string(), |v| format!("{:>4.0}%", v * 100.0));
    println!(
        "{} cases, {} analyzed, {} skipped",
        r.cases,
        r.analyzed,
        r.skipped.len()
    );
    for c in &r.scores {
        println!("\nCWE-{}", c.cwe);
        println!("  min conf   bad found     rate   good flagged   rate  precision");
        for s in &c.scores {
            println!(
                "  {:>8.2}   {:>4}/{:<4}   {}   {:>5}/{:<5}   {}   {}",
                s.min_confidence,
                s.bad_detected,
                s.bad_total,
                pct(s.detection_rate),
                s.good_flagged,
                s.good_total,
                pct(s.false_positive_rate),
                pct(s.precision)
            );
        }
    }
    let list = |title: &str, v: &[bunkai_service::vuln_eval::Miss]| {
        if !v.is_empty() {
            println!("\n{title} ({}):", v.len());
            for m in v.iter().take(30) {
                println!("  CWE-{} {} {}", m.cwe, m.file, m.function);
            }
            if v.len() > 30 {
                println!("  ... and {} more (--format json lists all)", v.len() - 30);
            }
        }
    };
    list("missed (bad functions with no finding)", &r.missed);
    list(
        "false alarms (good functions with a finding)",
        &r.false_alarms,
    );
    if !r.skipped.is_empty() {
        println!("\nskipped ({}):", r.skipped.len());
        for s in r.skipped.iter().take(10) {
            println!("  {}: {}", s.file, s.reason);
        }
    }
}

/// A modifier list followed by a space, or nothing.
fn mods(s: String) -> String {
    if s.is_empty() { s } else { s + " " }
}

fn dex_cmd(
    file: &str,
    class: Option<&str>,
    method: Option<&str>,
    disasm: bool,
    format: &str,
) -> Result<()> {
    use bunkai_core::{android, dex};
    let (archive, entry) = match android::split_entry(file) {
        Some((a, e)) if !std::path::Path::new(file).exists() => (a, Some(e)),
        _ => (file, None),
    };
    let data = std::fs::read(archive)?;
    let data = match entry {
        Some(e) => android::extract(&data, e).map_err(anyhow::Error::msg)?,
        None => data,
    };
    // an APK holds one DEX per classes*.dex
    let mut files: Vec<(String, Vec<u8>)> = vec![];
    if dex::is_dex(&data) {
        files.push((file.to_string(), data));
    } else {
        let report = android::inspect(&data).map_err(anyhow::Error::msg)?;
        for e in report
            .entries
            .iter()
            .filter(|e| e.kind == android::EntryKind::Dex)
        {
            files.push((
                e.name.clone(),
                android::extract(&data, &e.name).map_err(anyhow::Error::msg)?,
            ));
        }
        if files.is_empty() {
            return Err(anyhow!("{file} has no DEX file"));
        }
    }
    let mut json = vec![];
    for (name, bytes) in &files {
        let d = dex::Dex::parse(bytes).map_err(|e| anyhow!("{name}: {e}"))?;
        for c in &d.classes {
            if class.is_some_and(|f| !c.java_name().contains(f)) {
                continue;
            }
            let methods: Vec<_> = c
                .methods
                .iter()
                .filter(|m| method.is_none_or(|f| m.name.contains(f)))
                .collect();
            if method.is_some() && methods.is_empty() {
                continue;
            }
            if format == "json" {
                let mut v = serde_json::to_value(c)?;
                v["dex"] = name.clone().into();
                v["methods"] = serde_json::to_value(&methods)?;
                if disasm {
                    for (i, m) in methods.iter().enumerate() {
                        v["methods"][i]["code"] = serde_json::to_value(d.disassemble(m))?;
                    }
                }
                json.push(v);
                continue;
            }
            let kw = if c.access & 0x200 != 0 {
                "interface"
            } else {
                "class"
            };
            print!("{} {} ({name})", kw, c.java_name());
            if let Some(s) = &c.superclass {
                print!(" extends {}", dex::java_type(s));
            }
            if !c.interfaces.is_empty() {
                let i: Vec<_> = c.interfaces.iter().map(|i| dex::java_type(i)).collect();
                print!(" implements {}", i.join(", "));
            }
            println!();
            for a in &c.annotations {
                println!("  {a}");
            }
            if method.is_none() {
                for f in &c.fields {
                    for a in &f.annotations {
                        println!("  {a}");
                    }
                    let value = f
                        .value
                        .as_ref()
                        .map(|v| format!(" = {v}"))
                        .unwrap_or_default();
                    println!(
                        "  {}{} {}{value}",
                        mods(dex::access_string(f.access, false)),
                        dex::java_type(&f.ty),
                        f.name
                    );
                }
            }
            for m in methods {
                for a in &m.annotations {
                    println!("  {a}");
                }
                println!(
                    "  {}{}{}  [{} regs, {} units]",
                    mods(dex::access_string(m.access, true)),
                    m.name,
                    m.proto,
                    m.registers,
                    m.size
                );
                if disasm {
                    let info = m.code_off.and_then(|code_off| {
                        d.debug_info(dex::MethodShape {
                            class: &c.name,
                            proto: &m.proto,
                            is_static: m.access & 0x8 != 0,
                            code_off,
                            registers: m.registers,
                            ins: m.ins,
                            size: m.size,
                        })
                    });
                    for i in d.disassemble(m) {
                        let line = info
                            .as_ref()
                            .and_then(|x| x.lines.iter().find(|l| l.0 == i.offset))
                            .map(|l| format!("  ; line {}", l.1))
                            .unwrap_or_default();
                        println!("    {:04x}: {}{line}", i.offset, i.text);
                    }
                }
            }
        }
    }
    if format == "json" {
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else if format != "text" {
        return Err(anyhow!("unknown format `{format}` (text, json)"));
    }
    Ok(())
}

fn print_apk(r: &bunkai_core::android::ApkReport) {
    use bunkai_core::android::EntryKind;
    if let Some(m) = &r.manifest {
        println!("package      {}", m.package);
        if let Some(v) = &m.version_name {
            println!("version      {v} (code {})", m.version_code.unwrap_or(0));
        }
        let sdk = |v: Option<u32>| v.map_or("-".to_string(), |v| v.to_string());
        println!(
            "sdk          min {}, target {}",
            sdk(m.min_sdk),
            sdk(m.target_sdk)
        );
        if let Some(a) = &m.application {
            println!("application  {a}");
        }
        println!(
            "flags        debuggable={} allowBackup={}",
            m.debuggable,
            m.allow_backup
                .map_or("unset".to_string(), |v| v.to_string())
        );
        println!("\npermissions ({})", m.permissions.len());
        for p in &m.permissions {
            println!("  {p}");
        }
        println!("\ncomponents ({})", m.components.len());
        for c in &m.components {
            println!(
                "  {:<9} {}{}{}",
                format!("{:?}", c.kind).to_lowercase(),
                c.name,
                if c.is_exposed() { "  [exported]" } else { "" },
                if c.launcher { "  [launcher]" } else { "" },
            );
        }
    } else if let Some(e) = &r.manifest_error {
        println!("manifest     unreadable: {e}");
    }
    println!("\nentries");
    for e in r
        .entries
        .iter()
        .filter(|e| !matches!(e.kind, EntryKind::Other))
    {
        let abi = e
            .abi
            .as_deref()
            .map(|a| format!("  ({a})"))
            .unwrap_or_default();
        println!("  {:>10}  {}{abi}", e.size, e.name);
    }
}

fn print_vulns(r: &bunkai_vuln::Report) {
    if r.analyzed_functions == 0 && r.findings.iter().all(|f| f.location.span.is_some()) {
        println!("{} findings in source files", r.findings.len());
    } else {
        println!(
            "{} findings in {} functions{}",
            r.findings.len(),
            r.analyzed_functions,
            if r.optimized_ir {
                " (optimized IR)"
            } else {
                ""
            }
        );
    }
    for f in &r.findings {
        let at = match (&f.location.span, f.location.addr) {
            (Some(s), Some(a)) => format!("{}:{}:{} (0x{a:x})", s.file, s.line, s.col),
            (Some(s), None) => format!("{}:{}:{}", s.file, s.line, s.col),
            (None, Some(a)) => format!("0x{a:x}"),
            (None, None) => "?".to_string(),
        };
        println!(
            "\n[{}] {} {} (confidence {:.2}) at {at}{}",
            f.severity.as_str(),
            f.cwe_tag(),
            f.rule,
            f.confidence,
            f.location
                .func_name
                .as_deref()
                .map(|n| format!(" in {n}"))
                .unwrap_or_default()
        );
        println!("  {}", f.message);
        if let Some(i) = &f.evidence.insn {
            println!("  insn: {i}");
        }
        if let Some(i) = &f.evidence.ir {
            println!("  ir:   {i}");
        }
        for (k, st) in f.evidence.path.iter().enumerate() {
            println!("  {:>2}. {:?}: {}", k + 1, st.kind, st.note);
        }
    }
}

fn resolve(p: &Program, s: &str, lang: &dyn bunkai_lang::Lang) -> Result<u64> {
    if let Some(f) = p.functions.values().find(|f| f.name == s) {
        return Ok(f.addr);
    }
    if let Some((a, _)) = p.labels.iter().find(|(_, n)| n.as_str() == s) {
        return Ok(*a);
    }
    if let Some(addr) = parse_addr(s) {
        return Ok(addr);
    }
    bunkai_lang::resolve_demangled(p, lang, s)
        .map_err(anyhow::Error::msg)?
        .ok_or_else(|| anyhow!("cannot resolve {s}"))
}

fn main() -> Result<()> {
    // the commands print and compare decompiled code, which can nest deeply
    bunkai_service::deep::prepare_shared_pool();
    bunkai_service::deep::run(run)
}

fn run() -> Result<()> {
    // behave like a normal CLI when piped into `head` etc.
    #[cfg(unix)]
    #[allow(unsafe_code)]
    // SAFETY: no safe API sets a signal disposition; the call has no preconditions here
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    let settings = load_settings(cli.config.as_deref())?;
    let raw = RawOptions {
        arch: cli.raw.clone(),
        base: Some(cli.base.clone()),
        big_endian: cli.big_endian,
    };
    let opts = raw.to_load_options()?;
    match cli.cmd {
        Cmd::Pipeline => {
            let goals = settings
                .goals(bunkai_core::PluginRegistry::global())
                .map_err(anyhow::Error::msg)?;
            let goals: Option<Vec<&str>> = goals
                .as_ref()
                .map(|g| g.iter().map(String::as_str).collect());
            let passes: Vec<String> = bunkai_core::PluginRegistry::global()
                .pipeline(goals.as_deref())
                .map_err(anyhow::Error::msg)?
                .iter()
                .map(|p| p.info().name)
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "pipeline": settings,
                    "runs": passes,
                }))?
            );
        }
        Cmd::Project { cmd } => project(cmd, raw)?,
        Cmd::Mcp {
            file,
            allow_hw,
            journal,
            deny,
        } => {
            let policy = bunkai_mcp::Policy::deny(&deny).map_err(|e| anyhow::anyhow!(e))?;
            let svc = bunkai_service::Service::new();
            if let Some(f) = file {
                svc.open_path(&f, &raw)
                    .map_err(|e| anyhow::anyhow!(e.message))?;
            }
            bunkai_mcp::serve_stdio(
                svc,
                bunkai_mcp::Options {
                    allow_hw,
                    journal,
                    policy,
                },
            )?;
        }
        Cmd::Label {
            file,
            limit,
            min_confidence,
            effort,
            model,
            all,
            dry_run,
            eval,
            no_fallbacks,
            json,
        } => label(
            &file,
            &raw,
            limit,
            min_confidence,
            effort,
            model,
            all,
            dry_run || eval,
            eval,
            no_fallbacks,
            json,
        )?,
        Cmd::Lift {
            file,
            target,
            raw_ir,
            all,
            profile,
            lang,
        } => {
            let p = analyze_file(&file, &opts)?;
            let lang = bunkai_lang::select(&p, Some(&lang)).map_err(anyhow::Error::msg)?;
            let abi = lang.abi(&p);
            if all {
                if profile {
                    bunkai_service::profile::enable();
                }
                batch::lift_all(&p, &abi, raw_ir, profile);
                return Ok(());
            }
            let addr = match target {
                Some(t) => resolve(&p, &t, lang)?,
                None => p.bin.info.entry,
            };
            let f = p
                .function_containing(addr)
                .ok_or_else(|| anyhow!("no function at 0x{addr:x}"))?;
            let l = bunkai_llvm::lift_abi(&p, f, false, &abi).map_err(anyhow::Error::msg)?;
            if l.unlifted > 0 {
                eprintln!(
                    "[!] {} instructions could not be lifted (calls to @__bunkai_unlifted)",
                    l.unlifted
                );
            }
            if raw_ir {
                print!("{}", l.ir);
            } else {
                print!(
                    "{}",
                    bunkai_llvm::optimize(&l.ir).map_err(anyhow::Error::msg)?
                );
            }
        }
        Cmd::VulnEval {
            dir,
            cwe,
            cc,
            opt,
            support,
            thresholds,
            format,
        } => {
            let thresholds = thresholds
                .split(',')
                .map(|t| {
                    t.trim()
                        .parse::<f32>()
                        .ok()
                        .filter(|c| (0.0..=1.0).contains(c))
                })
                .collect::<Option<Vec<f32>>>()
                .filter(|t| !t.is_empty())
                .ok_or_else(|| {
                    anyhow!("--thresholds: numbers from 0.0 to 1.0, separated by commas")
                })?;
            let cwe = match cwe.as_deref() {
                Some(c) => Some(bunkai_vuln::parse_cwe(c).map_err(anyhow::Error::msg)?),
                None => None,
            };
            let opts = bunkai_service::vuln_eval::EvalOptions {
                cc,
                opt,
                cwe,
                support: support.map(PathBuf::from),
                thresholds,
            };
            let r = bunkai_service::vuln_eval::evaluate(std::path::Path::new(&dir), &opts)
                .map_err(|e| anyhow!(e.message))?;
            match format.as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&r)?),
                "text" => print_vuln_eval(&r),
                other => return Err(anyhow!("unknown format `{other}` (text, json)")),
            }
        }
        Cmd::Vuln {
            file,
            target,
            min_confidence,
            cwe,
            format,
            raw_ir,
            decompiled,
            lang,
        } => {
            if !(0.0..=1.0).contains(&min_confidence) {
                return Err(anyhow!("--min-confidence must be between 0.0 and 1.0"));
            }
            let path = std::path::Path::new(&file);
            if bunkai_service::vuln_route::is_source_target(path) {
                // a script or a directory of them: the rules for source files
                if target.is_some() {
                    return Err(anyhow!("a function cannot be named when scanning sources"));
                }
                let cwe = match cwe.as_deref() {
                    Some(c) => Some(bunkai_vuln::parse_cwe(c).map_err(anyhow::Error::msg)?),
                    None => None,
                };
                let files =
                    bunkai_service::vuln_route::read_sources(path).map_err(anyhow::Error::msg)?;
                if !files
                    .iter()
                    .any(|f| bunkai_vuln::source::language_of(&f.path).is_some())
                {
                    return Err(anyhow!("no source files under {file}"));
                }
                let report = bunkai_service::vuln_route::scan_files(
                    files,
                    &bunkai_service::vuln_route::SourceScan {
                        min_confidence,
                        cwe,
                    },
                )
                .map_err(anyhow::Error::msg)?;
                match format.as_str() {
                    "json" => println!("{}", serde_json::to_string_pretty(&report)?),
                    "sarif" => println!("{}", bunkai_vuln::to_sarif_string(&report, &file)),
                    "text" => print_vulns(&report),
                    other => return Err(anyhow!("unknown format `{other}` (text, json, sarif)")),
                }
                return Ok(());
            }
            let p = analyze_file(&file, &opts)?;
            let lang = bunkai_lang::select(&p, Some(&lang)).map_err(anyhow::Error::msg)?;
            let target = match &target {
                Some(t) => Some(resolve(&p, t, lang)?),
                None => None,
            };
            let cwe = match cwe.as_deref() {
                Some(c) => Some(bunkai_vuln::parse_cwe(c).map_err(anyhow::Error::msg)?),
                None => None,
            };
            let report = bunkai_service::vuln_route::scan_program(
                &p,
                &bunkai_service::vuln_route::ProgramScan {
                    target,
                    min_confidence,
                    cwe,
                    lang: Some(lang.id().to_string()),
                    raw_ir,
                    decompiled,
                    observer: Some(bunkai_vuln::Observer(interrupt::watch())),
                },
            )
            .map_err(anyhow::Error::msg)?;
            if report.stopped {
                eprintln!(
                    "stopped: the report has the {} functions that were looked at",
                    report.analyzed_functions
                );
            }
            match format.as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&report)?),
                "sarif" => println!("{}", bunkai_vuln::to_sarif_string(&report, &file)),
                "text" => print_vulns(&report),
                other => return Err(anyhow!("unknown format `{other}` (text, json, sarif)")),
            }
        }
        Cmd::Decompile {
            file,
            target,
            ast,
            all,
            profile,
            addrs,
            types,
            lang,
            standalone,
        } => {
            let p = analyze_file(&file, &opts)?;
            let lang = bunkai_lang::select(&p, Some(&lang)).map_err(anyhow::Error::msg)?;
            if standalone {
                let only = match &target {
                    Some(t) => Some(
                        p.function_containing(resolve(&p, t, lang)?)
                            .ok_or_else(|| anyhow!("no function at {t}"))?,
                    ),
                    None => None,
                };
                let style = bunkai_service::decompile::style_for(&p, Some(&types))
                    .map_err(anyhow::Error::msg)?;
                let c = bunkai_service::decompile::standalone(&p, only, style, &[])
                    .map_err(anyhow::Error::msg)?;
                print!("{c}");
                return Ok(());
            }
            if all {
                if profile {
                    bunkai_service::profile::enable();
                }
                batch::decompile_all(&p, lang, profile);
                return Ok(());
            }
            let addr = match target {
                Some(t) => resolve(&p, &t, lang)?,
                None => p.bin.info.entry,
            };
            let f = p
                .function_containing(addr)
                .ok_or_else(|| anyhow!("no function at 0x{addr:x}"))?;
            let style = bunkai_service::decompile::style_for(&p, Some(&types))
                .map_err(anyhow::Error::msg)?;
            let r = bunkai_service::decompile::render(&p, f, lang, style, &|_| None, &[])
                .map_err(anyhow::Error::msg)?;
            if ast {
                for d in &r.functions {
                    println!("{d:#?}");
                }
            } else if addrs {
                for (l, a) in r.text.lines().zip(&r.lines) {
                    match a {
                        Some(a) => println!("{a:>8x}  {l}"),
                        None => println!("          {l}"),
                    }
                }
            } else {
                print!("{}", r.text);
            }
        }
        Cmd::Plugins => {
            let reg = wasm_plugins::registry()?;
            println!("{:<8} {:<10} DESCRIPTION", "KIND", "NAME");
            for p in reg.plugins() {
                let kind = format!("{:?}", p.kind).to_lowercase();
                println!("{:<8} {:<10} {}", kind, p.name, p.description);
            }
            println!("\nPipeline (run order):");
            println!("  {:<3} {:<10} {:<22} PROVIDES", "#", "PASS", "REQUIRES");
            for (i, p) in reg
                .pipeline(None)
                .map_err(anyhow::Error::msg)?
                .iter()
                .enumerate()
            {
                println!(
                    "  {:<3} {:<10} {:<22} {}",
                    i + 1,
                    p.info().name,
                    p.requires().join(", "),
                    p.provides().join(", ")
                );
            }
        }
        Cmd::Info { file } => {
            let p = analyze_file(&file, &opts)?;
            let i = &p.bin.info;
            println!("File:      {}", i.path);
            println!("Format:    {:?}", i.format);
            println!(
                "Arch:      {} ({}-bit, {:?} endian)",
                i.arch, i.bits, i.endian
            );
            println!("Entry:     0x{:x}", i.entry);
            println!("Base:      0x{:x}", i.base);
            println!("Functions: {}", p.functions.len());
            println!(
                "Imports:   {}   Exports: {}   Symbols: {}   Strings: {}",
                p.bin.imports.len(),
                p.bin.exports.len(),
                p.bin.symbols.len(),
                p.strings.len()
            );
            if !i.libraries.is_empty() {
                println!("Libraries: {}", i.libraries.join(", "));
            }
            let t = &p.bin.toolchain;
            if let Some(abi) = t.os_abi {
                println!("OS ABI:    {}", bunkai_core::os_abi_name(abi));
            }
            if !t.compilers.is_empty() {
                println!("Compiler:  {}", t.compilers.join("; "));
            }
            if let Some((major, minor)) = t.linker {
                println!(
                    "Linker:    {major}.{minor} ({:?})",
                    t.pe_environment(&i.libraries)
                );
            }
            println!(
                "\n{:<28} {:>18} {:>10} {:>10}  perm",
                "section", "address", "size", "offset"
            );
            for s in &p.bin.sections {
                println!(
                    "{:<28} {:>#18x} {:>#10x} {:>#10x}  {}{}{}",
                    s.name,
                    s.addr,
                    s.size,
                    s.file_offset,
                    if s.read { 'r' } else { '-' },
                    if s.write { 'w' } else { '-' },
                    if s.exec { 'x' } else { '-' }
                );
            }
        }
        Cmd::Apk {
            file,
            format,
            extract,
            out,
        } => {
            let data = std::fs::read(&file)?;
            if let (Some(entry), Some(out)) = (extract, out) {
                let bytes =
                    bunkai_core::android::extract(&data, &entry).map_err(anyhow::Error::msg)?;
                std::fs::write(&out, &bytes)?;
                println!("wrote {} bytes to {out}", bytes.len());
                return Ok(());
            }
            let r = bunkai_core::android::inspect(&data).map_err(anyhow::Error::msg)?;
            match format.as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&r)?),
                "text" => print_apk(&r),
                other => return Err(anyhow!("unknown format `{other}` (text, json)")),
            }
        }
        Cmd::Dex {
            file,
            class,
            method,
            disasm,
            format,
        } => dex_cmd(&file, class.as_deref(), method.as_deref(), disasm, &format)?,
        Cmd::Funcs { file, lang } => {
            let p = analyze_file(&file, &opts)?;
            let lang = bunkai_lang::select(&p, Some(&lang)).map_err(anyhow::Error::msg)?;
            println!(
                "{:>18} {:>8} {:>6} {:>6}  name",
                "address", "size", "blocks", "insns"
            );
            for f in p.functions.values() {
                println!(
                    "{:>#18x} {:>8} {:>6} {:>6}  {}",
                    f.addr,
                    f.size,
                    f.blocks.len(),
                    f.insn_count(),
                    lang.demangle(&f.name).as_deref().unwrap_or(&f.name)
                );
            }
        }
        Cmd::Sigs {
            file,
            name,
            description,
        } => {
            let p = analyze_file(&file, &opts)?;
            print!(
                "{}",
                bunkai_service::signatures::make(&p, &name, &description)
            );
        }
        Cmd::Disasm { file, target, lang } => {
            let p = analyze_file(&file, &opts)?;
            let lang = bunkai_lang::select(&p, Some(&lang)).map_err(anyhow::Error::msg)?;
            let addr = match target {
                Some(t) => resolve(&p, &t, lang)?,
                None => p.bin.info.entry,
            };
            let f = p
                .function_containing(addr)
                .ok_or_else(|| anyhow!("no function at 0x{addr:x}"))?;
            println!(
                "; ===== function {} @ 0x{:x}  ({} blocks) =====",
                lang.demangle(&f.name).as_deref().unwrap_or(&f.name),
                f.addr,
                f.blocks.len()
            );
            for b in &f.blocks {
                println!(
                    "\n  loc_{:x}:{}",
                    b.start,
                    if b.succs.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "    ; -> {}",
                            b.succs
                                .iter()
                                .map(|s| format!("loc_{s:x}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    }
                );
                for i in &b.insns {
                    let bytes: String = i.bytes.iter().map(|b| format!("{b:02x}")).collect();
                    let c = p
                        .auto_comment_with(i, &|addr| {
                            let name = p.labels.get(&addr)?;
                            Some(lang.demangle(name).unwrap_or_else(|| name.clone()))
                        })
                        .map(|c| format!("  ; {c}"))
                        .unwrap_or_default();
                    println!(
                        "    {:>#12x}  {:<20} {:<8} {}{}",
                        i.addr, bytes, i.mnemonic, i.op_str, c
                    );
                }
            }
        }
        Cmd::Strings { file, min_len } => {
            let p = analyze_file(&file, &opts)?;
            for s in p.strings.iter().filter(|s| s.value.len() >= min_len) {
                println!(
                    "{:>#14x}  {:<8} {:<16} {:?}",
                    s.addr, s.encoding, s.section, s.value
                );
            }
        }
        Cmd::Checksec { file, format } => {
            let data = std::fs::read(&file).map_err(|e| anyhow!("reading {file}: {e}"))?;
            // an APK is a zip: its native libraries are each read
            if bunkai_core::android::is_apk(&data) {
                let libs = bunkai_core::protections::scan_apk(&data)
                    .map_err(|e| anyhow!("{file}: {e}"))?;
                match format.as_str() {
                    "json" => println!("{}", serde_json::to_string_pretty(&libs)?),
                    "text" => {
                        println!("File:   {file}");
                        if libs.is_empty() {
                            println!("no native libraries");
                        }
                        for l in &libs {
                            println!("\n{}", l.name);
                            match (&l.report, &l.error) {
                                (Some(r), _) => print!("{}", r.to_text()),
                                (None, e) => println!("  {}", e.as_deref().unwrap_or("no report")),
                            }
                        }
                    }
                    other => return Err(anyhow!("unknown format `{other}` (text, json)")),
                }
                return Ok(());
            }
            let report =
                bunkai_core::protections::scan(&data).map_err(|e| anyhow!("{file}: {e}"))?;
            match format.as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&report)?),
                "text" => {
                    println!("File:   {file}");
                    println!("Format: {}", report.format);
                    print!("{}", report.to_text());
                }
                other => return Err(anyhow!("unknown format `{other}` (text, json)")),
            }
        }
        Cmd::Imports { file } => {
            let p = analyze_file(&file, &opts)?;
            println!("Imports:");
            let libs = bunkai_service::link::Libraries::beside(std::path::Path::new(&file));
            let links = bunkai_service::link::link(&p.bin, &libs);
            for i in &p.bin.imports {
                print!("  {:>#14x}  {:<40} {}", i.slot, i.name, i.library);
                if let Some(l) = links.get(&i.slot) {
                    print!("  -> {}:{:#x}", l.file, l.addr);
                }
                println!();
            }
            println!("Exports:");
            for e in &p.bin.exports {
                if let Some(target) = &e.forwarder {
                    println!("  {:>#14x}  {} -> {target}", e.addr, e.name);
                } else {
                    println!("  {:>#14x}  {}", e.addr, e.name);
                }
            }
        }
        Cmd::Xrefs { file, target } => {
            let p = analyze_file(&file, &opts)?;
            let addr = resolve(&p, &target, bunkai_lang::detect(&p).0)?;
            for x in p.xrefs_to.get(&addr).into_iter().flatten() {
                let fname = x
                    .func
                    .and_then(|f| p.functions.get(&f))
                    .map(|f| f.name.as_str())
                    .unwrap_or("?");
                println!("{:>#14x}  {:<5?}  in {}", x.from, x.kind, fname);
            }
        }
        Cmd::Export { file } => {
            let p = analyze_file(&file, &opts)?;
            let v = serde_json::json!({
                "info": p.bin.info,
                "sections": p.bin.sections,
                "imports": p.bin.imports,
                "exports": p.bin.exports,
                "symbols": p.bin.symbols,
                "strings": p.strings,
                "functions": p.functions.values().collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Cmd::Serve {
            file,
            port,
            host,
            open,
        } => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(server::run(file, raw, host, port, open))?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn label(
    file: &str,
    raw: &RawOptions,
    limit: usize,
    min_confidence: f32,
    effort: String,
    model: String,
    all: bool,
    dry_run: bool,
    eval: bool,
    no_fallbacks: bool,
    json: bool,
) -> Result<()> {
    let mut ai = bunkai_ai::Claude::from_env()?;
    ai.model = model;
    ai.effort = effort;
    ai.fallbacks = !no_fallbacks;
    let svc = bunkai_service::Service::new();
    if dry_run {
        let prog = bunkai_service::analyze_file(file, &raw.to_load_options()?)
            .map_err(|e| anyhow::anyhow!(e.message))?;
        svc.set_program(prog, None);
    } else {
        svc.open_path(file, raw)
            .map_err(|e| anyhow::anyhow!(e.message))?;
    }
    let opts = bunkai_ai::Options {
        limit,
        min_confidence,
        hide_symbols: eval,
        all,
    };
    let (mut exact, mut overlap, mut scored) = (0, 0.0, 0);
    let (res, usage) = bunkai_ai::label(&svc, &ai, &opts, |r| {
        if json {
            println!("{}", serde_json::to_string(r).unwrap());
            return;
        }
        if let Some(e) = &r.error {
            println!("{:>10}  {:<24} error: {e}", r.addr, r.before);
            return;
        }
        let mark = if r.stored { ' ' } else { '-' };
        print!(
            "{:>10}  {:<24} -> {mark}{:<28} {:.2}",
            r.addr, r.before, r.name, r.confidence
        );
        if eval {
            let (ex, j) = bunkai_ai::score(&r.name, &r.symbol);
            print!(
                "  [{} {:.2} vs {}]",
                if ex { "exact" } else { "" },
                j,
                r.symbol
            );
        }
        println!("  {}", r.reason);
        if !r.variables.is_empty() {
            let v: Vec<String> = r
                .variables
                .iter()
                .map(|(s, n, c)| format!("{s}={n} ({c:.1})"))
                .collect();
            println!("{:>12}vars: {}", "", v.join(", "));
        }
    })?;
    if eval {
        for r in res
            .iter()
            .filter(|r| r.error.is_none() && !r.symbol.starts_with("sub_"))
        {
            let (ex, j) = bunkai_ai::score(&r.name, &r.symbol);
            exact += ex as usize;
            overlap += j;
            scored += 1;
        }
    }
    if !json {
        let stored = res.iter().filter(|r| r.stored).count();
        let errors = res.iter().filter(|r| r.error.is_some()).count();
        eprintln!(
            "\n{} functions, {stored} names stored{}{}, {errors} errors; {} requests, {} input / {} output tokens ({} cached)",
            res.len(),
            if dry_run { " (dry run: not saved)" } else { "" },
            if min_confidence > 0.0 {
                format!(" (min confidence {min_confidence})")
            } else {
                String::new()
            },
            usage.calls,
            usage.input,
            usage.output,
            usage.cache_read
        );
        if eval && scored > 0 {
            eprintln!(
                "eval: {exact}/{scored} exact ({:.0}%), mean token overlap {:.2}",
                100.0 * exact as f64 / scored as f64,
                overlap / scored as f32
            );
        }
    }
    Ok(())
}
