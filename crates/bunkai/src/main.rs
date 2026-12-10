mod server;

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
    /// (x86, x86_64, arm, thumb, arm64, mips, mips64, ppc, ppc64, riscv32, riscv64)
    #[arg(long, global = true)]
    raw: Option<String>,
    /// Base address for --raw (hex ok)
    #[arg(long, global = true, default_value = "0")]
    base: String,
    /// Big endian for --raw
    #[arg(long, global = true)]
    big_endian: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show headers, sections, libraries
    Info { file: String },
    /// List discovered functions
    Funcs { file: String },
    /// Disassemble a function (name or address) or the entry point
    Disasm {
        file: String,
        /// function name or address
        target: Option<String>,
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

use bunkai_service::{RawOptions, parse_addr};

fn analyze_file(path: &str, opts: &LoadOptions) -> Result<Program> {
    bunkai_service::analyze_file(path, opts).map_err(|e| anyhow!(e))
}

fn resolve(p: &Program, s: &str) -> Option<u64> {
    if let Some(f) = p.functions.values().find(|f| f.name == s) {
        return Some(f.addr);
    }
    if let Some((a, _)) = p.labels.iter().find(|(_, n)| n.as_str() == s) {
        return Some(*a);
    }
    parse_addr(s)
}

fn main() -> Result<()> {
    // behave like a normal CLI when piped into `head` etc.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    let raw = RawOptions {
        arch: cli.raw.clone(),
        base: Some(cli.base.clone()),
        big_endian: cli.big_endian,
    };
    let opts = raw.to_load_options()?;
    match cli.cmd {
        Cmd::Mcp {
            file,
            allow_hw,
            journal,
        } => {
            let svc = bunkai_service::Service::new();
            if let Some(f) = file {
                svc.open_path(&f, &raw)
                    .map_err(|e| anyhow::anyhow!(e.message))?;
            }
            bunkai_mcp::serve_stdio(svc, bunkai_mcp::Options { allow_hw, journal })?;
        }
        Cmd::Plugins => {
            let reg = bunkai_core::PluginRegistry::global();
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
        Cmd::Funcs { file } => {
            let p = analyze_file(&file, &opts)?;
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
                    f.name
                );
            }
        }
        Cmd::Disasm { file, target } => {
            let p = analyze_file(&file, &opts)?;
            let addr = match target {
                Some(t) => resolve(&p, &t).ok_or_else(|| anyhow!("cannot resolve {t}"))?,
                None => p.bin.info.entry,
            };
            let f = p
                .function_containing(addr)
                .ok_or_else(|| anyhow!("no function at 0x{addr:x}"))?;
            println!(
                "; ===== function {} @ 0x{:x}  ({} blocks) =====",
                f.name,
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
                        .auto_comment(i)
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
        Cmd::Imports { file } => {
            let p = analyze_file(&file, &opts)?;
            println!("Imports:");
            for i in &p.bin.imports {
                println!("  {:>#14x}  {:<40} {}", i.slot, i.name, i.library);
            }
            println!("Exports:");
            for e in &p.bin.exports {
                println!("  {:>#14x}  {}", e.addr, e.name);
            }
        }
        Cmd::Xrefs { file, target } => {
            let p = analyze_file(&file, &opts)?;
            let addr = resolve(&p, &target).ok_or_else(|| anyhow!("cannot resolve {target}"))?;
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
