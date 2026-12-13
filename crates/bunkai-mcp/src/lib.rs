//! bunkai-mcp: Bunkai as a Model Context Protocol server.
//!
//! AI agents (Claude Code, Claude Desktop, any MCP client) drive static
//! analysis and — with `--allow-hw` — live debugging through these tools:
//! GDB remote targets (gdbserver, QEMU, OpenOCD / J-Link / Black Magic Probe
//! for JTAG/SWD hardware) and UART consoles. Every call is journaled so an
//! autonomous session can be reviewed afterwards.
//!
//! Transport: JSON-RPC 2.0, one message per line on stdin / stdout.

mod emu;
mod policy;
mod tools;

pub use policy::Policy;

use bunkai_debug::{Console, GdbRemote};
use bunkai_service::Service;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::Child;
use std::sync::{Arc, Mutex};

pub const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// expose serial / debugger tools (they touch real devices and processes)
    pub allow_hw: bool,
    /// append every tool call to this JSONL file
    pub journal: Option<PathBuf>,
    /// operations refused even when their tools are enabled
    pub policy: Policy,
}

pub(crate) struct DebugSession {
    pub target: GdbRemote,
    /// runtime address - file address of the analyzed binary
    pub bias: i64,
    pub child: Option<Child>,
    /// stdout / stderr of a launched process
    pub output: Arc<Mutex<String>>,
    pub output_seen: usize,
}

impl Drop for DebugSession {
    fn drop(&mut self) {
        if let Some(c) = &mut self.child {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

pub struct Server {
    pub(crate) service: Service,
    pub(crate) opts: Options,
    pub(crate) consoles: BTreeMap<String, Console>,
    pub(crate) debuggers: BTreeMap<String, DebugSession>,
    pub(crate) emulators: BTreeMap<String, emu::EmuSession>,
    pub(crate) next_id: u32,
    pub(crate) journal: Vec<Value>,
}

const INSTRUCTIONS: &str = "\
Bunkai is a binary analysis platform (disassembler, CFG, xrefs, strings) with live debugging.

Static analysis: `open` a file (or it is already open, see `info`), then explore with \
`functions`, `disasm`, `xrefs`, `strings`, `symbols`, `callgraph`, `hex`. Record findings with \
`rename` and `comment`: they are saved next to the binary and shown to the human in the Bunkai UI. \
To name a stripped binary, walk `naming_queue` (callees first), read `naming_context` for each \
function and record `suggest_name` with an honest confidence; names you infer stay provisional \
until the human accepts them. \
To test a hypothesis without hardware, `emu_start` runs the open program in a sandboxed \
emulator (RISC-V RV32 for now) at file addresses: set `emu_breakpoint` / `emu_watchpoint`, \
`emu_run` (optionally `until` an address), `emu_step` into / over / out, `emu_back` to undo, \
and read state with `emu_status` and `emu_read_memory`. \
Addresses are file (static) addresses written as 0x-hex; names of functions, symbols and labels \
are accepted wherever an address is.

Live debugging (only when the server runs with --allow-hw): `debug_launch` runs the open file \
under gdbserver, `debug_connect` attaches to any GDB remote stub (gdbserver, QEMU -s, OpenOCD, \
J-Link, a Black Magic Probe on a serial port). Debug tools take runtime addresses; symbol names \
are translated with the load bias automatically. Prefer breakpoint + continue (with a timeout) \
over single-stepping long stretches; `debug_watchpoint` stops when memory is written or read, \
`debug_breakpoint` with `hardware` works on code in flash, and `debug_threads` lists and selects \
threads (or cores). `uart_*` tools talk to serial consoles (boot logs, \
U-Boot, shells): use `uart_expect` to wait for prompts.

Work hypothesis-driven: state what you expect before running the target, verify, and record \
conclusions as comments. Ask the human before writing device memory or flash, and before \
sending commands that could reset, erase or brick hardware. The human may refuse some operations \
by policy: such calls fail with the rule that refused them; do not try to get around it. \
`journal` lists everything done so far.";

impl Server {
    pub fn new(service: Service, opts: Options) -> Server {
        Server {
            service,
            opts,
            consoles: BTreeMap::new(),
            debuggers: BTreeMap::new(),
            emulators: BTreeMap::new(),
            next_id: 1,
            journal: vec![],
        }
    }

    pub(crate) fn new_id(&mut self, prefix: &str) -> String {
        let id = format!("{prefix}{}", self.next_id);
        self.next_id += 1;
        id
    }

    /// Handle one JSON-RPC message; returns the response for requests.
    pub fn handle(&mut self, msg: Value) -> Option<Value> {
        if let Value::Array(batch) = msg {
            let out: Vec<Value> = batch.into_iter().filter_map(|m| self.handle(m)).collect();
            return (!out.is_empty()).then_some(Value::Array(out));
        }
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let id = id?; // notifications get no response
        let result = match method {
            "initialize" => {
                let asked = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let v = if PROTOCOL_VERSIONS.contains(&asked) {
                    asked
                } else {
                    PROTOCOL_VERSIONS[0]
                };
                Ok(json!({
                    "protocolVersion": v,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "bunkai", "title": "Bunkai", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": INSTRUCTIONS,
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tools::list(&self.opts) })),
            "tools/call" => {
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                Ok(self.call(&name, args))
            }
            _ => Err((-32601, format!("method not found: {method}"))),
        };
        Some(match result {
            Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
            Err((code, m)) => {
                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": m } })
            }
        })
    }

    /// Run a tool and wrap its outcome as an MCP tool result.
    pub fn call(&mut self, name: &str, args: Value) -> Value {
        let r = tools::run(self, name, &args);
        let (text, is_error) = match &r {
            Ok(t) => (t.clone(), false),
            Err(e) => (format!("error: {e}"), true),
        };
        let entry = json!({
            "time": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            "tool": name, "args": args, "ok": !is_error,
            "result": text.chars().take(400).collect::<String>(),
        });
        if let Some(p) = &self.opts.journal
            && let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
        {
            let _ = writeln!(f, "{entry}");
        }
        self.journal.push(entry);
        json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
    }
}

/// Serve MCP over stdin / stdout until stdin closes.
pub fn serve_stdio(service: Service, opts: Options) -> std::io::Result<()> {
    let mut server = Server::new(service, opts);
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => server.handle(msg),
            Err(e) => Some(
                json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": e.to_string() } }),
            ),
        };
        if let Some(r) = resp {
            writeln!(out, "{r}")?;
            out.flush()?;
        }
    }
    Ok(())
}
