//! Tool definitions and handlers.

use crate::emu::{
    emu_back, emu_breakpoint, emu_call, emu_close, emu_read_memory, emu_run, emu_start, emu_status,
    emu_step, emu_watchpoint, emu_write, observed_targets,
};
use crate::policy::ToolInfo;
use crate::{DebugSession, Options, Server};
use bunkai_debug::{Console, DebugTarget, Endpoint, GdbRemote, Point, StopReason, WatchKind};
use bunkai_service::types::{SourceKind, TargetKind};
use bunkai_service::{RawOptions, parse_addr};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Handler = fn(&mut Server, &Args) -> Result<String, String>;

struct Tool {
    name: &'static str,
    title: &'static str,
    desc: &'static str,
    /// (name, type, description, required)
    params: &'static [(&'static str, &'static str, &'static str, bool)],
    /// touches devices / processes: only with --allow-hw
    hw: bool,
    read_only: bool,
    destructive: bool,
    run: Handler,
}

const TOOLS: &[Tool] = &[
    // ---------------------------------------------------------------- analysis
    Tool {
        name: "open",
        title: "Open binary or sources",
        desc: "Load and auto-analyze a file (a `.py` file or a directory opens as a source tree, for `vulns` and `source`; ELF, PE, Mach-O, Java class / JAR, WebAssembly, Android DEX / APK, or raw code with raw_arch). `app.apk!/lib/arm64-v8a/libx.so` opens one entry of an APK.",
        params: &[
            ("path", "string", "file path", true),
            (
                "raw_arch",
                "string",
                "treat as raw code: x86, x86_64, arm, thumb, arm64, mips, mipsel, ppc, riscv32, riscv64",
                false,
            ),
            (
                "base",
                "string",
                "load address for raw code (default 0)",
                false,
            ),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: open,
    },
    Tool {
        name: "package",
        title: "Android package",
        desc: "The open Android package (APK): its DEX files and native libraries, and the decoded manifest (permissions, components with their exported / launcher flags, SDK levels, debuggable / backup flags).",
        params: &[],
        hw: false,
        read_only: true,
        destructive: false,
        run: package,
    },
    Tool {
        name: "package_select",
        title: "Analyse a part of the package",
        desc: "Analyse one DEX file or native library of the open APK (an entry name from `package`), or all of its DEX files when entry is omitted.",
        params: &[(
            "entry",
            "string",
            "entry name, e.g. lib/arm64-v8a/libx.so or classes2.dex",
            false,
        )],
        hw: false,
        read_only: false,
        destructive: false,
        run: package_select,
    },
    Tool {
        name: "info",
        title: "Binary info",
        desc: "Format, architecture, entry point, sections, libraries and counts of the open binary.",
        params: &[],
        hw: false,
        read_only: true,
        destructive: false,
        run: info,
    },
    Tool {
        name: "functions",
        title: "List functions",
        desc: "Discovered functions: address, name, size, instruction count, incoming xrefs.",
        params: &[
            (
                "filter",
                "string",
                "case-insensitive substring of the name",
                false,
            ),
            ("limit", "integer", "max rows (default 200)", false),
        ],
        hw: false,
        read_only: true,
        destructive: false,
        run: functions,
    },
    Tool {
        name: "disasm",
        title: "Disassemble function",
        desc: "Disassembly of the function containing an address or name, by basic block, with call targets, string references and comments.",
        params: &[("target", "string", "function name or address", true)],
        hw: false,
        read_only: true,
        destructive: false,
        run: disasm,
    },
    Tool {
        name: "vulns",
        title: "Scan for vulnerabilities",
        desc: "Vulnerability findings from the lifted LLVM IR of a program, or from the files of a source tree (which are read again first): each has a CWE, a location, evidence (the instruction and the path the value took) and a confidence. `format` is `text` (default), `json` or `sarif`.",
        params: &[
            (
                "target",
                "string",
                "function name or address (default: every function)",
                false,
            ),
            (
                "min_confidence",
                "number",
                "hide findings below this confidence, 0.0 to 1.0",
                false,
            ),
            (
                "cwe",
                "string",
                "keep only this CWE (`134` or `CWE-134`)",
                false,
            ),
            ("format", "string", "text, json or sarif", false),
        ],
        hw: false,
        read_only: true,
        destructive: false,
        run: vulns,
    },
    Tool {
        name: "source",
        title: "Read source",
        desc: "Numbered lines of a file of the open source tree. `info` lists the files. Only files of the tree can be read.",
        params: &[
            (
                "path",
                "string",
                "file, as `info` and the findings name it",
                true,
            ),
            ("start", "integer", "first line (default 1)", false),
            (
                "count",
                "integer",
                "number of lines (default 200, at most 1000)",
                false,
            ),
        ],
        hw: false,
        read_only: true,
        destructive: false,
        run: source,
    },
    Tool {
        name: "protections",
        title: "Exploit mitigations",
        desc: "The exploit mitigations of the opened executable (when an APK is open as a whole: of each of its native libraries), as `checksec` reports them: NX, PIE, RELRO, stack canary, FORTIFY_SOURCE, RPATH and CET / BTI for ELF; ASLR, DEP, CFG, /GS and SafeSEH for PE; PIE, NX, canary and code signature for Mach-O. Each is enabled, partial, disabled, n/a or unknown, with what it was read from. `format` is `text` (default) or `json`.",
        params: &[("format", "string", "text or json", false)],
        hw: false,
        read_only: true,
        destructive: false,
        run: protections,
    },
    Tool {
        name: "xrefs",
        title: "Cross references",
        desc: "Code and data references to an address or name.",
        params: &[("target", "string", "name or address", true)],
        hw: false,
        read_only: true,
        destructive: false,
        run: xrefs,
    },
    Tool {
        name: "strings",
        title: "List strings",
        desc: "Strings found in the binary with their addresses and number of references.",
        params: &[
            ("filter", "string", "case-insensitive substring", false),
            ("limit", "integer", "max rows (default 200)", false),
        ],
        hw: false,
        read_only: true,
        destructive: false,
        run: strings,
    },
    Tool {
        name: "symbols",
        title: "Imports and exports",
        desc: "Imported functions (with their thunks), exports and symbols.",
        params: &[
            ("filter", "string", "case-insensitive substring", false),
            (
                "limit",
                "integer",
                "max rows per section (default 200)",
                false,
            ),
        ],
        hw: false,
        read_only: true,
        destructive: false,
        run: symbols,
    },
    Tool {
        name: "callgraph",
        title: "Call graph",
        desc: "Callers and callees around a function.",
        params: &[("target", "string", "function name or address", true)],
        hw: false,
        read_only: true,
        destructive: false,
        run: callgraph,
    },
    Tool {
        name: "hex",
        title: "Hex dump",
        desc: "Bytes of the file image at an address.",
        params: &[
            ("addr", "string", "name or address", true),
            ("len", "integer", "bytes (default 128, max 4096)", false),
        ],
        hw: false,
        read_only: true,
        destructive: false,
        run: hexdump,
    },
    Tool {
        name: "rename",
        title: "Rename",
        desc: "Name an address (function, data, label). Saved with the project and shown in the UI.",
        params: &[
            ("target", "string", "name or address", true),
            ("name", "string", "new name (empty to reset)", true),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: rename,
    },
    Tool {
        name: "comment",
        title: "Comment",
        desc: "Attach a comment to an address. Use it to record findings for the human.",
        params: &[
            ("target", "string", "name or address", true),
            ("text", "string", "comment (empty to delete)", true),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: comment,
    },
    Tool {
        name: "naming_queue",
        title: "Functions to name",
        desc: "Functions that still have auto-generated names, callees first (bottom-up), so names you give callees inform their callers. Work through it with naming_context + suggest_name.",
        params: &[
            ("limit", "integer", "max entries (default 30)", false),
            (
                "all",
                "boolean",
                "include functions that already have names",
                false,
            ),
        ],
        hw: false,
        read_only: true,
        destructive: false,
        run: naming_queue,
    },
    Tool {
        name: "naming_context",
        title: "Naming context",
        desc: "Compact evidence for naming a function and its variables: code by basic block with resolved calls and strings, loops, callers / callees, globals and stack slots. Names ending in `?` are provisional.",
        params: &[("target", "string", "function name or address", true)],
        hw: false,
        read_only: true,
        destructive: false,
        run: naming_context,
    },
    Tool {
        name: "suggest_name",
        title: "Suggest a name",
        desc: "Record a provisional name with a confidence (0-1) and a short reason. The human sees it marked as provisional and can accept or reject it. Give `slot` (e.g. rbp-0x14 as listed under Stack slots) to name a local variable of the function at `target`. Prefer this over `rename` for inferred names.",
        params: &[
            ("target", "string", "function / data name or address", true),
            ("name", "string", "snake_case identifier", true),
            (
                "confidence",
                "number",
                "0.0 - 1.0: 0.9+ only when strings / imports make it unambiguous",
                true,
            ),
            ("reason", "string", "one short sentence of evidence", false),
            (
                "slot",
                "string",
                "stack slot to name a local variable",
                false,
            ),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: suggest_name,
    },
    Tool {
        name: "suggestions",
        title: "Provisional names",
        desc: "All provisional names with confidence and reasons.",
        params: &[],
        hw: false,
        read_only: true,
        destructive: false,
        run: suggestions,
    },
    Tool {
        name: "plugins",
        title: "Plugins",
        desc: "Registered loaders, architectures and the analysis pass pipeline.",
        params: &[],
        hw: false,
        read_only: true,
        destructive: false,
        run: plugins,
    },
    Tool {
        name: "journal",
        title: "Session journal",
        desc: "Tool calls made in this session (newest last).",
        params: &[("limit", "integer", "entries (default 50)", false)],
        hw: false,
        read_only: true,
        destructive: false,
        run: journal,
    },
    // ---------------------------------------------------------------- emulator
    Tool {
        name: "emu_call",
        title: "Call a function in the emulator",
        desc: "Run one function on given arguments in the sandbox, on a fresh copy of the program (`record` keeps where indirect jumps went as hints in the project): returns the result, why it stopped, where indirect jumps and calls went, and the argument buffers afterwards. Calls to library functions (strlen, memcpy, malloc, printf, ...) run models on the host; a function without a model stops the run.",
        params: &[
            ("function", "string", "address or symbol", true),
            (
                "args",
                "array",
                "integer arguments in order: \"10\", \"-1\", \"0x10\", or \"str:TEXT\", \"hex:BYTES\", \"buf:SIZE\" to pass a pointer to memory",
                false,
            ),
            (
                "abi",
                "string",
                "x86-64 calling convention: sysv or windows (default: by the file format)",
                false,
            ),
            (
                "max",
                "integer",
                "instructions (default 1000000, max 50000000)",
                false,
            ),
            (
                "record",
                "boolean",
                "keep where the indirect jumps and calls went in the project, as hints on the CFG and the listing (default false)",
                false,
            ),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: emu_call,
    },
    Tool {
        name: "observed_targets",
        title: "Observed jump targets",
        desc: "List where indirect jumps and calls went in recorded emulator runs (hints, not proof), or forget them.",
        params: &[
            (
                "function",
                "string",
                "only this function (address or symbol)",
                false,
            ),
            ("clear", "boolean", "forget them instead of listing", false),
        ],
        hw: false,
        read_only: false,
        destructive: true,
        run: observed_targets,
    },
    Tool {
        name: "emu_start",
        title: "Start emulator",
        desc: "Load the open program into a sandboxed emulator (no device, process, file or network is touched) and stop at its entry. Addresses are file addresses. RISC-V RV32IMAC / RV64IMAC and subsets of ARM64 (integer, SIMD, FP) and x86-64 (integer, SSE/SSE2, AVX/AVX2, basic x87 at binary64 precision); programs without an OS (limited Linux syscalls: exit / write / read, also exit_group on 64-bit).",
        params: &[
            (
                "entry",
                "string",
                "start address or symbol (default: the entry point)",
                false,
            ),
            (
                "stack",
                "string",
                "top of the stack (default 0x80000000 for 32-bit)",
                false,
            ),
            (
                "history",
                "boolean",
                "record history for emu_back (default true)",
                false,
            ),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: emu_start,
    },
    Tool {
        name: "emu_status",
        title: "Emulator status",
        desc: "Why the emulator stopped, pc (symbolized), non-zero registers, code around pc and new program output.",
        params: &[("id", "string", "emulator id", true)],
        hw: false,
        read_only: true,
        destructive: false,
        run: emu_status,
    },
    Tool {
        name: "emu_run",
        title: "Run emulator",
        desc: "Run until a breakpoint, watchpoint, exit, fault or `max` instructions.",
        params: &[
            ("id", "string", "emulator id", true),
            (
                "until",
                "string",
                "stop when pc reaches this address or symbol",
                false,
            ),
            (
                "max",
                "integer",
                "instructions (default 1000000, max 50000000)",
                false,
            ),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: emu_run,
    },
    Tool {
        name: "emu_step",
        title: "Step emulator",
        desc: "Execute instructions one at a time; `over` runs calls to their return, `out` runs to the return of the current function.",
        params: &[
            ("id", "string", "emulator id", true),
            ("count", "integer", "steps (default 1, max 10000)", false),
            ("mode", "string", "into (default), over or out", false),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: emu_step,
    },
    Tool {
        name: "emu_back",
        title: "Step back",
        desc: "Undo executed instructions (registers and memory; printed output stays).",
        params: &[
            ("id", "string", "emulator id", true),
            ("count", "integer", "instructions (default 1)", false),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: emu_back,
    },
    Tool {
        name: "emu_breakpoint",
        title: "Emulator breakpoint",
        desc: "Set or remove a breakpoint; without `location`, list breakpoints and watchpoints.",
        params: &[
            ("id", "string", "emulator id", true),
            ("location", "string", "address, symbol or register", false),
            ("remove", "boolean", "remove instead", false),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: emu_breakpoint,
    },
    Tool {
        name: "emu_watchpoint",
        title: "Emulator watchpoint",
        desc: "Stop when the program accesses memory (the access completes, then it stops).",
        params: &[
            ("id", "string", "emulator id", true),
            ("addr", "string", "address, symbol or register", true),
            ("len", "integer", "bytes (default 4)", false),
            ("on", "string", "write (default), read or access", false),
            ("remove", "boolean", "remove instead", false),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: emu_watchpoint,
    },
    Tool {
        name: "emu_read_memory",
        title: "Emulator memory",
        desc: "Hex dump of emulator memory.",
        params: &[
            ("id", "string", "emulator id", true),
            ("addr", "string", "address, symbol or register", true),
            ("len", "integer", "bytes (default 64, max 4096)", false),
        ],
        hw: false,
        read_only: true,
        destructive: false,
        run: emu_read_memory,
    },
    Tool {
        name: "emu_write",
        title: "Emulator write",
        desc: "Change a register (`register` + `value`) or memory (`addr` + `hex`) of the emulator, e.g. to try another input. Clears the history.",
        params: &[
            ("id", "string", "emulator id", true),
            ("register", "string", "register name (or pc)", false),
            ("value", "string", "new register value", false),
            ("addr", "string", "memory address or symbol", false),
            ("hex", "string", "bytes as hex", false),
        ],
        hw: false,
        read_only: false,
        destructive: false,
        run: emu_write,
    },
    Tool {
        name: "emu_close",
        title: "Close emulator",
        desc: "Discard an emulator.",
        params: &[("id", "string", "emulator id", true)],
        hw: false,
        read_only: false,
        destructive: false,
        run: emu_close,
    },
    // ---------------------------------------------------------------- serial
    Tool {
        name: "serial_ports",
        title: "Serial ports",
        desc: "Serial / USB-serial ports present on this machine.",
        params: &[],
        hw: true,
        read_only: true,
        destructive: false,
        run: serial_ports,
    },
    Tool {
        name: "uart_open",
        title: "Open UART",
        desc: "Open a serial console. Output is buffered in the background from now on.",
        params: &[
            (
                "port",
                "string",
                "device path or COM name, optionally PATH@BAUD",
                true,
            ),
            ("baud", "integer", "baud rate (default 115200)", false),
        ],
        hw: true,
        read_only: false,
        destructive: false,
        run: uart_open,
    },
    Tool {
        name: "uart_read",
        title: "Read UART",
        desc: "Unread console output (waits up to timeout_ms for output to start).",
        params: &[
            ("id", "string", "console id", true),
            ("timeout_ms", "integer", "default 1000", false),
        ],
        hw: true,
        read_only: true,
        destructive: false,
        run: uart_read,
    },
    Tool {
        name: "uart_expect",
        title: "Wait for UART output",
        desc: "Wait until a regex appears in the console output; returns the output up to the match.",
        params: &[
            ("id", "string", "console id", true),
            ("pattern", "string", "regex, e.g. '=> $' or 'login:'", true),
            ("timeout_ms", "integer", "default 5000", false),
        ],
        hw: true,
        read_only: true,
        destructive: false,
        run: uart_expect,
    },
    Tool {
        name: "uart_write",
        title: "Write UART",
        desc: "Send text to the console. Commands can change device state: ask first for anything that erases, flashes or resets.",
        params: &[
            ("id", "string", "console id", true),
            (
                "data",
                "string",
                "text; \\r \\n \\x03 escapes are honoured",
                true,
            ),
            (
                "line",
                "boolean",
                "append a carriage return (default true)",
                false,
            ),
        ],
        hw: true,
        read_only: false,
        destructive: true,
        run: uart_write,
    },
    Tool {
        name: "uart_close",
        title: "Close UART",
        desc: "Close a serial console.",
        params: &[("id", "string", "console id", true)],
        hw: true,
        read_only: false,
        destructive: false,
        run: uart_close,
    },
    // ---------------------------------------------------------------- debugger
    Tool {
        name: "debug_launch",
        title: "Launch under debugger",
        desc: "Run the open binary (or `path`) under gdbserver on this machine, stopped at its first instruction.",
        params: &[
            ("args", "array", "command line arguments", false),
            (
                "path",
                "string",
                "executable (default: the open file)",
                false,
            ),
        ],
        hw: true,
        read_only: false,
        destructive: false,
        run: debug_launch,
    },
    Tool {
        name: "debug_connect",
        title: "Connect debugger",
        desc: "Attach to a GDB remote stub: HOST:PORT (gdbserver, QEMU -s on :1234, OpenOCD :3333, J-Link :2331) or a serial port (Black Magic Probe).",
        params: &[
            ("endpoint", "string", "HOST:PORT or serial:PATH@BAUD", true),
            (
                "bias",
                "string",
                "runtime - file address (default: detected for Linux processes, else 0)",
                false,
            ),
            (
                "big_endian",
                "boolean",
                "decode registers as big-endian",
                false,
            ),
        ],
        hw: true,
        read_only: false,
        destructive: false,
        run: debug_connect,
    },
    Tool {
        name: "debug_status",
        title: "Debugger status",
        desc: "Why the target stopped, where (symbolized), core registers and code around pc.",
        params: &[("id", "string", "debug session id", true)],
        hw: true,
        read_only: true,
        destructive: false,
        run: debug_status,
    },
    Tool {
        name: "debug_registers",
        title: "Registers",
        desc: "Register values.",
        params: &[
            ("id", "string", "debug session id", true),
            ("all", "boolean", "include vector / system registers", false),
        ],
        hw: true,
        read_only: true,
        destructive: false,
        run: debug_registers,
    },
    Tool {
        name: "debug_read_memory",
        title: "Read memory",
        desc: "Hex dump of target memory (runtime address or symbol).",
        params: &[
            ("id", "string", "debug session id", true),
            (
                "addr",
                "string",
                "runtime address, register name or symbol",
                true,
            ),
            ("len", "integer", "bytes (default 64, max 4096)", false),
        ],
        hw: true,
        read_only: true,
        destructive: false,
        run: debug_read_memory,
    },
    Tool {
        name: "debug_write_memory",
        title: "Write memory",
        desc: "Write bytes to target memory. On hardware this can corrupt state: ask the human first.",
        params: &[
            ("id", "string", "debug session id", true),
            ("addr", "string", "runtime address or symbol", true),
            ("hex", "string", "bytes as hex, e.g. 90 90", true),
        ],
        hw: true,
        read_only: false,
        destructive: true,
        run: debug_write_memory,
    },
    Tool {
        name: "debug_breakpoint",
        title: "Breakpoint",
        desc: "Set (or remove) a breakpoint at a runtime address or symbol; without `location`, list breakpoints and watchpoints.",
        params: &[
            ("id", "string", "debug session id", true),
            ("location", "string", "symbol or runtime address", false),
            (
                "hardware",
                "boolean",
                "use a hardware breakpoint (code in flash / ROM; the CPU has only a few)",
                false,
            ),
            ("remove", "boolean", "remove instead", false),
        ],
        hw: true,
        read_only: false,
        destructive: false,
        run: debug_breakpoint,
    },
    Tool {
        name: "debug_watchpoint",
        title: "Watchpoint",
        desc: "Stop when the target writes, reads or accesses memory (hardware: few, and length / alignment rules of the CPU apply).",
        params: &[
            ("id", "string", "debug session id", true),
            (
                "addr",
                "string",
                "runtime address, register name or symbol",
                true,
            ),
            ("len", "integer", "bytes (default 4)", false),
            ("on", "string", "write (default), read or access", false),
            ("remove", "boolean", "remove instead", false),
        ],
        hw: true,
        read_only: false,
        destructive: false,
        run: debug_watchpoint,
    },
    Tool {
        name: "debug_threads",
        title: "Threads",
        desc: "List threads (or cores); `select` makes one current for registers, memory and stepping until the next stop.",
        params: &[
            ("id", "string", "debug session id", true),
            ("select", "string", "thread id to make current", false),
        ],
        hw: true,
        read_only: false,
        destructive: false,
        run: debug_threads,
    },
    Tool {
        name: "debug_continue",
        title: "Continue",
        desc: "Resume until a breakpoint, signal or exit; interrupts the target after timeout_ms.",
        params: &[
            ("id", "string", "debug session id", true),
            ("timeout_ms", "integer", "default 10000", false),
        ],
        hw: true,
        read_only: false,
        destructive: false,
        run: debug_continue,
    },
    Tool {
        name: "debug_step",
        title: "Step",
        desc: "Execute single instructions.",
        params: &[
            ("id", "string", "debug session id", true),
            (
                "count",
                "integer",
                "instructions (default 1, max 1000)",
                false,
            ),
        ],
        hw: true,
        read_only: false,
        destructive: false,
        run: debug_step,
    },
    Tool {
        name: "debug_monitor",
        title: "Monitor command",
        desc: "Stub specific command (e.g. OpenOCD `reset halt`, `flash banks`). Can reset or erase hardware: ask first.",
        params: &[
            ("id", "string", "debug session id", true),
            ("command", "string", "command text", true),
        ],
        hw: true,
        read_only: false,
        destructive: true,
        run: debug_monitor,
    },
    Tool {
        name: "debug_disconnect",
        title: "Disconnect",
        desc: "Detach from the target (a launched process is killed).",
        params: &[("id", "string", "debug session id", true)],
        hw: true,
        read_only: false,
        destructive: false,
        run: debug_disconnect,
    },
];

impl Tool {
    fn info(&self) -> ToolInfo<'_> {
        ToolInfo {
            name: self.name,
            hw: self.hw,
            read_only: self.read_only,
            destructive: self.destructive,
        }
    }
}

/// The text a call sends to the target, for policy rules on commands.
fn command_of<'a>(tool: &str, args: &'a Value) -> Option<&'a str> {
    let key = match tool {
        "debug_monitor" => "command",
        "uart_write" => "data",
        _ => return None,
    };
    args.get(key).and_then(Value::as_str)
}

pub(crate) fn list(opts: &Options) -> Vec<Value> {
    TOOLS
        .iter()
        .filter(|t| opts.allow_hw || !t.hw)
        .filter(|t| !opts.policy.hides(&t.info()))
        .map(|t| {
            let mut props = serde_json::Map::new();
            let mut required = vec![];
            for (n, ty, d, req) in t.params {
                let mut p = json!({ "type": ty, "description": d });
                if *ty == "array" {
                    p["items"] = json!({ "type": "string" });
                }
                props.insert(n.to_string(), p);
                if *req {
                    required.push(*n);
                }
            }
            json!({
                "name": t.name,
                "title": t.title,
                "description": t.desc,
                "inputSchema": { "type": "object", "properties": props, "required": required },
                "annotations": { "title": t.title, "readOnlyHint": t.read_only, "destructiveHint": t.destructive, "openWorldHint": t.hw },
            })
        })
        .collect()
}

pub(crate) fn run(s: &mut Server, name: &str, args: &Value) -> Result<String, String> {
    let t = TOOLS
        .iter()
        .find(|t| t.name == name)
        .ok_or_else(|| format!("unknown tool `{name}`"))?;
    if t.hw && !s.opts.allow_hw {
        return Err(
            "hardware / debugging tools are disabled; start the server with --allow-hw".into(),
        );
    }
    if let Some(rule) = s.opts.policy.refuses(&t.info(), command_of(name, args)) {
        return Err(format!(
            "refused by the policy rule `{rule}` set by the human (--deny); do not work around it, ask the human instead"
        ));
    }
    (t.run)(s, &Args(args))
}

// ------------------------------------------------------------------ helpers

pub(crate) struct Args<'a>(pub(crate) &'a Value);

impl Args<'_> {
    pub(crate) fn opt(&self, k: &str) -> Option<&str> {
        self.0.get(k).and_then(Value::as_str)
    }
    pub(crate) fn str(&self, k: &str) -> Result<&str, String> {
        self.opt(k).ok_or_else(|| format!("missing argument `{k}`"))
    }
    pub(crate) fn num(&self, k: &str, default: u64) -> u64 {
        match self.0.get(k) {
            Some(Value::Number(n)) => n.as_u64().unwrap_or(default),
            Some(Value::String(s)) => parse_addr(s).unwrap_or(default),
            _ => default,
        }
    }
    pub(crate) fn flag(&self, k: &str, default: bool) -> bool {
        self.0.get(k).and_then(Value::as_bool).unwrap_or(default)
    }
}

/// The service answers with typed values; the tools format them as JSON.
fn svc<T: serde::Serialize>(r: bunkai_service::Result<T>) -> Result<Value, String> {
    let v = r.map_err(|e| e.message)?;
    serde_json::to_value(v).map_err(|e| e.to_string())
}

fn s_of(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(x) => x.to_string(),
    }
}

fn hexnum(s: &str) -> u64 {
    parse_addr(s).unwrap_or(0)
}

fn matches(filter: Option<&str>, hay: &str) -> bool {
    filter
        .map(|f| hay.to_lowercase().contains(&f.to_lowercase()))
        .unwrap_or(true)
}

impl Server {
    /// Static (file) address of a name or address.
    pub(crate) fn resolve(&self, q: &str) -> Result<u64, String> {
        let r = svc(self.service.resolve(q))?;
        Ok(hexnum(&s_of(&r, "addr")))
    }

    /// `name+0xoff` for a static address, if inside a known function.
    pub(crate) fn symbolize(&self, st: u64) -> Option<String> {
        let r = self.service.resolve(&format!("0x{st:x}")).ok()?;
        let f = hexnum(&r.func?);
        let name = self
            .service
            .function(&format!("0x{f:x}"))
            .ok()?
            .name
            .unwrap_or_default();
        Some(if st == f {
            name
        } else {
            format!("{name}+0x{:x}", st - f)
        })
    }

    fn session(&mut self, a: &Args) -> Result<&mut DebugSession, String> {
        let id = a.str("id")?;
        let open: Vec<String> = self.debuggers.keys().cloned().collect();
        self.debuggers
            .get_mut(id)
            .ok_or_else(|| format!("no debug session `{id}` (open sessions: {open:?})"))
    }

    fn console(&self, a: &Args) -> Result<&Console, String> {
        let id = a.str("id")?;
        self.consoles
            .get(id)
            .ok_or_else(|| format!("no console `{id}`"))
    }

    /// Runtime address from a number, a register name or a symbol (+ load bias).
    fn runtime_addr(&mut self, id: &str, q: &str) -> Result<u64, String> {
        let q = q.trim();
        if let Some(v) = parse_addr(q) {
            return Ok(v);
        }
        let sess = self
            .debuggers
            .get_mut(id)
            .ok_or_else(|| format!("no debug session `{id}`"))?;
        if let Ok(regs) = sess.target.registers()
            && let Some(r) = regs.iter().find(|r| r.name == q).and_then(|r| r.value)
        {
            return Ok(r);
        }
        let bias = sess.bias;
        let st = self.resolve(q)?;
        Ok((st as i64).wrapping_add(bias) as u64)
    }
}

// ------------------------------------------------------------------ analysis tools

fn open(s: &mut Server, a: &Args) -> Result<String, String> {
    let raw = RawOptions {
        arch: a.opt("raw_arch").map(String::from),
        base: a.opt("base").map(String::from),
        big_endian: false,
    };
    svc(s.service.open_path(a.str("path")?, &raw))?;
    info(s, a)
}

fn package(s: &mut Server, _a: &Args) -> Result<String, String> {
    match s.service.package() {
        Some(p) => serde_json::to_string_pretty(&p).map_err(|e| e.to_string()),
        None => Err("the open file is not an APK".into()),
    }
}

fn package_select(s: &mut Server, a: &Args) -> Result<String, String> {
    svc(s.service.package_select(a.opt("entry")))?;
    info(s, a)
}

/// The files of the open source tree.
fn source_tree(s: &Server) -> Result<String, String> {
    let t = s.service.sources().map_err(|e| e.message)?;
    let mut o = format!("{}  source tree, {} files\n", t.path, t.files.len());
    for f in t.files {
        let kind = match f.kind {
            SourceKind::Script => "",
            SourceKind::Manifest => "  (dependency manifest)",
        };
        let _ = writeln!(o, "  {:>6} lines  {}{kind}", f.lines, f.path);
    }
    Ok(o)
}

fn source(s: &mut Server, a: &Args) -> Result<String, String> {
    /// a longer line is generated, and would fill the answer
    const WIDTH: usize = 500;
    let f = s
        .service
        .source_text(a.str("path")?)
        .map_err(|e| e.message)?;
    let start = a.num("start", 1).max(1) as usize;
    let count = a.num("count", 200).clamp(1, 1000) as usize;
    let total = f.text.lines().count();
    if start > total.max(1) {
        return Err(format!("{} has {total} lines", f.path));
    }
    let end = total.min(start.saturating_add(count - 1));
    let mut o = format!("{}  lines {start}-{end} of {total}\n", f.path);
    for (i, line) in f.text.lines().enumerate().take(end).skip(start - 1) {
        let cut = line.char_indices().nth(WIDTH).map(|(at, _)| at);
        let (line, more) = cut.map_or((line, ""), |at| (&line[..at], " ..."));
        let _ = writeln!(o, "{:>6}  {line}{more}", i + 1);
    }
    Ok(o)
}

fn info(s: &mut Server, _a: &Args) -> Result<String, String> {
    if s.service.target().kind == TargetKind::Sources {
        return source_tree(s);
    }
    let i = svc(s.service.info())?;
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{}  {} {} {}-bit {}",
        s_of(&i, "path"),
        s_of(&i, "format"),
        s_of(&i, "arch"),
        s_of(&i, "bits"),
        s_of(&i, "endian")
    );
    let _ = writeln!(
        o,
        "entry {}  base {}  size {} bytes",
        s_of(&i, "entry"),
        s_of(&i, "base"),
        s_of(&i, "file_size")
    );
    let _ = writeln!(o, "counts {}", i["counts"]);
    if let Some(l) = i["libraries"].as_array().filter(|l| !l.is_empty()) {
        let _ = writeln!(
            o,
            "libraries {}",
            l.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let _ = writeln!(o, "sections:");
    for sec in i["sections"].as_array().into_iter().flatten() {
        let _ = writeln!(
            o,
            "  {:<20} {:>12} size {:>8} {}",
            s_of(sec, "name"),
            s_of(sec, "addr"),
            s_of(sec, "size"),
            s_of(sec, "perm")
        );
    }
    Ok(o)
}

fn functions(s: &mut Server, a: &Args) -> Result<String, String> {
    let v = svc(s.service.functions())?;
    let limit = a.num("limit", 200) as usize;
    let all: Vec<&Value> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| matches(a.opt("filter"), &s_of(f, "name")))
        .collect();
    let mut o = format!("{} functions\n", all.len());
    for f in all.iter().take(limit) {
        let thunk = f["thunk"]
            .as_str()
            .map(|t| format!("  -> import {t}"))
            .unwrap_or_default();
        let _ = writeln!(
            o,
            "{:>12}  {:<32} size {:>6}  insns {:>5}  xrefs {:>3}{thunk}",
            s_of(f, "addr"),
            s_of(f, "name"),
            s_of(f, "size"),
            s_of(f, "insns"),
            s_of(f, "xrefs")
        );
    }
    if all.len() > limit {
        let _ = writeln!(o, "... {} more (use filter / limit)", all.len() - limit);
    }
    Ok(o)
}

/// Text listing of a function; `mark` highlights one instruction, `window` limits lines around it.
fn listing(
    s: &Server,
    target: &str,
    mark: Option<u64>,
    window: Option<usize>,
) -> Result<String, String> {
    listing_opts(s, target, mark, window, true)
}

pub(crate) fn listing_opts(
    s: &Server,
    target: &str,
    mark: Option<u64>,
    window: Option<usize>,
    header: bool,
) -> Result<String, String> {
    let st = s.resolve(target)?;
    let f = svc(s.service.function(&format!("0x{st:x}")))?;
    let mut lines: Vec<String> = vec![];
    let mut mark_line = None;
    for b in f["blocks"].as_array().into_iter().flatten() {
        lines.push(format!(
            "  loc_{}:",
            s_of(b, "start").trim_start_matches("0x")
        ));
        for i in b["insns"].as_array().into_iter().flatten() {
            let addr = s_of(i, "a");
            let mut ann = vec![];
            if let Some(l) = i["lbl"].as_str() {
                ann.push(format!("[{l}]"));
            }
            if let Some(ac) = i["ac"].as_str() {
                ann.push(if i["tp"] == true {
                    format!("{ac}?")
                } else {
                    ac.to_string()
                });
            }
            if let Some(vn) = i["vn"].as_str() {
                ann.push(vn.to_string());
            }
            if let Some(c) = i["c"].as_str() {
                ann.push(format!("// {c}"));
            }
            let here = mark == Some(hexnum(&addr));
            if here {
                mark_line = Some(lines.len());
            }
            let text = format!("{} {}", s_of(i, "m"), s_of(i, "o"));
            let ann = if ann.is_empty() {
                String::new()
            } else {
                format!("  ; {}", ann.join("  "))
            };
            lines.push(
                format!(
                    "{} {:>10}:  {:<40}{}",
                    if here { "=>" } else { "  " },
                    addr,
                    text.trim_end(),
                    ann
                )
                .trim_end()
                .to_string(),
            );
        }
    }
    let names = |k: &str| {
        f[k].as_array()
            .into_iter()
            .flatten()
            .map(|c| s_of(c, "name"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if !header {
        let (from, to) = match (window, mark_line) {
            (Some(w), Some(m)) => (m.saturating_sub(w / 2), (m + w / 2 + 1).min(lines.len())),
            _ => (0, lines.len()),
        };
        return Ok(lines[from..to].join("\n") + "\n");
    }
    let mut o = format!(
        "{} @ {}  size {}",
        s_of(&f, "name"),
        s_of(&f, "addr"),
        s_of(&f, "size")
    );
    if let Some(t) = f["thunk"].as_str() {
        let _ = write!(o, "  (thunk to import {t})");
    }
    let _ = write!(
        o,
        "\ncallers: {}\ncallees: {}\n",
        names("callers"),
        names("callees")
    );
    if let Some(c) = f["comment"].as_str() {
        let _ = writeln!(o, "// {c}");
    }
    let (from, to) = match (window, mark_line) {
        (Some(w), Some(m)) => (m.saturating_sub(w / 2), (m + w / 2 + 1).min(lines.len())),
        _ => (0, lines.len()),
    };
    for l in &lines[from..to] {
        let _ = writeln!(o, "{l}");
    }
    Ok(o)
}

fn disasm(s: &mut Server, a: &Args) -> Result<String, String> {
    listing(s, a.str("target")?, None, None)
}

fn protections(s: &mut Server, a: &Args) -> Result<String, String> {
    if s.service.package().is_some_and(|p| p.current.is_none()) {
        let libs = svc(s.service.package_protections())?;
        return match a.opt("format").unwrap_or("text") {
            "json" => serde_json::to_string_pretty(&libs).map_err(|e| e.to_string()),
            "text" => {
                let mut o = String::new();
                for l in libs.as_array().into_iter().flatten() {
                    let _ = writeln!(o, "{}", s_of(l, "name"));
                    for c in l["protections"]["checks"].as_array().into_iter().flatten() {
                        let status = s_of(c, "status").replace("not_applicable", "n/a");
                        let _ =
                            writeln!(o, "  {}: {status} ({})", s_of(c, "name"), s_of(c, "detail"));
                    }
                    if let Some(e) = l["error"].as_str() {
                        let _ = writeln!(o, "  {e}");
                    }
                }
                if o.is_empty() {
                    o.push_str("no native libraries\n");
                }
                Ok(o)
            }
            other => Err(format!("unknown format `{other}` (text, json)")),
        };
    }
    let v = svc(s.service.protections())?;
    match a.opt("format").unwrap_or("text") {
        "json" => serde_json::to_string_pretty(&v).map_err(|e| e.to_string()),
        "text" => {
            let mut o = format!("{}\n", s_of(&v, "format"));
            for c in v["checks"].as_array().into_iter().flatten() {
                let status = s_of(c, "status").replace("not_applicable", "n/a");
                let _ = writeln!(o, "{}: {status} ({})", s_of(c, "name"), s_of(c, "detail"));
            }
            Ok(o)
        }
        other => Err(format!("unknown format `{other}` (text, json)")),
    }
}

fn vulns(s: &mut Server, a: &Args) -> Result<String, String> {
    let confidence = match a.0.get("min_confidence") {
        Some(Value::Number(n)) => n.as_f64().map(|c| c as f32),
        _ => None,
    };
    let (target, cwe) = (a.opt("target"), a.opt("cwe"));
    let format = a.opt("format").unwrap_or("text");
    if format == "sarif" {
        let v = svc(s.service.vulns_sarif(target, confidence, cwe))?;
        return serde_json::to_string_pretty(&v).map_err(|e| e.to_string());
    }
    let v = svc(s.service.vulns(target, confidence, cwe))?;
    match format {
        "json" => return serde_json::to_string_pretty(&v).map_err(|e| e.to_string()),
        "text" => {}
        other => return Err(format!("unknown format `{other}` (text, json, sarif)")),
    }
    let rows = v["findings"].as_array().cloned().unwrap_or_default();
    let mut o = if v["revision"].is_null() {
        format!(
            "{} findings in {} functions\n",
            rows.len(),
            v["analyzed_functions"]
        )
    } else {
        format!("{} findings in source files\n", rows.len())
    };
    for f in rows {
        let loc = &f["location"];
        let at = match &loc["span"] {
            Value::Object(p) if loc["addr"].is_null() => {
                format!("{}:{}:{}", s_of(&loc["span"], "file"), p["line"], p["col"])
            }
            _ => s_of(loc, "addr"),
        };
        let _ = writeln!(
            o,
            "\n[{}] {} {} (confidence {:.2}) at {} in {}\n  {}",
            s_of(&f, "severity"),
            s_of(&f, "cwe"),
            s_of(&f, "rule"),
            f["confidence"].as_f64().unwrap_or(0.0),
            at,
            s_of(loc, "func_name"),
            s_of(&f, "message")
        );
        for (k, st) in f["evidence"]["path"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let _ = writeln!(
                o,
                "  {:>2}. {}: {}",
                k + 1,
                s_of(st, "kind"),
                s_of(st, "note")
            );
        }
    }
    Ok(o)
}

fn xrefs(s: &mut Server, a: &Args) -> Result<String, String> {
    let st = s.resolve(a.str("target")?)?;
    let v = svc(s.service.xrefs(&format!("0x{st:x}")))?;
    let refs = v.get("refs").cloned().unwrap_or(v);
    let rows = refs.as_array().cloned().unwrap_or_default();
    let mut o = format!("{} references to 0x{st:x}\n", rows.len());
    for x in rows {
        let _ = writeln!(
            o,
            "{:>12}  {:<5} in {:<28} {}",
            s_of(&x, "from"),
            s_of(&x, "kind"),
            s_of(&x, "func_name"),
            s_of(&x, "text")
        );
    }
    Ok(o)
}

fn strings(s: &mut Server, a: &Args) -> Result<String, String> {
    let v = svc(s.service.strings())?;
    let limit = a.num("limit", 200) as usize;
    let all: Vec<&Value> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter(|x| matches(a.opt("filter"), &s_of(x, "value")))
        .collect();
    let mut o = format!("{} strings\n", all.len());
    for x in all.iter().take(limit) {
        let _ = writeln!(
            o,
            "{:>12}  xrefs {:>2}  {:?}",
            s_of(x, "addr"),
            s_of(x, "xrefs"),
            s_of(x, "value")
        );
    }
    if all.len() > limit {
        let _ = writeln!(o, "... {} more", all.len() - limit);
    }
    Ok(o)
}

fn symbols(s: &mut Server, a: &Args) -> Result<String, String> {
    let v = svc(s.service.symbols())?;
    let limit = a.num("limit", 200) as usize;
    let mut o = String::new();
    for (sec, cols) in [
        ("imports", ["name", "library", "thunk"]),
        ("exports", ["name", "addr", ""]),
        ("symbols", ["name", "addr", "kind"]),
    ] {
        let rows: Vec<&Value> = v[sec]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|x| matches(a.opt("filter"), &s_of(x, "name")))
            .collect();
        let _ = writeln!(o, "{sec} ({})", rows.len());
        for r in rows.iter().take(limit) {
            let _ = writeln!(
                o,
                "  {:<36} {:<20} {}",
                s_of(r, cols[0]),
                s_of(r, cols[1]),
                if cols[2].is_empty() {
                    String::new()
                } else {
                    s_of(r, cols[2])
                }
            );
        }
    }
    Ok(o)
}

fn callgraph(s: &mut Server, a: &Args) -> Result<String, String> {
    let st = s.resolve(a.str("target")?)?;
    let v = svc(s.service.callgraph(&format!("0x{st:x}")))?;
    let mut o = String::new();
    let names: std::collections::HashMap<String, String> = v["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|n| (s_of(n, "addr"), s_of(n, "name")))
        .collect();
    let _ = writeln!(o, "{} nodes", names.len());
    for e in v["edges"].as_array().into_iter().flatten() {
        let (f, t) = (s_of(e, "from"), s_of(e, "to"));
        let _ = writeln!(
            o,
            "  {} -> {}",
            names.get(&f).unwrap_or(&f),
            names.get(&t).unwrap_or(&t)
        );
    }
    if names.is_empty() {
        o = serde_json::to_string_pretty(&v).unwrap_or_default();
    }
    Ok(o)
}

pub(crate) fn dump(addr: u64, bytes: &[u8]) -> String {
    let mut o = String::new();
    for (i, c) in bytes.chunks(16).enumerate() {
        let hex: Vec<String> = c.iter().map(|b| format!("{b:02x}")).collect();
        let asc: String = c
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        let _ = writeln!(
            o,
            "{:>12x}  {:<48} {asc}",
            addr + (i * 16) as u64,
            hex.join(" ")
        );
    }
    o
}

fn hexdump(s: &mut Server, a: &Args) -> Result<String, String> {
    let st = s.resolve(a.str("addr")?)?;
    let len = a.num("len", 128).min(4096) as usize;
    let v = svc(s.service.hex(&format!("0x{st:x}"), Some(len)))?;
    let bytes: Vec<u8> = (0..s_of(&v, "hex").len() / 2)
        .filter_map(|i| u8::from_str_radix(&s_of(&v, "hex")[i * 2..i * 2 + 2], 16).ok())
        .collect();
    if bytes.is_empty() {
        return Ok(serde_json::to_string_pretty(&v).unwrap_or_default());
    }
    Ok(dump(
        hexnum(&s_of(&v, "addr")).max(st.min(hexnum(&s_of(&v, "addr")))),
        &bytes,
    ))
}

fn rename(s: &mut Server, a: &Args) -> Result<String, String> {
    let st = s.resolve(a.str("target")?)?;
    svc(s.service.rename(&format!("0x{st:x}"), a.str("name")?))?;
    Ok(format!("0x{st:x} is now `{}`", a.str("name")?))
}

fn comment(s: &mut Server, a: &Args) -> Result<String, String> {
    let st = s.resolve(a.str("target")?)?;
    svc(s.service.comment(&format!("0x{st:x}"), a.str("text")?))?;
    Ok(format!("comment set at 0x{st:x}"))
}

fn naming_queue(s: &mut Server, a: &Args) -> Result<String, String> {
    let q = svc(s
        .service
        .naming_queue(a.num("limit", 30) as usize, a.flag("all", false), false))?;
    let rows = q.as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        return Ok("every function has a name".into());
    }
    let mut o = format!("{} functions, callees first\n", rows.len());
    for r in rows {
        let prov = r["prov"]
            .get("name")
            .and_then(Value::as_str)
            .map(|n| format!("  (provisional: {n})"))
            .unwrap_or_default();
        let _ = writeln!(
            o,
            "{:>12}  {:<28} insns {:>4}{prov}",
            s_of(&r, "addr"),
            s_of(&r, "name"),
            s_of(&r, "insns")
        );
    }
    Ok(o)
}

fn naming_context(s: &mut Server, a: &Args) -> Result<String, String> {
    let st = s.resolve(a.str("target")?)?;
    let c = svc(s.service.naming_context(&format!("0x{st:x}"), false))?;
    Ok(s_of(&c, "context"))
}

fn suggest_name(s: &mut Server, a: &Args) -> Result<String, String> {
    let st = s.resolve(a.str("target")?)?;
    let conf = a.0.get("confidence").and_then(Value::as_f64).unwrap_or(0.5) as f32;
    let sug = bunkai_service::Suggestion {
        name: a.str("name")?.to_string(),
        confidence: conf,
        reason: a.opt("reason").unwrap_or("").to_string(),
        source: "agent".into(),
    };
    svc(s.service.suggest(&format!("0x{st:x}"), a.opt("slot"), sug))?;
    Ok(match a.opt("slot") {
        Some(slot) => format!(
            "provisional variable name {slot} = {} in function containing 0x{st:x}",
            a.str("name")?
        ),
        None => format!("provisional name 0x{st:x} = {}", a.str("name")?),
    })
}

fn suggestions(s: &mut Server, _a: &Args) -> Result<String, String> {
    let v = svc(s.service.suggestions())?;
    let mut o = String::new();
    for r in v["names"].as_array().into_iter().flatten() {
        let g = &r["suggestion"];
        let _ = writeln!(
            o,
            "{:>12}  {:<28} {:.2}  {}",
            s_of(r, "addr"),
            s_of(g, "name"),
            g["confidence"].as_f64().unwrap_or(0.0),
            s_of(g, "reason")
        );
    }
    for r in v["vars"].as_array().into_iter().flatten() {
        let g = &r["suggestion"];
        let _ = writeln!(
            o,
            "{:>12}  {:<10} {:<17} {:.2}  {}",
            s_of(r, "func"),
            s_of(r, "slot"),
            s_of(g, "name"),
            g["confidence"].as_f64().unwrap_or(0.0),
            s_of(g, "reason")
        );
    }
    Ok(if o.is_empty() {
        "no provisional names".into()
    } else {
        o
    })
}

fn plugins(_s: &mut Server, _a: &Args) -> Result<String, String> {
    let reg = bunkai_core::PluginRegistry::global();
    let mut o = String::new();
    for p in reg.plugins() {
        let _ = writeln!(
            o,
            "{:<7} {:<10} {}",
            format!("{:?}", p.kind).to_lowercase(),
            p.name,
            p.description
        );
    }
    let _ = writeln!(o, "pipeline:");
    for p in reg.pipeline(None)? {
        let _ = writeln!(
            o,
            "  {:<10} requires [{}] provides [{}]",
            p.info().name,
            p.requires().join(", "),
            p.provides().join(", ")
        );
    }
    Ok(o)
}

fn journal(s: &mut Server, a: &Args) -> Result<String, String> {
    let n = a.num("limit", 50) as usize;
    let start = s.journal.len().saturating_sub(n);
    let mut o = format!("{} calls\n", s.journal.len());
    for e in &s.journal[start..] {
        let first = s_of(e, "result").lines().next().unwrap_or("").to_string();
        let _ = writeln!(
            o,
            "{} {} {} -> {}",
            if e["ok"] == true { "ok " } else { "ERR" },
            s_of(e, "tool"),
            e["args"],
            first
        );
    }
    Ok(o)
}

// ------------------------------------------------------------------ serial tools

fn serial_ports(_s: &mut Server, _a: &Args) -> Result<String, String> {
    let ports = bunkai_debug::transport::serial_ports();
    if ports.is_empty() {
        return Ok("no serial ports found".into());
    }
    Ok(ports
        .iter()
        .map(|p| format!("{}  {}", s_of(p, "path"), s_of(p, "type")))
        .collect::<Vec<_>>()
        .join("\n"))
}

fn uart_open(s: &mut Server, a: &Args) -> Result<String, String> {
    let port = a.str("port")?;
    let spec = if port.contains('@') || a.0.get("baud").is_none() {
        port.to_string()
    } else {
        format!("{port}@{}", a.num("baud", 115_200))
    };
    let ep = match Endpoint::parse(&spec)? {
        e @ Endpoint::Serial { .. } => e,
        Endpoint::Tcp { .. } => Endpoint::parse(&format!("serial:{spec}"))?,
    };
    let c =
        Console::open(ep.open().map_err(|e| format!("{spec}: {e}"))?).map_err(|e| e.to_string())?;
    let id = s.new_id("uart");
    let d = c.describe();
    s.consoles.insert(id.clone(), c);
    Ok(format!("console `{id}` open on {d}"))
}

fn output_text(o: bunkai_debug::uart::Output) -> String {
    let mut t = o.text;
    if o.dropped > 0 {
        t = format!("[{} earlier bytes dropped]\n{t}", o.dropped);
    }
    if o.matched == Some(false) {
        t.push_str("\n[pattern not seen before timeout]");
    }
    if t.is_empty() {
        "[no output]".into()
    } else {
        t
    }
}

fn uart_read(s: &mut Server, a: &Args) -> Result<String, String> {
    let c = s.console(a)?;
    Ok(output_text(c.read(
        Duration::from_millis(a.num("timeout_ms", 1000)),
        Duration::from_millis(150),
    )?))
}

fn uart_expect(s: &mut Server, a: &Args) -> Result<String, String> {
    let c = s.console(a)?;
    Ok(output_text(c.expect(
        a.str("pattern")?,
        Duration::from_millis(a.num("timeout_ms", 5000)),
    )?))
}

fn unescape(s: &str) -> Vec<u8> {
    let mut out = vec![];
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'r' => out.push(b'\r'),
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'x' if i + 3 < b.len() => {
                    if let Ok(v) = u8::from_str_radix(&s[i + 2..i + 4], 16) {
                        out.push(v);
                        i += 4;
                        continue;
                    }
                    out.extend_from_slice(&b[i..i + 2]);
                }
                _ => out.extend_from_slice(&b[i..i + 2]),
            }
            i += 2;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn uart_write(s: &mut Server, a: &Args) -> Result<String, String> {
    let mut data = unescape(a.str("data")?);
    if a.flag("line", true) {
        data.push(b'\r');
    }
    let id = a.str("id")?.to_string();
    let c = s
        .consoles
        .get_mut(&id)
        .ok_or_else(|| format!("no console `{id}`"))?;
    c.write(&data)?;
    Ok(format!("sent {} bytes", data.len()))
}

fn uart_close(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?;
    s.consoles
        .remove(id)
        .map(|_| format!("closed `{id}`"))
        .ok_or_else(|| format!("no console `{id}`"))
}

// ------------------------------------------------------------------ debugger tools

fn stop_text(r: &StopReason) -> String {
    match r {
        StopReason::Signal {
            name, signal, info, ..
        } => {
            let why: Vec<String> = info
                .iter()
                .filter(|(k, _)| k != "core")
                .map(|(k, v)| match k.as_str() {
                    "watch" | "rwatch" | "awatch" => {
                        format!("{k} 0x{:x}", u64::from_str_radix(v, 16).unwrap_or(0))
                    }
                    _ => k.clone(),
                })
                .collect();
            let why = if why.is_empty() {
                String::new()
            } else {
                format!(" ({})", why.join(", "))
            };
            let hint = match signal {
                5 if info.iter().any(|(k, _)| k.ends_with("watch")) => {
                    " - watchpoint: the access has completed"
                }
                5 => " - breakpoint, step or initial stop",
                2 => " - interrupted",
                11 => " - segmentation fault",
                6 => " - abort",
                _ => "",
            };
            format!("stopped: {name}{why}{hint}")
        }
        StopReason::Exited { code } => format!("process exited with code {code}"),
        StopReason::Terminated { signal } => format!(
            "process terminated by {}",
            bunkai_debug::gdb::signal_name(*signal)
        ),
        StopReason::Timeout => "still running at timeout: interrupted (SIGINT)".into(),
        StopReason::Running => "running".into(),
    }
}

fn attach(
    s: &mut Server,
    mut target: GdbRemote,
    bias: Option<i64>,
    child: Option<std::process::Child>,
    output: Arc<Mutex<String>>,
) -> Result<String, String> {
    let entry = s.service.info().ok().map(|i| hexnum(&i.entry));
    let bias = bias
        .or_else(|| entry.and_then(|e| target.load_bias(e)))
        .unwrap_or(0);
    let id = s.new_id("dbg");
    let head = format!(
        "debug session `{id}`: {} arch {} load bias {}0x{:x}\n",
        target.describe(),
        target.architecture().unwrap_or_else(|| "unknown".into()),
        if bias < 0 { "-" } else { "" },
        bias.unsigned_abs()
    );
    s.debuggers.insert(
        id.clone(),
        DebugSession {
            target,
            bias,
            child,
            output,
            output_seen: 0,
        },
    );
    Ok(head + &status_of(s, &id)?)
}

fn debug_connect(s: &mut Server, a: &Args) -> Result<String, String> {
    let mut g = GdbRemote::connect(a.str("endpoint")?)?;
    g.set_big_endian(a.flag("big_endian", false));
    let bias = a.opt("bias").map(|b| {
        let neg = b.trim().starts_with('-');
        let v = parse_addr(b.trim().trim_start_matches('-')).unwrap_or(0) as i64;
        if neg { -v } else { v }
    });
    attach(s, g, bias, None, Arc::new(Mutex::new(String::new())))
}

fn debug_launch(s: &mut Server, a: &Args) -> Result<String, String> {
    let path = match a.opt("path") {
        Some(p) => p.to_string(),
        None => s_of(&svc(s.service.info())?, "path"),
    };
    if Command::new("gdbserver").arg("--version").output().is_err() {
        return Err("gdbserver is not installed (or not in PATH); start a stub yourself and use debug_connect".into());
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map_err(|e| e.to_string())?
        .port();
    let args: Vec<String> =
        a.0.get("args")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
    let mut child = Command::new("gdbserver")
        .arg("--once")
        .arg(format!("127.0.0.1:{port}"))
        .arg(&path)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let output = Arc::new(Mutex::new(String::new()));
    for pipe in [
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let out = output.clone();
        std::thread::spawn(move || {
            let mut pipe = pipe;
            let mut buf = [0u8; 4096];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                // drop gdbserver's own chatter
                let kept: String = text
                    .split_inclusive('\n')
                    .filter(|l| {
                        !(l.starts_with("Process ")
                            || l.starts_with("Listening on port")
                            || l.starts_with("Remote debugging")
                            || l.starts_with("Child exited")
                            || l.starts_with("Detaching"))
                    })
                    .collect();
                out.lock().unwrap().push_str(&kept);
            }
        });
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let g = loop {
        match GdbRemote::connect(&format!("127.0.0.1:{port}")) {
            Ok(g) => break g,
            Err(e) if Instant::now() < deadline && e.contains("refused") => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("gdbserver: {e} {}", output.lock().unwrap()));
            }
        }
    };
    attach(s, g, None, Some(child), output)
}

fn status_of(s: &mut Server, id: &str) -> Result<String, String> {
    let sess = s
        .debuggers
        .get_mut(id)
        .ok_or_else(|| format!("no debug session `{id}`"))?;
    let stop = sess.target.stop_reason()?;
    let mut o = stop_text(&stop) + "\n";
    let new_output = {
        let out = sess.output.lock().unwrap();
        let t = out[sess.output_seen.min(out.len())..].to_string();
        sess.output_seen = out.len();
        t
    } + &sess.target.take_console();
    if matches!(
        stop,
        StopReason::Exited { .. } | StopReason::Terminated { .. }
    ) {
        if !new_output.is_empty() {
            let _ = write!(o, "program output:\n{new_output}");
        }
        return Ok(o);
    }
    let bias = sess.bias;
    let regs = sess.target.registers()?;
    let core = sess.target.core_register_names();
    let pc = sess.target.pc().ok();
    if let Some(pc) = pc {
        let st = (pc as i64).wrapping_sub(bias) as u64;
        let sym = s.symbolize(st);
        let _ = writeln!(
            o,
            "pc 0x{pc:x}{}",
            sym.as_ref()
                .map(|n| format!(" = {n} (file 0x{st:x})"))
                .unwrap_or_default()
        );
    }
    let shown: Vec<String> = regs
        .iter()
        .filter(|r| core.contains(&r.name) && r.bits <= 64)
        .map(|r| format!("{}=0x{:x}", r.name, r.value.unwrap_or(0)))
        .collect();
    for chunk in shown.chunks(6) {
        let _ = writeln!(o, "  {}", chunk.join(" "));
    }
    if let Some(pc) = pc {
        let st = (pc as i64).wrapping_sub(bias) as u64;
        match listing_opts(s, &format!("0x{st:x}"), Some(st), Some(12), false) {
            Ok(l) => {
                let _ = write!(o, "code (file addresses):\n{l}");
            }
            Err(_) => {
                let sess = s.debuggers.get_mut(id).unwrap();
                if let Ok(m) = sess.target.read_memory(pc, 32) {
                    let _ = write!(
                        o,
                        "pc is outside the analyzed code; bytes:\n{}",
                        dump(pc, &m)
                    );
                }
            }
        }
    }
    if !new_output.is_empty() {
        let _ = write!(o, "program output:\n{new_output}");
    }
    Ok(o)
}

fn debug_status(s: &mut Server, a: &Args) -> Result<String, String> {
    status_of(s, a.str("id")?)
}

fn debug_registers(s: &mut Server, a: &Args) -> Result<String, String> {
    let all = a.flag("all", false);
    let sess = s.session(a)?;
    let core = sess.target.core_register_names();
    let mut o = String::new();
    for r in sess.target.registers()? {
        if !all && !core.contains(&r.name) {
            continue;
        }
        let v = r
            .value
            .map(|v| format!("0x{v:x}"))
            .unwrap_or_else(|| format!("raw {}", r.raw));
        let _ = writeln!(o, "{:<8} {v}", r.name);
    }
    Ok(o)
}

fn debug_read_memory(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let addr = s.runtime_addr(&id, a.str("addr")?)?;
    let len = a.num("len", 64).min(4096) as usize;
    let m = s.session(a)?.target.read_memory(addr, len)?;
    Ok(dump(addr, &m))
}

fn debug_write_memory(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let addr = s.runtime_addr(&id, a.str("addr")?)?;
    let hex: String = a
        .str("hex")?
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    s.session(a)?.target.write_memory(addr, &bytes)?;
    Ok(format!("wrote {} bytes at 0x{addr:x}", bytes.len()))
}

fn debug_breakpoint(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let Some(loc) = a.opt("location") else {
        return debug_points(s, a);
    };
    let addr = s.runtime_addr(&id, loc)?;
    let remove = a.flag("remove", false);
    let hardware = a.flag("hardware", false);
    let sess = s.session(a)?;
    if remove {
        sess.target.remove_breakpoint(addr)?;
    } else if hardware {
        sess.target.set_hw_breakpoint(addr)?;
    } else {
        sess.target.set_breakpoint(addr)?;
    }
    let st = (addr as i64).wrapping_sub(sess.bias) as u64;
    let sym = s
        .symbolize(st)
        .map(|n| format!(" ({n})"))
        .unwrap_or_default();
    Ok(format!(
        "{}breakpoint {} at 0x{addr:x}{sym}",
        if hardware && !remove { "hardware " } else { "" },
        if remove { "removed" } else { "set" }
    ))
}

fn debug_points(s: &mut Server, a: &Args) -> Result<String, String> {
    let sess = s.session(a)?;
    let bias = sess.bias;
    let points = sess.target.points();
    let mut o = String::new();
    for p in points {
        match p {
            Point::Breakpoint { addr, hardware } => {
                let st = (addr as i64).wrapping_sub(bias) as u64;
                let sym = s
                    .symbolize(st)
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default();
                let hw = if hardware { "hardware " } else { "" };
                let _ = writeln!(o, "{hw}breakpoint 0x{addr:x}{sym}");
            }
            Point::Watchpoint { addr, len, on } => {
                let _ = writeln!(o, "watchpoint 0x{addr:x} {len} bytes on {}", on.name());
            }
        }
    }
    Ok(if o.is_empty() {
        "no breakpoints or watchpoints".into()
    } else {
        o
    })
}

fn debug_watchpoint(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let addr = s.runtime_addr(&id, a.str("addr")?)?;
    let len = a.num("len", 4).clamp(1, 1 << 20);
    let on =
        WatchKind::parse(a.opt("on").unwrap_or("write")).ok_or("`on` is write, read or access")?;
    let remove = a.flag("remove", false);
    let sess = s.session(a)?;
    if remove {
        sess.target.remove_watchpoint(addr, len, on)?;
    } else {
        sess.target.set_watchpoint(addr, len, on)?;
    }
    Ok(format!(
        "watchpoint {} at 0x{addr:x}, {len} bytes on {}",
        if remove { "removed" } else { "set" },
        on.name()
    ))
}

fn debug_threads(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    if let Some(t) = a.opt("select") {
        s.session(a)?.target.select_thread(t)?;
    }
    let sess = s.session(a)?;
    let threads = sess.target.threads()?;
    if threads.is_empty() {
        return Ok("the target reports no threads".into());
    }
    let bias = sess.bias;
    let mut o = String::new();
    for t in &threads {
        let _ = write!(
            o,
            "{} thread {}{}",
            if t.current { "*" } else { " " },
            t.id,
            t.name
                .as_ref()
                .map(|n| format!(" \"{n}\""))
                .unwrap_or_default()
        );
        if t.current
            && let Ok(pc) = s.debuggers.get_mut(&id).unwrap().target.pc()
        {
            let st = (pc as i64).wrapping_sub(bias) as u64;
            let sym = s
                .symbolize(st)
                .map(|n| format!(" = {n}"))
                .unwrap_or_default();
            let _ = write!(o, "  pc 0x{pc:x}{sym}");
        }
        o.push('\n');
    }
    Ok(o)
}

fn debug_continue(s: &mut Server, a: &Args) -> Result<String, String> {
    let t = Duration::from_millis(a.num("timeout_ms", 10_000).min(600_000));
    let id = a.str("id")?.to_string();
    let r = s.session(a)?.target.cont(t)?;
    let mut o = String::new();
    if r == StopReason::Timeout {
        o.push_str("timeout: the target was still running and has been interrupted\n");
    }
    Ok(o + &status_of(s, &id)?)
}

fn debug_step(s: &mut Server, a: &Args) -> Result<String, String> {
    let n = a.num("count", 1).clamp(1, 1000);
    let id = a.str("id")?.to_string();
    for _ in 0..n {
        let r = s.session(a)?.target.step()?;
        if !matches!(r, StopReason::Signal { signal: 5, .. }) {
            break;
        }
    }
    status_of(s, &id)
}

fn debug_monitor(s: &mut Server, a: &Args) -> Result<String, String> {
    let cmd = a.str("command")?.to_string();
    let out = s.session(a)?.target.monitor(&cmd)?;
    Ok(if out.is_empty() { "OK".into() } else { out })
}

fn debug_disconnect(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let mut sess = s
        .debuggers
        .remove(&id)
        .ok_or_else(|| format!("no debug session `{id}`"))?;
    let launched = sess.child.is_some();
    if !launched {
        let _ = sess.target.detach();
    }
    Ok(format!(
        "session `{id}` closed{}",
        if launched { " (process killed)" } else { "" }
    ))
}
