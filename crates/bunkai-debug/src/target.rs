//! Back-end independent debugging interface.

use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct Register {
    pub name: String,
    pub bits: u32,
    /// little/big-endian decoded value (registers up to 64 bits)
    pub value: Option<u64>,
    /// raw bytes as sent by the target, hex
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StopReason {
    /// stopped by a signal (SIGTRAP for breakpoints / steps, SIGINT when interrupted)
    Signal {
        signal: u8,
        name: String,
        thread: Option<String>,
        info: Vec<(String, String)>,
    },
    Exited {
        code: u8,
    },
    Terminated {
        signal: u8,
    },
    /// `continue` did not stop within the timeout and the target was interrupted
    Timeout,
    Running,
}

/// What a watchpoint stops on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchKind {
    Write,
    Read,
    /// reads and writes
    Access,
}

impl WatchKind {
    pub fn parse(s: &str) -> Option<WatchKind> {
        match s {
            "write" | "w" => Some(WatchKind::Write),
            "read" | "r" => Some(WatchKind::Read),
            "access" | "rw" | "a" => Some(WatchKind::Access),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            WatchKind::Write => "write",
            WatchKind::Read => "read",
            WatchKind::Access => "access",
        }
    }
}

/// A breakpoint or watchpoint the debugger inserted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Point {
    Breakpoint { addr: u64, hardware: bool },
    Watchpoint { addr: u64, len: u64, on: WatchKind },
}

/// A thread of the target (a process thread, or a core of a multi-core chip).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Thread {
    /// the target's id, as the stub writes it (hex, `p<pid>.<tid>` with multiprocess)
    pub id: String,
    pub name: Option<String>,
    /// the thread that register and memory accesses use
    pub current: bool,
}

/// A halted-mode debugger connection.
pub trait DebugTarget: Send {
    fn describe(&self) -> String;
    /// Architecture name reported by the target, if any (`i386:x86-64`, `aarch64`, `arm`...).
    fn architecture(&self) -> Option<String>;
    fn stop_reason(&mut self) -> Result<StopReason, String>;
    fn registers(&mut self) -> Result<Vec<Register>, String>;
    fn pc(&mut self) -> Result<u64, String>;
    fn read_memory(&mut self, addr: u64, len: usize) -> Result<Vec<u8>, String>;
    fn write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String>;
    fn set_breakpoint(&mut self, addr: u64) -> Result<(), String>;
    fn remove_breakpoint(&mut self, addr: u64) -> Result<(), String>;
    /// A breakpoint in the debug unit of the processor: works on code in flash or ROM,
    /// but the processor has only a few (often 2-8).
    fn set_hw_breakpoint(&mut self, addr: u64) -> Result<(), String> {
        let _ = addr;
        Err("hardware breakpoints are not supported by this target".into())
    }
    /// Stop when the program accesses `len` bytes at `addr` (hardware, so few and with
    /// alignment rules of the processor).
    fn set_watchpoint(&mut self, addr: u64, len: u64, on: WatchKind) -> Result<(), String> {
        let _ = (addr, len, on);
        Err("watchpoints are not supported by this target".into())
    }
    fn remove_watchpoint(&mut self, addr: u64, len: u64, on: WatchKind) -> Result<(), String> {
        let _ = (addr, len, on);
        Err("watchpoints are not supported by this target".into())
    }
    /// Breakpoints and watchpoints inserted through this connection.
    fn points(&self) -> Vec<Point> {
        vec![]
    }
    fn threads(&mut self) -> Result<Vec<Thread>, String> {
        Ok(vec![])
    }
    /// Make `id` the thread for registers, memory and stepping, until the target stops again.
    fn select_thread(&mut self, id: &str) -> Result<(), String> {
        let _ = id;
        Err("this target has no threads to select".into())
    }
    /// Resume; interrupt and return [`StopReason::Timeout`] if no stop within `timeout`.
    fn cont(&mut self, timeout: Duration) -> Result<StopReason, String>;
    fn step(&mut self) -> Result<StopReason, String>;
    /// Target specific command (`monitor reset halt` on OpenOCD...); returns its output.
    fn monitor(&mut self, cmd: &str) -> Result<String, String>;
    /// Load bias of the main executable (runtime address - file address), if the target can tell.
    fn load_bias(&mut self, file_entry: u64) -> Option<i64>;
    fn detach(&mut self) -> Result<(), String>;
}
