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
    /// Resume; interrupt and return [`StopReason::Timeout`] if no stop within `timeout`.
    fn cont(&mut self, timeout: Duration) -> Result<StopReason, String>;
    fn step(&mut self) -> Result<StopReason, String>;
    /// Target specific command (`monitor reset halt` on OpenOCD...); returns its output.
    fn monitor(&mut self, cmd: &str) -> Result<String, String>;
    /// Load bias of the main executable (runtime address - file address), if the target can tell.
    fn load_bias(&mut self, file_entry: u64) -> Option<i64>;
    fn detach(&mut self) -> Result<(), String>;
}
