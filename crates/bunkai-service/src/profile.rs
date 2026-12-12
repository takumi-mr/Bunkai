//! Where the time of a decompilation goes. Off unless [`enable`] is called, so the
//! stages cost one atomic load each; the CLI turns it on for `--profile`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// A step of the pipeline from machine code to C.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// machine code to LLVM IR
    Lift,
    /// LLVM's simplification passes
    Optimize,
    /// reading the optimized IR back
    Parse,
    /// string tables and argument counts for a function, decided in order
    Options,
    /// IR to structured statements, and the cleanups after it
    Decompile,
    /// recovering structures from what the functions do with pointers
    Structs,
    /// giving calls and variables C types
    Legalize,
}

const STAGES: [(Stage, &str); 7] = [
    (Stage::Lift, "lift"),
    (Stage::Optimize, "optimize"),
    (Stage::Parse, "parse"),
    (Stage::Options, "options"),
    (Stage::Decompile, "decompile"),
    (Stage::Structs, "structs"),
    (Stage::Legalize, "legalize"),
];

static ENABLED: AtomicBool = AtomicBool::new(false);
static NANOS: [AtomicU64; STAGES.len()] = [const { AtomicU64::new(0) }; STAGES.len()];
static CALLS: [AtomicU64; STAGES.len()] = [const { AtomicU64::new(0) }; STAGES.len()];

pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

/// Run `f` and charge its time to `stage`. The time is summed over all threads,
/// so it can exceed the wall-clock time of a parallel run.
pub fn time<T>(stage: Stage, f: impl FnOnce() -> T) -> T {
    if !ENABLED.load(Ordering::Relaxed) {
        return f();
    }
    let start = Instant::now();
    let r = f();
    let i = stage as usize;
    NANOS[i].fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
    CALLS[i].fetch_add(1, Ordering::Relaxed);
    r
}

/// One line of the report: a stage, the time spent in it over all threads, and how often it ran.
pub struct StageTime {
    pub name: &'static str,
    pub total: Duration,
    pub calls: u64,
}

pub fn report() -> Vec<StageTime> {
    STAGES
        .iter()
        .map(|(s, name)| StageTime {
            name,
            total: Duration::from_nanos(NANOS[*s as usize].load(Ordering::Relaxed)),
            calls: CALLS[*s as usize].load(Ordering::Relaxed),
        })
        .collect()
}

/// The most memory the process has used, in bytes (Linux only).
pub fn peak_memory() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}
