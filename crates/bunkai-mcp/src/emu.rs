//! Emulator tools: run the open program in the sandbox of `bunkai-emu`.
//!
//! The emulator touches no device, process, file or network (ADR-0025), so these
//! tools are available without `--allow-hw`. Addresses are file addresses: the
//! program is loaded where its sections say, with no load bias.

use crate::Server;
use crate::tools::{Args, dump, listing_opts};
use bunkai_debug::WatchKind;
use bunkai_emu::{ARCHS, Goal, Machine, Stop, Watch};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Stack the program starts with (the same as the GUI's).
const STACK_SIZE: u64 = 0x10000;
/// Instructions one call may run at most.
const MAX_RUN: u64 = 50_000_000;
/// Instructions the history keeps for `emu_back`.
const HISTORY: usize = 100_000;
/// Program output kept per session.
const OUTPUT_LIMIT: usize = 1 << 20;

pub(crate) struct EmuSession {
    machine: Machine,
    breakpoints: BTreeSet<u64>,
    watches: Vec<(u64, u64, WatchKind)>,
    last: Option<Stop>,
    /// output not yet shown
    output: Vec<u8>,
}

impl EmuSession {
    fn rewatch(&mut self) {
        self.machine.clear_watches();
        for &(addr, len, on) in &self.watches {
            self.machine.add_watch(Watch {
                addr,
                len,
                read: on != WatchKind::Write,
                write: on != WatchKind::Read,
            });
        }
    }

    fn collect_output(&mut self) {
        let o = self.machine.take_output();
        let room = OUTPUT_LIMIT.saturating_sub(self.output.len());
        self.output.extend_from_slice(&o[..o.len().min(room)]);
    }

    fn reg_index(&self, name: &str) -> Option<usize> {
        let names = self.machine.cpu().reg_names();
        names
            .iter()
            .position(|n| *n == name)
            // `x10` for `a0` and so on
            .or_else(|| {
                (names.first() == Some(&"zero"))
                    .then_some(name)?
                    .strip_prefix('x')
                    .and_then(|i| i.parse().ok())
                    .filter(|&i: &usize| i < names.len())
            })
    }
}

fn stack_top(bits: u32) -> u64 {
    if bits <= 32 {
        0x8000_0000
    } else {
        0x7fff_ffff_0000
    }
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let h: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !h.len().is_multiple_of(2) {
        return Err("odd number of hex digits".into());
    }
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn stop_text(stop: Stop, info: u64, note: &str) -> String {
    match stop {
        Stop::Limit => "stopped: instruction limit reached (still runnable)".into(),
        Stop::Breakpoint => "stopped: breakpoint".into(),
        Stop::Watch => format!("stopped: watchpoint hit at 0x{info:x}"),
        Stop::Exited => format!("program exited with code {}", info as i64),
        Stop::Fault => format!("stopped: access to unmapped memory at 0x{info:x}"),
        Stop::Illegal => {
            format!("stopped: instruction 0x{info:x} is not emulated (or not an instruction)")
        }
        Stop::Divide => "stopped: division by zero or quotient overflow".into(),
        Stop::Import => format!("stopped at 0x{info:x}: {note}"),
        Stop::Trap => "stopped: breakpoint instruction".into(),
        Stop::Misaligned => format!("stopped: misaligned address 0x{info:x}"),
        Stop::Reached => "stopped where asked".into(),
        Stop::History => "stopped: start of the recorded history".into(),
    }
}

impl Server {
    fn emu(&mut self, a: &Args) -> Result<&mut EmuSession, String> {
        let id = a.str("id")?;
        let open: Vec<String> = self.emulators.keys().cloned().collect();
        self.emulators
            .get_mut(id)
            .ok_or_else(|| format!("no emulator `{id}` (open: {open:?})"))
    }

    /// File address from a number, a register of the emulator or a symbol.
    fn emu_addr(&mut self, id: &str, q: &str) -> Result<u64, String> {
        let q = q.trim();
        if let Some(v) = bunkai_service::parse_addr(q) {
            return Ok(v);
        }
        if let Some(e) = self.emulators.get(id)
            && let Some(i) = e.reg_index(q)
        {
            return Ok(e.machine.cpu().reg(i));
        }
        self.resolve(q)
    }
}

fn status(s: &mut Server, id: &str) -> Result<String, String> {
    let e = s
        .emulators
        .get_mut(id)
        .ok_or_else(|| format!("no emulator `{id}`"))?;
    e.collect_output();
    let mut o = match e.last {
        Some(stop) => stop_text(stop, e.machine.info(), e.machine.import_note()),
        None => "ready at the entry point".into(),
    };
    let _ = writeln!(o, " after {} instructions", e.machine.steps());
    let cpu = e.machine.cpu();
    let pc = cpu.pc();
    let regs: Vec<String> = cpu
        .reg_names()
        .iter()
        .enumerate()
        .filter(|&(i, _)| cpu.reg(i) != 0)
        .map(|(i, n)| format!("{n}=0x{:x}", cpu.reg(i)))
        .collect();
    let output = std::mem::take(&mut e.output);
    let exited = e.last == Some(Stop::Exited);
    let sym = s
        .symbolize(pc)
        .map(|n| format!(" = {n}"))
        .unwrap_or_default();
    let _ = writeln!(o, "pc 0x{pc:x}{sym}");
    if regs.is_empty() {
        o.push_str("  (all registers are zero)\n");
    }
    for chunk in regs.chunks(6) {
        let _ = writeln!(o, "  {}", chunk.join(" "));
    }
    if !exited {
        match listing_opts(s, &format!("0x{pc:x}"), Some(pc), Some(12), false) {
            Ok(l) => {
                let _ = write!(o, "code:\n{l}");
            }
            Err(_) => {
                let m = s.emulators[id].machine.mem.peek(pc, 32);
                let _ = write!(
                    o,
                    "pc is outside the analyzed code; bytes:\n{}",
                    dump(pc, &m)
                );
            }
        }
    }
    if !output.is_empty() {
        let _ = write!(o, "program output:\n{}", String::from_utf8_lossy(&output));
    }
    Ok(o)
}

/// Whether the open program is a PE file, so that x86-64 code follows the Microsoft convention.
fn is_windows(s: &Server) -> bool {
    s.service
        .info()
        .ok()
        .and_then(|i| serde_json::to_value(i).ok())
        .is_some_and(|v| v["format"] == "pe")
}

/// A machine with the sections of the open program loaded, and the image's entry point
/// and section count.
fn load_program(s: &Server, windows: bool) -> Result<(Machine, u64, usize), String> {
    let image = s.service.image().map_err(|e| e.message)?;
    let arch = serde_json::to_value(image.arch)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default();
    let mut m = Machine::new(&arch).ok_or_else(|| {
        format!("the emulator does not run {arch} code yet (it runs: {ARCHS:?}); use the debugger tools for native code")
    })?;
    for seg in &image.segments {
        let addr = bunkai_service::parse_addr(&seg.addr).unwrap_or(0);
        m.mem
            .map(addr, seg.size)
            .map_err(|_| format!("cannot map {} at 0x{addr:x}", seg.name))?;
        m.mem
            .poke(addr, &unhex(&seg.bytes)?)
            .map_err(|_| format!("cannot load {}", seg.name))?;
    }
    // calls to the libraries run models of their functions
    m.set_windows(windows);
    for (name, slot, stub) in s.service.import_slots().map_err(|e| e.message)? {
        m.bind_import(&name, Some(slot), stub);
    }
    let entry = bunkai_service::parse_addr(&image.entry).unwrap_or(0);
    Ok((m, entry, image.segments.len()))
}

pub(crate) fn emu_start(s: &mut Server, a: &Args) -> Result<String, String> {
    let (mut m, image_entry, segments) = load_program(s, is_windows(s))?;
    let top = match a.opt("stack") {
        Some(t) => bunkai_service::parse_addr(t).ok_or("bad `stack` address")?,
        None => stack_top(m.cpu().bits()),
    };
    m.mem
        .map(top - STACK_SIZE, STACK_SIZE)
        .map_err(|_| format!("cannot map the stack below 0x{top:x}"))?;
    let entry = match a.opt("entry") {
        Some(q) => s.resolve(q)?,
        None => image_entry,
    };
    m.reset(entry, top);
    if a.flag("history", true) {
        m.set_history(HISTORY);
    }
    let id = s.new_id("emu");
    let arch = m.arch();
    s.emulators.insert(
        id.clone(),
        EmuSession {
            machine: m,
            breakpoints: BTreeSet::new(),
            watches: vec![],
            last: None,
            output: vec![],
        },
    );
    let head = format!(
        "emulator `{id}`: {arch}, {segments} segments, stack 0x{:x}-0x{top:x}\n",
        top - STACK_SIZE
    );
    Ok(head + &status(s, &id)?)
}

pub(crate) fn emu_status(s: &mut Server, a: &Args) -> Result<String, String> {
    s.emu(a)?;
    status(s, a.str("id")?)
}

/// Run with a goal until a stop other than the limit, or `max` instructions.
fn go(e: &mut EmuSession, goal: Goal, max: u64) -> Stop {
    e.machine.set_goal(goal);
    let stop = e.machine.run(max);
    if stop == Stop::Limit {
        e.machine.set_goal(Goal::None);
    }
    e.collect_output();
    e.last = Some(stop);
    stop
}

pub(crate) fn emu_run(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let goal = match a.opt("until") {
        Some(q) => Goal::To(s.emu_addr(&id, q)?),
        None => Goal::None,
    };
    let max = a.num("max", 1_000_000).clamp(1, MAX_RUN);
    let e = s.emu(a)?;
    go(e, goal, max);
    status(s, &id)
}

pub(crate) fn emu_step(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let n = a.num("count", 1).clamp(1, 10_000);
    let goal = match a.opt("mode").unwrap_or("into") {
        "into" => Goal::None,
        "over" => Goal::Over,
        "out" => Goal::Out,
        m => return Err(format!("unknown mode `{m}` (into, over, out)")),
    };
    let e = s.emu(a)?;
    for _ in 0..n {
        let stop = if goal == Goal::None {
            let mut st = e.machine.run(1);
            // `run` checks breakpoints before the next instruction, which one step
            // never gets to
            if st == Stop::Limit && e.breakpoints.contains(&e.machine.cpu().pc()) {
                st = Stop::Breakpoint;
            }
            e.collect_output();
            e.last = Some(st);
            st
        } else {
            go(e, goal, MAX_RUN)
        };
        if !matches!(stop, Stop::Limit | Stop::Reached) {
            break;
        }
    }
    if e.last == Some(Stop::Limit) {
        // a single step ran out of its one instruction: that is the step done
        e.last = Some(Stop::Reached);
    }
    status(s, &id)
}

pub(crate) fn emu_back(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let n = a.num("count", 1).clamp(1, HISTORY as u64);
    let e = s.emu(a)?;
    if e.machine.history_len() == 0 {
        return Err(
            "nothing to undo: no history (started with history=false, or state was edited)".into(),
        );
    }
    let stop = e.machine.back(n);
    // went back as far as asked
    e.last = Some(if stop == Stop::Limit {
        Stop::Reached
    } else {
        stop
    });
    status(s, &id)
}

pub(crate) fn emu_breakpoint(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let Some(q) = a.opt("location") else {
        let e = s.emu(a)?;
        let mut o = String::new();
        for b in e.breakpoints.clone() {
            let sym = s
                .symbolize(b)
                .map(|n| format!(" ({n})"))
                .unwrap_or_default();
            let _ = writeln!(o, "breakpoint 0x{b:x}{sym}");
        }
        for (addr, len, on) in &s.emulators[&id].watches {
            let _ = writeln!(o, "watchpoint 0x{addr:x} {len} bytes on {}", on.name());
        }
        return Ok(if o.is_empty() {
            "no breakpoints or watchpoints".into()
        } else {
            o
        });
    };
    let addr = s.emu_addr(&id, q)?;
    let remove = a.flag("remove", false);
    let e = s.emu(a)?;
    if remove && !e.breakpoints.remove(&addr) {
        return Err(format!("no breakpoint at 0x{addr:x}"));
    }
    if !remove {
        e.breakpoints.insert(addr);
    }
    e.machine.set_breakpoint(addr, !remove);
    let sym = s
        .symbolize(addr)
        .map(|n| format!(" ({n})"))
        .unwrap_or_default();
    Ok(format!(
        "breakpoint {} at 0x{addr:x}{sym}",
        if remove { "removed" } else { "set" }
    ))
}

pub(crate) fn emu_watchpoint(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let addr = s.emu_addr(&id, a.str("addr")?)?;
    let len = a.num("len", 4).clamp(1, 1 << 20);
    let on =
        WatchKind::parse(a.opt("on").unwrap_or("write")).ok_or("`on` is write, read or access")?;
    let remove = a.flag("remove", false);
    let e = s.emu(a)?;
    let w = (addr, len, on);
    if remove {
        let before = e.watches.len();
        e.watches.retain(|x| *x != w);
        if e.watches.len() == before {
            return Err(format!(
                "no {} watchpoint of {len} bytes at 0x{addr:x}",
                on.name()
            ));
        }
    } else if !e.watches.contains(&w) {
        e.watches.push(w);
    }
    e.rewatch();
    Ok(format!(
        "watchpoint {} at 0x{addr:x}, {len} bytes on {}",
        if remove { "removed" } else { "set" },
        on.name()
    ))
}

pub(crate) fn emu_read_memory(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let addr = s.emu_addr(&id, a.str("addr")?)?;
    let len = a.num("len", 64).min(4096) as usize;
    let e = s.emu(a)?;
    let m = e.machine.mem.peek(addr, len);
    if m.is_empty() {
        return Err(format!("0x{addr:x} is not mapped"));
    }
    Ok(dump(addr, &m))
}

pub(crate) fn emu_write(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?.to_string();
    let value = a.num("value", 0);
    if let Some(r) = a.opt("register") {
        let e = s.emu(a)?;
        if r == "pc" {
            e.machine.cpu_mut().set_pc(value);
        } else {
            let i = e.reg_index(r).ok_or_else(|| format!("no register `{r}`"))?;
            e.machine.cpu_mut().set_reg(i, value);
        }
        e.machine.clear_history();
        return Ok(format!("{r} = 0x{value:x}"));
    }
    let addr = s.emu_addr(&id, a.str("addr")?)?;
    let bytes = unhex(a.str("hex")?)?;
    let e = s.emu(a)?;
    e.machine
        .mem
        .poke(addr, &bytes)
        .map_err(|_| format!("0x{addr:x} is not mapped"))?;
    e.machine.clear_history();
    Ok(format!("wrote {} bytes at 0x{addr:x}", bytes.len()))
}

pub(crate) fn emu_close(s: &mut Server, a: &Args) -> Result<String, String> {
    let id = a.str("id")?;
    s.emulators
        .remove(id)
        .map(|_| format!("emulator `{id}` closed"))
        .ok_or_else(|| format!("no emulator `{id}`"))
}

/// Where the buffers passed to `emu_call` are placed, one every [`BUFFER_ROOM`] bytes.
const BUFFERS: u64 = 0x6000_0000_0000;
const BUFFERS_32: u64 = 0x6000_0000;
const BUFFER_ROOM: u64 = 0x10000;

/// One argument of `emu_call`: a number, or memory whose address is passed.
enum Argument {
    Value(u64),
    Buffer(Vec<u8>),
}

fn argument(v: &serde_json::Value) -> Result<Argument, String> {
    let bad = || format!("bad argument {v}: a number, \"str:TEXT\", \"hex:BYTES\" or \"buf:SIZE\"");
    if let Some(n) = v.as_u64().or_else(|| v.as_i64().map(|n| n as u64)) {
        return Ok(Argument::Value(n));
    }
    let t = v.as_str().ok_or_else(bad)?;
    if let Some(text) = t.strip_prefix("str:") {
        return Ok(Argument::Buffer([text.as_bytes(), &[0]].concat()));
    }
    if let Some(hex) = t.strip_prefix("hex:") {
        return Ok(Argument::Buffer(unhex(hex)?));
    }
    if let Some(size) = t.strip_prefix("buf:") {
        let size = number(size).filter(|&n| n <= BUFFER_ROOM).ok_or_else(bad)?;
        return Ok(Argument::Buffer(vec![0; size as usize]));
    }
    number(t).map(Argument::Value).ok_or_else(bad)
}

/// Decimal, or hexadecimal with `0x`, unlike the addresses that the other tools take.
fn number(t: &str) -> Option<u64> {
    let (negative, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t),
    };
    let n = match digits.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => digits.parse().ok()?,
    };
    Some(if negative { n.wrapping_neg() } else { n })
}

/// An argument as a number, or as a string when it points at one.
fn show_arg(m: &Machine, v: u64) -> String {
    let bytes = m.mem.peek(v, 48);
    let text: Vec<u8> = bytes.iter().copied().take_while(|&b| b != 0).collect();
    let terminated = text.len() < bytes.len();
    if v > 0xff && text.len() >= 2 && text.iter().all(|b| (0x20..0x7f).contains(b) || *b == b'\n') {
        let t = String::from_utf8_lossy(&text);
        return format!(
            "\"{}{}\"",
            t.escape_debug(),
            if terminated { "" } else { "..." }
        );
    }
    format!("0x{v:x}")
}

/// `0x1234 (name+0x4)`
fn place(s: &Server, addr: u64) -> String {
    match s.symbolize(addr) {
        Some(n) => format!("0x{addr:x} ({n})"),
        None => format!("0x{addr:x}"),
    }
}

/// The observed targets of indirect jumps and calls that runs of the emulator left in the project, or
/// forget them.
pub(crate) fn observed_targets(s: &mut Server, a: &Args) -> Result<String, String> {
    let at = match a.opt("function") {
        Some(q) => Some(format!("0x{:x}", s.resolve(q)?)),
        None => None,
    };
    let at = at.as_deref();
    if a.flag("clear", false) {
        let n = s.service.clear_observed(at).map_err(|e| e.message)?;
        return Ok(format!("forgot the observed targets of {n} instructions"));
    }
    let all = s.service.observed(at).map_err(|e| e.message)?;
    if all.is_empty() {
        return Ok("no observed targets".into());
    }
    let mut o = String::from("observed in runs of the emulator (hints, not proof):\n");
    for (site, to) in all {
        let to: Vec<String> = to.iter().map(|&t| place(s, t)).collect();
        let _ = writeln!(o, "  {} -> {}", place(s, site), to.join(", "));
    }
    Ok(o)
}

pub(crate) fn emu_call(s: &mut Server, a: &Args) -> Result<String, String> {
    let function = s.resolve(a.str("function")?)?;
    let windows = match a.opt("abi") {
        Some("sysv") => false,
        Some("windows") => true,
        Some(other) => return Err(format!("unknown abi `{other}` (sysv, windows)")),
        None => is_windows(s),
    };
    let (mut m, _, _) = load_program(s, windows)?;
    let base = if m.cpu().bits() <= 32 {
        BUFFERS_32
    } else {
        BUFFERS
    };
    let mut values = vec![];
    let mut buffers = vec![];
    let args = a.0.get("args").and_then(|v| v.as_array());
    for (i, v) in args.into_iter().flatten().take(16).enumerate() {
        match argument(v)? {
            Argument::Value(n) => values.push(n),
            Argument::Buffer(bytes) => {
                let at = base + i as u64 * BUFFER_ROOM;
                m.mem
                    .map(at, BUFFER_ROOM)
                    .and_then(|()| m.mem.poke(at, &bytes))
                    .map_err(|_| "cannot map the argument buffers")?;
                values.push(at);
                buffers.push((i, at, bytes.len()));
            }
        }
    }
    let max = a.num("max", 1_000_000).clamp(1, MAX_RUN);
    let call = m
        .call(function, &values, windows, max)
        .map_err(|f| format!("cannot set up the call at 0x{:x}", f.addr()))?;
    let pc = m.cpu().pc();
    let mut o = if call.stop == Stop::Reached {
        format!("returned 0x{:x} ({})", call.value, call.value as i64)
    } else {
        format!(
            "{} at pc {}",
            stop_text(call.stop, m.info(), m.import_note()),
            place(s, pc)
        )
    };
    let _ = writeln!(
        o,
        " after {} instructions ({} distinct)",
        m.steps(),
        call.trace.executed.len()
    );
    if !call.trace.indirect.is_empty() {
        o.push_str("indirect jumps and calls seen in this run (other inputs may go elsewhere):\n");
        for (from, to) in &call.trace.indirect {
            let to: Vec<String> = to
                .iter()
                .map(|&t| match m.import_at(t) {
                    Some(name) => format!("{name} (library)"),
                    None => place(s, t),
                })
                .collect();
            let _ = writeln!(o, "  {} -> {}", place(s, *from), to.join(", "));
        }
    }
    if a.flag("record", false) {
        // targets that are models of library functions are the import, not a hint
        let edges: Vec<(u64, u64)> = call
            .trace
            .indirect
            .iter()
            .flat_map(|(from, to)| to.iter().map(move |t| (*from, *t)))
            .filter(|(_, t)| m.import_at(*t).is_none())
            .collect();
        let r = s.service.record_observed(&edges).map_err(|e| e.message)?;
        let _ = writeln!(
            o,
            "recorded {} observed targets as hints ({} ignored: not in code, or not an indirect jump of a function)",
            r.added, r.ignored
        );
    }
    if !call.trace.imports.is_empty() {
        o.push_str("library functions called (run as models):\n");
        for c in call.trace.imports.iter().take(30) {
            let args: Vec<String> = c.args.iter().map(|&v| show_arg(&m, v)).collect();
            let _ = writeln!(o, "  {}({}) = 0x{:x}", c.name, args.join(", "), c.result);
        }
        if call.trace.imports.len() > 30 {
            let _ = writeln!(o, "  ... {} calls in all", call.trace.imports.len());
        }
    }
    for (i, at, len) in buffers {
        let _ = write!(
            o,
            "argument {i} at 0x{at:x} after the run:\n{}",
            dump(at, &m.mem.peek(at, len.min(256)))
        );
    }
    let out = m.take_output();
    if !out.is_empty() {
        let _ = write!(o, "program output:\n{}", String::from_utf8_lossy(&out));
    }
    Ok(o)
}
