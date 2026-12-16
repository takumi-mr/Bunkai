//! A processor with its memory, and what a debugger does with it.

use crate::Trace;
use crate::cpu::{ARCHS, Cpu, Flow, Trap, create};
use crate::host::{self, Heap};
use crate::memory::{Fault, Memory, Overwritten, Watch};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Why [`Machine::run`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// the number of instructions it was given ran out
    Limit,
    /// about to execute an instruction with a breakpoint
    Breakpoint,
    /// an instruction accessed watched memory (`info` is the address)
    Watch,
    /// the program exited (`info` is the exit code)
    Exited,
    /// an instruction accessed memory that is not mapped (`info` is the address)
    Fault,
    /// the bytes at the pc are not an instruction that is emulated (`info` is the word)
    Illegal,
    /// a breakpoint instruction ran
    Trap,
    /// a misaligned instruction or atomic access (`info` is the address)
    Misaligned,
    /// the goal of [`Machine::set_goal`] was reached
    Reached,
    /// [`Machine::back`] went as far back as the history goes
    History,
    /// Division by zero or quotient overflow.
    Divide,
    /// a call to an import that has no model, or a model that found an error in the
    /// program (see [`Machine::import_note`]); the pc is at the import
    Import,
}

/// Where a run is headed, besides the next stop of the usual kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Goal {
    None,
    /// one instruction, but a call runs until it returns
    Over,
    /// until the current function returns
    Out,
    /// until the pc is the address
    To(u64),
}

impl Stop {
    /// the number the WebAssembly interface uses
    pub fn code(self) -> u32 {
        self as u32
    }
}

/// Most registers whose changes the history keeps track of.
const HISTORY_REGS: usize = 99;

/// What one executed instruction changed, to undo it: the pc it started at; the registers
/// and the memory it replaced are in [`History::regs`] and [`History::mems`].
struct Entry {
    reservation: Option<(u64, u8)>,
    pc: u64,
    regs: u8,
    mems: u8,
}

/// The instructions run so far, newest last, as far as the limit lets it go back.
#[derive(Default)]
struct History {
    limit: usize,
    entries: VecDeque<Entry>,
    /// (register, value before), in the order of the entries
    regs: VecDeque<(u8, u64)>,
    mems: VecDeque<Overwritten>,
}

impl History {
    fn clear(&mut self) {
        self.entries.clear();
        self.regs.clear();
        self.mems.clear();
    }

    fn trim(&mut self) {
        while self.entries.len() > self.limit {
            let Some(e) = self.entries.pop_front() else {
                break;
            };
            self.regs.drain(..e.regs as usize);
            self.mems.drain(..e.mems as usize);
        }
    }
}

pub struct Machine {
    cpu: Box<dyn Cpu>,
    arch: &'static str,
    trace: Option<Trace>,
    /// bound imports, by the address a call to them arrives at
    pub(crate) imports: BTreeMap<u64, String>,
    pub(crate) heap: Heap,
    pub(crate) windows: bool,
    pub(crate) note: String,
    pub mem: Memory,
    breakpoints: BTreeSet<u64>,
    pub(crate) output: Vec<u8>,
    steps: u64,
    info: u64,
    exited: bool,
    goal: Goal,
    /// calls made minus returns since the goal was set
    depth: i64,
    history: History,
}

impl Machine {
    pub fn new(arch: &str) -> Option<Machine> {
        Some(Machine {
            cpu: create(arch)?,
            arch: ARCHS.iter().find(|a| **a == arch)?,
            trace: None,
            imports: BTreeMap::new(),
            heap: Heap::default(),
            windows: false,
            note: String::new(),
            mem: Memory::default(),
            breakpoints: BTreeSet::new(),
            output: Vec::new(),
            steps: 0,
            info: 0,
            exited: false,
            goal: Goal::None,
            depth: 0,
            history: History::default(),
        })
    }

    /// the name the machine was created with
    pub fn arch(&self) -> &'static str {
        self.arch
    }

    /// Records from here on what runs and where indirect branches go (see [`Trace`]).
    pub fn set_trace(&mut self, on: bool) {
        self.trace = on.then(Trace::default);
    }

    /// What was recorded; recording stops.
    pub fn take_trace(&mut self) -> Trace {
        self.trace.take().unwrap_or_default()
    }

    pub fn cpu(&self) -> &dyn Cpu {
        &*self.cpu
    }

    pub fn cpu_mut(&mut self) -> &mut dyn Cpu {
        &mut *self.cpu
    }

    /// Back to the start: registers zeroed, `pc` and `sp` set, output and the step count
    /// cleared. The memory stays as it is (the caller loads the image again).
    pub fn reset(&mut self, pc: u64, sp: u64) {
        self.cpu.reset(pc, sp);
        self.mem.reservation = None;
        self.output.clear();
        self.steps = 0;
        self.info = 0;
        self.exited = false;
        self.goal = Goal::None;
        self.history.clear();
    }

    /// Keeps the last `limit` instructions to go back over with [`Machine::back`]
    /// (0: none). It costs time and memory for every instruction that runs.
    pub fn set_history(&mut self, limit: usize) {
        self.history.limit = limit;
        self.history.clear();
        self.mem.set_journaling(limit > 0);
    }

    /// Forgets the history: what was changed from outside (a register, memory) is not
    /// something that going back can account for.
    pub fn clear_history(&mut self) {
        self.history.clear();
    }

    /// instructions that can be gone back over
    pub fn history_len(&self) -> usize {
        self.history.entries.len()
    }

    /// Goes back over up to `max` instructions: registers and memory (as the program
    /// wrote it) are what they were before. What the program printed stays printed.
    /// [`Stop::Breakpoint`] when it arrives at one, [`Stop::History`] when there is
    /// nothing more to go back over.
    pub fn back(&mut self, max: u64) -> Stop {
        self.goal = Goal::None;
        let mut done = 0;
        loop {
            let Some(e) = self.history.entries.pop_back() else {
                return Stop::History;
            };
            for _ in 0..e.mems {
                if let Some(w) = self.history.mems.pop_back() {
                    let _ = self.mem.poke(w.addr, &w.old[..w.len as usize]);
                }
            }
            for _ in 0..e.regs {
                if let Some((i, v)) = self.history.regs.pop_back() {
                    self.cpu.set_reg(i as usize, v);
                }
            }
            self.mem.reservation = e.reservation;
            self.cpu.set_pc(e.pc);
            self.steps = self.steps.saturating_sub(1);
            self.exited = false;
            done += 1;
            if done == max {
                return Stop::Limit;
            }
            if self.breakpoints.contains(&e.pc) {
                return Stop::Breakpoint;
            }
        }
    }

    /// Notes what the instruction that just ran changed, given the state before it.
    fn record(&mut self, pc: u64, reservation: Option<(u64, u8)>, before: &[u64]) {
        let mut regs = 0;
        let mut after = [0; HISTORY_REGS];
        self.cpu.regs(&mut after);
        for (i, old) in before.iter().enumerate() {
            if after[i] != *old {
                self.history.regs.push_back((i as u8, *old));
                regs += 1;
            }
        }
        let first = self.history.mems.len();
        self.history.mems.extend(self.mem.drain_journal());
        let mems = (self.history.mems.len() - first) as u8;
        self.history.entries.push_back(Entry {
            reservation,
            pc,
            regs,
            mems,
        });
        self.history.trim();
    }

    /// Makes the next [`Machine::run`] (and the ones after it, while they return
    /// [`Stop::Limit`]) head for a goal; it ends with [`Stop::Reached`] or any other stop.
    pub fn set_goal(&mut self, goal: Goal) {
        self.goal = goal;
        self.depth = 0;
    }

    pub fn set_breakpoint(&mut self, addr: u64, on: bool) {
        if on {
            self.breakpoints.insert(addr);
        } else {
            self.breakpoints.remove(&addr);
        }
    }

    pub fn clear_breakpoints(&mut self) {
        self.breakpoints.clear();
    }

    pub fn add_watch(&mut self, w: Watch) {
        self.mem.add_watch(w);
    }

    pub fn clear_watches(&mut self) {
        self.mem.clear_watches();
    }

    /// instructions executed since the reset
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// the address, word or exit code that goes with the last [`Stop`]
    pub fn info(&self) -> u64 {
        self.info
    }

    /// What the program printed since the last call.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// Executes up to `max` instructions. A breakpoint at the first one is ignored, so
    /// that running from a breakpoint moves on.
    pub fn run(&mut self, max: u64) -> Stop {
        if self.exited {
            return Stop::Exited;
        }
        let mut done = 0;
        let stop = loop {
            if done == max {
                break Stop::Limit;
            }
            if done > 0 && self.breakpoints.contains(&self.cpu.pc()) {
                break Stop::Breakpoint;
            }
            if let Goal::To(addr) = self.goal
                && done > 0
                && self.cpu.pc() == addr
            {
                break Stop::Reached;
            }
            let import = if self.imports.is_empty() {
                None
            } else {
                self.imports.get(&self.cpu.pc()).cloned()
            };
            let flow = match self.goal {
                // a modeled import returns at once
                Goal::Over | Goal::Out if import.is_some() => Flow::Return,
                Goal::Over | Goal::Out => self.cpu.flow(&self.mem),
                _ => Flow::Other,
            };
            // the state before the instruction, for the history
            let mut before = [0; HISTORY_REGS];
            let reservation = self.mem.reservation;
            let (before_pc, n) = if self.history.limit > 0 {
                let n = self.cpu.regs(&mut before);
                self.mem.drain_journal().for_each(drop);
                (self.cpu.pc(), n)
            } else {
                (0, 0)
            };
            let traced = self
                .trace
                .is_some()
                .then(|| (self.cpu.pc(), self.cpu.indirect(&self.mem)));
            let r = match &import {
                Some(name) => match self.import(name) {
                    Ok(None) => Ok(()),
                    Ok(Some(code)) => {
                        self.exited = true;
                        self.info = code as u64;
                        break Stop::Exited;
                    }
                    Err(note) => {
                        self.note = note;
                        self.info = self.cpu.pc();
                        break Stop::Import;
                    }
                },
                None => self.cpu.step(&mut self.mem),
            };
            if let (Some(t), Some((pc, indirect))) = (&mut self.trace, traced)
                && import.is_none()
                && matches!(r, Ok(()) | Err(Trap::Syscall | Trap::Break))
            {
                t.executed.insert(pc);
                if indirect {
                    t.indirect.entry(pc).or_default().insert(self.cpu.pc());
                }
            }
            done += 1;
            self.steps += 1;
            if n > 0 && matches!(r, Ok(()) | Err(Trap::Break)) {
                self.record(before_pc, reservation, &before[..n]);
            }
            match r {
                Ok(()) => {}
                Err(Trap::Syscall) => {
                    let served = self.cpu.syscall(&mut self.mem, &mut self.output);
                    if n > 0 {
                        self.record(before_pc, reservation, &before[..n]);
                    }
                    match served {
                        Ok(None) => {}
                        Ok(Some(code)) => {
                            self.exited = true;
                            self.info = code as u64;
                            break Stop::Exited;
                        }
                        Err(f) => break self.fault(f),
                    }
                }
                Err(Trap::Break) => break Stop::Trap,
                Err(Trap::Divide) => {
                    self.steps -= 1;
                    break Stop::Divide;
                }
                Err(Trap::Illegal(w)) => {
                    // the instruction did not run
                    self.steps -= 1;
                    self.info = w as u64;
                    break Stop::Illegal;
                }
                Err(Trap::Misaligned(a)) => {
                    self.info = a;
                    break Stop::Misaligned;
                }
                Err(Trap::Fault(f)) => break self.fault(f),
            }
            if let Some(hit) = self.mem.take_hit() {
                self.info = hit.addr;
                break Stop::Watch;
            }
            match flow {
                Flow::Call => self.depth += 1,
                Flow::Return => self.depth -= 1,
                Flow::Other => {}
            }
            match self.goal {
                // a call has to come back; anything else is the one instruction
                Goal::Over if self.depth <= 0 => break Stop::Reached,
                Goal::Out if self.depth < 0 => break Stop::Reached,
                _ => {}
            }
        };
        if stop != Stop::Limit {
            self.goal = Goal::None;
        }
        // a hit that came with another stop is not reported again at the next run
        self.mem.take_hit();
        stop
    }

    /// Runs the model of an import and returns to its caller. `Some(code)`: the program exited.
    fn import(&mut self, name: &str) -> Result<Option<i64>, String> {
        let args = self.host_args();
        match self.host_call(name)? {
            host::Done::Exit(code) => Ok(Some(code)),
            host::Done::Return(value) => {
                self.host_return(value);
                if let Some(t) = &mut self.trace
                    && t.imports.len() < host::CALLS
                {
                    t.imports.push(host::ImportCall {
                        name: name.to_string(),
                        args,
                        result: value,
                    });
                }
                Ok(None)
            }
        }
    }

    fn fault(&mut self, f: Fault) -> Stop {
        self.info = f.addr();
        Stop::Fault
    }
}
