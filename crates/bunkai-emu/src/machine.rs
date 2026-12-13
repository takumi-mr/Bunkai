//! A processor with its memory, and what a debugger does with it.

use crate::cpu::{Cpu, Flow, Trap, create};
use crate::memory::{Fault, Memory, Watch};
use std::collections::BTreeSet;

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
    /// a jump to an address that cannot be fetched from (`info` is the address)
    Misaligned,
    /// the goal of [`Machine::set_goal`] was reached
    Reached,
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

pub struct Machine {
    cpu: Box<dyn Cpu>,
    pub mem: Memory,
    breakpoints: BTreeSet<u64>,
    output: Vec<u8>,
    steps: u64,
    info: u64,
    exited: bool,
    goal: Goal,
    /// calls made minus returns since the goal was set
    depth: i64,
}

impl Machine {
    pub fn new(arch: &str) -> Option<Machine> {
        Some(Machine {
            cpu: create(arch)?,
            mem: Memory::default(),
            breakpoints: BTreeSet::new(),
            output: Vec::new(),
            steps: 0,
            info: 0,
            exited: false,
            goal: Goal::None,
            depth: 0,
        })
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
        self.output.clear();
        self.steps = 0;
        self.info = 0;
        self.exited = false;
        self.goal = Goal::None;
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
            let flow = match self.goal {
                Goal::Over | Goal::Out => self.cpu.flow(&self.mem),
                _ => Flow::Other,
            };
            let r = self.cpu.step(&mut self.mem);
            done += 1;
            self.steps += 1;
            match r {
                Ok(()) => {}
                Err(Trap::Syscall) => match self.cpu.syscall(&mut self.mem, &mut self.output) {
                    Ok(None) => {}
                    Ok(Some(code)) => {
                        self.exited = true;
                        self.info = code as u64;
                        break Stop::Exited;
                    }
                    Err(f) => break self.fault(f),
                },
                Err(Trap::Break) => break Stop::Trap,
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

    fn fault(&mut self, f: Fault) -> Stop {
        self.info = f.addr();
        Stop::Fault
    }
}
