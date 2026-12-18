//! The C interface of the WebAssembly module (`wasm32-unknown-unknown`, no bindgen).
//!
//! Machines are numbers (handles; 0 is none). Whatever is larger than a number goes
//! through one scratch buffer: the caller asks for room with [`emu_scratch`], writes
//! to the returned address in the module's memory, then calls the function that
//! reads it. Functions that produce bytes fill the buffer and return their length.
//! Addresses and register values are 64 bit (BigInt in JavaScript), whatever the
//! machine's width is.

// the wasm exports need `#[unsafe(no_mangle)]`; the module has no other unsafe code
#![allow(unsafe_code)]

use crate::{Goal, Machine, Watch};
use std::cell::RefCell;

#[derive(Default)]
struct State {
    machines: Vec<Option<Machine>>,
    scratch: Vec<u8>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

fn with<R>(h: u32, f: impl FnOnce(&mut Machine, &mut Vec<u8>) -> R) -> Option<R> {
    STATE.with(|s| {
        let s = &mut *s.borrow_mut();
        let m = s.machines.get_mut((h as usize).checked_sub(1)?)?.as_mut()?;
        Some(f(m, &mut s.scratch))
    })
}

/// Makes sure the scratch buffer holds `len` bytes and returns its address.
#[unsafe(no_mangle)]
pub extern "C" fn emu_scratch(len: u32) -> *mut u8 {
    STATE.with(|s| {
        let s = &mut *s.borrow_mut();
        if s.scratch.len() < len as usize {
            s.scratch.resize(len as usize, 0);
        }
        s.scratch.as_mut_ptr()
    })
}

/// A machine for the architecture named by the first `len` bytes of the scratch buffer
/// (`riscv32`), or 0.
#[unsafe(no_mangle)]
pub extern "C" fn emu_new(len: u32) -> u32 {
    STATE.with(|s| {
        let s = &mut *s.borrow_mut();
        let Some(name) = s.scratch.get(..len as usize) else {
            return 0;
        };
        let Some(m) = std::str::from_utf8(name).ok().and_then(Machine::new) else {
            return 0;
        };
        s.machines.push(Some(m));
        s.machines.len() as u32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn emu_free(h: u32) {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        if let Some(slot) = (h as usize)
            .checked_sub(1)
            .and_then(|i| s.machines.get_mut(i))
        {
            *slot = None;
        }
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn emu_reset(h: u32, pc: u64, sp: u64) {
    with(h, |m, _| m.reset(pc, sp));
}

/// Maps zeroed memory. 1 when it worked.
#[unsafe(no_mangle)]
pub extern "C" fn emu_map(h: u32, addr: u64, len: u64) -> u32 {
    with(h, |m, _| m.mem.map(addr, len).is_ok()).unwrap_or(false) as u32
}

/// Copies the first `len` bytes of the scratch buffer to `addr`, mapping what is needed.
#[unsafe(no_mangle)]
pub extern "C" fn emu_load(h: u32, addr: u64, len: u32) -> u32 {
    with(h, |m, s| {
        s.get(..len as usize)
            .is_some_and(|b| m.mem.load(addr, b).is_ok())
    })
    .unwrap_or(false) as u32
}

/// Like [`emu_load`], for memory that is mapped already (a user's edit).
#[unsafe(no_mangle)]
pub extern "C" fn emu_write(h: u32, addr: u64, len: u32) -> u32 {
    with(h, |m, s| {
        s.get(..len as usize).is_some_and(|b| {
            m.clear_history();
            m.mem.poke(addr, b).is_ok()
        })
    })
    .unwrap_or(false) as u32
}

/// Puts the mapped bytes of `addr..addr + len` into the scratch buffer and returns how many.
#[unsafe(no_mangle)]
pub extern "C" fn emu_read(h: u32, addr: u64, len: u32) -> u32 {
    with(h, |m, s| {
        let bytes = m.mem.peek(addr, len as usize);
        if s.len() < bytes.len() {
            s.resize(bytes.len(), 0);
        }
        s[..bytes.len()].copy_from_slice(&bytes);
        bytes.len() as u32
    })
    .unwrap_or(0)
}

/// Runs up to `max` instructions. The result is a [`Stop`](crate::Stop) code; see
/// [`emu_info`].
#[unsafe(no_mangle)]
pub extern "C" fn emu_run(h: u32, max: u32) -> u32 {
    with(h, |m, _| m.run(max as u64).code()).unwrap_or(u32::MAX)
}

/// Sets where the next runs head for: `kind` 0 nothing, 1 step over, 2 step out, 3 run to
/// `addr`. They end with the stop `reached`.
#[unsafe(no_mangle)]
pub extern "C" fn emu_goal(h: u32, kind: u32, addr: u64) {
    with(h, |m, _| {
        m.set_goal(match kind {
            1 => Goal::Over,
            2 => Goal::Out,
            3 => Goal::To(addr),
            _ => Goal::None,
        });
    });
}

/// The address, word or exit code of the last stop.
#[unsafe(no_mangle)]
pub extern "C" fn emu_info(h: u32) -> u64 {
    with(h, |m, _| m.info()).unwrap_or(0)
}

/// Instructions executed since the reset.
#[unsafe(no_mangle)]
pub extern "C" fn emu_steps(h: u32) -> u64 {
    with(h, |m, _| m.steps()).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn emu_pc(h: u32) -> u64 {
    with(h, |m, _| m.cpu().pc()).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn emu_set_pc(h: u32, pc: u64) {
    with(h, |m, _| {
        m.clear_history();
        m.cpu_mut().set_pc(pc);
    });
}

/// Keeps the last `limit` instructions to go back over (0: none).
#[unsafe(no_mangle)]
pub extern "C" fn emu_history(h: u32, limit: u32) {
    with(h, |m, _| m.set_history(limit as usize));
}

/// How many instructions [`emu_back`] can still go back over.
#[unsafe(no_mangle)]
pub extern "C" fn emu_history_len(h: u32) -> u32 {
    with(h, |m, _| m.history_len() as u32).unwrap_or(0)
}

/// Goes back over up to `max` instructions. The result is a [`Stop`](crate::Stop) code.
#[unsafe(no_mangle)]
pub extern "C" fn emu_back(h: u32, max: u32) -> u32 {
    with(h, |m, _| m.back(max as u64).code()).unwrap_or(u32::MAX)
}

/// Width of the registers in bits.
#[unsafe(no_mangle)]
pub extern "C" fn emu_bits(h: u32) -> u32 {
    with(h, |m, _| m.cpu().bits()).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn emu_reg_count(h: u32) -> u32 {
    with(h, |m, _| m.cpu().reg_names().len() as u32).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn emu_reg(h: u32, index: u32) -> u64 {
    with(h, |m, _| m.cpu().reg(index as usize)).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn emu_set_reg(h: u32, index: u32, value: u64) {
    with(h, |m, _| {
        m.clear_history();
        m.cpu_mut().set_reg(index as usize, value);
    });
}

/// The register names, one per line, in the scratch buffer; returns the length.
#[unsafe(no_mangle)]
pub extern "C" fn emu_reg_names(h: u32) -> u32 {
    with(h, |m, s| {
        let text = m.cpu().reg_names().join("\n");
        s.clear();
        s.extend_from_slice(text.as_bytes());
        text.len() as u32
    })
    .unwrap_or(0)
}

/// What the program printed since the last call, in the scratch buffer; returns the length.
#[unsafe(no_mangle)]
pub extern "C" fn emu_output(h: u32) -> u32 {
    with(h, |m, s| {
        let out = m.take_output();
        s.clear();
        s.extend_from_slice(&out);
        out.len() as u32
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn emu_breakpoint(h: u32, addr: u64, on: u32) {
    with(h, |m, _| m.set_breakpoint(addr, on != 0));
}

#[unsafe(no_mangle)]
pub extern "C" fn emu_clear_breakpoints(h: u32) {
    with(h, |m, _| m.clear_breakpoints());
}

/// Watches `addr..addr + len`: `mode` bit 0 stops on reads, bit 1 on writes.
#[unsafe(no_mangle)]
pub extern "C" fn emu_watch(h: u32, addr: u64, len: u64, mode: u32) {
    with(h, |m, _| {
        m.add_watch(Watch {
            addr,
            len,
            read: mode & 1 != 0,
            write: mode & 2 != 0,
        });
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn emu_clear_watches(h: u32) {
    with(h, |m, _| m.clear_watches());
}
