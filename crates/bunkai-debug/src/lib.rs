//! bunkai-debug: connections to live targets.
//!
//! * [`transport`] — byte streams: TCP sockets and serial ports (UART, USB-serial)
//! * [`uart`]      — an interactive serial console (read / write / expect)
//! * [`gdb`]       — a GDB Remote Serial Protocol client. The same protocol is
//!   spoken by gdbserver, QEMU (`-s`), OpenOCD, J-Link GDB Server, pyOCD and the
//!   Black Magic Probe (over USB serial), so one client covers user-space
//!   processes, emulators and JTAG/SWD hardware debugging.
//! * [`target`]    — the [`DebugTarget`] interface other back-ends (e.g. probe-rs)
//!   can implement.

pub mod gdb;
pub mod target;
pub mod transport;
pub mod uart;

pub use gdb::GdbRemote;
pub use target::{DebugTarget, Point, Register, StopReason, Thread, WatchKind};
pub use transport::{Endpoint, Transport};
pub use uart::Console;
