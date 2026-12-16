//! A small emulator for stepping through code in a sandbox: the registers and the
//! memory of a machine, breakpoints and watchpoints.
//!
//! It has no dependencies and no I/O: a program can only touch the memory it was
//! given. The GUI runs it as a WebAssembly module (see [`ffi`]).
//!
//! To emulate another instruction set, implement [`Cpu`] and add it to
//! [`create`].

mod arm64;
mod call;
mod cpu;
pub mod ffi;
mod host;
mod machine;
mod memory;
pub mod riscv;
mod vector;
mod x64;

pub use call::{Call, Trace};
pub use cpu::{ARCHS, Cpu, Flow, Trap, create};
pub use host::ImportCall;
pub use machine::{Goal, Machine, Stop};
pub use memory::{Fault, Hit, LIMIT, Memory, Overwritten, PAGE, Watch};
