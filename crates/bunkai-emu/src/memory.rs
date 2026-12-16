//! The memory of an emulated machine: zero-filled 4 KiB pages, mapped on demand.

use std::collections::BTreeMap;

pub const PAGE: u64 = 4096;

/// Most memory a machine can map, so that a bad image cannot exhaust the host.
pub const LIMIT: u64 = 256 << 20;

/// An access that the machine cannot serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// nothing is mapped at the address
    Unmapped(u64),
    /// the address range wraps around, or mapping it would pass [`LIMIT`]
    Range(u64),
}

impl Fault {
    pub fn addr(self) -> u64 {
        match self {
            Fault::Unmapped(a) | Fault::Range(a) => a,
        }
    }
}

/// What a watchpoint reacts to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watch {
    pub addr: u64,
    pub len: u64,
    pub read: bool,
    pub write: bool,
}

/// An access that a watchpoint reacted to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub addr: u64,
    pub write: bool,
}

/// What a write of the program replaced: up to 16 bytes at an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overwritten {
    pub addr: u64,
    pub len: u8,
    pub old: [u8; 16],
}

#[derive(Default)]
pub struct Memory {
    pages: BTreeMap<u64, Box<[u8; PAGE as usize]>>,
    watches: Vec<Watch>,
    hit: Option<Hit>,
    /// the writes of the program since the last [`Memory::drain_journal`], when kept
    journal: Vec<Overwritten>,
    journaling: bool,
    /// Single-hart LR/SC reservation (address, size in bytes).
    pub(crate) reservation: Option<(u64, u8)>,
}

impl Memory {
    /// Maps `addr..addr + len` (zero-filled where it was not mapped yet).
    pub fn map(&mut self, addr: u64, len: u64) -> Result<(), Fault> {
        let end = addr.checked_add(len).ok_or(Fault::Range(addr))?;
        if len == 0 {
            return Ok(());
        }
        let first = addr / PAGE;
        let last = (end - 1) / PAGE;
        let new = (first..=last)
            .filter(|p| !self.pages.contains_key(p))
            .count() as u64;
        if (self.pages.len() as u64 + new) * PAGE > LIMIT {
            return Err(Fault::Range(addr));
        }
        for p in first..=last {
            self.pages
                .entry(p)
                .or_insert_with(|| Box::new([0; PAGE as usize]));
        }
        Ok(())
    }

    /// Maps the range and copies `bytes` to it.
    pub fn load(&mut self, addr: u64, bytes: &[u8]) -> Result<(), Fault> {
        self.map(addr, bytes.len() as u64)?;
        self.copy_in(addr, bytes)
    }

    pub fn is_mapped(&self, addr: u64) -> bool {
        self.pages.contains_key(&(addr / PAGE))
    }

    fn copy_in(&mut self, addr: u64, bytes: &[u8]) -> Result<(), Fault> {
        let mut at = addr;
        let mut rest = bytes;
        while !rest.is_empty() {
            let page = self
                .pages
                .get_mut(&(at / PAGE))
                .ok_or(Fault::Unmapped(at))?;
            let off = (at % PAGE) as usize;
            let n = rest.len().min(PAGE as usize - off);
            if let Some((base, size)) = self.reservation
                && at.saturating_sub(base) < u64::from(size)
                && base.saturating_sub(at) < n as u64
            {
                self.reservation = None;
            }
            page[off..off + n].copy_from_slice(&rest[..n]);
            rest = &rest[n..];
            at = at.wrapping_add(n as u64);
        }
        Ok(())
    }

    fn copy_out(&self, addr: u64, buf: &mut [u8]) -> Result<(), Fault> {
        let mut at = addr;
        let mut done = 0;
        while done < buf.len() {
            let page = self.pages.get(&(at / PAGE)).ok_or(Fault::Unmapped(at))?;
            let off = (at % PAGE) as usize;
            let n = (buf.len() - done).min(PAGE as usize - off);
            buf[done..done + n].copy_from_slice(&page[off..off + n]);
            done += n;
            at = at.wrapping_add(n as u64);
        }
        Ok(())
    }

    /// The bytes at `addr`, as many as are mapped (up to `len`). Does not trip watchpoints.
    pub fn peek(&self, addr: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len.min(1 << 20));
        let mut at = addr;
        while out.len() < len {
            let Some(page) = self.pages.get(&(at / PAGE)) else {
                break;
            };
            let off = (at % PAGE) as usize;
            let n = (len - out.len()).min(PAGE as usize - off);
            out.extend_from_slice(&page[off..off + n]);
            at = at.wrapping_add(n as u64);
        }
        out
    }

    /// Writes bytes the way a user edit does: no watchpoints.
    pub fn poke(&mut self, addr: u64, bytes: &[u8]) -> Result<(), Fault> {
        self.copy_in(addr, bytes)
    }

    fn watched(&mut self, addr: u64, len: u64, write: bool) {
        if self.hit.is_some() {
            return;
        }
        for w in &self.watches {
            let on = if write { w.write } else { w.read };
            if on && addr < w.addr.saturating_add(w.len) && w.addr < addr.saturating_add(len) {
                self.hit = Some(Hit { addr, write });
                return;
            }
        }
    }

    /// A read made by the program.
    pub fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Fault> {
        if !self.watches.is_empty() {
            self.watched(addr, buf.len() as u64, false);
        }
        self.copy_out(addr, buf)
    }

    /// A write made by the program.
    pub fn write(&mut self, addr: u64, bytes: &[u8]) -> Result<(), Fault> {
        if !self.watches.is_empty() {
            self.watched(addr, bytes.len() as u64, true);
        }
        if self.journaling {
            self.remember(addr, bytes.len());
        }
        self.copy_in(addr, bytes)
    }

    /// Keeps the bytes that a write of `len` bytes is about to replace.
    fn remember(&mut self, addr: u64, len: usize) {
        let old = self.peek(addr, len);
        // a write that is not fully mapped fails without changing anything
        if old.len() != len {
            return;
        }
        for (i, chunk) in old.chunks(16).enumerate() {
            let mut kept = Overwritten {
                addr: addr.wrapping_add(i as u64 * 16),
                len: chunk.len() as u8,
                old: [0; 16],
            };
            kept.old[..chunk.len()].copy_from_slice(chunk);
            self.journal.push(kept);
        }
    }

    /// Keeps (or stops keeping) what the program's writes replace.
    pub fn set_journaling(&mut self, on: bool) {
        self.journaling = on;
        self.journal.clear();
    }

    /// What the program's writes replaced since the last call, oldest first.
    pub fn drain_journal(&mut self) -> std::vec::Drain<'_, Overwritten> {
        self.journal.drain(..)
    }

    /// An instruction fetch: not an access that watchpoints see.
    pub fn fetch(&self, addr: u64, buf: &mut [u8]) -> Result<(), Fault> {
        self.copy_out(addr, buf)
    }

    pub fn read_u16(&mut self, addr: u64) -> Result<u16, Fault> {
        let mut b = [0; 2];
        self.read(addr, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    pub fn read_u32(&mut self, addr: u64) -> Result<u32, Fault> {
        let mut b = [0; 4];
        self.read(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn add_watch(&mut self, w: Watch) {
        self.watches.push(w);
    }

    pub fn clear_watches(&mut self) {
        self.watches.clear();
    }

    pub fn take_hit(&mut self) -> Option<Hit> {
        self.hit.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_across_pages_and_faults_outside() {
        let mut m = Memory::default();
        m.load(PAGE - 2, &[1, 2, 3, 4]).unwrap();
        assert_eq!(m.read_u32(PAGE - 2).unwrap(), 0x0403_0201);
        assert_eq!(m.read_u32(3 * PAGE), Err(Fault::Unmapped(3 * PAGE)));
        // a read that starts inside and leaves the mapping faults at the first unmapped byte
        assert_eq!(m.peek(PAGE, 3 * PAGE as usize).len(), PAGE as usize);
    }

    #[test]
    fn mapping_is_limited() {
        let mut m = Memory::default();
        assert!(m.map(0, LIMIT).is_ok());
        assert_eq!(m.map(LIMIT, 1), Err(Fault::Range(LIMIT)));
        assert_eq!(m.map(u64::MAX, 2), Err(Fault::Range(u64::MAX)));
    }

    #[test]
    fn watchpoints_see_program_accesses_only() {
        let mut m = Memory::default();
        m.map(0, PAGE).unwrap();
        m.add_watch(Watch {
            addr: 8,
            len: 4,
            read: false,
            write: true,
        });
        m.read_u32(8).unwrap();
        m.poke(8, &[1]).unwrap();
        assert_eq!(m.take_hit(), None);
        m.write(10, &[1]).unwrap();
        assert_eq!(
            m.take_hit(),
            Some(Hit {
                addr: 10,
                write: true
            })
        );
    }
}
