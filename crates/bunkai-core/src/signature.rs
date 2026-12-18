//! Keys that recognise a library function by its code.
//!
//! A statically linked `memcpy` has the same code in every binary that links the same
//! library build, except for the places the linker fills in: call targets and the
//! addresses of data. The key of a function blanks those places and hashes the rest, so
//! that a function of a stripped binary can be looked up by what it is made of.

use crate::analysis::Function;
use crate::disasm::{Flow, Insn};

/// Functions shorter than this (in instructions) say too little about what they are.
pub const MIN_INSNS: usize = 6;

/// The identity of a function's code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    /// sum of the instruction sizes
    pub size: u64,
    /// hash of the code with the linker-filled bytes blanked
    pub hash: u64,
}

/// `None` when the function is too short to tell apart from others.
pub fn key(f: &Function) -> Option<Key> {
    if f.insn_count() < MIN_INSNS {
        return None;
    }
    let mut insns: Vec<&Insn> = f.insns().collect();
    insns.sort_by_key(|i| i.addr);
    let (lo, hi) = (f.addr, f.addr + f.size);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |b: u8| {
        h = (h ^ b as u64).wrapping_mul(0x0100_0000_01b3);
    };
    for i in insns {
        let blank = blanked(i, lo, hi);
        for (k, &b) in i.bytes.iter().enumerate() {
            eat(if blank.contains(&k) { 0 } else { b });
        }
        // the length keeps `ab|c` apart from `a|bc`
        eat(i.size as u8);
    }
    Some(Key {
        size: f.size,
        hash: h,
    })
}

/// Indices of the bytes of `i` that depend on where things are placed.
fn blanked(i: &Insn, lo: u64, hi: u64) -> Vec<usize> {
    let outside = |a: u64| a < lo || a >= hi;
    let reference = match (i.flow, i.target, i.mem_ref) {
        // a jump inside the function is relative to the function and does not move
        (Flow::Call, Some(t), _) => Some(t),
        (Flow::Jump | Flow::CondJump, Some(t), _) if outside(t) => Some(t),
        (_, _, Some(m)) => Some(m),
        _ => None,
    };
    let Some(addr) = reference else { return vec![] };
    let end = i.end();
    let relative = addr.wrapping_sub(end);
    for width in [4usize, 8] {
        for value in [relative, addr] {
            let needle = &value.to_le_bytes()[..width];
            // the value must fit in `width` bytes, signed or not
            let signed = value as i64;
            let fits = width == 8
                || (i32::MIN as i64..=i32::MAX as i64).contains(&signed)
                || value <= u32::MAX as u64;
            if !fits {
                continue;
            }
            if let Some(at) = i.bytes.windows(width).position(|w| w == needle) {
                return (at..at + width).collect();
            }
        }
    }
    // encoded in a way the bytes do not show (bit fields of fixed-width instructions)
    (0..i.bytes.len()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::BasicBlock;

    fn insn(addr: u64, bytes: &[u8], flow: Flow, target: Option<u64>) -> Insn {
        Insn {
            addr,
            size: bytes.len() as u32,
            bytes: bytes.to_vec(),
            mnemonic: String::new(),
            op_str: String::new(),
            flow,
            target,
            mem_ref: None,
            targets: vec![],
        }
    }

    /// `nop` x5, `call <target>`, `ret`, placed at `base`
    fn func(base: u64, callee: u64) -> Function {
        let mut insns: Vec<Insn> = (0..5)
            .map(|k| insn(base + k, &[0x90], Flow::Seq, None))
            .collect();
        let at = base + 5;
        let rel = callee.wrapping_sub(at + 5) as u32;
        let mut call = vec![0xe8];
        call.extend(rel.to_le_bytes());
        insns.push(insn(at, &call, Flow::Call, Some(callee)));
        insns.push(insn(at + 5, &[0xc3], Flow::Ret, None));
        let size = insns.iter().map(|i| i.size as u64).sum();
        Function {
            addr: base,
            name: "f".into(),
            size,
            blocks: vec![BasicBlock {
                start: base,
                end: base + size,
                insns,
                succs: vec![],
                handlers: vec![],
            }],
            calls: vec![callee],
            thunk_of: None,
            jump_tables: Default::default(),
            observed: Default::default(),
        }
    }

    #[test]
    fn the_key_ignores_where_the_function_and_its_callee_are() {
        let a = key(&func(0x1000, 0x5000)).unwrap();
        assert_eq!(a, key(&func(0x2000, 0x9000)).unwrap());
    }

    #[test]
    fn the_key_tells_different_code_apart() {
        let mut g = func(0x1000, 0x5000);
        g.blocks[0].insns[0].bytes = vec![0xcc];
        assert_ne!(key(&func(0x1000, 0x5000)), key(&g));
    }

    #[test]
    fn short_functions_have_no_key() {
        let mut g = func(0x1000, 0x5000);
        g.blocks[0].insns.truncate(3);
        assert!(key(&g).is_none());
    }
}
