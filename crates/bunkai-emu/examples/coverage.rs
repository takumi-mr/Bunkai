//! How much of the code of a binary the emulator can execute:
//! `cargo run --release -p bunkai-emu --example coverage -- <binary>...`
//!
//! Every distinct instruction of the analyzed functions is stepped once, with the
//! registers pointing at scratch memory. It tells whether the instruction is
//! emulated, not whether its result is right. `SHOW=1` lists the first failure of
//! each mnemonic.

use bunkai_core::{Binary, Insn, LoadOptions, Program};
use bunkai_emu::{Machine, Stop};
use std::collections::{BTreeMap, HashMap};

const DATA: u64 = 0x10_0000_0000;

fn supported(m: &mut Machine, i: &Insn, general: usize) -> bool {
    let mut code = i.bytes.clone();
    code.resize(16, 0);
    // Memory operands may point anywhere; map what is asked for and try again.
    for _ in 0..4 {
        if m.mem.load(i.addr, &code).is_err() {
            break;
        }
        m.reset(i.addr, DATA);
        for r in 0..general {
            m.cpu_mut().set_reg(r, DATA);
        }
        // an x87 stack that is neither empty nor full
        if let Some(r) = m.cpu().reg_names().iter().position(|&n| n == "x87_depth") {
            m.cpu_mut().set_reg(r, 4);
        }
        match m.run(1) {
            Stop::Illegal => return false,
            Stop::Fault => {
                let at = m.info();
                if m.mem.map(at, 16).is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
    true
}

fn percent(part: u64, whole: u64) -> f64 {
    100.0 * part as f64 / whole.max(1) as f64
}

fn main() -> Result<(), String> {
    for path in std::env::args().skip(1) {
        let data = std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
        let bin = Binary::load(&path, data, &LoadOptions::default()).map_err(|e| e.to_string())?;
        let arch = bin.info.arch.to_string();
        let Some(mut m) = Machine::new(&arch) else {
            println!("{path}: {arch} is not emulated");
            continue;
        };
        // the integer registers, without the stack pointer's successors (flags, vectors)
        let general = match arch.as_str() {
            "x86_64" => 16,
            "arm64" => 31,
            _ => 32,
        };
        let program = Program::analyze(bin)?;
        m.mem
            .map(DATA - 0x8000, 0x10000)
            .map_err(|_| "cannot map the scratch memory")?;
        let mut cache: HashMap<Vec<u8>, bool> = HashMap::new();
        let (mut insns, mut bad, mut functions, mut clean, mut leaf) = (0, 0, 0, 0, 0);
        let mut by: BTreeMap<String, u64> = BTreeMap::new();
        for f in program.functions.values().filter(|f| f.thunk_of.is_none()) {
            functions += 1;
            let mut all = true;
            for i in f.blocks.iter().flat_map(|b| &b.insns) {
                insns += 1;
                if *cache
                    .entry(i.bytes.clone())
                    .or_insert_with(|| supported(&mut m, i, general))
                {
                    continue;
                }
                bad += 1;
                all = false;
                if !by.contains_key(&i.mnemonic) && std::env::var_os("SHOW").is_some() {
                    println!("  {} {}: {:02x?}", i.mnemonic, i.op_str, i.bytes);
                }
                *by.entry(i.mnemonic.clone()).or_default() += 1;
            }
            if all {
                clean += 1;
                leaf += u64::from(f.calls.is_empty());
            }
        }
        let mut top: Vec<_> = by.into_iter().collect();
        top.sort_by_key(|x| std::cmp::Reverse(x.1));
        top.truncate(12);
        println!(
            "{path} [{arch}]: {bad} of {insns} instructions not emulated ({:.2}%); \
             {clean} of {functions} functions fully emulated ({:.1}%), {leaf} of them call nothing directly",
            percent(bad, insns),
            percent(clean, functions),
        );
        println!("  most frequent: {top:?}");
    }
    Ok(())
}
