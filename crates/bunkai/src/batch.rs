//! `lift --all` and `decompile --all`: every function of a program, on all cores,
//! with an optional account of where the time went (`--profile`).

use bunkai_core::{Function, Program};
use bunkai_lang::Lang;
use bunkai_llvm::Abi;
use bunkai_service::profile;
use rayon::prelude::*;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// A function and how long it took.
struct Timed<'a, T> {
    f: &'a Function,
    took: Duration,
    out: T,
}

fn functions(p: &Program) -> Vec<&Function> {
    p.functions
        .values()
        .filter(|f| f.thunk_of.is_none())
        .collect()
}

/// Run `work` on every function in parallel. The results are in function order, so
/// the output does not depend on how the threads were scheduled.
fn run<'a, T: Send>(p: &'a Program, work: impl Fn(&Function) -> T + Sync) -> Vec<Timed<'a, T>> {
    functions(p)
        .into_par_iter()
        .map(|f| {
            let start = Instant::now();
            let out = work(f);
            Timed {
                f,
                took: start.elapsed(),
                out,
            }
        })
        .collect()
}

pub fn lift_all(p: &Program, abi: &Abi, raw_ir: bool, profile_on: bool) {
    let start = Instant::now();
    let results = run(p, |f| {
        bunkai_llvm::lift_abi(p, f, false, abi).and_then(|l| {
            if raw_ir {
                Ok(l)
            } else {
                bunkai_llvm::optimize(&l.ir).map(|_| l)
            }
        })
    });
    let wall = start.elapsed();
    let (mut ok, mut failed, mut insns, mut unlifted) = (0, 0, 0, 0);
    let mut missing: HashMap<String, usize> = Default::default();
    for t in &results {
        match &t.out {
            Ok(l) => {
                ok += 1;
                unlifted += l.unlifted;
                for m in &l.unlifted_mnemonics {
                    *missing.entry(m.clone()).or_default() += 1;
                }
                insns += t.f.insn_count();
            }
            Err(e) => {
                failed += 1;
                eprintln!(
                    "{} @ 0x{:x}: {}",
                    t.f.name,
                    t.f.addr,
                    e.lines().next().unwrap_or("")
                );
            }
        }
    }
    println!(
        "{ok} functions lifted{}, {failed} failed; {unlifted} of {insns} instructions not lifted ({:.1}%)",
        if raw_ir { "" } else { " and optimized" },
        100.0 * unlifted as f64 / insns.max(1) as f64
    );
    let mut top: Vec<_> = missing.into_iter().collect();
    top.sort_by_key(|x| (std::cmp::Reverse(x.1), x.0.clone()));
    if !top.is_empty() {
        let t: Vec<String> = top
            .iter()
            .take(25)
            .map(|(m, n)| format!("{m} {n}"))
            .collect();
        println!("not lifted: {}", t.join(", "));
    }
    if profile_on {
        print_profile(wall, &results);
    }
}

pub fn decompile_all(p: &Program, lang: &dyn Lang, profile_on: bool) {
    let start = Instant::now();
    // first, so that the time of a function is its own and not the wait for this
    bunkai_service::decompile::prepare(p, lang);
    let shared = start.elapsed();
    let results = run(p, |f| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let style = Default::default();
            bunkai_service::decompile::render(p, f, lang, style, &|_| None, &[])
        }))
    });
    let wall = start.elapsed();
    let (mut ok, mut failed, mut with_goto, mut lines, mut broken) = (0, 0, 0, 0, 0);
    for t in &results {
        let f = t.f;
        match &t.out {
            Ok(Ok(r)) => {
                ok += 1;
                lines += r.text.lines().count();
                with_goto += r.text.contains("goto ") as usize;
                let undefined: Vec<String> = r
                    .functions
                    .iter()
                    .flat_map(bunkai_decomp::undefined_vars)
                    .collect();
                if !undefined.is_empty() {
                    broken += 1;
                    eprintln!(
                        "{} @ 0x{:x}: reads an undefined variable ({})",
                        f.name,
                        f.addr,
                        undefined.join(", ")
                    );
                }
            }
            Ok(Err(e)) => {
                failed += 1;
                eprintln!(
                    "{} @ 0x{:x}: {}",
                    f.name,
                    f.addr,
                    e.lines().next().unwrap_or("")
                );
            }
            Err(_) => {
                failed += 1;
                eprintln!("{} @ 0x{:x}: panic", f.name, f.addr);
            }
        }
    }
    println!(
        "{ok} functions decompiled, {failed} failed; {broken} read undefined variables; {with_goto} still use goto; {lines} lines"
    );
    if profile_on {
        eprintln!(
            "\nshared analysis of all functions (before the per-function work): {:.2}s",
            shared.as_secs_f64()
        );
        print_profile(wall - shared, &results);
    }
}

/// The wall time, the time of each stage (summed over the threads), the slowest functions.
fn print_profile<T>(wall: Duration, results: &[Timed<'_, T>]) {
    let cpu: Duration = results.iter().map(|t| t.took).sum();
    let threads = rayon::current_num_threads();
    eprintln!();
    eprintln!(
        "profile: {} functions in {:.2}s on {threads} threads (busy {:.0}% of the time)",
        results.len(),
        wall.as_secs_f64(),
        100.0 * cpu.as_secs_f64() / (wall.as_secs_f64() * threads as f64).max(1e-9)
    );
    eprintln!("stages, summed over the threads (the shared analysis included):");
    for s in profile::report().iter().filter(|s| s.calls > 0) {
        eprintln!(
            "  {:<10} {:>9.2}s  {:>7} calls  {:>8.2} ms each",
            s.name,
            s.total.as_secs_f64(),
            s.calls,
            s.total.as_secs_f64() * 1000.0 / s.calls as f64
        );
    }
    if let Some(m) = profile::peak_memory() {
        eprintln!("  peak memory {:.0} MiB", m as f64 / (1 << 20) as f64);
    }
    let mut slow: Vec<&Timed<'_, T>> = results.iter().collect();
    slow.sort_by_key(|t| std::cmp::Reverse(t.took));
    eprintln!("slowest functions:");
    for t in slow.iter().take(15) {
        eprintln!(
            "  {:>9.1} ms  0x{:x}  {} insns  {}",
            t.took.as_secs_f64() * 1000.0,
            t.f.addr,
            t.f.insn_count(),
            t.f.name
        );
    }
}
