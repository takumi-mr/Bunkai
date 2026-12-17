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
    let mut seen = Readability::default();
    for t in &results {
        let f = t.f;
        match &t.out {
            Ok(Ok(r)) => {
                ok += 1;
                lines += r.text.lines().count();
                with_goto += r.text.contains("goto ") as usize;
                seen.add(&readability(&r.text));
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
    println!(
        "readability: {} gotos, {} casts, {} unnamed fields",
        seen.gotos, seen.casts, seen.fields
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

/// What makes decompiled code hard to read, counted in its text: the numbers to watch
/// while the structurer and the type recovery improve (`task regress:decomp`).
#[derive(Debug, Default, PartialEq)]
struct Readability {
    /// `goto` statements
    gotos: usize,
    /// casts to a C type (`(long *)v`, `(unsigned char)x`), not calls or grouping
    casts: usize,
    /// fields known only by their offset (`p->field_8`)
    fields: usize,
}

impl Readability {
    fn add(&mut self, o: &Readability) {
        self.gotos += o.gotos;
        self.casts += o.casts;
        self.fields += o.fields;
    }
}

fn readability(text: &str) -> Readability {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut r = Readability::default();
    for line in text.lines() {
        let code = line.split("//").next().unwrap_or("");
        r.gotos += code
            .match_indices("goto ")
            .filter(|(i, _)| !code[..*i].ends_with(word))
            .count();
        r.fields += code
            .match_indices("field_")
            .filter(|(i, _)| !code[..*i].ends_with(word))
            .count();
        for (i, _) in code.match_indices('(') {
            // a call or a subscript has a name or a bracket before its parenthesis
            if code[..i].ends_with(|c: char| word(c) || c == ')' || c == ']') {
                continue;
            }
            let rest = &code[i + 1..];
            if let Some(end) = rest.find(')')
                && is_c_type(&rest[..end])
            {
                r.casts += 1;
            }
        }
    }
    r
}

/// Is this a C type as the decompiler writes it (`unsigned long *`, `struct stat *`, `uint8_t`)?
fn is_c_type(t: &str) -> bool {
    let t = t.trim_end_matches(['*', ' ']);
    let t = t.strip_prefix("const ").unwrap_or(t);
    if let Some(tag) = t.strip_prefix("struct ") {
        return !tag.is_empty() && tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    }
    let t = t
        .strip_prefix("unsigned ")
        .or_else(|| t.strip_prefix("signed "))
        .unwrap_or(t);
    matches!(
        t,
        "char"
            | "short"
            | "int"
            | "long"
            | "long long"
            | "float"
            | "double"
            | "long double"
            | "void"
            | "bool"
            | "_Bool"
            | "size_t"
            | "ssize_t"
            | "unsigned"
            | "signed"
    ) || t
        .strip_prefix("uint")
        .or_else(|| t.strip_prefix("int"))
        .and_then(|n| n.strip_suffix("_t"))
        .is_some_and(|n| matches!(n, "8" | "16" | "32" | "64" | "128" | "ptr"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_what_hurts_readability() {
        let text = "long f(long a) {
    long v = *(long *)a + (unsigned char)a;
    if (a) goto L1;
    p->field_8 = sizeof(int) + g(a) + (a + 1);
    // goto in a comment, (int) too
L1:
    return (struct stat *)a != 0;
}";
        assert_eq!(
            readability(text),
            Readability {
                gotos: 1,
                casts: 3,
                fields: 1
            }
        );
    }
}
