//! The decompiled C, compiled again, does what the original functions do.
//!
//! Needs x86-64 Linux with gcc, clang and LLVM's `opt`; skipped elsewhere.
//! `BUNKAI_EQUIV_CC=aarch64-linux-gnu-gcc` (or the RISC-V one) builds the originals
//! for that CPU instead; the decompiled C is built and run for x86-64 all the same
//! (`task docker:equiv` runs all three).
//! `equiv/funcs.c` is built with gcc, each function is decompiled with
//! `--standalone` and built with clang, and `equiv/driver.c` runs both on the
//! same random inputs.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Function -> the statements that call both versions once and compare.
const CASES: &[(&str, &str)] = &[
    (
        "arith",
        r#"long a = rnd(), b = rnd(); CHECK(name, arith(a, b), D(arith)(a, b));"#,
    ),
    (
        "sdivrem",
        r#"long a = rnd(), b = rnd(); if ((int)a != INT32_MIN) CHECK(name, sdivrem(a, b), (int)D(sdivrem)(a, b));"#,
    ),
    (
        "udivrem",
        r#"long a = rnd(), b = rnd(); CHECK(name, udivrem(a, b), (unsigned)D(udivrem)(a, b));"#,
    ),
    (
        "shifts",
        r#"long a = rnd(), b = rnd(); CHECK(name, shifts(a, b), (int)D(shifts)(a, b));"#,
    ),
    (
        "narrow",
        r#"long a = rnd(); CHECK(name, narrow(a), D(narrow)(a));"#,
    ),
    (
        "rot",
        r#"long a = rnd(), b = rnd(); CHECK(name, rot(a, b), (unsigned)D(rot)(a, b));"#,
    ),
    (
        "compare",
        r#"long a = rnd(), b = rnd(); CHECK(name, compare(a, b), (int)D(compare)(a, b));"#,
    ),
    (
        "clamp",
        r#"long a = rnd(), b = rnd(), c = rnd(); CHECK(name, clamp(a, b, c), D(clamp)(a, b, c));"#,
    ),
    (
        "shared_tail",
        r#"int a = (int)(rnd() & 15), b = (int)(rnd() & 15), c = (int)(rnd() & 15); memset(i1, 0, sizeof i1); memset(i2, 0, sizeof i2); int x = shared_tail(a, b, c, i1); int y = (int)D(shared_tail)(a, b, c, i2); CHECK(name, x, y); CHECK(name, memcmp(i1, i2, sizeof i1), 0);"#,
    ),
    (
        "shared_x",
        r#"int a = (int)(rnd() & 15), b = (int)(rnd() & 15), c = (int)(rnd() & 15); memset(i1, 0, sizeof i1); memset(i2, 0, sizeof i2); int x = shared_x(a, b, i1); int y = (int)D(shared_x)(a, b, i2); CHECK(name, x, y); CHECK(name, memcmp(i1, i2, sizeof i1), 0);"#,
    ),
    (
        "shared_e",
        r#"int a = (int)(rnd() & 15), b = (int)(rnd() & 15), c = (int)(rnd() & 15); memset(i1, 0, sizeof i1); memset(i2, 0, sizeof i2); int x = shared_e(a, b, i1); int y = (int)D(shared_e)(a, b, i2); CHECK(name, x, y); CHECK(name, memcmp(i1, i2, sizeof i1), 0);"#,
    ),
    (
        "shared_z",
        r#"int a = (int)(rnd() & 15), b = (int)(rnd() & 15), c = (int)(rnd() & 15); memset(i1, 0, sizeof i1); memset(i2, 0, sizeof i2); int x = shared_z(a, b, c, i1); int y = (int)D(shared_z)(a, b, c, i2); CHECK(name, x, y); CHECK(name, memcmp(i1, i2, sizeof i1), 0);"#,
    ),
    (
        "loop",
        r#"long a = rnd(); CHECK(name, loop(a), D(loop)(a));"#,
    ),
    (
        "popcount",
        r#"long a = rnd(); CHECK(name, popcount(a), (int)D(popcount)(a));"#,
    ),
    (
        "fib",
        r#"long a = it % 15; CHECK(name, fib(a), D(fib)(a));"#,
    ),
    (
        "classify",
        r#"int a = (int)rnd(); CHECK(name, classify(a), (int)D(classify)(a));"#,
    ),
    (
        "length",
        r#"int n = rnd() & 31; for (int k = 0; k < n; k++) s1[k] = "abcdefghiou xyz"[rnd() & 14]; s1[n] = 0; memcpy(s2, s1, 64);CHECK(name, length(s1), D(length)(s2));"#,
    ),
    (
        "hash",
        r#"int n = rnd() & 31; for (int k = 0; k < n; k++) s1[k] = "abcdefghiou xyz"[rnd() & 14]; s1[n] = 0; memcpy(s2, s1, 64);CHECK(name, hash((void *)s1), (unsigned)D(hash)(s2));"#,
    ),
    (
        "vowels",
        r#"int n = rnd() & 31; for (int k = 0; k < n; k++) s1[k] = "abcdefghiou xyz"[rnd() & 14]; s1[n] = 0; memcpy(s2, s1, 64);CHECK(name, vowels(s1), (int)D(vowels)(s2));"#,
    ),
    (
        "reverse",
        r#"int n = rnd() & 31; for (int k = 0; k < n; k++) s1[k] = "abcdefghiou xyz"[rnd() & 14]; s1[n] = 0; memcpy(s2, s1, 64);reverse(s1, n); D(reverse)(s2, (long)n); CHECK(name, memcmp(s1, s2, n), 0);"#,
    ),
    (
        "sum_array",
        r#"int n = 1 + (rnd() & 15); for (int k = 0; k < 16; k++) { a1[k] = a2[k] = rnd(); i1[k] = i2[k] = (int)rnd(); h[k] = (short)rnd(); }CHECK(name, sum_array(a1, n), D(sum_array)(a2, (long)n));"#,
    ),
    (
        "max_int",
        r#"int n = 1 + (rnd() & 15); for (int k = 0; k < 16; k++) { a1[k] = a2[k] = rnd(); i1[k] = i2[k] = (int)rnd(); h[k] = (short)rnd(); }CHECK(name, max_int(i1, n), (int)D(max_int)(i2, (long)n));"#,
    ),
    (
        "prefix",
        r#"int n = 1 + (rnd() & 15); for (int k = 0; k < 16; k++) { a1[k] = a2[k] = rnd(); i1[k] = i2[k] = (int)rnd(); h[k] = (short)rnd(); }prefix(i1, n); D(prefix)(i2, (long)n); CHECK(name, memcmp(i1, i2, sizeof i1), 0);"#,
    ),
    (
        "sum_shorts",
        r#"int n = 1 + (rnd() & 15); for (int k = 0; k < 16; k++) { a1[k] = a2[k] = rnd(); i1[k] = i2[k] = (int)rnd(); h[k] = (short)rnd(); }CHECK(name, sum_shorts(h, n), D(sum_shorts)(h, (long)n));"#,
    ),
    (
        "walk",
        r#"struct node x[4], y[4]; int n = rnd() & 3; memset(x, 0, sizeof x); for (int k = 0; k <= n; k++) { x[k].id = (int)rnd(); x[k].flags = (unsigned)rnd(); x[k].weight = rnd(); x[k].small = (short)rnd(); x[k].tag = (unsigned char)rnd(); } memcpy(y, x, sizeof x); for (int k = 0; k < n; k++) { x[k].next = &x[k + 1]; y[k].next = &y[k + 1]; }CHECK(name, walk(x), D(walk)(y));"#,
    ),
    (
        "bump",
        r#"struct node x[4], y[4]; int n = rnd() & 3; memset(x, 0, sizeof x); for (int k = 0; k <= n; k++) { x[k].id = (int)rnd(); x[k].flags = (unsigned)rnd(); x[k].weight = rnd(); x[k].small = (short)rnd(); x[k].tag = (unsigned char)rnd(); } memcpy(y, x, sizeof x); for (int k = 0; k < n; k++) { x[k].next = &x[k + 1]; y[k].next = &y[k + 1]; }int d = (int)rnd(); bump(x, d); D(bump)(y, (long)d); for (int k = 0; k < 4; k++) { CHECK(name, x[k].id, y[k].id); CHECK(name, x[k].flags, y[k].flags); CHECK(name, x[k].weight, y[k].weight); CHECK(name, x[k].tag, y[k].tag); }"#,
    ),
    (
        "walk_twice",
        r#"struct node x[4], y[4]; int n = rnd() & 3; memset(x, 0, sizeof x); for (int k = 0; k <= n; k++) { x[k].id = (int)rnd(); x[k].flags = (unsigned)rnd(); x[k].weight = rnd(); x[k].small = (short)rnd(); x[k].tag = (unsigned char)rnd(); } memcpy(y, x, sizeof x); for (int k = 0; k < n; k++) { x[k].next = &x[k + 1]; y[k].next = &y[k + 1]; }CHECK(name, walk_twice(x), D(walk_twice)(y)); for (int k = 0; k < 4; k++) { CHECK(name, x[k].id, y[k].id); CHECK(name, x[k].flags, y[k].flags); CHECK(name, x[k].weight, y[k].weight); CHECK(name, x[k].tag, y[k].tag); }"#,
    ),
    (
        "vec_sum",
        r#"int n = 1 + (rnd() & 15); for (int k = 0; k < 16; k++) { a1[k] = a2[k] = rnd(); i1[k] = i2[k] = (int)rnd(); h[k] = (short)rnd(); } struct vec v = { a1, n - 1, n }, w = { a2, n - 1, n };CHECK(name, vec_sum(&v), D(vec_sum)(&w));"#,
    ),
    (
        "push",
        r#"int n = 1 + (rnd() & 15); for (int k = 0; k < 16; k++) { a1[k] = a2[k] = rnd(); i1[k] = i2[k] = (int)rnd(); h[k] = (short)rnd(); } struct vec v = { a1, n - 1, n }, w = { a2, n - 1, n };long z = rnd(); CHECK(name, push(&v, z), (int)D(push)(&w, z)); CHECK(name, v.len, w.len); CHECK(name, memcmp(a1, a2, sizeof a1), 0);"#,
    ),
    (
        "third",
        r#"int n = 1 + (rnd() & 15); for (int k = 0; k < 16; k++) { a1[k] = a2[k] = rnd(); i1[k] = i2[k] = (int)rnd(); h[k] = (short)rnd(); }CHECK(name, third(a1), D(third)(a2));"#,
    ),
    (
        "keep",
        r#"a1[0] = a2[0] = rnd(); long a = rnd(), b = rnd(); long d = rnd(), e = rnd(); CHECK(name, keep(a1, a, b, d, e), D(keep)(a2, a, b, d, e)); CHECK(name, a1[0], a2[0]);"#,
    ),
    (
        "relayed",
        r#"a1[0] = a2[0] = rnd(); long a = rnd(), b = rnd(); CHECK(name, relayed(a1, a), D(relayed)(a2, a)); CHECK(name, a1[0], a2[0]);"#,
    ),
    (
        "counted",
        r#"a1[0] = a2[0] = rnd(); long a = rnd(), b = rnd(); CHECK(name, counted(a1, a), D(counted)(a2, a)); CHECK(name, a1[0], a2[0]);"#,
    ),
    (
        "then_scale",
        r#"a1[0] = a2[0] = rnd(); long a = rnd(), b = rnd(); CHECK(name, then_scale(a1, a, b), D(then_scale)(a2, a, b)); CHECK(name, a1[0], a2[0]);"#,
    ),
    (
        "last_scale",
        r#"a1[0] = a2[0] = rnd(); long a = rnd(), b = rnd(); CHECK(name, last_scale(a1, a, b), D(last_scale)(a2, a, b)); CHECK(name, a1[0], a2[0]);"#,
    ),
    (
        "signed_bytes",
        r#"for (int k = 0; k < 16; k++) s1[k] = s2[k] = (char)rnd(); long n = rnd(); CHECK(name, signed_bytes((void *)s1, n), D(signed_bytes)(s2, n));"#,
    ),
    (
        "unsigned_bytes",
        r#"for (int k = 0; k < 16; k++) s1[k] = s2[k] = (char)rnd(); long n = rnd(); CHECK(name, unsigned_bytes((void *)s1, n), D(unsigned_bytes)(s2, n));"#,
    ),
    (
        "widen",
        r#"long a = rnd(), b = rnd(); CHECK(name, widen(a, b), D(widen)(a, b));"#,
    ),
];

/// gcc settings, and what plain `char` is for clang: the output must not depend on
/// it. `-O2` turns on `-fipa-ra`, which keeps values in registers that a call may
/// change by the calling convention.
const BUILDS: &[(&[&str], &str)] = &[
    (&["-O0"], "-funsigned-char"),
    (&["-O1"], "-fsigned-char"),
    (&["-O2"], "-funsigned-char"),
];

/// Cross compilers: how many functions of a build may be left out as not lifted.
const CROSS_SKIPPED: &[(&str, usize)] = &[("aarch64", 12), ("riscv64", 4)];

/// Differences that are known (see TODO.md): CPU, optimization, function.
/// `walk` has instructions that are not lifted, so what it changes is unknown.
const KNOWN: &[(&str, &str, &str)] = &[("aarch64", "-O2", "walk_twice")];

fn available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
}

fn run(command: &mut Command) -> String {
    let out = command.output().expect("cannot run");
    assert!(
        out.status.success(),
        "{command:?}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn recompiled_functions_behave_like_the_originals() {
    let linux = cfg!(all(target_os = "linux", target_arch = "x86_64"));
    let cross = std::env::var("BUNKAI_EQUIV_CC")
        .ok()
        .filter(|c| !c.is_empty());
    let cc = cross.as_deref().unwrap_or("gcc");
    if !linux || bunkai_llvm::opt::backend().is_none() || !available(cc) || !available("clang") {
        // asking for a CPU and testing nothing would look like success
        assert!(cross.is_none(), "cannot test with {cc} here");
        return;
    }
    let cpu = cc.split('-').next().unwrap_or(cc);
    let may_skip = match &cross {
        Some(_) => CROSS_SKIPPED.iter().find(|c| c.0 == cpu).map_or(0, |c| c.1),
        None => 3,
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/equiv");
    for (k, (flags, char_flag)) in BUILDS.iter().enumerate() {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("equiv-{cpu}{k}"));
        std::fs::create_dir_all(&dir).unwrap();
        for file in ["funcs.c", "driver.c"] {
            std::fs::copy(source.join(file), dir.join(file)).unwrap();
        }
        std::fs::write(
            dir.join("orig.c"),
            "#include \"funcs.c\"\nint main(void) { return 0; }\n",
        )
        .unwrap();
        run(Command::new(cc)
            .args(*flags)
            .args(["-fno-inline", "-fno-pie", "-no-pie"])
            // CET landing pads are x86 only
            .args(cross.is_none().then_some("-fcf-protection=full"))
            .args(["orig.c", "-o", "orig"])
            .current_dir(&dir));

        let mut tests = String::new();
        let mut objects = vec![];
        let mut skipped = vec![];
        for (name, body) in CASES {
            let c = run(Command::new(env!("CARGO_BIN_EXE_bunkai"))
                .args(["decompile", "orig", name, "--standalone"])
                .current_dir(&dir));
            // jump tables and some instructions are not lifted yet
            if c.contains("__bunkai_unlifted") || c.contains("__bunkai_indirect_jump") {
                skipped.push(*name);
                continue;
            }
            std::fs::write(dir.join(format!("{name}.d.c")), c).unwrap();
            run(Command::new("clang")
                .args([
                    "-std=gnu11",
                    "-O1",
                    "-w",
                    char_flag,
                    "-c",
                    &format!("-D{name}=d_{name}"),
                ])
                .args([&format!("{name}.d.c"), "-o", &format!("{name}.o")])
                .current_dir(&dir));
            objects.push(format!("{name}.o"));
            tests.push_str(&format!(
                "extern long d_{name}();\n{{ const char *name = \"{name}\"; TEST(\"{name}\", {body}); }}\n"
            ));
        }
        assert!(
            skipped.len() <= may_skip,
            "{flags:?}: not lifted: {skipped:?}"
        );
        std::fs::write(dir.join("tests.inc"), tests).unwrap();
        run(Command::new("clang")
            .args(["-std=gnu11", "-O1", "-w", "-fno-pie", "-no-pie", "driver.c"])
            .args(&objects)
            .args(["-o", "driver"])
            .current_dir(&dir));
        let out = run(&mut Command::new(dir.join("driver")));
        assert!(out.contains(" functions differ"), "{flags:?}:\n{out}");
        let unexpected: Vec<&str> = out
            .lines()
            .filter(|l| l.starts_with("DIFF "))
            .filter(|l| {
                let name = l.split_whitespace().nth(1).unwrap_or_default();
                !KNOWN.contains(&(cpu, flags[0], name))
            })
            .collect();
        assert!(unexpected.is_empty(), "{flags:?}:\n{out}");
    }
}
