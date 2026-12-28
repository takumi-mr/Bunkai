//! The decompiled C, compiled again, does what the original functions do.
//!
//! Needs x86-64 Linux with gcc, clang and LLVM's `opt`; skipped elsewhere.
//! `BUNKAI_EQUIV_CC=aarch64-linux-gnu-gcc` (or the RISC-V one) builds the originals
//! for that CPU instead; the decompiled C is built and run for x86-64 all the same
//! (`task docker:equiv` runs all three).
//! Each build of `equiv/funcs.c` shares one analysis. Clang still compiles each
//! standalone function separately, and `equiv/driver.c` compares both versions
//! on the same random inputs.

use bunkai_service::decompile;
use rayon::prelude::*;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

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
        "body_step",
        r#"struct body x = { (int)rnd(), (float)fp_input(it), fp_input(it + 1), fp_input(it + 2), (float)fp_input(it + 3), (float)fp_input(it + 4) }, y = x, ox, oy; memset(&ox, 0, sizeof ox); memset(&oy, 0, sizeof oy); int n = (int)(rnd() & 63); CHECK(name, body_step(&x, &ox, n), D(body_step)(&y, &oy, (long)n)); CHECK(name, memcmp(&x, &y, sizeof x), 0); CHECK(name, memcmp(&ox, &oy, sizeof ox), 0);"#,
    ),
    (
        "big_frame",
        r#"int n = rnd() & 31; for (int k = 0; k < n; k++) s1[k] = "abcdefghiou xyz"[rnd() & 14]; s1[n] = 0; long a = rnd(); CHECK(name, big_frame(s1, a), D(big_frame)(s1, a));"#,
    ),
    (
        "message",
        r#"long a = rnd(); CHECK(name, strcmp(message(a), (const char *)D(message)(a)), 0);"#,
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
    (
        "bits",
        r#"long a = it % 7 ? rnd() : 0, b = it % 5 ? rnd() : 0; CHECK(name, bits(a, b), D(bits)(a, b));"#,
    ),
    (
        "ld_trunc",
        r#"long a = rnd(), b = rnd(); CHECK(name, ld_trunc(a, b), D(ld_trunc)(a, b));"#,
    ),
    (
        "kept_for_import",
        r#"memset(s1, 0, sizeof s1); memset(s2, 0, sizeof s2); CHECK(name, kept_for_import(s1, "kept"), D(kept_for_import)(s2, "kept")); CHECK(name, memcmp(s1, s2, sizeof s1), 0);"#,
    ),
    (
        "kept_for_unknown",
        r#"for (int k = 0; k < 8; k++) s1[k] = s2[k] = (char)rnd(); long n = rnd(); CHECK(name, kept_for_unknown((void *)s1, n), D(kept_for_unknown)(s2, n)); CHECK(name, memcmp(s1, s2, 8), 0);"#,
    ),
    ("sys_pid", r#"CHECK(name, sys_pid(), D(sys_pid)());"#),
    (
        "sys_close",
        r#"long fd = rnd() & 0xffff; CHECK(name, sys_close(fd), D(sys_close)(fd));"#,
    ),
    (
        "kept_over_syscall",
        r#"long a = rnd(), b = rnd(); CHECK(name, kept_over_syscall(a, b), D(kept_over_syscall)(a, b));"#,
    ),
    (
        "kept_for_pointer",
        r#"long a = rnd(); CHECK(name, kept_for_pointer(a, scale), D(kept_for_pointer)(a, scale));"#,
    ),
];

/// Cases that every compiler and optimization level must lift and compare.
/// Recompiled C takes the aggregate's integer register slots as separate words.
/// Floating-point results go through memory to check fractions and signed zero.
const REQUIRED_CASES: &[(&str, &str)] = &[
    (
        "tl_step",
        r#"long a = rnd(); int n = (int)rnd(), c = tl_count; char t[16]; long p = tl_pair[1]; memcpy(t, tl_text, 16);
           long x = tl_step(a, n); tl_count = c; memcpy(tl_text, t, 16); tl_pair[1] = p;
           CHECK(name, x, D(tl_step)(a, n)); CHECK(name, tl_count, c + (short)a);"#,
    ),
    (
        "two_parts",
        r#"long a = rnd(), r1 = 1, r2 = 1; int l1 = 2, l2 = 2; CHECK(name, two_parts(a, &l1, &r1), D(two_parts)(a, &l2, &r2)); CHECK(name, r1, r2); CHECK(name, l1, l2);"#,
    ),
    (
        "frame_pieces",
        r#"long a = it % 5 ? rnd() : 0, b = it % 3 ? rnd() : 0; CHECK(name, frame_pieces(a, b), D(frame_pieces)(a, b));"#,
    ),
    (
        "tally_init",
        r#"long v[5], w[5]; memset(v, 7, sizeof v); memset(w, 7, sizeof w); long n = (short)rnd(); tally_init((void *)v, n); D(tally_init)(w, n); CHECK(name, memcmp(v, w, sizeof v), 0);"#,
    ),
    (
        "tally_add",
        r#"long v[5], w[5]; for (int k = 0; k < 5; k++) v[k] = w[k] = rnd() & 0xffffffffffff; long n = (short)rnd(); CHECK(name, tally_add((void *)v, n), D(tally_add)(w, n)); CHECK(name, memcmp(v, w, sizeof v), 0);"#,
    ),
    (
        "tally_up",
        r#"long a = rnd(); long n = (short)rnd(); CHECK(name, tally_up(a, n), D(tally_up)(a, n));"#,
    ),
    (
        "ring_put",
        r#"long v[8], w[8]; for (int k = 0; k < 8; k++) v[k] = w[k] = rnd() & 0xffffffffff; long i = rnd() & 0xffff, n = (short)rnd(); ring_put((void *)v, i, n); D(ring_put)(w, i, n); CHECK(name, memcmp(v, w, sizeof v), 0);"#,
    ),
    (
        "ring_get",
        r#"long v[8], w[8]; for (int k = 0; k < 8; k++) v[k] = w[k] = rnd() & 0xffffffffff; long i = rnd() & 0xffff; CHECK(name, ring_get((void *)v, i), D(ring_get)(w, i));"#,
    ),
    (
        "ring_scan",
        r#"long v[8], w[8]; for (int k = 0; k < 8; k++) v[k] = w[k] = rnd() & 0xffffffffff; long n = it % 7; CHECK(name, ring_scan((void *)v, n), D(ring_scan)(w, n)); CHECK(name, memcmp(v, w, sizeof v), 0);"#,
    ),
    (
        "udiv_long",
        r#"long a = rnd(); CHECK(name, udiv_long(a), D(udiv_long)(a));"#,
    ),
    (
        "sdiv_long",
        r#"long a = rnd(); CHECK(name, sdiv_long(a), D(sdiv_long)(a));"#,
    ),
    (
        "umod_long",
        r#"long a = rnd(); CHECK(name, umod_long(a), D(umod_long)(a));"#,
    ),
    (
        "smod_long",
        r#"long a = rnd(); CHECK(name, smod_long(a), D(smod_long)(a));"#,
    ),
    (
        "record_copy",
        r#"struct record a[2], b[2]; for (int k = 0; k < sizeof a / 8; k++) ((long *)a)[k] = ((long *)b)[k] = rnd(); long n = (int)rnd(); record_copy(a, a + 1, n); D(record_copy)(b, b + 1, n); CHECK(name, memcmp(a, b, sizeof a), 0);"#,
    ),
    (
        "record_clear",
        r#"struct record a[2], b[2]; for (int k = 0; k < sizeof a / 8; k++) ((long *)a)[k] = ((long *)b)[k] = rnd(); record_clear(a, a[1].id); D(record_clear)(b, a[1].id); CHECK(name, memcmp(a, b, sizeof a), 0);"#,
    ),
    (
        "record_pairs",
        r#"struct record a[2], b[2]; for (int k = 0; k < sizeof a / 8; k++) ((long *)a)[k] = ((long *)b)[k] = rnd(); record_pairs(a, a + 1, a[0].tail[3], a[0].tail[4], (long)(int)a[1].tail[3], (long)(int)a[1].tail[4]); D(record_pairs)(b, b + 1, a[0].tail[3], a[0].tail[4], (long)(int)a[1].tail[3], (long)(int)a[1].tail[4]); CHECK(name, memcmp(a, b, sizeof a), 0);"#,
    ),
    (
        "record_swap",
        r#"struct record a[2], b[2]; for (int k = 0; k < sizeof a / 8; k++) ((long *)a)[k] = ((long *)b)[k] = rnd(); long n = rnd(); CHECK(name, record_swap(a, n), D(record_swap)(b, n)); CHECK(name, memcmp(a, b, sizeof a), 0);"#,
    ),
    (
        "words_down",
        r#"struct record a[2], b[2]; for (int k = 0; k < sizeof a / 8; k++) ((long *)a)[k] = ((long *)b)[k] = rnd(); words_down((long *)a); D(words_down)((long *)b); CHECK(name, memcmp(a, b, sizeof a), 0);"#,
    ),
    (
        "held_sum",
        r#"struct held a[2], b[2]; long m[2][2][16]; for (int k = 0; k < 32; k++) m[0][0][k] = m[1][0][k] = rnd() | 0x0101010101010101; ((char *)m)[79] = ((char *)m)[207] = ((char *)m)[335] = ((char *)m)[463] = 0; for (int j = 0; j < 2; j++) for (int i = 0; i < 2; i++) { long *w = m[j][i]; (j ? b : a)[i] = (struct held){m[0][i][0], (unsigned char *)(w + 8), (int *)(w + 2), (unsigned *)(w + 4), i ? 0 : (j ? b : a) + 1, (short *)(w + 6), (signed char *)(w + 10), w + 12}; } long n = rnd(); CHECK(name, held_sum(a, n), D(held_sum)(b, n));"#,
    ),
    (
        "held_globals",
        r#"struct held a[2], b[2]; long m[2][2][16]; for (int k = 0; k < 32; k++) m[0][0][k] = m[1][0][k] = rnd() | 0x0101010101010101; ((char *)m)[79] = ((char *)m)[207] = ((char *)m)[335] = ((char *)m)[463] = 0; for (int j = 0; j < 2; j++) for (int i = 0; i < 2; i++) { long *w = m[j][i]; (j ? b : a)[i] = (struct held){m[0][i][0], (unsigned char *)(w + 8), (int *)(w + 2), (unsigned *)(w + 4), i ? 0 : (j ? b : a) + 1, (short *)(w + 6), (signed char *)(w + 10), w + 12}; } long n = rnd(); held_first = a; held_now = a[0].text; held_counts = a[1].counts; long x = held_globals(n); CHECK(name, held_first == a + 1 && held_now == a[0].text + 1 && held_counts == a[1].counts + 1, 1); held_first = b; held_now = b[0].text; held_counts = b[1].counts; CHECK(name, x, D(held_globals)(n)); CHECK(name, held_first == b + 1 && held_now == b[0].text + 1 && held_counts == b[1].counts + 1, 1); CHECK(name, a[1].id, b[1].id); CHECK(name, memcmp(m[0], m[1], sizeof m[0]), 0);"#,
    ),
    (
        "held_text",
        r#"struct held a[2], b[2]; long m[2][2][16]; for (int k = 0; k < 32; k++) m[0][0][k] = m[1][0][k] = rnd() | 0x0101010101010101; ((char *)m)[79] = ((char *)m)[207] = ((char *)m)[335] = ((char *)m)[463] = 0; for (int j = 0; j < 2; j++) for (int i = 0; i < 2; i++) { long *w = m[j][i]; (j ? b : a)[i] = (struct held){m[0][i][0], (unsigned char *)(w + 8), (int *)(w + 2), (unsigned *)(w + 4), i ? 0 : (j ? b : a) + 1, (short *)(w + 6), (signed char *)(w + 10), w + 12}; } long n = rnd(); CHECK(name, held_text(a, n), D(held_text)(b, n));"#,
    ),
    (
        "held_set",
        r#"struct held a[2], b[2]; long m[2][2][16]; for (int k = 0; k < 32; k++) m[0][0][k] = m[1][0][k] = rnd() | 0x0101010101010101; ((char *)m)[79] = ((char *)m)[207] = ((char *)m)[335] = ((char *)m)[463] = 0; for (int j = 0; j < 2; j++) for (int i = 0; i < 2; i++) { long *w = m[j][i]; (j ? b : a)[i] = (struct held){m[0][i][0], (unsigned char *)(w + 8), (int *)(w + 2), (unsigned *)(w + 4), i ? 0 : (j ? b : a) + 1, (short *)(w + 6), (signed char *)(w + 10), w + 12}; } long n = rnd(); held_set(a, n); D(held_set)(b, n); CHECK(name, memcmp(m[0], m[1], sizeof m[0]), 0); CHECK(name, a[0].longs - m[0][0], b[0].longs - m[1][0]); CHECK(name, a[1].text - (unsigned char *)m[0], b[1].text - (unsigned char *)m[1]);"#,
    ),
    (
        "held_walk",
        r#"struct held a[2], b[2]; long m[2][2][16]; for (int k = 0; k < 32; k++) m[0][0][k] = m[1][0][k] = rnd() | 0x0101010101010101; ((char *)m)[79] = ((char *)m)[207] = ((char *)m)[335] = ((char *)m)[463] = 0; for (int j = 0; j < 2; j++) for (int i = 0; i < 2; i++) { long *w = m[j][i]; (j ? b : a)[i] = (struct held){m[0][i][0], (unsigned char *)(w + 8), (int *)(w + 2), (unsigned *)(w + 4), i ? 0 : (j ? b : a) + 1, (short *)(w + 6), (signed char *)(w + 10), w + 12}; } long n = rnd() & 1 ? a[0].id : rnd(); CHECK(name, held_walk(a, n), D(held_walk)(b, n)); CHECK(name, memcmp(m[0], m[1], sizeof m[0]), 0); CHECK(name, a[0].counts - (int *)m[0], b[0].counts - (int *)m[1]);"#,
    ),
    (
        "parts_bits",
        r#"struct parts a[2], b[2]; for (int k = 0; k < sizeof a / 4; k++) ((int *)a)[k] = ((int *)b)[k] = rnd(); long n = rnd(); CHECK(name, parts_bits(a, n), D(parts_bits)(b, n)); CHECK(name, memcmp(a, b, sizeof a), 0);"#,
    ),
    (
        "parts_bytes",
        r#"struct parts a[2], b[2]; for (int k = 0; k < sizeof a / 4; k++) ((int *)a)[k] = ((int *)b)[k] = rnd(); long n = rnd(); CHECK(name, parts_bytes(a, n), D(parts_bytes)(b, n)); CHECK(name, memcmp(a, b, sizeof a), 0);"#,
    ),
    (
        "parts_reset",
        r#"struct parts a[2], b[2]; for (int k = 0; k < sizeof a / 4; k++) ((int *)a)[k] = ((int *)b)[k] = rnd(); long n = (int)rnd(); CHECK(name, parts_reset(a, a + 1, n), D(parts_reset)(b, b + 1, n)); CHECK(name, memcmp(a, b, sizeof a), 0);"#,
    ),
    (
        "frame_chosen",
        r#"long n = rnd(), k = rnd(); CHECK(name, frame_chosen(n, k), D(frame_chosen)(n, k));"#,
    ),
    (
        "small_divs",
        r#"long a = rnd(); CHECK(name, small_divs(a), D(small_divs)(a));"#,
    ),
    (
        "small_signs",
        r#"long a = rnd(), b = rnd(); CHECK(name, small_signs(a, b), D(small_signs)(a, b));"#,
    ),
    (
        "hashes",
        r#"long a = (int)rnd(), b = rnd(); CHECK(name, hashes(a, b), (unsigned)D(hashes)(a, b));"#,
    ),
    (
        "udiv_int",
        r#"long a = (int)rnd(); CHECK(name, udiv_int(a), D(udiv_int)(a));"#,
    ),
    (
        "sdiv_int",
        r#"long a = (int)rnd(); CHECK(name, sdiv_int(a), D(sdiv_int)(a));"#,
    ),
    (
        "umod_int",
        r#"long a = (int)rnd(); CHECK(name, umod_int(a), D(umod_int)(a));"#,
    ),
    (
        "smod_int",
        r#"long a = (int)rnd(); CHECK(name, smod_int(a), D(smod_int)(a));"#,
    ),
    (
        "by_powers",
        r#"long a = rnd(), b = (int)rnd(); CHECK(name, by_powers(a, b), D(by_powers)(a, b));"#,
    ),
    (
        "digits",
        r#"unsigned char p[32] = {0}, q[32] = {0}; long a = rnd(), b = (int)rnd(); CHECK(name, digits(p, a, b), D(digits)(q, a, b)); CHECK(name, memcmp(p, q, 32), 0);"#,
    ),
    (
        "count_up",
        r#"int v[8], w[8]; for (int k = 0; k < 8; k++) v[k] = w[k] = (short)rnd(); int n = rnd() & 7; count_up(v, n); D(count_up)(w, n); CHECK(name, memcmp(v, w, sizeof v), 0);"#,
    ),
    (
        "frame_array",
        r#"long a = it % 5 ? rnd() : 0; int n = (int)rnd(); CHECK(name, frame_array(a, n), D(frame_array)(a, n));"#,
    ),
    (
        "day_of",
        r#"long t = rnd() & 0xffffffffff; CHECK(name, day_of(t), D(day_of)(t));"#,
    ),
    (
        "seconds_of",
        r#"int y = rnd() & 255, m = rnd() & 15, d = rnd() & 31; CHECK(name, seconds_of(y, m, d), D(seconds_of)(y, m, d));"#,
    ),
    (
        "hour_of",
        r#"long t = rnd() & 0xffffffffff; CHECK(name, hour_of(t), D(hour_of)(t));"#,
    ),
    (
        "row_sum",
        r#"struct row r[9]; for (int k = 0; k < 9; k++) { r[k].a = (int)rnd() >> 8; r[k].b = (int)rnd(); r[k].d = (short)rnd(); r[k].f = (int)rnd(); }
           int n = rnd() & 7; CHECK(name, row_sum(r, n), D(row_sum)(r, n));"#,
    ),
    (
        "row_swap",
        r#"static struct row r[8], q[8]; for (unsigned k = 0; k < sizeof r; k++) ((char *)r)[k] = ((char *)q)[k] = (char)rnd();
           long i = rnd() & 7, j = rnd() & 7; row_swap(r, i, j); D(row_swap)(q, i, j); CHECK(name, memcmp(r, q, sizeof r), 0);"#,
    ),
    (
        "row_find",
        r#"struct row r[8]; for (int k = 0; k < 8; k++) r[k].b = (int)(rnd() & 7);
           int n = rnd() & 7, b = rnd() & 7; CHECK(name, (long)row_find(r, n, b), (long)D(row_find)(r, n, b));"#,
    ),
    (
        "table_sum",
        r#"long a = rnd(), b = rnd(); int n = (int)rnd(); fill_tables(b); long x = table_sum(a, n);
           fill_tables(b); CHECK(name, x, D(table_sum)(a, n));"#,
    ),
    (
        "fill_tables",
        r#"long a = rnd(); static char t1[sizeof syntax_bits + sizeof entries], t2[sizeof t1];
           fill_tables(a); memcpy(t1, syntax_bits, sizeof syntax_bits); memcpy(t1 + sizeof syntax_bits, entries, sizeof entries);
           memset(syntax_bits, 0, sizeof syntax_bits); D(fill_tables)(a);
           memcpy(t2, syntax_bits, sizeof syntax_bits); memcpy(t2 + sizeof syntax_bits, entries, sizeof entries);
           CHECK(name, memcmp(t1, t2, sizeof t1), 0);"#,
    ),
    (
        "va_text",
        r#"long a = rnd(); double x = fp_input(it);
           int r = va_text(s1, "%ld %g %d %s %ld %g %d", a, x, 7, "text", a + 1, x + 1, it);
           CHECK(name, r, ((int (*)(char *, const char *, ...))d_va_text)(s2, "%ld %g %d %s %ld %g %d", a, x, 7, "text", a + 1, x + 1, it));
           CHECK(name, strcmp(s1, s2), 0);"#,
    ),
    (
        "va_twice",
        r#"long a = rnd(); long r = va_twice(s1, 1, "%ld:%s", a, "abc");
           CHECK(name, r, ((long (*)(char *, int, const char *, ...))d_va_twice)(s2, 1, "%ld:%s", a, "abc"));
           CHECK(name, strcmp(s1, s2), 0);"#,
    ),
    (
        "va_calls",
        r#"long a = rnd(); double x = fp_input(it); CHECK(name, va_calls(s1, a, x), ((long (*)(char *, long, double))d_va_calls)(s2, a, x));
           CHECK(name, strcmp(s1, s2), 0);"#,
    ),
    (
        "atomics",
        r#"int p1 = (int)rnd(), p2 = p1, a = (int)rnd(); long q1 = rnd(), q2 = q1, b = rnd();
           CHECK(name, atomics(&p1, &q1, a, b), D(atomics)(&p2, &q2, (long)a, b));
           CHECK(name, p1, p2); CHECK(name, q1, q2);"#,
    ),
    (
        "select_ops",
        r#"long a = rnd(), b = rnd(), c = rnd() >> (it & 63); CHECK(name, select_ops(a, b, c), D(select_ops)(a, b, (long)(int)c));"#,
    ),
    (
        "masks",
        r#"long a = rnd(), b = rnd(), c = rnd(), d = rnd(); CHECK(name, masks(a, b, c, d), D(masks)(a, b, (long)(int)c, (long)(int)d));"#,
    ),
    (
        "word_div",
        r#"long a = rnd(), b = rnd() >> (it & 31), c = rnd(); CHECK(name, word_div(a, b, c), D(word_div)(a, b, c));"#,
    ),
    (
        "wide_sub",
        r#"uint64_t al = rnd(), ah = rnd(), bl = rnd(), bh = rnd(), lhs[4] = {0}, rhs[4] = {0};
       wide_sub(((unsigned __int128)ah << 64) | al, ((unsigned __int128)bh << 64) | bl, lhs);
       D(wide_sub)(al, ah, bl, bh, rhs);
       CHECK(name, memcmp(lhs, rhs, sizeof lhs), 0);"#,
    ),
    (
        "load_pair",
        r#"long in[4] = { 0, rnd(), rnd(), rnd() }; in[0] = (long)in; CHECK(name, load_pair(in), D(load_pair)(in));"#,
    ),
    (
        "wide_compare",
        r#"long ah = rnd(), al = rnd(), bh = it & 1 ? ah : rnd(), bl = it & 2 ? al : rnd();
           CHECK(name, wide_compare(ah, al, bh, bl), D(wide_compare)(ah, al, bh, bl));"#,
    ),
    (
        "checked",
        r#"long a = rnd() >> (it & 63), b = rnd() >> (it * 7 & 63), c = rnd() >> (it * 3 & 63), d = rnd() >> (it * 5 & 63);
           CHECK(name, checked(a, b, c, d), D(checked)((long)(int)a, (long)(int)b, c, d));"#,
    ),
    (
        "float32_ops",
        r#"float in[3] = { fp_input(it), fp_input(it + 1), fp_input(it + 2) };
           float lhs = 0, rhs = 0;
           if (in[2] == 0) in[2] = 1;
           float32_ops(&lhs, &in[0], &in[1], &in[2]); D(float32_ops)(&rhs, &in[0], &in[1], &in[2]);
           CHECK(name, memcmp(&lhs, &rhs, sizeof lhs), 0);"#,
    ),
    (
        "float64_ops",
        r#"double in[3] = { fp_input(it), fp_input(it + 1), fp_input(it + 2) };
           double lhs = 0, rhs = 0;
           if (in[2] == 0) in[2] = 1;
           float64_ops(&lhs, &in[0], &in[1], &in[2]); D(float64_ops)(&rhs, &in[0], &in[1], &in[2]);
           CHECK(name, memcmp(&lhs, &rhs, sizeof lhs), 0);"#,
    ),
    (
        "wide_mul",
        r#"uint64_t a = rnd(), b = rnd(), lhs[2] = {0}, rhs[2] = {0};
           wide_mul(a, b, lhs); D(wide_mul)(a, b, rhs);
           CHECK(name, lhs[0], rhs[0]); CHECK(name, lhs[1], rhs[1]);"#,
    ),
    (
        "pair_score",
        r#"struct value_pair value = { (uint64_t)rnd(), (uint64_t)rnd() }; uint64_t key = rnd();
           CHECK(name, pair_score(value, key), D(pair_score)(value.first, value.second, key));"#,
    ),
    (
        "wide_add",
        r#"uint64_t al = it & 1 ? UINT64_MAX : (uint64_t)rnd(), ah = rnd();
       uint64_t bl = it & 1 ? ((uint64_t)rnd() | 1) : (uint64_t)rnd(), bh = rnd();
       uint64_t lhs[2] = {0}, rhs[2] = {0};
       wide_add(((unsigned __int128)ah << 64) | al, ((unsigned __int128)bh << 64) | bl, lhs);
       D(wide_add)(al, ah, bl, bh, rhs);
       CHECK(name, lhs[0], rhs[0]); CHECK(name, lhs[1], rhs[1]);"#,
    ),
    (
        "list_relabel",
        r#"struct node x[6], y[6]; int n = it % 6;
       for (int k = 0; k < 6; k++) { x[k] = (struct node){ (int)(rnd() % 99), 0, (long)(rnd() % 1000), k < n ? &x[k + 1] : 0, 0, 0 }; y[k] = x[k]; y[k].next = k < n ? &y[k + 1] : 0; }
       CHECK(name, list_relabel(x, 300), D(list_relabel)(y, 300L));
       for (int k = 0; k < 6; k++) CHECK(name, x[k].weight, y[k].weight);"#,
    ),
    (
        "by_pointer",
        r#"struct shape s = { it & 1 ? shape_box : shape_disc, shape_mix, shape_none, shape_put, (double)(rnd() % 100) / 4, (double)(rnd() % 100) / 8 };
       double k = (double)(rnd() % 1000) / 16 - 20;
       double (*d)(const void *, double) = (double (*)(const void *, double))d_by_pointer;
       CHECK(name, by_pointer(&s, k) * 1024, d(&s, k) * 1024);"#,
    ),
    (
        "by_pointer_single",
        r#"struct shape s = { shape_box, it & 1 ? shape_mix : shape_first, shape_none, shape_put, 1, 2 };
       float v[8]; for (int k = 0; k < 8; k++) v[k] = (float)(rnd() % 1000) / 8;
       float (*d)(const void *, const float *, long) = (float (*)(const void *, const float *, long))d_by_pointer_single;
       CHECK(name, by_pointer_single(&s, v, it % 9) * 1024, d(&s, v, it % 9) * 1024);"#,
    ),
    (
        "by_pointer_put",
        r#"struct shape s = { it & 1 ? shape_box : shape_disc, shape_mix, shape_none, shape_put, (double)(rnd() % 10) / 4, (double)(rnd() % 10) / 8 };
       double in[2] = { (double)(rnd() % 100) / 8, (double)(rnd() % 100) / 4 }, x[2], y[2];
       by_pointer_put(&s, x, in); ((void (*)(const void *, double *, const double *))d_by_pointer_put)(&s, y, in);
       CHECK(name, x[0] * 1024, y[0] * 1024); CHECK(name, x[1] * 1024, y[1] * 1024);"#,
    ),
    (
        "char_classes",
        r#"for (int k = 0; k < 64; k++) s1[k] = (char)rnd();
       CHECK(name, char_classes((unsigned char *)s1, it % 64), D(char_classes)(s1, (long)(it % 64)));"#,
    ),
    (
        "word_length",
        r#"for (int k = 0; k < 64; k++) s1[k] = (char)(rnd() % 6 ? 'a' + rnd() % 26 : 1 + rnd() % 40);
       s1[60] = 0; s1[61] = 'a'; s1[62] = 'a'; s1[63] = 0;
       CHECK(name, word_length((unsigned char *)s1), D(word_length)(s1));"#,
    ),
    (
        "other_case",
        r#"for (int k = 0; k < 64; k++) s1[k] = (char)rnd();
       CHECK(name, other_case((unsigned char *)a1, (unsigned char *)s1, it % 64), D(other_case)(a2, s1, (long)(it % 64)));
       CHECK(name, memcmp(a1, a2, (size_t)(it % 64)) != 0, 0);"#,
    ),
];

/// Functions of x86-64 only. The input holds two vectors of integers, then two of `float` and
/// three of `double`; the output is compared as bytes.
const X86_CASES: &[(&str, &str)] = &[
    (
        // the steps of `va_arg` are in the code, which read the `va_list` of x86-64
        "va_total",
        r#"long a = rnd(), b = rnd(); int n = 9;
           long (*d)(int, ...) = (long (*)(int, ...))d_va_total;
           CHECK(name, va_total(n, a, b, 3L, a ^ b, 5L, 6L, a - b, 8L, b), d(n, a, b, 3L, a ^ b, 5L, 6L, a - b, 8L, b));
           CHECK(name, va_total(2, a, b), d(2, a, b));"#,
    ),
    (
        "va_mean",
        r#"double x = fp_input(it), y = fp_input(it + 1);
           double (*d)(int, ...) = (double (*)(int, ...))d_va_mean;
           CHECK(name, va_mean(10, x, 1, y, 2, x, 3, y, 4, x, 5, y, 6, x, 7, y, 8, x, 9, y, 10) * 64, d(10, x, 1, y, 2, x, 3, y, 4, x, 5, y, 6, x, 7, y, 8, x, 9, y, 10) * 64);"#,
    ),
    ("vec_add", VEC),
    ("vec_mul", VEC),
    ("vec_cmp", VEC),
    ("vec_pack", VEC),
    ("vec_float", VEC),
    ("vec_convert", VEC),
    (
        "vec_shift",
        r#"VEC_INPUT; vec_shift(v1, in, it % 70); D(vec_shift)(v2, in, (long)(it % 70)); CHECK(name, memcmp(v1, v2, sizeof v1), 0);"#,
    ),
    (
        "vec_sse4",
        r#"if (__builtin_cpu_supports("sse4.2")) { VEC_INPUT; CHECK(name, vec_sse4(v1, in), D(vec_sse4)(v2, in)); CHECK(name, memcmp(v1, v2, sizeof v1), 0); }"#,
    ),
    (
        "vec_vex",
        r#"if (__builtin_cpu_supports("fma") && __builtin_cpu_supports("bmi2")) { VEC_INPUT; /* the sign of a NaN is not kept */ ((double *)in)[8] = 1.5; long a = rnd(), b = rnd(); CHECK(name, vec_vex(v1, in, a, b), D(vec_vex)(v2, in, a, b)); CHECK(name, memcmp(v1, v2, sizeof v1), 0); }"#,
    ),
    (
        "vec_avx2",
        r#"if (__builtin_cpu_supports("avx2")) { VEC_INPUT; CHECK(name, vec_avx2(v1, in), D(vec_avx2)(v2, in)); CHECK(name, memcmp(v1, v2, sizeof v1), 0); }"#,
    ),
    (
        "vec_avx2_cross",
        r#"if (__builtin_cpu_supports("avx2")) { VEC_INPUT; CHECK(name, vec_avx2_cross(v1, in), D(vec_avx2_cross)(v2, in)); CHECK(name, memcmp(v1, v2, sizeof v1), 0); }"#,
    ),
    (
        "vec_avx",
        r#"if (__builtin_cpu_supports("avx2")) { VEC_INPUT; CHECK(name, vec_avx(v1, in), D(vec_avx)(v2, in)); CHECK(name, memcmp(v1, v2, sizeof v1), 0); }"#,
    ),
    (
        "vec_aes",
        r#"if (__builtin_cpu_supports("aes")) { VEC_INPUT; VEC_CALL }"#,
    ),
    ("vec_sha", r#"if (HAS_SHA) { VEC_INPUT; VEC_CALL }"#),
    (
        "vec_avx2_loop",
        r#"if (__builtin_cpu_supports("avx2")) { int p[64], n = it % 65; for (int k = 0; k < 64; k++) p[k] = (int)rnd(); CHECK(name, vec_avx2_loop(p, n), D(vec_avx2_loop)(p, n)); }"#,
    ),
    (
        "ld_half",
        r#"long double x = (long double)fp_input(it) / 3, lhs = ld_half(x), rhs = ((long double (*)(long double))d_ld_half)(x);
           CHECK(name, memcmp(&lhs, &rhs, 10), 0);"#,
    ),
    (
        "ld_sum",
        r#"long a = rnd(), b = rnd(); CHECK(name, ld_sum(a, b), D(ld_sum)(a, b));"#,
    ),
    (
        "x87_ops",
        r#"long a = rnd() >> 8, b = rnd() >> 8; CHECK(name, x87_ops(a, b), D(x87_ops)(a, b));"#,
    ),
];

/// Packed operations of AArch64, which the other CPUs compute with loops.
const NEON_CASES: &[(&str, &str)] = &[
    ("neon_int", "NEON_INPUT(0); NEON_CALL"),
    ("neon_shuffle", "NEON_INPUT(0); NEON_CALL"),
    ("neon_shift", "NEON_INPUT(0); NEON_CALL"),
    ("neon_wide", "NEON_INPUT(0); NEON_CALL"),
    ("neon_float", "NEON_INPUT(1); NEON_CALL"),
    ("neon_memory", "NEON_INPUT(0); NEON_CALL"),
    ("neon_three", "NEON_INPUT(0); NEON_CALL"),
    ("sha_steps", "NEON_INPUT(0); NEON_CALL"),
    ("crc_steps", "NEON_INPUT(0); NEON_CALL"),
    ("clmul_steps", "NEON_INPUT(0); NEON_CALL"),
];

const VEC: &str = r#"VEC_INPUT; VEC_CALL"#;

/// Instructions for AES of x86-64 and AArch64.
const AES_CASES: &[(&str, &str)] = &[(
    "aes_steps",
    r#"if (__builtin_cpu_supports("aes")) { NEON_INPUT(0); NEON_CALL }"#,
)];

/// Functions with `double` / `float` parameters and results. The recompiled function takes the
/// integer parameters first.
const FLOAT_CASES: &[(&str, &str)] = &[
    (
        "fp_scale",
        r#"double x = fp_input(it), k = fp_input(it + 1);
           double lhs = fp_scale(x, k), rhs = ((double (*)(double, double))d_fp_scale)(x, k);
           CHECK(name, memcmp(&lhs, &rhs, sizeof lhs), 0);"#,
    ),
    (
        "fp_mix",
        r#"float a = fp_input(it), b = fp_input(it + 1); long n = rnd(), m = rnd();
           float lhs = fp_mix(n, a, m, b), rhs = ((float (*)(long, long, float, float))d_fp_mix)(n, m, a, b);
           CHECK(name, memcmp(&lhs, &rhs, sizeof lhs), 0);"#,
    ),
    (
        "fp_above",
        r#"double x = fp_input(it), lim = fp_input(it + 1);
           CHECK(name, fp_above(x, lim), (int)((long (*)(double, double))d_fp_above)(x, lim));"#,
    ),
    (
        "fp_poly",
        r#"double x = fp_input(it); long n = rnd();
           double lhs = fp_poly(x, n), rhs = ((double (*)(long, double))d_fp_poly)(n, x);
           CHECK(name, memcmp(&lhs, &rhs, sizeof lhs), 0);"#,
    ),
    (
        "fp_calls",
        r#"double v = fp_input(it);
           double lhs = fp_calls(v), rhs = ((double (*)(double))d_fp_calls)(v);
           CHECK(name, memcmp(&lhs, &rhs, sizeof lhs), 0);"#,
    ),
    (
        "fp_root",
        r#"double x = fp_input(it), y = fp_input(it + 1);
           double lhs = fp_root(x, y), rhs = ((double (*)(double, double))d_fp_root)(x, y);
           CHECK(name, memcmp(&lhs, &rhs, sizeof lhs), 0);"#,
    ),
    (
        "fp_rootf",
        r#"float x = fp_input(it);
           float lhs = fp_rootf(x), rhs = ((float (*)(float))d_fp_rootf)(x);
           CHECK(name, memcmp(&lhs, &rhs, sizeof lhs), 0);"#,
    ),
    (
        "cond_chain",
        r#"long a = it % 3 ? (long)(it % 23) - 11 : rnd(), b = it % 5 ? (long)(it % 19) - 9 : rnd(), c = it % 7 ? (long)(it % 60) - 12 : (long)(int)rnd(); double x = it % 17 ? fp_input(it) : __builtin_nan("");
           CHECK(name, cond_chain(a, b, c, x), ((long (*)(long, long, long, double))d_cond_chain)(a, b, c, x));"#,
    ),
    (
        "rounding",
        r#"double x = fp_input(it) / 4 + (it % 3) * 0.5; float y = fp_input(it + 1);
           CHECK(name, rounding(x, y), ((long (*)(double, float))d_rounding)(x, y));"#,
    ),
    (
        "signs",
        r#"double x = fp_input(it), y = fp_input(it + 1); long n = (int)rnd();
           double lhs = signs(x, y, n), rhs = ((double (*)(long, double, double))d_signs)(n, x, y);
           CHECK(name, memcmp(&lhs, &rhs, sizeof lhs), 0);"#,
    ),
    (
        "cpu_ops",
        r#"long a = rnd(), b = rnd(); double x = it % 3 ? fp_input(it) : (it % 41) / 2.0;
           CHECK(name, cpu_ops(a, b, x), ((long (*)(long, long, double))d_cpu_ops)(a, b, x));"#,
    ),
    (
        "fp_format",
        r#"double x = fp_input(it); long n = rnd();
           CHECK(name, fp_format(s1, x, n), ((long (*)(char *, long, double))d_fp_format)(s2, n, x));
           CHECK(name, strcmp(s1, s2), 0);"#,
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
const CROSS_SKIPPED: &[(&str, usize)] = &[("aarch64", 0), ("riscv64", 1)];

/// Differences that are known (see TODO.md): CPU, optimization, function.
/// `ld_trunc`: AArch64 and RISC-V `long double` is 128 bits wide, computed by libgcc
/// (`__divtf3`), and its values are not passed to and from those calls.
const KNOWN: &[(&str, &str, &str)] = &[
    ("aarch64", "-O0", "ld_trunc"),
    ("aarch64", "-O1", "ld_trunc"),
    ("aarch64", "-O2", "ld_trunc"),
    ("riscv64", "-O0", "ld_trunc"),
    ("riscv64", "-O1", "ld_trunc"),
    ("riscv64", "-O2", "ld_trunc"),
];

fn available(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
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

fn standalone(p: &bunkai_core::Program, name: &str, style: bunkai_decomp::TypeStyle) -> String {
    let f = p
        .functions
        .values()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("missing function {name}"));
    decompile::standalone(p, Some(f), style, &[])
        .unwrap_or_else(|err| panic!("decompiling {name}: {err}"))
}

#[test]
fn standalone_cli_matches_the_service() {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
        || bunkai_llvm::opt::backend().is_none()
    {
        return;
    }
    let sample = match std::env::var("BUNKAI_EQUIV_CC").as_deref() {
        Ok("aarch64-linux-gnu-gcc") => "hello_arm64.elf",
        Ok("riscv64-linux-gnu-gcc") => "hello_rv64.elf",
        _ => "hello_x64.elf",
    };
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../samples")
        .join(sample);
    let cli = run(Command::new(env!("CARGO_BIN_EXE_bunkai"))
        .arg("decompile")
        .arg(&path)
        .args(["fib", "--standalone"]));
    let p = bunkai_service::analyze_file(path.to_str().unwrap(), &Default::default()).unwrap();
    let style = decompile::style_for(&p, Some("auto")).unwrap();
    assert_eq!(cli, standalone(&p, "fib", style));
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
    let native = cc == "gcc";
    let cpu = if native {
        "x86_64"
    } else {
        cc.split('-').next().unwrap_or(cc)
    };
    let may_skip = if native {
        3
    } else {
        CROSS_SKIPPED.iter().find(|c| c.0 == cpu).map_or(0, |c| c.1)
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/equiv");
    for (k, (flags, char_flag)) in BUILDS.iter().enumerate() {
        let start = Instant::now();
        // Write directly so progress is visible even under cargo test's default capture.
        writeln!(std::io::stderr(), "{cpu} {}: building original", flags[0]).unwrap();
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
            .args(["-fno-inline", "-ffp-contract=off", "-fno-pie", "-no-pie"])
            // the canary is read from thread-local data of the original
            .arg("-fno-stack-protector")
            // CET landing pads are x86 only
            .args(native.then_some("-fcf-protection=full"))
            // the linker puts the constants of small data (`.srodata`) in the writable `.sdata`,
            // which the decompiler leaves as reads of the original's addresses
            .args((cpu == "riscv64").then_some("-msmall-data-limit=0"))
            .args(["orig.c", "-o", "orig", "-lm"])
            .current_dir(&dir));

        // Warm the C profile once before workers ask for individual functions.
        // Each optimization level has its own binary and therefore its own cache.
        let p = bunkai_service::analyze_bytes(
            "orig",
            std::fs::read(dir.join("orig")).unwrap(),
            &Default::default(),
        )
        .unwrap();
        let style = decompile::style_for(&p, Some("auto")).unwrap();
        decompile::prepare(&p, bunkai_lang::by_id("c").unwrap());

        let mut tests = String::new();
        let mut objects = vec![];
        let mut skipped = vec![];
        let floats = FLOAT_CASES;
        let x86 = if native { X86_CASES } else { &[] };
        let aes = if cpu == "riscv64" { &[] } else { AES_CASES };
        let cases: Vec<&(&str, &str)> = CASES
            .iter()
            .chain(REQUIRED_CASES)
            .chain(floats)
            .chain(x86)
            .chain(NEON_CASES)
            .chain(aes)
            .collect();
        // decompile and rebuild one function; something in it is not lifted
        // (`None`), or the type of its result, as a caller declares it
        let rebuild = |name: &str| -> Option<&str> {
            let c = standalone(&p, name, style);
            // jump tables and some instructions are not lifted yet
            if c.contains("__bunkai_unlifted") || c.contains("__bunkai_indirect_jump") {
                assert!(
                    !REQUIRED_CASES
                        .iter()
                        .chain(floats)
                        .chain(x86)
                        .chain(NEON_CASES)
                        .chain(aes)
                        .any(|(case, _)| *case == name),
                    "{cpu} {flags:?}: {name} must be fully lifted\n{c}"
                );
                return None;
            }
            let int = c.lines().any(|l| l.starts_with(&format!("int {name}(")));
            std::fs::write(dir.join(format!("{name}.d.c")), c).unwrap();
            run(Command::new("clang")
                .args([
                    "-std=gnu11",
                    "-O1",
                    "-ffp-contract=off",
                    // machine code copies a value as whatever type is handy
                    "-fno-strict-aliasing",
                    "-w",
                    char_flag,
                    "-c",
                    &format!("-D{name}=d_{name}"),
                ])
                .args([&format!("{name}.d.c"), "-o", &format!("{name}.o")])
                .current_dir(&dir));
            Some(if int { "int" } else { "long" })
        };
        let lifted: Vec<Option<&str>> = cases.par_iter().map(|case| rebuild(case.0)).collect();
        for ((name, body), lifted) in cases.into_iter().zip(lifted) {
            let Some(result) = lifted else {
                skipped.push(*name);
                continue;
            };
            objects.push(format!("{name}.o"));
            tests.push_str(&format!(
                "extern {result} d_{name}();\n{{ const char *name = \"{name}\"; TEST(\"{name}\", {}); }}\n",
                body.replace("VEC_CALL", &format!("{name}(v1, in); D({name})(v2, in); CHECK(name, memcmp(v1, v2, sizeof v1), 0);"))
                    .replace("NEON_CALL", &format!("{name}(p1, bytes); D({name})(p2, bytes); for (int k = 0; k < 25; k++) SAME16(name, k);"))
            ));
        }
        assert!(
            skipped.len() <= may_skip,
            "{flags:?}: not lifted: {skipped:?}"
        );
        std::fs::write(dir.join("tests.inc"), tests).unwrap();
        run(Command::new("clang")
            .args([
                "-std=gnu11",
                "-O1",
                "-ffp-contract=off",
                "-w",
                "-fno-pie",
                "-no-pie",
                "driver.c",
            ])
            .args(&objects)
            .args(["-o", "driver", "-lm"])
            .current_dir(&dir));
        let out = run(&mut Command::new(dir.join("driver")));
        writeln!(
            std::io::stderr(),
            "{cpu} {}: compared {} functions, skipped {skipped:?} in {:.2?}",
            flags[0],
            objects.len(),
            start.elapsed()
        )
        .unwrap();
        assert!(out.contains(" functions differ"), "{flags:?}:\n{out}");
        let unexpected: Vec<&str> = out
            .lines()
            .filter(|l| l.starts_with("DIFF "))
            .filter(|l| {
                let name = l.split_whitespace().nth(1).unwrap_or_default();
                !KNOWN.contains(&(cpu, flags[0], name))
            })
            .collect();
        assert!(unexpected.is_empty(), "{cpu} {flags:?}:\n{out}");
    }
}
