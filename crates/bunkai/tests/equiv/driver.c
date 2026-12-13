// Run each original function and its recompiled decompilation (prefixed d_) on the
// same inputs. tests/equiv.rs writes tests.inc for the functions it could recompile.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "funcs.c"

static unsigned long seed = 12345;
static long rnd(void) {
    seed = seed * 6364136223846793005UL + 1442695040888963407UL;
    long v = seed >> 17 ^ seed << 29;
    switch (seed >> 60) { case 0: return 0; case 1: return -1; case 2: return 1; case 3: return v & 255; case 4: return -(v & 255); case 5: return 0x7fffffff; case 6: return -0x80000000L; default: return v; }
}

// Finite, exactly representable inputs, including positive and negative zero.
static double fp_input(int it) {
    if (it % 13 == 0) return -0.0;
    if (it % 11 == 0) return 0.0;
    return ((int)(rnd() & 0xffff) - 0x8000) / 128.0;
}

static int failed;
#define CHECK(name, a, b) do { long lhs_ = (long)(a), rhs_ = (long)(b); if (lhs_ != rhs_) { if (bad++ == 0) printf("DIFF %-12s original %ld, recompiled %ld\n", name, lhs_, rhs_); } } while (0)
#define TEST(name, ...) do { int bad = 0; for (int it = 0; it < 3000; it++) { __VA_ARGS__ } if (bad) failed++; else printf("same %s\n", name); } while (0)

// the recompiled functions are called through untyped pointers: their parameter types differ
#define D(name) ((long (*)())d_##name)

int main(void) {
    char s1[64], s2[64];
    long a1[16], a2[16];
    int i1[16], i2[16];
    short h[16];
#include "tests.inc"
    printf("%d functions differ\n", failed);
    return 0;
}
