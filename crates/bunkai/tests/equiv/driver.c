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

#ifdef __x86_64__
#include <cpuid.h>
#define HAS_SHA ({ unsigned a_, b_ = 0, c_, d_; __get_cpuid_count(7, 0, &a_, &b_, &c_, &d_) && b_ >> 29 & 1; })
static __m128i v1[40], v2[40], in[7];
#define VEC_INPUT do { \
    long *l_ = (long *)in; float *f_ = (float *)(in + 2); double *d_ = (double *)(in + 4); \
    for (int k = 0; k < 4; k++) l_[k] = it % 3 ? rnd() : (k > 1 ? l_[k - 2] ^ (rnd() & 0xff) : rnd()); \
    for (int k = 0; k < 8; k++) f_[k] = k > 3 && it % 5 == 0 ? f_[k - 4] : (float)fp_input(it + k); \
    for (int k = 0; k < 6; k++) d_[k] = k > 1 && it % 5 == 0 ? d_[k - 2] : fp_input(it + k); \
    if (it % 17 == 0) f_[1] = d_[0] = __builtin_nan(""); \
    memset(v1, 0, sizeof v1); memset(v2, 0, sizeof v2); } while (0)
#endif

static uint8_t p1[400], p2[400], bytes[32];
// two vectors of small or random integers (or of `float`), often with equal lanes
#define NEON_INPUT(floats) do { \
    for (int k = 0; k < 32; k += 4) { float f_ = (float)fp_input(it + k); int v_ = it % 4 ? (int)rnd() : (int)rnd() & 0x01ff00ff; memcpy(bytes + k, (floats) ? (void *)&f_ : (void *)&v_, 4); } \
    if (it % 5 == 0) memcpy(bytes + 16, bytes, 8); \
    memset(p1, 0, sizeof p1); memset(p2, 0, sizeof p2); } while (0)

static int failed;
// a 32-bit result leaves open how it fills its register: the original may have made it a `long`
#define CHECK(name, a, b) do { long lhs_ = (long)(a), rhs_ = (long)(b); if (sizeof(b) == 4) { if (lhs_ == (unsigned)lhs_) lhs_ = (int)lhs_; rhs_ = (int)rhs_; } if (lhs_ != rhs_) { if (bad++ == 0) printf("DIFF %-12s original %ld, recompiled %ld\n", name, lhs_, rhs_); } } while (0)
// the 16 bytes one operation wrote
#define SAME16(name, k) CHECK(name, memcmp(p1 + 16 * (k), p2 + 16 * (k), 16) ? (k) + 1 : 0, 0)
#define TEST(name, ...) do { int bad = 0; for (int it = 0; it < 3000; it++) { __VA_ARGS__ } if (bad) failed++; else printf("same %s\n", name); } while (0)

// the recompiled functions are declared without parameters: their types differ
#define D(name) d_##name

int main(void) {
    char s1[64], s2[64];
    long a1[16], a2[16];
    int i1[16], i2[16];
    short h[16];
#include "tests.inc"
    printf("%d functions differ\n", failed);
    return 0;
}
