// Functions for tests/equiv.rs: compiled, decompiled and compiled again.
#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#define F __attribute__((noinline))

struct node { int id; unsigned flags; long weight; struct node *next; short small; unsigned char tag; };
struct vec { long *data; int len; int cap; };
struct value_pair { uint64_t first, second; };

F void float32_ops(float *out, const float *a, const float *b, const float *divisor) {
    *out = (*a + *b) * (*b / *divisor);
}

F void float64_ops(double *out, const double *a, const double *b, const double *divisor) {
    *out = (*a - *b) * (*b / *divisor);
}

F void wide_add(unsigned __int128 a, unsigned __int128 b, uint64_t out[2]) {
    unsigned __int128 sum = a + b;
    out[0] = (uint64_t)sum;
    out[1] = (uint64_t)(sum >> 64);
}

F void wide_mul(uint64_t a, uint64_t b, uint64_t out[2]) {
    unsigned __int128 product = (unsigned __int128)a * b;
    out[0] = (uint64_t)product;
    out[1] = (uint64_t)(product >> 64);
}

F uint64_t pair_score(struct value_pair value, uint64_t key) {
    return (value.first ^ key) + value.second;
}

F long arith(long a, long b) { return (a * 31 + (b >> 3)) ^ (a << 7) - b; }
F int sdivrem(int a, int b) { return b ? a / (b | 1) + a % (b | 1) : -a; }
F unsigned udivrem(unsigned a, unsigned b) { return a / (b | 1) + a % (b | 1); }
F int shifts(int a, int b) { return (a >> (b & 31)) + (int)((unsigned)a >> (b & 31)); }
F long narrow(long a) { return (signed char)a + (unsigned char)(a >> 8) + (short)(a >> 16) + (unsigned short)(a >> 32); }
F unsigned rot(unsigned a, unsigned b) { return (a << (b & 31)) | (a >> ((32 - b) & 31)); }
F int compare(long a, long b) { return (a < b) + 2 * ((unsigned long)a < (unsigned long)b) + 4 * ((int)a > (int)b); }
F long clamp(long v, long lo, long hi) { return v < lo ? lo : v > hi ? hi : v; }

/* several branches reach the same small block */
F int shared_tail(int a, int b, int c, int *o) { int r = 0; if (a > 5) goto t; r += 1; o[0] = r; if (b > 5) goto t; r += 2; o[1] = r; if (c > 5) { o[2] = r; return r; } return r * 3; t: o[0] = a; o[1] = b; return r + 10; }
F int shared_x(int a, int b, int *o) { if (a > 3) { if (b > 3) goto x; o[0] = 1; } else { if (b < 0) goto x; o[1] = 2; } return 0; x: o[2] = a + b; return 1; }
F int shared_e(int a, int b, int *o) { int r = 0; if (a > 5) { r = 1; if (b > 5) goto e; r = 2; } else { if (b > 9) goto e; r = 3; } o[1] = r; return r; e: o[0] = r + a; o[2] = b; return -r; }
F int shared_z(int a, int b, int c, int *o) { switch (a) { case 1: if (b) goto z; return 5; case 2: if (c) goto z; return 6; case 3: o[0] = 1; goto z; default: return 0; } z: o[1] = b + c; return 9; }

F long loop(long n) { long s = 0; for (long i = 0; i < (n & 1023); i++) { if (i % 3 == 0) continue; if (i > 700) break; s += i * i; } return s; }
F int popcount(unsigned long v) { int c = 0; while (v) { v &= v - 1; c++; } return c; }
F long fib(long n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
F int classify(int c) { switch (c & 15) { case 0: return 10; case 1: return 25; case 2: return 7; case 3: return 99; case 4: return -4; case 5: return 18; case 9: return 3; default: return c; } }

// a structure with floating-point fields, also copied and cleared as integers
struct body { int id; float mass; double x, speed; float angle, spin; };
F long body_step(struct body *b, struct body *old, int n) {
    old->mass = b->mass; old->speed = b->speed; old->spin = b->spin;
    b->x += b->speed * n; b->angle = b->angle * 0.5f + b->mass;
    if (b->id & 1) { b->spin = 0; b->speed = 0; }
    union { float f; int i; } u = { .f = b->mass };
    return u.i ^ b->id;
}
// more stack than one instruction can reserve, which only the library writes
F long big_frame(const char *s, long n) {
    long kept = n * 3; unsigned char buf[6000];
    memset(buf, (int)n, sizeof buf); strcpy((char *)buf + 5000, s);
    long r = kept; for (int i = 4990; i < 5030; i += 3) r = r * 31 + buf[i];
    return r + buf[17];
}
// two literals that start alike
F const char *message(long n) { return n % 3 ? "the file could not be opened for reading" : "the file could not be opened for writing"; }
F size_t length(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
F unsigned hash(const unsigned char *s) { unsigned h = 2166136261u; while (*s) h = (h ^ *s++) * 16777619u; return h; }
F int vowels(const char *s) { int n = 0; for (; *s; s++) if (*s == 'a' || *s == 'e' || *s == 'i' || *s == 'o' || *s == 'u') n++; return n; }
F void reverse(char *s, long n) { for (long i = 0, j = n - 1; i < j; i++, j--) { char t = s[i]; s[i] = s[j]; s[j] = t; } }

F long sum_array(const long *a, long n) { long s = 0; for (long i = 0; i < n; i++) s += a[i]; return s; }
F int max_int(const int *a, int n) { int m = a[0]; for (int i = 1; i < n; i++) if (a[i] > m) m = a[i]; return m; }
F void prefix(int *a, int n) { for (int i = 1; i < n; i++) a[i] += a[i - 1]; }
F long sum_shorts(const short *a, int n) { long s = 0; for (int i = 0; i < n; i++) s += a[i]; return s; }

F long walk(const struct node *n) { long s = 0; for (; n; n = n->next) { s += (n->flags & 4) ? n->weight : n->id; s += n->small * n->tag; } return s; }
F void bump(struct node *n, int k) { for (; n; n = n->next) { n->id += k; n->flags |= 1; n->weight -= k; n->tag++; } }
F long walk_twice(struct node *n) { long a = walk(n); bump(n, 3); return a * 1000 + walk(n); }
F long vec_sum(const struct vec *v) { long s = 0; for (int i = 0; i < v->len; i++) s += v->data[i]; return s * 2 + v->cap; }
F int push(struct vec *v, long x) { if (v->len >= v->cap) return -1; v->data[v->len] = x; return v->len++; }

F long *at(long *a, long i) { return a + i; }
F long third(long *a) { return *at(a, 2) + at(a, 5)[-1]; }

// Callees that leave most registers alone: with -fipa-ra the callers keep values,
// arguments and results in them across the calls.
F void tick(long *c) { *c += 1; }
F void relay(long *c) { tick(c); tick(c); }
F void count(long *c, long n) { if (n > 0) { count(c, n - 1); *c += n; count(c, n - 2); } }
F long scale(long a, long b) { return a * 3 + b; }
F long keep(long *c, long a, long b, long d, long e) { long x = a * b + 1; tick(c); tick(c); return x + (d ^ e) + *c; }
F long relayed(long *c, long x) { relay(c); relay(c); return *c + x; }
F long counted(long *c, long n) { long x = n * 7; count(c, n & 7); return x + *c; }
F long then_scale(long *c, long a, long b) { tick(c); return scale(a, b) + *c; }
F long last_scale(long *c, long a, long b) { relay(c); return scale(a, b); }

F long signed_bytes(const signed char *s, long n) { long r = 0; for (long i = 0; i < (n & 15); i++) r = r * 3 + (s[i] < 0 ? -s[i] : s[i] / 2); return r; }
F long unsigned_bytes(const unsigned char *s, long n) { long r = 0; for (long i = 0; i < (n & 15); i++) r = r * 3 + (s[i] > 127 ? s[i] - 128 : s[i] / 2); return r; }
F long widen(int a, int b) { int d = (int)((unsigned)a - (unsigned)b); return d < 0 ? (long)(unsigned)d : (long)d * 2; }

F double fp_scale(double x, double k) { return x * k + 1.0; }
F float fp_mix(int n, float a, long m, float b) { return n * a + m * b; }
F int fp_above(double x, double lim) { return x > lim; }
F double fp_poly(double x, long n) { double r = 0; for (long i = 0; i < (n & 7); i++) r = r * x + (double)i; return r; }
F double fp_calls(double v) { return fp_scale(v, 2.5) + fp_mix(2, 1.5f, 3, 0.5f) + fp_above(v, 1.0); }
F double fp_root(double x, double y) { return sqrt(x * x + y * y) + ldexp(x, 3); }
F float fp_rootf(float x) { return sqrtf(fabsf(x)) * 2.0f; }
F int fp_format(char *out, double x, long n) { return snprintf(out, 64, "%.3f|%ld|%g", x, n, x * 0.5); }

// Bit tests, scans and counts (`bts` / `btr` / `btc`, `bsr`, `tzcnt`, a 64-bit population count)
F long bits(unsigned long a, unsigned long b) {
    unsigned long x = a ^ (1UL << (b & 63));
    x |= 1UL << ((b >> 8) & 63);
    x &= ~(1UL << ((b >> 16) & 63));
    long hi = a ? 63 - __builtin_clzl(a) : -1;
    long lo = b ? __builtin_ctzl(b) : 64;
    long c = 0;
    for (unsigned long t = a; t; t &= t - 1) c++;
    return (long)x + hi * 3 + lo * 5 + c * 7 + ((a >> (b & 63)) & 1);
}

// `long double` to an integer: the x87 control word is set to truncate around `fistp`
F long ld_trunc(long a, long b) { long double x = (long double)a / (long double)((b & 0xffff) | 1); return (long)x + (int)(x * x / (long double)(a | 1)); }

// Arguments a caller keeps in their registers across a callee that leaves them alone (`-fipa-ra`),
// for an import the catalog knows, one it does not, and a function pointer
void *memfrob(void *s, size_t n);
F long seven(void) { return 7; }
F long kept_for_import(char *dst, const char *src) { long k = seven(); strcpy(dst, src); return k + (unsigned char)dst[1]; }
F long kept_for_unknown(unsigned char *s, long n) { long k = seven(); memfrob(s, 4); return k + s[0] + n; }
F long kept_for_pointer(long a, long (*fp)(long, long)) { long k = seven(); return fp(a, k) + 1; }

// Linux system calls made directly: `getpid`, and `close` of a descriptor that is not open, which
// returns -EBADF; and arguments kept across a function that makes one
#if defined(__x86_64__)
#define SYSCALL1(n, x) ({ long r_; __asm__ volatile("syscall" : "=a"(r_) : "a"((long)(n)), "D"((long)(x)) : "rcx", "r11", "memory"); r_; })
#define NR_GETPID 39
#define NR_CLOSE 3
#elif defined(__aarch64__)
#define SYSCALL1(n, x) ({ register long n_ __asm__("x8") = (n); register long a_ __asm__("x0") = (x); __asm__ volatile("svc #0" : "+r"(a_) : "r"(n_) : "memory"); a_; })
#define NR_GETPID 172
#define NR_CLOSE 57
#else
#define SYSCALL1(n, x) ({ register long n_ __asm__("a7") = (n); register long a_ __asm__("a0") = (x); __asm__ volatile("ecall" : "+r"(a_) : "r"(n_) : "memory"); a_; })
#define NR_GETPID 172
#define NR_CLOSE 57
#endif
F long sys_pid(void) { return SYSCALL1(NR_GETPID, 0) > 0; }
F long sys_close(long fd) { return SYSCALL1(NR_CLOSE, fd | 0x40000000); }
F long kept_over_syscall(long a, long b) { long p = sys_pid(); return a * 3 + b + p; }

// Read-modify-write of memory shared with other threads, and what a chain of borrows leaves
F long atomics(int *p, long *q, int a, long b) {
    long r = __atomic_fetch_add(p, a, __ATOMIC_SEQ_CST);
    r = r * 3 + __atomic_fetch_or(q, b, __ATOMIC_SEQ_CST);
    r = r * 3 + __atomic_exchange_n(p, a ^ 5, __ATOMIC_SEQ_CST);
    int e = a & 1 ? a ^ 5 : a;
    r = r * 3 + __atomic_compare_exchange_n(p, &e, a + 9, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    __atomic_sub_fetch(q, 7, __ATOMIC_SEQ_CST);
    return r + e;
}
F long wide_compare(long ah, unsigned long al, long bh, unsigned long bl) {
    __int128 a = (__int128)ah << 64 | al, b = (__int128)bh << 64 | bl;
    return (a < b) + 2 * ((unsigned __int128)a < (unsigned __int128)b) + 4 * (a != 0);
}
F long checked(int a, int b, long c, unsigned long d) {
    int m, s; long n; unsigned long u;
    long r = __builtin_mul_overflow(a, b, &m);
    r |= (long)__builtin_sub_overflow(a, b, &s) << 1;
    r |= (long)__builtin_mul_overflow(c, (long)a, &n) << 2;
    r |= (long)__builtin_mul_overflow(d, (unsigned long)b, &u) << 3;
    return r ? r : m + s + n + (long)u;
}

// Arrays of numbers and of structures that are variables of their own, read whole and in parts
int syntax_bits[32];
struct entry { char *name; int value; short kind; unsigned char flag; } entries[8];
F void fill_tables(long a) {
    for (int i = 0; i < 32; i++) syntax_bits[i] = (int)(a * (i + 3) ^ a >> i);
    for (int i = 0; i < 8; i++) {
        entries[i].name = 0;
        entries[i].value = (int)(a >> i);
        entries[i].kind = (short)(a * i);
        entries[i].flag = (unsigned char)(a >> 8 * i);
    }
}
F long table_sum(long a, int n) {
    unsigned char c = (unsigned char)a;
    long r = (syntax_bits[c >> 5] >> (c & 31) & 1) + (unsigned)syntax_bits[a & 31];
    if (syntax_bits[c & 15] & 0x2000) r += 7;
    for (int i = n & 3; i < 8; i++) {
        if (entries[i].name) break;
        r = r * 3 + entries[i].value + entries[i].kind * (entries[i].flag & 6);
    }
    entries[n & 7].kind++;
    return r + entries[(n + 1) & 7].value;
}
// Conditions a CPU folds without a branch (`ccmp`, `csinc`, `csneg`), and operands that are also
// the destination
F long cond_chain(long a, long b, int c, double x) {
    long r = 0;
    if (a == 5 && b != 3 && c > -7) r += 1;
    if (a < b || (unsigned)c > 40u) r += 2;
    if (a == -4 || b == -9 || c == 11) r += 4;
    if (x > 1.5 && c < 100 && x < 90.0) r += 8;
    if ((x != x || x >= 3.0) && a > 0) r += 16;
    return r;
}
F long select_ops(long a, long b, int c) {
    long r = a > b ? a + 1 : b;
    r ^= c == 3 ? -b : a;
    r += a < 0 ? ~b : a;
    int k = c < 9 ? c : -c;
    r += k + (c > 5 ? c + 1 : c) + (long)(b != 0);
    return r + (a < 0 ? -a : a);
}
F long masks(long a, long b, unsigned c, unsigned d) {
    a &= ~b; b |= ~a; a ^= ~(b >> 3); c &= ~(d << 5); d |= ~c;
    return a + b * 3 + c + (long)(int)d;
}
F long word_div(unsigned a, unsigned b, int c) { b |= 1; return (long)(int)(a / b) + (long)(int)(a % b) * 3 + c / (int)(b >> 1 | 1); }
F long rounding(double x, float y) {
    return (long)floor(x) + 3 * (long)ceil(x) + 5 * lround(x) + 7 * (int)floorf(y) + 11 * (int)ceilf(y) + 13 * (long)rint(x) + 17 * (int)(x * 65536.0) + 19 * (long)trunc(x);
}
F double signs(double x, double y, int n) { return copysign(x, y) + fabs(y) - (double)n / 256.0 + fmax(x, y) * fmin(x, 2.0); }
F void wide_sub(unsigned __int128 a, unsigned __int128 b, uint64_t out[4]) {
    unsigned __int128 d = a - b, n = -a;
    out[0] = (uint64_t)d; out[1] = (uint64_t)(d >> 64); out[2] = (uint64_t)n; out[3] = (uint64_t)(n >> 64);
}
F long load_pair(const long *p) { const long *q = (const long *)p[0]; return q[1] * 3 + q[2] - p[1]; }

// Instructions a compiler only uses for newer CPUs, written with what they compute elsewhere
#if defined(__riscv) && __riscv_xlen == 64
#define CPU2(insn, a, b, e) ({ long r_; __asm__(".option push\n.option arch, +zbb, +zbs, +zba\n" insn " %0, %1, %2\n.option pop" : "=r"(r_) : "r"((long)(a)), "r"((long)(b))); r_; })
#else
#define CPU2(insn, a, b, e) (e)
#endif
#if defined(__aarch64__)
#define FCVT(insn, x, e) ({ long r_; __asm__(insn " %0, %d1" : "=r"(r_) : "w"((double)(x))); r_; })
#elif defined(__riscv)
#define FCVT(insn, x, e) ({ long r_; __asm__("fcvt.l.d %0, %1, " insn : "=r"(r_) : "f"((double)(x))); r_; })
#else
#define FCVT(insn, x, e) (e)
#endif
#ifdef __aarch64__
#define TO_LOW "fcvtms"
#define TO_HIGH "fcvtps"
#define TO_EVEN "fcvtns"
#define TO_AWAY "fcvtas"
#else
#define TO_LOW "rdn"
#define TO_HIGH "rup"
#define TO_EVEN "rne"
#define TO_AWAY "rmm"
#endif
F long cpu_ops(long a, long b, double x) {
    long r = CPU2("andn", a, b, a & ~b);
    r = CPU2("orn", b, r, b | ~r);
    r += CPU2("xnor", r, a, ~(r ^ a));
    r += CPU2("bset", r, b, r | 1L << (b & 63));
    r ^= CPU2("bclr", a, b, a & ~(1L << (b & 63)));
    r += CPU2("binv", r, a, r ^ 1L << (a & 63));
    r += CPU2("bext", a, b, a >> (b & 63) & 1);
    r += FCVT(TO_LOW, x, (long)floor(x)) + 3 * FCVT(TO_HIGH, x, (long)ceil(x));
    return r + 5 * FCVT(TO_EVEN, x, (long)rint(x)) + 7 * FCVT(TO_AWAY, x, (long)round(x));
}

// Packed operations of AArch64, each with the scalar loop that says what it does elsewhere
#ifdef __aarch64__
#include <arm_neon.h>
#define NEON(t, type, R, n, call, e) { type##_NEON x = vld1q_##t((const void *)a), y = vld1q_##t((const void *)(a + 16)); __auto_type v = call; (void)y; __builtin_memcpy(r, &v, sizeof v); r += 16; }
#define uint8_t_NEON uint8x16_t
#define int8_t_NEON int8x16_t
#define uint16_t_NEON uint16x8_t
#define int16_t_NEON int16x8_t
#define uint32_t_NEON uint32x4_t
#define int32_t_NEON int32x4_t
#define uint64_t_NEON uint64x2_t
#define float_NEON float32x4_t
#else
#define NEON(t, type, R, n, call, e) { type x[16 / sizeof(type)], y[16 / sizeof(type)]; R v[n]; __builtin_memcpy(x, a, 16); __builtin_memcpy(y, a + 16, 16); for (int i = 0; i < n; i++) v[i] = e; __builtin_memcpy(r, v, sizeof v); r += 16; }
#endif
F void neon_int(uint8_t *r, const uint8_t *a) {
    NEON(u8, uint8_t, uint8_t, 16, (vaddq_u8(x, y)), (x[i] + y[i]))
    NEON(u16, uint16_t, uint16_t, 8, (vsubq_u16(x, y)), (x[i] - y[i]))
    NEON(u32, uint32_t, uint32_t, 4, (vmulq_u32(x, y)), (x[i] * y[i]))
    NEON(s8, int8_t, int8_t, 16, (vmaxq_s8(x, y)), (x[i] > y[i] ? x[i] : y[i]))
    NEON(u16, uint16_t, uint16_t, 8, (vminq_u16(x, y)), (x[i] < y[i] ? x[i] : y[i]))
    NEON(s16, int16_t, int16_t, 8, (vabdq_s16(x, y)), (x[i] > y[i] ? x[i] - y[i] : y[i] - x[i]))
    NEON(u8, uint8_t, uint8_t, 16, (vhaddq_u8(x, y)), ((x[i] + y[i]) >> 1))
    NEON(u8, uint8_t, uint8_t, 16, (vrhaddq_u8(x, y)), ((x[i] + y[i] + 1) >> 1))
    NEON(s16, int16_t, int16_t, 8, (vqaddq_s16(x, y)), (x[i] + y[i] > 32767 ? 32767 : x[i] + y[i] < -32768 ? -32768 : x[i] + y[i]))
    NEON(u8, uint8_t, uint8_t, 16, (vqsubq_u8(x, y)), (x[i] > y[i] ? x[i] - y[i] : 0))
    NEON(u8, uint8_t, uint8_t, 16, (vceqq_u8(x, y)), (x[i] == y[i] ? -1 : 0))
    NEON(s32, int32_t, uint32_t, 4, (vcgtq_s32(x, y)), (x[i] > y[i] ? -1 : 0))
    NEON(u64, uint64_t, uint64_t, 2, (vcgeq_u64(x, y)), (x[i] >= y[i] ? -1 : 0))
    NEON(u16, uint16_t, uint16_t, 8, (vtstq_u16(x, y)), (x[i] & y[i] ? -1 : 0))
    NEON(u8, uint8_t, uint8_t, 16, (vclzq_u8(x)), (x[i] ? __builtin_clz(x[i]) - 24 : 8))
    NEON(u8, uint8_t, uint8_t, 16, (vcntq_u8(x)), (__builtin_popcount(x[i])))
    NEON(s16, int16_t, int16_t, 8, (vabsq_s16(x)), (x[i] < 0 ? -x[i] : x[i]))
    NEON(s32, int32_t, int32_t, 4, (vnegq_s32(x)), (-(uint32_t)x[i]))
    NEON(u8, uint8_t, uint8_t, 16, (vrbitq_u8(x)), ((x[i] >> 7 & 1) | (x[i] >> 5 & 2) | (x[i] >> 3 & 4) | (x[i] >> 1 & 8) | (x[i] & 8) << 1 | (x[i] & 4) << 3 | (x[i] & 2) << 5 | (x[i] & 1) << 7))
    NEON(u16, uint16_t, uint16_t, 8, (vmlaq_u16(x, y, x)), (x[i] + (uint32_t)y[i] * x[i]))
    NEON(u32, uint32_t, uint32_t, 4, (vmulq_laneq_u32(x, y, 2)), (x[i] * y[2]))
}
F void neon_shuffle(uint8_t *r, const uint8_t *a) {
    NEON(u8, uint8_t, uint8_t, 16, (vzip1q_u8(x, y)), (i & 1 ? y[i / 2] : x[i / 2]))
    NEON(u16, uint16_t, uint16_t, 8, (vzip2q_u16(x, y)), (i & 1 ? y[4 + i / 2] : x[4 + i / 2]))
    NEON(u8, uint8_t, uint8_t, 16, (vuzp1q_u8(x, y)), (i < 8 ? x[2 * i] : y[2 * i - 16]))
    NEON(u16, uint16_t, uint16_t, 8, (vuzp2q_u16(x, y)), (i < 4 ? x[2 * i + 1] : y[2 * i - 7]))
    NEON(u32, uint32_t, uint32_t, 4, (vtrn1q_u32(x, y)), (i & 1 ? y[i - 1] : x[i]))
    NEON(u8, uint8_t, uint8_t, 16, (vtrn2q_u8(x, y)), (i & 1 ? y[i] : x[i + 1]))
    NEON(u8, uint8_t, uint8_t, 16, (vpaddq_u8(x, y)), (i < 8 ? x[2 * i] + x[2 * i + 1] : y[2 * i - 16] + y[2 * i - 15]))
    NEON(u8, uint8_t, uint8_t, 16, (vpmaxq_u8(x, y)), (i < 8 ? (x[2 * i] > x[2 * i + 1] ? x[2 * i] : x[2 * i + 1]) : y[2 * i - 16] > y[2 * i - 15] ? y[2 * i - 16] : y[2 * i - 15]))
    NEON(u8, uint8_t, uint8_t, 16, (vextq_u8(x, y, 5)), (i < 11 ? x[i + 5] : y[i - 11]))
    NEON(u8, uint8_t, uint8_t, 16, (vrev64q_u8(x)), (x[i ^ 7]))
    NEON(u16, uint16_t, uint16_t, 8, (vrev32q_u16(x)), (x[i ^ 1]))
    NEON(u8, uint8_t, uint8_t, 16, (vrev16q_u8(x)), (x[i ^ 1]))
    NEON(u8, uint8_t, uint8_t, 16, (vqtbl1q_u8(x, vandq_u8(y, vdupq_n_u8(31)))), ((y[i] & 31) < 16 ? x[y[i] & 31] : 0))
    NEON(u8, uint8_t, uint8_t, 16, (vdupq_laneq_u8(x, 3)), (x[3]))
    NEON(u16, uint16_t, uint16_t, 8, (vdupq_n_u16(vgetq_lane_u16(x, 1))), (x[1]))
}
F void neon_shift(uint8_t *r, const uint8_t *a) {
    NEON(u8, uint8_t, uint8_t, 16, (vshlq_n_u8(x, 3)), (x[i] << 3))
    NEON(s16, int16_t, int16_t, 8, (vshrq_n_s16(x, 5)), (x[i] >> 5))
    NEON(u32, uint32_t, uint32_t, 4, (vshrq_n_u32(x, 32)), (0))
    NEON(s8, int8_t, int8_t, 16, (vrshrq_n_s8(x, 2)), ((x[i] + 2) >> 2))
    NEON(u16, uint16_t, uint16_t, 8, (vsraq_n_u16(x, y, 3)), (x[i] + (y[i] >> 3)))
    NEON(u8, uint8_t, uint8_t, 16, (vsliq_n_u8(x, y, 3)), ((x[i] & 7) | y[i] << 3))
    NEON(u32, uint32_t, uint32_t, 4, (vsriq_n_u32(x, y, 9)), ((x[i] & ~(~0u >> 9)) | y[i] >> 9))
    NEON(s16, int16_t, int16_t, 8, (vshlq_s16(x, vreinterpretq_s16_u16(vandq_u16(vreinterpretq_u16_s16(y), vdupq_n_u16(7))))), ((uint16_t)x[i] << (y[i] & 7)))
    NEON(s32, int32_t, int32_t, 4, (vshlq_s32(x, vdupq_n_s32(-6))), (x[i] >> 6))
    NEON(u64, uint64_t, uint64_t, 2, (vshlq_n_u64(x, 13)), (x[i] << 13))
}
F void neon_wide(uint8_t *r, const uint8_t *a) {
    NEON(u8, uint8_t, uint16_t, 8, (vmull_u8(vget_low_u8(x), vget_low_u8(y))), ((uint16_t)(x[i] * y[i])))
    NEON(s16, int16_t, int32_t, 4, (vmull_high_s16(x, y)), (x[4 + i] * y[4 + i]))
    NEON(u32, uint32_t, uint64_t, 2, (vmlal_u32(vreinterpretq_u64_u32(x), vget_low_u32(y), vget_low_u32(x))), ((x[2 * i] | (uint64_t)x[2 * i + 1] << 32) + (uint64_t)y[i] * x[i]))
    NEON(s8, int8_t, int16_t, 8, (vaddl_s8(vget_low_s8(x), vget_low_s8(y))), (x[i] + y[i]))
    NEON(u16, uint16_t, uint32_t, 4, (vsubl_high_u16(x, y)), ((uint32_t)x[4 + i] - y[4 + i]))
    NEON(u8, uint8_t, uint16_t, 8, (vabdl_u8(vget_low_u8(x), vget_low_u8(y))), (x[i] > y[i] ? x[i] - y[i] : y[i] - x[i]))
    NEON(s16, int16_t, int32_t, 4, (vmovl_s16(vget_low_s16(x))), (x[i]))
    NEON(u8, uint8_t, uint16_t, 8, (vshll_high_n_u8(x, 3)), (x[8 + i] << 3))
    NEON(u16, uint16_t, uint8_t, 8, (vmovn_u16(x)), (x[i]))
    NEON(u16, uint16_t, uint8_t, 16, (vshrn_high_n_u16(vmovn_u16(y), x, 4)), (i < 8 ? y[i] : x[i - 8] >> 4))
    NEON(s16, int16_t, uint8_t, 8, (vqmovun_s16(x)), (x[i] < 0 ? 0 : x[i] > 255 ? 255 : x[i]))
    NEON(s32, int32_t, int16_t, 4, (vqshrn_n_s32(x, 7)), (x[i] >> 7 > 32767 ? 32767 : x[i] >> 7 < -32768 ? -32768 : x[i] >> 7))
    NEON(u32, uint32_t, uint16_t, 4, (vaddhn_u32(x, y)), ((x[i] + y[i]) >> 16))
    NEON(u8, uint8_t, uint16_t, 8, (vpaddlq_u8(x)), (x[2 * i] + x[2 * i + 1]))
    NEON(u16, uint16_t, uint32_t, 4, (vaddw_u16(vreinterpretq_u32_u16(x), vget_low_u16(y))), ((x[2 * i] | (uint32_t)x[2 * i + 1] << 16) + y[i]))
    NEON(u8, uint8_t, uint8_t, 1, (vaddvq_u8(x)), ((uint8_t)(x[0] + x[1] + x[2] + x[3] + x[4] + x[5] + x[6] + x[7] + x[8] + x[9] + x[10] + x[11] + x[12] + x[13] + x[14] + x[15])))
    NEON(s16, int16_t, int32_t, 1, (vaddlvq_s16(x)), (x[0] + x[1] + x[2] + x[3] + x[4] + x[5] + x[6] + x[7]))
    NEON(u64, uint64_t, uint64_t, 1, (vaddvq_u64(x)), (x[0] + x[1]))
}
F void neon_float(uint8_t *r, const uint8_t *a) {
    NEON(f32, float, float, 4, (vaddq_f32(x, y)), (x[i] + y[i]))
    NEON(f32, float, float, 4, (vmulq_f32(x, y)), (x[i] * y[i]))
    NEON(f32, float, float, 4, (vmaxq_f32(x, y)), (x[i] > y[i] ? x[i] : y[i]))
    NEON(f32, float, float, 4, (vabdq_f32(x, y)), (__builtin_fabsf(x[i] - y[i])))
    NEON(f32, float, float, 4, (vpaddq_f32(x, y)), (i < 2 ? x[2 * i] + x[2 * i + 1] : y[2 * i - 4] + y[2 * i - 3]))
    NEON(f32, float, uint32_t, 4, (vcgtq_f32(x, y)), (x[i] > y[i] ? -1 : 0))
    NEON(f32, float, float, 4, (vfmaq_f32(x, y, x)), (__builtin_fmaf(y[i], x[i], x[i])))
    NEON(f32, float, float, 4, (vnegq_f32(x)), (-x[i]))
    NEON(f32, float, float, 4, (vrndmq_f32(x)), (__builtin_floorf(x[i])))
    NEON(f32, float, int32_t, 4, (vcvtq_s32_f32(x)), ((int32_t)x[i]))
    NEON(f32, float, int32_t, 4, (vcvtmq_s32_f32(x)), ((int32_t)__builtin_floorf(x[i])))
    NEON(s16, int16_t, float, 4, (vcvtq_f32_s32(vmovl_s16(vget_low_s16(x)))), (x[i]))
    NEON(f32, float, float, 4, (vsqrtq_f32(vabsq_f32(x))), (__builtin_sqrtf(__builtin_fabsf(x[i]))))
    NEON(f32, float, float, 1, (vmaxvq_f32(x)), (({ float m = x[0]; for (int k = 1; k < 4; k++) m = x[k] > m ? x[k] : m; m; })))
    NEON(f32, float, float, 4, (vmulq_n_f32(x, vgetq_lane_f32(y, 1))), (x[i] * y[1]))
}
F void neon_memory(uint8_t *r, const uint8_t *a) {
#ifdef __aarch64__
    uint8x16x2_t p = vld2q_u8(a);
    vst1q_u8(r, p.val[0]); vst1q_u8(r + 16, p.val[1]);
    uint16x4x4_t q = vld4_u16((const uint16_t *)a);
    vst1_u16((uint16_t *)(r + 32), q.val[0]); vst1_u16((uint16_t *)(r + 40), q.val[1]); vst1_u16((uint16_t *)(r + 48), q.val[2]); vst1_u16((uint16_t *)(r + 56), q.val[3]);
    uint32x4x2_t s = { { vld1q_u32((const uint32_t *)a), vld1q_u32((const uint32_t *)(a + 16)) } };
    vst2q_u32((uint32_t *)(r + 64), s);
    vst1q_u8(r + 96, vld1q_dup_u8(a + 5));
    vst1q_u16((uint16_t *)(r + 112), vld1q_lane_u16((const uint16_t *)(a + 2), vld1q_u16((const uint16_t *)(a + 16)), 3));
    vst1_lane_u32((uint32_t *)(r + 128), vld1_u32((const uint32_t *)a), 1);
    vst1q_u8_x2(r + 144, vld1q_u8_x2(a));
#else
    for (int i = 0; i < 16; i++) { r[i] = a[2 * i]; r[16 + i] = a[2 * i + 1]; r[96 + i] = a[5]; r[112 + i] = i == 6 || i == 7 ? a[i - 4] : a[16 + i]; }
    for (int i = 0; i < 32; i++) { r[32 + i] = a[i / 8 * 2 + i % 8 / 2 * 8 + i % 2]; r[64 + i] = a[i / 8 * 4 + i % 4 + (i & 4 ? 16 : 0)]; r[144 + i] = a[i]; }
    for (int i = 0; i < 4; i++) r[128 + i] = a[4 + i];
#endif
}

// structure loads and stores of three registers, long tables and dot products
#ifdef __aarch64__
__attribute__((target("+dotprod")))
#endif
F void neon_three(uint8_t *r, const uint8_t *a) {
#ifdef __aarch64__
    uint8x8x3_t p = vld3_u8(a); uint16x4x3_t q = vld3_u16((const uint16_t *)(a + 8));
    for (int k = 0; k < 3; k++) { vst1_u8(r + 8 * k, p.val[k]); vst1_u16((uint16_t *)(r + 24 + 8 * k), q.val[k]); }
    uint8x16_t x = vld1q_u8(a), y = vld1q_u8(a + 16); uint8x16x3_t s = { { x, y, veorq_u8(x, y) } };
    vst3q_u8(r + 48, s); s = vld3q_u8(r + 49); vst1q_u8(r + 112, s.val[0]); vst1q_u8(r + 128, s.val[1]); vst1q_u8(r + 144, s.val[2]);
    uint32x4x3_t w = { { vreinterpretq_u32_u8(y), vreinterpretq_u32_u8(x), vreinterpretq_u32_u8(s.val[0]) } }; vst3q_u32((uint32_t *)(r + 160), w);
    uint8x16x3_t t = { { x, y, s.val[1] } }; uint8x16x4_t u = { { y, x, s.val[2], s.val[0] } }; uint8x16_t i = vandq_u8(x, vdupq_n_u8(0x4f));
    vst1q_u8(r + 208, vqtbl3q_u8(t, i)); vst1q_u8(r + 224, vqtbl4q_u8(u, i));
    vst1q_u32((uint32_t *)(r + 240), vdotq_u32(w.val[0], x, y)); vst1q_s32((int32_t *)(r + 256), vdotq_s32(vreinterpretq_s32_u8(x), vreinterpretq_s8_u8(x), vreinterpretq_s8_u8(y)));
    vst1q_u32((uint32_t *)(r + 272), vdotq_laneq_u32(w.val[0], x, y, 3));
#else
    uint8_t s[3][16], v[48], t[64]; const uint8_t *x = a, *y = a + 16;
    for (int k = 0; k < 3; k++) for (int i = 0; i < 8; i++) { r[8 * k + i] = a[3 * i + k]; r[24 + 8 * k + i] = a[8 + 6 * (i / 2) + 2 * k + i % 2]; }
    for (int i = 0; i < 16; i++) { v[3 * i] = x[i]; v[3 * i + 1] = y[i]; v[3 * i + 2] = x[i] ^ y[i]; }
    __builtin_memcpy(r + 48, v, 48);
    for (int k = 0; k < 3; k++) for (int i = 0; i < 16; i++) r[112 + 16 * k + i] = s[k][i] = r[49 + 3 * i + k];
    for (int i = 0; i < 4; i++) { __builtin_memcpy(r + 160 + 12 * i, y + 4 * i, 4); __builtin_memcpy(r + 164 + 12 * i, x + 4 * i, 4); __builtin_memcpy(r + 168 + 12 * i, s[0] + 4 * i, 4); }
    __builtin_memcpy(t, x, 16); __builtin_memcpy(t + 16, y, 16); __builtin_memcpy(t + 32, s[1], 16);
    for (int i = 0; i < 16; i++) r[208 + i] = (x[i] & 0x4f) < 48 ? t[x[i] & 0x4f] : 0;
    __builtin_memcpy(t, y, 16); __builtin_memcpy(t + 16, x, 16); __builtin_memcpy(t + 32, s[2], 16); __builtin_memcpy(t + 48, s[0], 16);
    for (int i = 0; i < 16; i++) r[224 + i] = (x[i] & 0x4f) < 64 ? t[x[i] & 0x4f] : 0;
    for (int i = 0; i < 4; i++) {
        uint32_t d, e, f; __builtin_memcpy(&d, y + 4 * i, 4); __builtin_memcpy(&e, x + 4 * i, 4); f = d;
        for (int k = 0; k < 4; k++) { d += x[4 * i + k] * y[4 * i + k]; e += (int8_t)x[4 * i + k] * (int8_t)y[4 * i + k]; f += x[4 * i + k] * y[12 + k]; }
        __builtin_memcpy(r + 240 + 4 * i, &d, 4); __builtin_memcpy(r + 256 + 4 * i, &e, 4); __builtin_memcpy(r + 272 + 4 * i, &f, 4);
    }
#endif
}
// one round of AES each way, by the instructions of the CPU
#if defined(__x86_64__) || defined(__aarch64__)
#if defined(__x86_64__)
#include <immintrin.h>
__attribute__((target("aes")))
#elif defined(__aarch64__)
__attribute__((target("+crypto")))
#endif
F void aes_steps(uint8_t *r, const uint8_t *a) {
#if defined(__x86_64__)
    __m128i x = _mm_loadu_si128((const __m128i *)a), k = _mm_loadu_si128((const __m128i *)(a + 16)), z = _mm_setzero_si128(), v[6];
    __m128i y = _mm_xor_si128(x, k);
    v[0] = _mm_aesenclast_si128(y, z); v[1] = _mm_aesdeclast_si128(y, z); v[2] = _mm_aesenc_si128(y, z); v[3] = _mm_aesdec_si128(y, z);
    v[4] = _mm_aesenc_si128(_mm_aesdeclast_si128(x, z), z); v[5] = _mm_aesimc_si128(x);
    for (int i = 0; i < 6; i++) _mm_storeu_si128((__m128i *)r + i, v[i]);
#elif defined(__aarch64__)
    uint8x16_t x = vld1q_u8(a), k = vld1q_u8(a + 16);
    vst1q_u8(r, vaeseq_u8(x, k)); vst1q_u8(r + 16, vaesdq_u8(x, k)); vst1q_u8(r + 32, vaesmcq_u8(vaeseq_u8(x, k))); vst1q_u8(r + 48, vaesimcq_u8(vaesdq_u8(x, k)));
    vst1q_u8(r + 64, vaesmcq_u8(x)); vst1q_u8(r + 80, vaesimcq_u8(x));
#endif
}
#endif
// a block of SHA-256 and one of SHA-1, whose schedules only take the 32 bytes that there are
#ifdef __aarch64__
__attribute__((target("+crypto")))
#endif
F void sha_steps(uint8_t *r, const uint8_t *a) {
#ifdef __aarch64__
    uint32x4_t x = vld1q_u32((const uint32_t *)a), y = vld1q_u32((const uint32_t *)(a + 16)), k = veorq_u32(x, y), m = vsha256su1q_u32(vsha256su0q_u32(x, y), k, y);
    vst1q_u32((uint32_t *)r, m); vst1q_u32((uint32_t *)(r + 16), vsha256hq_u32(x, y, k)); vst1q_u32((uint32_t *)(r + 32), vsha256h2q_u32(y, x, k));
    vst1q_u32((uint32_t *)(r + 48), vsha1su1q_u32(vsha1su0q_u32(x, y, k), y));
    uint32_t e = vgetq_lane_u32(y, 0);
    vst1q_u32((uint32_t *)(r + 64), vsha1cq_u32(x, e, k)); vst1q_u32((uint32_t *)(r + 80), vsha1pq_u32(x, e, k)); vst1q_u32((uint32_t *)(r + 96), vsha1mq_u32(x, vsha1h_u32(e), k));
#else
#define ROR(v, n) ((v) >> (n) | (v) << (32 - (n)))
    uint32_t w[8], h[8], o[4], sha_k[4];
    __builtin_memcpy(h, a, 32); __builtin_memcpy(w, a, 32); for (int i = 0; i < 4; i++) sha_k[i] = w[i] ^ w[4 + i];
    for (int i = 0; i < 4; i++) {
        uint32_t p = w[i + 1], q = i < 2 ? w[6 + i] : o[i - 2], t = i < 3 ? sha_k[i + 1] : w[4];
        o[i] = w[i] + (ROR(p, 7) ^ ROR(p, 18) ^ p >> 3) + t + (ROR(q, 17) ^ ROR(q, 19) ^ q >> 10);
    }
    __builtin_memcpy(r, o, 16);
    for (int i = 0; i < 4; i++) {
        uint32_t t = h[7] + (ROR(h[4], 6) ^ ROR(h[4], 11) ^ ROR(h[4], 25)) + ((h[4] & h[5]) ^ (~h[4] & h[6])) + sha_k[i], u = (ROR(h[0], 2) ^ ROR(h[0], 13) ^ ROR(h[0], 22)) + ((h[0] & h[1]) ^ (h[0] & h[2]) ^ (h[1] & h[2]));
        h[7] = h[6]; h[6] = h[5]; h[5] = h[4]; h[4] = h[3] + t; h[3] = h[2]; h[2] = h[1]; h[1] = h[0]; h[0] = t + u;
    }
    __builtin_memcpy(r + 16, h, 32); __builtin_memcpy(h, a, 32);
    for (int i = 0; i < 4; i++) { uint32_t t = w[i] ^ w[i + 2] ^ sha_k[i] ^ (i < 3 ? h[5 + i] : o[0]); o[i] = ROR(t, 31); }
    __builtin_memcpy(r + 48, o, 16);
    for (int f = 0; f < 3; f++) {
        uint32_t s[5]; __builtin_memcpy(s, a, 20); if (f == 2) s[4] = ROR(s[4], 2);
        for (int i = 0; i < 4; i++) {
            uint32_t g = f == 0 ? (s[1] & s[2]) | (~s[1] & s[3]) : f == 1 ? s[1] ^ s[2] ^ s[3] : (s[1] & s[2]) | (s[1] & s[3]) | (s[2] & s[3]), t = ROR(s[0], 27) + g + s[4] + sha_k[i];
            s[4] = s[3]; s[3] = s[2]; s[2] = ROR(s[1], 2); s[1] = s[0]; s[0] = t;
        }
        __builtin_memcpy(r + 64 + 16 * f, s, 16);
    }
#undef ROR
#endif
}
// CRC-32 with both polynomials
#ifdef __aarch64__
#include <arm_acle.h>
__attribute__((target("+crc")))
#endif
F void crc_steps(uint8_t *r, const uint8_t *a) {
    uint64_t x; uint32_t c[2]; __builtin_memcpy(&x, a, 8); __builtin_memcpy(&c[0], a + 8, 4); c[1] = c[0];
#ifdef __aarch64__
    c[0] = __crc32d(__crc32w(__crc32h(__crc32b(c[0], (uint8_t)x), (uint16_t)(x >> 8)), (uint32_t)(x >> 16)), x);
    c[1] = __crc32cd(__crc32cw(__crc32ch(__crc32cb(c[1], (uint8_t)x), (uint16_t)(x >> 8)), (uint32_t)(x >> 16)), x);
#else
    for (int p = 0; p < 2; p++) for (int s = 0; s < 4; s++) for (int i = 0; i < 1 << s; i++) {
        c[p] ^= (uint8_t)(x >> 8 * (s % 3 + i)); for (int k = 0; k < 8; k++) c[p] = c[p] >> 1 ^ (c[p] & 1 ? (p ? 0x82f63b78u : 0xedb88320u) : 0);
    }
#endif
    __builtin_memcpy(r, c, 8);
}
// variables of each thread
__thread int tl_count = 3; __thread signed char tl_text[16]; __thread long tl_pair[2] = { 5, 7 };
F long tl_step(long a, int i) { tl_count += (short)a; tl_text[i & 15] = (signed char)a; tl_pair[1] ^= a; return tl_pair[1] * 31 + tl_count + tl_text[(i + 1) & 15]; }
// structures in an array, through a pointer
struct row { long a; int b; short c, d; int e, f; };
F long row_sum(struct row *p, int n) { long t = 0; for (int i = 0; i < n; i++) t = t * 3 + (p[i].a ^ p[i].b) - p[i].d; return (long)((unsigned long)t ^ p[n].f); }
F void row_swap(struct row *p, long i, long j) { struct row t = p[i]; p[i] = p[j]; p[j] = t; p[i].b ^= 5; p[j].c = p[i].d; }
F struct row *row_find(struct row *p, int n, int b) { for (struct row *q = p + n; q-- > p;) if (q->b == b) return q; return 0; }
// places in the stack frame whose addresses are given to functions that write them
F int two_parts(long x, int *low, long *rest) { if (x == 0) return 0; *low = (int)(x & 0xffff); *rest = x >> 16; return 1; }
F long frame_pieces(long a, long b) { int l1 = 1, l2; long r1 = 2, r2 = 3; int n = two_parts(a, &l1, &r1); n += two_parts(b, &l2, &r2) ? l2 : 7; r1 ^= r2; if (two_parts(r1, &l2, &r2)) n ^= l2; return n + l1 * 3L + (r1 ^ r2); }
F void count_up(int *v, int n) { while (n-- > 0) *v++ += n; }
F long frame_array(long a, int n) { int v[6]; for (int i = 0; i < 6; i++) v[i] = i + (short)a; long x = a; int l = 0; count_up(v, 1 + (n & 3)); two_parts(a, &l, &x); return v[0] + v[3] * 5L + v[5] + x + l; }
// a structure of the program in the stack frame, that its functions fill and read
struct tally { long sum; int count, last; short low, high; long seen[2]; };
F void tally_init(struct tally *t, int last) { t->sum = 0; t->count = 0; t->last = last; t->low = t->high = 0; t->seen[0] = last; }
F int tally_add(struct tally *t, int v) { t->sum += v; t->count++; t->last ^= v; if ((short)v > t->high) t->high = v; else t->low = v; t->seen[1] = v; return t->count; }
F long tally_up(long a, int n) { long before = (a ^ n) & 0xffffff; struct tally t, u; tally_init(&t, n); tally_init(&u, 5); for (int i = 0; i < (n & 7); i++) if (tally_add(&t, (short)a + i) & 1) tally_add(&u, t.last & 0xff); t.sum -= u.sum; tally_add(&t, u.high); return t.sum * 3 + t.count + t.low + u.last + before; }
// divisions by constants, which are multiplications to a compiler
#define DIVS(T, x) ((x) / 3 ^ (T)((x) / 5) << 1 ^ (T)((x) / 6) << 2 ^ (T)((x) / 7) << 3 ^ (T)((x) / 10) << 4 ^ (T)((x) / 14) << 5 ^ (T)((x) / 25) << 6 ^ (T)((x) / 641) << 7 ^ (T)((x) / 1000) << 8 ^ (T)((x) / 1000000007) << 9)
#define MODS(T, x) ((x) % 3 + (T)((x) % 7) * 5 + (T)((x) % 10) * 11 + (T)((x) % 100) * 13 + (T)((x) % 86400) * 17 + (T)((x) % 1000003) * 19)
F unsigned long udiv_long(unsigned long x) { return DIVS(unsigned long, x); }
F unsigned long udiv_int(unsigned x) { return DIVS(unsigned long, x); }
F unsigned long sdiv_long(long x) { return DIVS(unsigned long, x); }
F unsigned long sdiv_int(int x) { return DIVS(unsigned long, x); }
F unsigned long umod_long(unsigned long x) { return MODS(unsigned long, x); }
F unsigned long umod_int(unsigned x) { return MODS(unsigned long, x); }
F unsigned long smod_long(long x) { return MODS(unsigned long, x); }
F unsigned long smod_int(int x) { return MODS(unsigned long, x); }
F long by_powers(long x, int y) { return (x / 2 ^ x / 8 * 3 ^ x / 4096 * 5) + (y / 2 ^ y / 16 * 3L) + x % 2 * 7 + x % 64 * 11 + y % 4 * 13L + y % 1024; }
F long digits(unsigned char *p, unsigned long x, int y) { int n = 0; do p[n++] = '0' + x % 10; while ((x /= 10) != 0); p[n++] = y / 100 % 10 + '0'; p[n++] = y % 10 + '0'; return n; }
F long small_divs(long x) { unsigned char a = x; short b = x >> 8; unsigned short c = x >> 24; signed char d = x >> 40; return a / 10 + a % 10 * 3L + b / 7 * 5L + b % 100 * 7L + c / 1000 * 11L + c % 60 * 13L + d / 3 * 17L + d % 5 * 19L + b % 16 * 23L + d / 4 * 29L; }
F long small_signs(long x, long y) { signed char a = x, b = y; short c = x >> 8, d = y >> 8; signed char s = a + b, t = a - b * 3; short u = c - d; return (s < 0) + (t > 5) * 2 + (u >= -7) * 4 + (s >> 2) * 5 + (t >> 3) * 7L + (u >> 4) * 11L + ((signed char)(x >> 32) < b) * 13 + ((unsigned char)s == (unsigned char)(x >> 24)) * 17 + ((short)(y >> 32) >> 5) * 19L + ((signed char)(y >> 40) <= -3) * 23 + s % 7 * 29; }
F unsigned hashes(unsigned x, long n) { unsigned h = 0x811c9dc5u; unsigned long g = 0xcbf29ce484222325ul; for (int i = 0; i < 4; i++) { h = (h ^ (x >> i * 8 & 0xff)) * 0x01000193u; g = (g ^ (n >> i * 8 & 0xff)) * 0x100000001b3ul; } return h ^ g ^ g >> 32 ^ x * 0x9e3779b1u; }
// structures that are copied, cleared and written in one move
struct record { long id; int kind, flags; long links[6]; char *name; int low, high; long tail[5]; };
F void record_copy(struct record *to, const struct record *from, int n) { *to = *from; to->kind += n; }
F void record_clear(struct record *r, long id) { __builtin_memset(r, 0, sizeof *r); r->id = id; r->flags = 3; }
F void record_pairs(struct record *r, struct record *q, long a, long b, int c, int d) { r->links[0] = a; r->links[1] = b; r->low = c; r->high = d; r->links[4] = q->links[5]; r->links[5] = q->links[4]; q->links[0] = 0; q->links[1] = 0; r->tail[0] = c; r->tail[1] = b; q->kind = d; q->flags = c; }
F long record_swap(struct record *r, long n) { struct record t = r[0]; t.links[n & 3] += n; r[0] = r[1]; r[1] = t; return t.links[2] + r[0].links[2]; }
F void words_down(long *p) { long a = p[1], b = p[2], c = p[3], d = p[4], e = p[5], f = p[6]; p[0] = a; p[1] = b; p[2] = c; p[3] = d; p[4] = e; p[5] = f; }
// structures that hold pointers, and parts of a list that different functions look at
struct held { long id; unsigned char *text; int *counts; unsigned *marks; struct held *next; short *small; signed char *signs; long *longs; };
F long held_sum(struct held *h, long n) { long s = 0; for (; h; h = h->next) { s += h->counts[n & 3] * 3L + h->small[n & 7] + h->marks[1] / 7 + (h->marks[n & 3] > 0x90000000u) + (h->signs[2] >> 1); s ^= h->longs[1]; } return s; }
F long held_text(struct held *h, long n) { extern unsigned long strlen(const char *); long s = strlen((char *)h->text) + strlen((char *)h->next->text) * 3; s += h->text[n & 7] * 5 + (h->text[1] > 0x80) + (h->next->text[2] >> 2) + (h->text[3] < h->next->text[3]); return s * 2 + h->id; }
F void held_set(struct held *h, long n) { h->next->counts[1] = n; h->counts[n & 3] += 5; h->small[3] = h->small[2] - 1; *h->signs = n >> 8; h->marks[n & 3] >>= 3; h->text[n & 7] ^= 0x15; h->longs++; *h->longs = h->id; h->next->text += 1; }
F long held_walk(struct held *h, long n) { while (h->next && h->id != n) { *h->text += 1; h->counts++; h = h->next; } return *h->counts + h->counts[-1] * 3L + *h->small; }
// the same in global variables
struct held *held_first;
unsigned char *held_now;
int *held_counts;
F long held_globals(long n) { extern unsigned long strlen(const char *); unsigned long s = strlen((char *)held_now); for (struct held *h = held_first; h; h = h->next) s = s * 3 + h->id + h->signs[n & 7]; s += held_counts[n & 3] + held_now[n & 7] * 3L + (held_now[1] > 0x80) + (held_counts[1] >> 3) + held_first->small[n >> 2 & 3]; held_first->next->id = n; held_now++; *held_counts++ = n; held_first = held_first->next; return s + *held_now; }
// fields that are read and written in part, or several at once
struct parts { int id, flags; unsigned long when; unsigned state; short low, high; unsigned char kind, level; short pad; int count; };
F long parts_bits(struct parts *p, long n) { long s = p->id * 3L + p->count; if (p->flags & 0x1000) p->flags |= 0x200000; if ((p->state >> 16 & 0xff) >= 0x80) p->state &= ~0x4000u; p->flags ^= n & 1 ? 0x80000000u : 0x100; if (n & 2) p->state |= 0x81000000u; s += (signed char)(p->state >> 8) + (p->when >> 24 & 0xff) * 5 + (p->flags & 0x400000 ? 7 : 0); return s ^ p->low; }
F long parts_bytes(struct parts *p, long n) { unsigned char *when = (unsigned char *)&p->when; when[3] = n; when[6] += 3; *(unsigned *)(when + 4) ^= n >> 8; p->count = p->when >> 40; ((unsigned char *)&p->flags)[1] = p->kind; return p->when + p->flags; }
F long parts_reset(struct parts *p, struct parts *q, int n) { long s = p->id + p->flags * 3L + p->low * 5L + p->high * 7L; p->id = 0; p->flags = 0; p->low = -1; p->high = -1; p->kind = 0; p->level = 0; p->pad = 0; p->count = n; q->id = p->id; q->flags = p->count; q->low = p->low; q->high = q->low + n; return s + q->kind * 11 + q->level; }
// structures on the stack frame, of which one is chosen when the program runs
F long frame_chosen(long n, long k) { struct parts a, b; struct parts *p = n & 1 ? &a : &b; volatile struct held c; struct held *q = n & 2 ? (struct held *)&c : 0; a.id = n; a.flags = k; a.when = n ^ k; a.low = n >> 3; a.high = 3; a.count = 5; b = a; b.count = k >> 9; p->count += (int)(k & 0xffff); p->when -= n; p->low = k; c.id = k; c.next = (struct held *)&c; if (q) q->id ^= n & 0xffff; return a.count + b.count * 3L + (a.when ^ b.when * 5) + a.low + b.low * 7L + a.flags + b.high + (c.next->id >> 4); }
// arrays inside a structure
struct ring { long total; int slot[6]; short mark; unsigned char name[10]; long seen[3]; };
F void ring_put(struct ring *r, long i, int v) { r->total += v; r->slot[i % 6] = v; r->mark ^= v; r->name[i % 10] = v; r->seen[i % 3] = i; }
F long ring_get(const struct ring *r, unsigned i) { return r->slot[i % 6] + r->total + r->name[i % 9 + 1] * 3L + r->mark + (r->seen[i % 3] ^ r->seen[0]); }
F long ring_scan(struct ring *r, int n) { long s = r->mark; for (int i = 0; i < n; i++) { s += r->slot[i]; r->slot[i] = i; } for (int i = 0; r->name[i] && i < 9; i++) s ^= (long)r->name[i] << i; return s + r->total; }
// structures of the C library: in the stack frame, and right from its result
F long day_of(long t) { extern struct tm *gmtime_r(const time_t *, struct tm *); struct tm x; time_t s = t; gmtime_r(&s, &x); return x.tm_year * 1000L + x.tm_yday * 10 + x.tm_wday; }
F long seconds_of(int y, int m, int d) { extern long timegm(struct tm *); struct tm x; __builtin_memset(&x, 0, sizeof x); x.tm_year = y; x.tm_mon = m; x.tm_mday = d; return timegm(&x); }
F int hour_of(long t) { time_t s = t; return gmtime(&s)->tm_hour; }
// products without carries
F void clmul_steps(uint8_t *r, const uint8_t *a) {
    uint64_t x, y, l, h, m; __builtin_memcpy(&x, a, 8); __builtin_memcpy(&y, a + 16, 8);
#ifdef __riscv
    __asm__(".option push; .option arch, +zbc; clmul %0, %3, %4; clmulh %1, %3, %4; clmulr %2, %3, %4; .option pop" : "=&r"(l), "=&r"(h), "=&r"(m) : "r"(x), "r"(y));
#else
    unsigned __int128 p = 0; for (int i = 0; i < 64; i++) p ^= y >> i & 1 ? (unsigned __int128)x << i : 0;
    l = (uint64_t)p; h = (uint64_t)(p >> 64); m = (uint64_t)(p >> 63);
#endif
    __builtin_memcpy(r, &l, 8); __builtin_memcpy(r + 8, &h, 8); __builtin_memcpy(r + 16, &m, 8);
}

#ifdef __x86_64__
#include <immintrin.h>
#define V(k) _mm_loadu_si128(a + (k))
#define VS(k) _mm_loadu_ps((const float *)(a + (k)))
#define VD(k) _mm_loadu_pd((const double *)(a + (k)))
#define R(e) _mm_storeu_si128(r++, (e))
#define RS(e) _mm_storeu_ps((float *)r++, (e))
#define RD(e) _mm_storeu_pd((double *)r++, (e))
F void vec_add(__m128i *r, const __m128i *a) {
    R(_mm_add_epi8(V(0), V(1))); R(_mm_add_epi16(V(0), V(1))); R(_mm_add_epi32(V(0), V(1))); R(_mm_add_epi64(V(0), V(1)));
    R(_mm_sub_epi8(V(0), V(1))); R(_mm_sub_epi16(V(0), V(1))); R(_mm_sub_epi32(V(0), V(1))); R(_mm_sub_epi64(V(0), V(1)));
    R(_mm_adds_epi8(V(0), V(1))); R(_mm_adds_epi16(V(0), V(1))); R(_mm_adds_epu8(V(0), V(1))); R(_mm_adds_epu16(V(0), V(1)));
    R(_mm_subs_epi8(V(0), V(1))); R(_mm_subs_epi16(V(0), V(1))); R(_mm_subs_epu8(V(0), V(1))); R(_mm_subs_epu16(V(0), V(1)));
}
F void vec_mul(__m128i *r, const __m128i *a) {
    R(_mm_mullo_epi16(V(0), V(1))); R(_mm_mulhi_epi16(V(0), V(1))); R(_mm_mulhi_epu16(V(0), V(1))); R(_mm_madd_epi16(V(0), V(1)));
    R(_mm_mul_epu32(V(0), V(1))); R(_mm_sad_epu8(V(0), V(1))); R(_mm_avg_epu8(V(0), V(1))); R(_mm_avg_epu16(V(0), V(1)));
    R(_mm_min_epu8(V(0), V(1))); R(_mm_max_epu8(V(0), V(1))); R(_mm_min_epi16(V(0), V(1))); R(_mm_max_epi16(V(0), V(1)));
}
F void vec_cmp(__m128i *r, const __m128i *a) {
    R(_mm_cmpeq_epi8(V(0), V(1))); R(_mm_cmpeq_epi16(V(0), V(1))); R(_mm_cmpeq_epi32(V(0), V(1)));
    R(_mm_cmpgt_epi8(V(0), V(1))); R(_mm_cmpgt_epi16(V(0), V(1))); R(_mm_cmpgt_epi32(V(0), V(1)));
    R(_mm_andnot_si128(V(0), V(1))); R(_mm_cvtsi32_si128(_mm_movemask_epi8(V(0))));
    R(_mm_cvtsi32_si128(_mm_movemask_pd(VD(0)) + 8 * _mm_movemask_ps(VS(1))));
}
F void vec_pack(__m128i *r, const __m128i *a) {
    R(_mm_packs_epi16(V(0), V(1))); R(_mm_packus_epi16(V(0), V(1))); R(_mm_packs_epi32(V(0), V(1)));
    R(_mm_unpacklo_epi8(V(0), V(1))); R(_mm_unpackhi_epi8(V(0), V(1))); R(_mm_unpacklo_epi16(V(0), V(1))); R(_mm_unpackhi_epi16(V(0), V(1)));
    R(_mm_unpacklo_epi32(V(0), V(1))); R(_mm_unpackhi_epi32(V(0), V(1))); R(_mm_unpacklo_epi64(V(0), V(1))); R(_mm_unpackhi_epi64(V(0), V(1)));
    R(_mm_shuffle_epi32(V(0), 0x2d)); R(_mm_shufflelo_epi16(V(0), 0x2d)); R(_mm_shufflehi_epi16(V(0), 0x2d));
    RS(_mm_shuffle_ps(VS(0), VS(1), 0x2d)); RD(_mm_shuffle_pd(VD(0), VD(1), 1)); R(_mm_insert_epi16(V(0), 77, 5)); R(_mm_cvtsi32_si128(_mm_extract_epi16(V(0), 3)));
}
F void vec_shift(__m128i *r, const __m128i *a, int n) {
    __m128i c = _mm_cvtsi32_si128(n);
    R(_mm_slli_epi16(V(0), 3)); R(_mm_slli_epi32(V(0), 7)); R(_mm_slli_epi64(V(0), 11)); R(_mm_srli_epi16(V(0), 3)); R(_mm_srli_epi32(V(0), 7)); R(_mm_srli_epi64(V(0), 11));
    R(_mm_srai_epi16(V(0), 3)); R(_mm_srai_epi32(V(0), 7)); R(_mm_slli_si128(V(0), 5)); R(_mm_srli_si128(V(0), 5));
    R(_mm_sll_epi16(V(0), c)); R(_mm_sll_epi32(V(0), c)); R(_mm_sll_epi64(V(0), c)); R(_mm_srl_epi16(V(0), c)); R(_mm_srl_epi32(V(0), c)); R(_mm_srl_epi64(V(0), c));
    R(_mm_sra_epi16(V(0), c)); R(_mm_sra_epi32(V(0), c));
}
F void vec_float(__m128i *r, const __m128i *a) {
    RS(_mm_add_ps(VS(2), VS(3))); RS(_mm_sub_ps(VS(2), VS(3))); RS(_mm_mul_ps(VS(2), VS(3))); RS(_mm_min_ps(VS(2), VS(3))); RS(_mm_max_ps(VS(2), VS(3)));
    RD(_mm_add_pd(VD(4), VD(5))); RD(_mm_sub_pd(VD(4), VD(5))); RD(_mm_mul_pd(VD(4), VD(5))); RD(_mm_min_pd(VD(4), VD(5))); RD(_mm_max_pd(VD(4), VD(5)));
    RS(_mm_cmplt_ps(VS(2), VS(3))); RS(_mm_cmpneq_ps(VS(2), VS(3))); RS(_mm_cmpnle_ps(VS(2), VS(3))); RD(_mm_cmple_pd(VD(4), VD(5))); RD(_mm_cmpord_pd(VD(4), VD(5)));
    RD(_mm_cmpnlt_sd(VD(4), VD(5))); RS(_mm_cmpeq_ss(VS(2), VS(3))); RD(_mm_unpacklo_pd(VD(4), VD(5))); RD(_mm_unpackhi_pd(VD(4), VD(5))); RD(_mm_andnot_pd(VD(4), VD(5)));
}
F void vec_convert(__m128i *r, const __m128i *a) {
    RS(_mm_cvtepi32_ps(V(0))); RD(_mm_cvtepi32_pd(V(0))); R(_mm_cvttps_epi32(VS(2))); R(_mm_cvtps_epi32(VS(2))); R(_mm_cvttpd_epi32(VD(4))); R(_mm_cvtpd_epi32(VD(4)));
    RD(_mm_cvtps_pd(VS(2))); RS(_mm_cvtpd_ps(VD(4)));
}
__attribute__((target("sse4.2"))) F long vec_sse4(__m128i *r, const __m128i *a) {
    R(_mm_shuffle_epi8(V(0), V(1))); R(_mm_abs_epi8(V(0))); R(_mm_abs_epi16(V(0))); R(_mm_alignr_epi8(V(0), V(1), 5)); R(_mm_hadd_epi16(V(0), V(1))); R(_mm_maddubs_epi16(V(0), V(1)));
    R(_mm_mullo_epi32(V(0), V(1))); R(_mm_packus_epi32(V(0), V(1))); R(_mm_min_epu32(V(0), V(1))); R(_mm_max_epi8(V(0), V(1))); R(_mm_blendv_epi8(V(0), V(1), V(2))); R(_mm_blend_epi16(V(0), V(1), 0x5a));
    R(_mm_cvtepu8_epi16(V(0))); R(_mm_cvtepi16_epi32(V(0))); R(_mm_cvtepu8_epi64(V(0))); R(_mm_insert_epi8(V(0), 9, 3)); R(_mm_insert_epi64(V(0), 9, 1)); R(_mm_cmpgt_epi64(V(0), V(1)));
    RD(_mm_round_pd(VD(4), 9)); RS(_mm_round_ps(VS(2), 10)); RD(_mm_round_sd(VD(4), VD(5), 11));
    return _mm_testz_si128(V(0), V(1)) + _mm_extract_epi32(V(0), 2) + _mm_crc32_u32(1, _mm_extract_epi8(V(0), 7)) + _mm_crc32_u64(3, _mm_extract_epi64(V(1), 1));
}
__attribute__((target("avx,fma,bmi,bmi2"))) F long vec_vex(__m128i *r, const __m128i *a, unsigned long x, unsigned long y) {
    RD(_mm_fmadd_pd(VD(4), VD(5), VD(6))); RD(_mm_fnmadd_sd(VD(4), VD(5), VD(6))); RS(_mm_fmsub_ss(VS(2), VS(3), VS(2))); R(_mm_add_epi32(V(0), V(1))); RD(_mm_blendv_pd(VD(4), VD(5), VD(6)));
    unsigned long long h; unsigned long l = _mulx_u64(x, y, &h);
    return l + h + _bzhi_u64(x, y) + _blsr_u64(x) * 3 + _blsi_u64(y) + (~x & y) + (x << (y & 63)) + (long)((long)x >> (y & 63));
}
#define W(k) _mm256_loadu_si256((const __m256i *)(a + (k)))
#define WS(k) _mm256_loadu_ps((const float *)(a + (k)))
#define WD(k) _mm256_loadu_pd((const double *)(a + (k)))
#define Q(e) (_mm256_storeu_si256((__m256i *)r, (e)), r += 2)
#define QS(e) (_mm256_storeu_ps((float *)r, (e)), r += 2)
#define QD(e) (_mm256_storeu_pd((double *)r, (e)), r += 2)
__attribute__((target("avx2"))) F long vec_avx2(__m128i *r, const __m128i *a) {
    Q(_mm256_add_epi8(W(0), W(2))); Q(_mm256_add_epi64(W(0), W(2))); Q(_mm256_xor_si256(W(0), W(2))); Q(_mm256_cmpeq_epi32(W(0), W(2)));
    Q(_mm256_shuffle_epi8(W(0), W(2))); Q(_mm256_alignr_epi8(W(0), W(2), 5)); Q(_mm256_unpackhi_epi16(W(0), W(2))); Q(_mm256_slli_epi32(W(0), 7));
    Q(_mm256_srl_epi64(W(0), _mm_cvtsi32_si128(9))); Q(_mm256_sllv_epi32(W(0), _mm256_and_si256(W(2), _mm256_set1_epi32(47)))); Q(_mm256_srav_epi32(W(0), W(2)));
    return _mm256_movemask_epi8(W(1)) + 3L * _mm256_testz_si256(W(0), W(2)) + 5L * _mm256_testc_si256(W(0), W(0));
}
__attribute__((target("avx2"))) F long vec_avx2_cross(__m128i *r, const __m128i *a) {
    Q(_mm256_permute4x64_epi64(W(0), 0x4b)); Q(_mm256_permute2x128_si256(W(0), W(2), 0x21)); Q(_mm256_permute2x128_si256(W(0), W(2), 0x83)); Q(_mm256_permutevar8x32_epi32(W(0), W(2)));
    Q(_mm256_inserti128_si256(W(0), V(2), 1)); Q(_mm256_inserti128_si256(W(0), V(3), 0)); R(_mm256_extracti128_si256(W(0), 1)); Q(_mm256_broadcastb_epi8(V(0))); Q(_mm256_broadcastq_epi64(V(1))); R(_mm_broadcastw_epi16(V(2)));
    Q(_mm256_cvtepu8_epi16(V(0))); Q(_mm256_cvtepi8_epi32(V(0))); Q(_mm256_cvtepu32_epi64(V(1))); Q(_mm256_blend_epi32(W(0), W(2), 0xa5));
    return _mm256_extract_epi32(W(0), 6);
}
__attribute__((target("avx"))) F long vec_avx(__m128i *r, const __m128i *a) {
    QD(_mm256_add_pd(WD(4), WD(4))); QS(_mm256_mul_ps(WS(2), WS(2))); QD(_mm256_shuffle_pd(WD(0), WD(2), 6)); QD(_mm256_blend_pd(WD(0), WD(2), 9)); QS(_mm256_blend_ps(WS(0), WS(2), 0x5c)); QD(_mm256_permute_pd(WD(0), 6));
    QD(_mm256_cvtps_pd(VS(2))); QD(_mm256_cvtepi32_pd(V(0))); RS(_mm256_cvtpd_ps(WD(4))); R(_mm256_cvttpd_epi32(WD(4))); QS(_mm256_cvtepi32_ps(W(0))); QS(_mm256_cmp_ps(WS(2), WS(2), _CMP_LE_OQ)); QS(_mm256_broadcast_ss((const float *)a + 3));
    return _mm256_movemask_pd(WD(0)) * 16 + _mm256_movemask_ps(WS(1));
}
__attribute__((target("sha,sse4.1"))) F void vec_sha(__m128i *r, const __m128i *a) {
    __m128i k = _mm_xor_si128(V(0), V(1));
    R(_mm_sha256rnds2_epu32(V(0), V(1), k)); R(_mm_sha256msg1_epu32(V(0), V(1))); R(_mm_sha256msg2_epu32(V(0), V(1)));
    R(_mm_sha1rnds4_epu32(V(0), V(1), 0)); R(_mm_sha1rnds4_epu32(V(0), V(1), 1)); R(_mm_sha1rnds4_epu32(V(0), V(1), 2)); R(_mm_sha1rnds4_epu32(V(0), V(1), 3));
    R(_mm_sha1nexte_epu32(V(0), V(1))); R(_mm_sha1msg1_epu32(V(0), V(1))); R(_mm_sha1msg2_epu32(V(0), V(1)));
}
__attribute__((target("aes"))) F void vec_aes(__m128i *r, const __m128i *a) {
    R(_mm_aesenc_si128(V(0), V(1))); R(_mm_aesenclast_si128(V(0), V(1))); R(_mm_aesdec_si128(V(0), V(1))); R(_mm_aesdeclast_si128(V(0), V(1))); R(_mm_aesimc_si128(V(0))); R(_mm_aeskeygenassist_si128(V(1), 0x36));
}
// a loop the compiler turns into one on ymm registers at -O2
__attribute__((target("avx2"), optimize("O2", "tree-vectorize"))) F long vec_avx2_loop(const int *p, int n) {
    long s = 0;
    for (int i = 0; i < n; i++) s += p[i] > 3 ? p[i] * 5 : p[i];
    return s;
}
#endif
#if defined(__x86_64__)
// `long double` parameters and results: on the stack, and in st(0)
F long double ld_half(long double x) { return x < 0 ? -x : x / 2; }
F long double ld_mix(long a, long double x, int b, long double y) { return b & 1 ? ld_half(x) + a : y; }
F long double ld_of(double x) { return x; }
F long ld_sum(long a, long b) {
    long double x = (long double)a / 3, y = ld_mix(b, x, (int)a, (long double)(b >> 9));
    return (long)(ld_half(y) + ld_of((double)(a >> 7)) + __builtin_fmodl(y, 7));
}
// x87: comparisons through the status word, remainders and constants
F long x87_ops(long a, long b) {
    long double x = (long double)a / 3, y = (long double)(b | 1) / 7, rem, lg, root;
    unsigned short sw;
    __asm__("fprem" : "=t"(rem) : "0"((long double)(a & 0xffffff)), "u"((long double)((b & 0xff) | 1)) : "cc");
    __asm__("fyl2x" : "=t"(lg) : "0"((long double)4), "u"((long double)(b & 15)) : "st(1)");
    __asm__("fabs; fsqrt" : "=t"(root) : "0"((long double)((a & 0xff) * (a & 0xff))));
    __asm__("fucompp; fnstsw %0" : "=a"(sw) : "t"(x), "u"(y) : "st", "st(1)", "cc");
    return (long)rem + (long)lg * 7 + (long)root * 3 + (sw & 0x4500) + (x > y);
}
#endif
// a variable number of arguments: handed on, handed on twice, passed, and read here
F int va_text(char *out, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out, 64, fmt, ap);
    va_end(ap);
    return n;
}
F long va_twice(char *out, int twice, const char *fmt, ...) {
    va_list ap;
    long n = 0;
    if (twice) {
        va_start(ap, fmt);
        n = vsnprintf(out, 8, fmt, ap);
        va_end(ap);
    }
    va_start(ap, fmt);
    n = n * 100 + vsnprintf(out, 64, fmt, ap);
    va_end(ap);
    return n;
}
F long va_calls(char *out, long a, double x) {
    char part[64];
    long n = va_text(part, "%ld/%g", a, x * 2);
    n += va_text(out, "%s %d %ld %c %g %d %d", part, 1, a >> 3, 'x', x, 4, 5);
    return n + va_twice(part, n > 9, "%ld", a);
}
// the classes of characters: each is a look into the table of glibc
F unsigned long char_classes(const unsigned char *s, long n) {
    unsigned long r = 0;
    for (long i = 0; i < n; i++) {
        int c = s[i];
        if (isalpha(c)) r += 3;
        else if (!isdigit(c)) r ^= 0x55;
        r = r * 7 + (isspace(c) != 0) + (ispunct(c) ? 2 : 0) + (isgraph(c) ? 4 : 0);
        if (isalnum(c) || c == '_') r += 11;
        if (isupper(c) && !isxdigit(c)) r ^= 0x100;
    }
    return r;
}
F long word_length(const unsigned char *s) {
    const unsigned char *p = s;
    while (*p && !isspace(*p)) p++;
    while (isblank(*p) || iscntrl(p[1])) p++;
    return p - s;
}
F long other_case(unsigned char *out, const unsigned char *s, long n) {
    long k = 0;
    for (long i = 0; i < n; i++) {
        out[i] = (unsigned char)(i & 1 ? tolower(s[i]) : toupper(s[i]));
        k += tolower(s[i]) == toupper(s[n - 1 - i]);
    }
    return k;
}
// the address of a field is computed once for two uses, from the pointer of a loop
F long list_relabel(struct node *n, long k) {
    long changed = 0;
    while (n) {
        long *w = &n->weight;
        if (*w > k) { *w -= k; changed += *w; }
        else *w = *w * 2 + n->id;
        n = n->next;
    }
    return changed;
}
// what a function called through a pointer takes and returns
struct shape { double (*area)(const struct shape *, double); float (*mix)(float, float, long); double (*none)(void); void (*put)(double *, double, double); double w, h; };
static double shape_box(const struct shape *s, double k) { return s->w * s->h * k; }
static double shape_disc(const struct shape *s, double k) { return s->w * s->w * 3.25 + k; }
static float shape_mix(float a, float b, long n) { return n & 1 ? a - b * 2 : b; }
static float shape_first(float a, float b, long n) { return a + (b - b) + (float)(n & 3); }
static double shape_none(void) { return 0.75; }
static void shape_put(double *out, double a, double b) { out[0] = a - b; out[1] = b; }
F double by_pointer(const struct shape *s, double k) {
    double total = s->area(s, k + 1.5);
    return total * 2 + s->area(s, k - 0.5) + s->none();
}
F float by_pointer_single(const struct shape *s, const float *v, long n) {
    float sum = 0;
    for (long i = 0; i + 1 < n; i++) sum = sum * 0.5f + s->mix(v[i], v[i + 1] * 0.25f, i);
    return sum;
}
F void by_pointer_put(const struct shape *s, double *out, const double *in) {
    s->put(out, in[0] * in[1], 1.5 - in[1]);
    if (s->area(s, in[0]) > 2) out[1] = -out[1];
}
F long va_total(int n, ...) {
    va_list ap;
    long sum = 0;
    va_start(ap, n);
    while (n--) sum = sum * 3 + va_arg(ap, long);
    va_end(ap);
    return sum;
}
F double va_mean(int n, ...) {
    va_list ap;
    double sum = 0;
    int k = n;
    va_start(ap, n);
    while (k--) sum += va_arg(ap, double) * va_arg(ap, int);
    va_end(ap);
    return sum / n;
}
