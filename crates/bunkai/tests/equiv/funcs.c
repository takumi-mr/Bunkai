// Functions for tests/equiv.rs: compiled, decompiled and compiled again.
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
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
