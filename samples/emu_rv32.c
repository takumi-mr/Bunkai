// A freestanding RV32IM program for the emulator: no libc, it prints with the
// Linux `write` system call and ends with `exit`.
// Build: see build.sh (clang --target=riscv32 -march=rv32im, linked at 0x10000).

static long sys(long n, long a, long b, long c) {
    register long a7 __asm__("a7") = n;
    register long a0 __asm__("a0") = a;
    register long a1 __asm__("a1") = b;
    register long a2 __asm__("a2") = c;
    __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2) : "memory");
    return a0;
}

// where the numbers of the table end up: something to put a watchpoint on
int table[8];

static int fib(int n) {
    return n < 2 ? n : fib(n - 1) + fib(n - 2);
}

// "fib(10)=55\n" for any n up to 99
static int text(char *out, int n, int value) {
    char *p = out;
    *p++ = 'f'; *p++ = 'i'; *p++ = 'b'; *p++ = '(';
    if (n >= 10) *p++ = '0' + n / 10;
    *p++ = '0' + n % 10;
    *p++ = ')'; *p++ = '=';
    char digits[12];
    int k = 0;
    do { digits[k++] = '0' + value % 10; value /= 10; } while (value);
    while (k) *p++ = digits[--k];
    *p++ = '\n';
    return p - out;
}

void _start(void) {
    char line[32];
    for (int i = 0; i < 8; i++) table[i] = fib(i + 3);
    int total = 0;
    for (int i = 0; i < 8; i++) total += table[i];
    int n = text(line, 10, fib(10));
    sys(64, 1, (long)line, n);
    sys(93, total == 141 ? 0 : 1, 0, 0);
    for (;;) {}
}
