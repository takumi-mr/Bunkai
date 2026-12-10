#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static int check(const char *s) {
    int sum = 0;
    for (int i = 0; s[i]; i++) sum += s[i] * (i + 1);
    if (sum == 0x5a5) return 1;
    return 0;
}
int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
int main(int argc, char **argv) {
    if (argc < 2) { puts("usage: hello <password>"); return 1; }
    if (check(argv[1])) puts("Correct password!");
    else printf("Wrong: %s (fib=%d)\n", argv[1], fib(strlen(argv[1])));
    return 0;
}
