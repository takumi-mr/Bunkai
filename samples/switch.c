// Dense switches compile to jump tables (the tests check that they are resolved).
#include <stdio.h>
#include <stdlib.h>

// cases 1..7, so the table is indexed by `n - 1`
const char *name(int n) {
    switch (n) {
    case 1: return "one";
    case 2: return "two";
    case 3: return "three";
    case 4: return "four";
    case 5: return "five";
    case 6: return "six";
    case 7: return "seven";
    default: return "many";
    }
}

// each case does something different, so the cases are not merged
int calc(int op, int a, int b) {
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return b ? a / b : 0;
    case 4: return a & b;
    case 5: return a | b;
    case 6: return a ^ b;
    case 7: return a << (b & 31);
    case 8: puts("eight"); return 8;
    }
    return -1;
}

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 3;
    printf("%s %d\n", name(n), calc(n, 12, 5));
    return 0;
}
