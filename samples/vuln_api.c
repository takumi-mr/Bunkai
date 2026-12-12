// Calls the vulnerability detectors report (and a few they must leave alone).
// Built without the compiler's own rewrites of printf / strcpy, so the calls stay as written.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// gets, and an unbounded copy of what the caller passes
int unsafe_input(char *name) {
    char line[64];
    char copy[16];
    gets(line);
    strcpy(copy, name);
    strcat(copy, line);
    return (int)strlen(copy);
}

// a copy of a short constant is a weaker finding than a copy of unknown data
void constant_copy(char *dst) {
    strcpy(dst, "ok");
}

// sprintf: %s takes any length, %d is bounded
int format_into(char *buf, const char *who, int n) {
    int a = sprintf(buf, "hello %s", who);
    int b = sprintf(buf + a, "%d", n);
    return a + b;
}

// a format string that the caller controls (CWE-134), next to constant ones
void print_it(const char *user, FILE *out) {
    printf(user);
    fprintf(out, user);
    printf("fixed: %s\n", user);
    fprintf(out, "%d\n", 7);
}

int main(int argc, char **argv) {
    char buf[64];
    if (argc > 1) {
        unsafe_input(argv[1]);
        constant_copy(buf);
        format_into(buf, argv[1], argc);
        print_it(argv[1], stdout);
    }
    return 0;
}
