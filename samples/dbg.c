/* Built with -g: the parameter names are in the DWARF, also when the symbol table is gone. */
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) int scale_sum(int base, int scale, const char *label) {
    int total = base * scale;
    for (const char *p = label; *p; p++) total += *p;
    return total;
}

/* a double between the integers does not move the integers' registers */
__attribute__((noinline)) double mix(long total, double weight, int count) {
    return weight * total + count;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    printf("%d %f\n", scale_sum(argc, atoi(argv[1]), argv[0]), mix(argc, 1.5, argc));
    return 0;
}
