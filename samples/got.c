// Slots of the GOT for variables of the library itself (packed relocations, DT_RELR) and of
// another one.
#include <stdio.h>

int shared = 3;

int next(void) { return shared + 1; }

int show(void) {
    fputs("x", stdout);
    return next();
}
