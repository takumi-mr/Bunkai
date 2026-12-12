/* CWE-120: a string that the caller passes is copied without looking at its length. */
#include "std_testcase.h"

static void badSink(const char *s) {
    char dest[16];
    strcpy(dest, s);
    printLine(dest);
}

void CWE120_Buffer_Overflow__strcpy_02_bad(const char *input) {
    badSink(input);
}

static void goodSink(const char *s) {
    char dest[16];
    if (strlen(s) < sizeof dest) {
        strcpy(dest, s);
        printLine(dest);
    }
}

void CWE120_Buffer_Overflow__strcpy_02_good(const char *input) {
    goodSink(input);
}

#ifdef INCLUDEMAIN
int main(int argc, char **argv) {
    const char *s = argc > 1 ? argv[1] : "x";
    CWE120_Buffer_Overflow__strcpy_02_good(s);
    CWE120_Buffer_Overflow__strcpy_02_bad(s);
    return 0;
}
#endif
