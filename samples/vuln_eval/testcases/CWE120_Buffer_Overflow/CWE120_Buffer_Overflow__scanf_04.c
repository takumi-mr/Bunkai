/* CWE-120: scanf("%s") with no width. */
#include "std_testcase.h"

void CWE120_Buffer_Overflow__scanf_04_bad(void) {
    char buf[16];
    if (scanf("%s", buf) == 1) {
        printLine(buf);
    }
}

static void goodG2B(void) {
    char buf[16];
    if (scanf("%15s", buf) == 1) {
        printLine(buf);
    }
}

static void goodB2G(void) {
    char buf[16];
    if (scanf("%*s %15s", buf) == 1) {
        printLine(buf);
    }
}

void CWE120_Buffer_Overflow__scanf_04_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE120_Buffer_Overflow__scanf_04_good();
    CWE120_Buffer_Overflow__scanf_04_bad();
    return 0;
}
#endif
