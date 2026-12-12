/* CWE-120: sprintf of a string into a fixed buffer. */
#include "std_testcase.h"

void CWE120_Buffer_Overflow__sprintf_03_bad(const char *who) {
    char buf[24];
    sprintf(buf, "hello, %s", who);
    printLine(buf);
}

static void goodG2B(void) {
    char buf[24];
    sprintf(buf, "%d items", 7);
    printLine(buf);
}

static void goodB2G(const char *who) {
    char buf[24];
    snprintf(buf, sizeof buf, "hello, %s", who);
    printLine(buf);
}

void CWE120_Buffer_Overflow__sprintf_03_good(const char *who) {
    goodG2B();
    goodB2G(who);
}

#ifdef INCLUDEMAIN
int main(int argc, char **argv) {
    const char *s = argc > 1 ? argv[1] : "x";
    CWE120_Buffer_Overflow__sprintf_03_good(s);
    CWE120_Buffer_Overflow__sprintf_03_bad(s);
    return 0;
}
#endif
