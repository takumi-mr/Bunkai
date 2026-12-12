/* CWE-121: fgets is told that the buffer is larger than it is. */
#include "std_testcase.h"

void CWE121_Stack_Based_Buffer_Overflow__fgets_03_bad(void) {
    char buf[16];
    if (fgets(buf, 256, stdin) != NULL) {
        printLine(buf);
    }
}

static void goodG2B(void) {
    char buf[16];
    if (fgets(buf, 16, stdin) != NULL) {
        printLine(buf);
    }
}

static void goodB2G(void) {
    char buf[16];
    if (fgets(buf, sizeof buf, stdin) != NULL) {
        printLine(buf);
    }
}

void CWE121_Stack_Based_Buffer_Overflow__fgets_03_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE121_Stack_Based_Buffer_Overflow__fgets_03_good();
    CWE121_Stack_Based_Buffer_Overflow__fgets_03_bad();
    return 0;
}
#endif
