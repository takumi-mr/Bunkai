/* CWE-121: memcpy of a constant size that is larger than the stack buffer. */
#include "std_testcase.h"

void CWE121_Stack_Based_Buffer_Overflow__memcpy_01_bad(void) {
    char dest[10];
    memcpy(dest, SRC_STR, 48);
    dest[9] = '\0';
    printLine(dest);
}

static void goodG2B(void) {
    char dest[10];
    memcpy(dest, SRC_STR, 9);
    dest[9] = '\0';
    printLine(dest);
}

static void goodB2G(void) {
    char dest[10];
    memcpy(dest, SRC_STR, sizeof dest - 1);
    dest[sizeof dest - 1] = '\0';
    printLine(dest);
}

void CWE121_Stack_Based_Buffer_Overflow__memcpy_01_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE121_Stack_Based_Buffer_Overflow__memcpy_01_good();
    CWE121_Stack_Based_Buffer_Overflow__memcpy_01_bad();
    return 0;
}
#endif
