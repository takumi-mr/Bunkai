/* CWE-121: a constant that does not fit is copied into a small stack buffer. */
#include "std_testcase.h"

void CWE121_Stack_Based_Buffer_Overflow__strcpy_01_bad(void) {
    char dest[10];
    strcpy(dest, SRC_STR);
    printLine(dest);
}

static void goodG2B(void) {
    char dest[10];
    strcpy(dest, "abc");
    printLine(dest);
}

static void goodB2G(void) {
    char dest[10];
    strncpy(dest, SRC_STR, sizeof dest - 1);
    dest[sizeof dest - 1] = '\0';
    printLine(dest);
}

void CWE121_Stack_Based_Buffer_Overflow__strcpy_01_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE121_Stack_Based_Buffer_Overflow__strcpy_01_good();
    CWE121_Stack_Based_Buffer_Overflow__strcpy_01_bad();
    return 0;
}
#endif
