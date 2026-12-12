/* CWE-121: strncpy with a bound that is a little larger than the stack buffer. */
#include "std_testcase.h"

void CWE121_Stack_Based_Buffer_Overflow__strncpy_04_bad(void) {
    char dest[10];
    char other[10];
    strncpy(dest, SRC_STR, 14);
    strncpy(other, "x", 9);
    printLine(dest);
    printLine(other);
}

static void goodG2B(void) {
    char dest[10];
    char other[10];
    strncpy(dest, SRC_STR, 9);
    strncpy(other, "x", 9);
    dest[9] = other[9] = '\0';
    printLine(dest);
    printLine(other);
}

void CWE121_Stack_Based_Buffer_Overflow__strncpy_04_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE121_Stack_Based_Buffer_Overflow__strncpy_04_good();
    CWE121_Stack_Based_Buffer_Overflow__strncpy_04_bad();
    return 0;
}
#endif
