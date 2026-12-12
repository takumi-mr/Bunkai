/* CWE-121: memset of a size that is larger than the stack buffer; the size reaches the call through a helper. */
#include "std_testcase.h"


void CWE121_Stack_Based_Buffer_Overflow__memset_02_bad(void) {
    char buf[16];
    memset(buf, 'A', 100);
    buf[15] = '\0';
    printLine(buf);
}

static void goodG2B(void) {
    char buf[16];
    memset(buf, 'A', 15);
    buf[15] = '\0';
    printLine(buf);
}

static void goodB2G(void) {
    char buf[16];
    memset(buf, 'A', sizeof buf - 1);
    buf[sizeof buf - 1] = '\0';
    printLine(buf);
}

void CWE121_Stack_Based_Buffer_Overflow__memset_02_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE121_Stack_Based_Buffer_Overflow__memset_02_good();
    CWE121_Stack_Based_Buffer_Overflow__memset_02_bad();
    return 0;
}
#endif
