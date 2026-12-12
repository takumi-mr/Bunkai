/* CWE-122: a constant string that does not fit is copied into a small block. */
#include "std_testcase.h"

void CWE122_Heap_Based_Buffer_Overflow__strcpy_02_bad(void) {
    char *data = (char *)malloc(10 * sizeof(char));
    if (data == NULL) {
        return;
    }
    strcpy(data, SRC_STR);
    printLine(data);
    free(data);
}

static void goodG2B(void) {
    char *data = (char *)malloc(10 * sizeof(char));
    if (data == NULL) {
        return;
    }
    strcpy(data, "abc");
    printLine(data);
    free(data);
}

void CWE122_Heap_Based_Buffer_Overflow__strcpy_02_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE122_Heap_Based_Buffer_Overflow__strcpy_02_good();
    CWE122_Heap_Based_Buffer_Overflow__strcpy_02_bad();
    return 0;
}
#endif
