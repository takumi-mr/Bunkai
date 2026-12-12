/* CWE-122: more bytes are copied than the block holds. */
#include "std_testcase.h"

void CWE122_Heap_Based_Buffer_Overflow__memcpy_01_bad(void) {
    char *data = (char *)malloc(10);
    if (data == NULL) {
        return;
    }
    memcpy(data, SRC_STR, 48);
    data[9] = '\0';
    printLine(data);
    free(data);
}

static void goodG2B(void) {
    char *data = (char *)malloc(10);
    if (data == NULL) {
        return;
    }
    memcpy(data, SRC_STR, 9);
    data[9] = '\0';
    printLine(data);
    free(data);
}

static void goodB2G(void) {
    char *data = (char *)malloc(64);
    if (data == NULL) {
        return;
    }
    strcpy(data, SRC_STR);
    printLine(data);
    free(data);
}

void CWE122_Heap_Based_Buffer_Overflow__memcpy_01_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE122_Heap_Based_Buffer_Overflow__memcpy_01_good();
    CWE122_Heap_Based_Buffer_Overflow__memcpy_01_bad();
    return 0;
}
#endif
