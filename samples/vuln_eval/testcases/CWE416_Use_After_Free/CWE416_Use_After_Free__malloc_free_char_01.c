/* CWE-416: a block is used after it was freed. */
#include "std_testcase.h"

void CWE416_Use_After_Free__malloc_free_char_01_bad(void) {
    char *data = (char *)malloc(100 * sizeof(char));
    if (data == NULL) {
        return;
    }
    memset(data, 'A', 99);
    data[99] = '\0';
    free(data);
    printLine(data);
}

static void goodG2B(void) {
    char *data = (char *)malloc(100 * sizeof(char));
    if (data == NULL) {
        return;
    }
    memset(data, 'A', 99);
    data[99] = '\0';
    printLine(data);
    free(data);
}

static void goodB2G(void) {
    char *data = (char *)malloc(100 * sizeof(char));
    if (data == NULL) {
        return;
    }
    memset(data, 'A', 99);
    data[99] = '\0';
    free(data);
    data = NULL;
    if (data != NULL) {
        printLine(data);
    }
}

void CWE416_Use_After_Free__malloc_free_char_01_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE416_Use_After_Free__malloc_free_char_01_good();
    CWE416_Use_After_Free__malloc_free_char_01_bad();
    return 0;
}
#endif
