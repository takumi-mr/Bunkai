/* CWE-415: a block is freed twice. */
#include "std_testcase.h"

void CWE415_Double_Free__malloc_free_char_01_bad(void) {
    char *data = (char *)malloc(100 * sizeof(char));
    if (data == NULL) {
        return;
    }
    strcpy(data, "abc");
    free(data);
    free(data);
}

static void goodG2B(void) {
    char *data = (char *)malloc(100 * sizeof(char));
    if (data == NULL) {
        return;
    }
    strcpy(data, "abc");
    free(data);
}

static void goodB2G(void) {
    char *data = (char *)malloc(100 * sizeof(char));
    if (data == NULL) {
        return;
    }
    strcpy(data, "abc");
    free(data);
    data = NULL;
    free(data);
}

void CWE415_Double_Free__malloc_free_char_01_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE415_Double_Free__malloc_free_char_01_good();
    CWE415_Double_Free__malloc_free_char_01_bad();
    return 0;
}
#endif
