/* CWE-415: the block is freed in a branch, and again after it. */
#include "std_testcase.h"

typedef struct { int a; int b; } twoints;

void CWE415_Double_Free__malloc_free_struct_02_bad(int cond) {
    twoints *data = (twoints *)malloc(sizeof(twoints));
    if (data == NULL) {
        return;
    }
    data->a = 1;
    if (cond) {
        free(data);
    }
    printf("%d\n", data->a);
    free(data);
}

static void goodG2B(int cond) {
    twoints *data = (twoints *)malloc(sizeof(twoints));
    if (data == NULL) {
        return;
    }
    data->a = 1;
    if (cond) {
        free(data);
        return;
    }
    printf("%d\n", data->a);
    free(data);
}

void CWE415_Double_Free__malloc_free_struct_02_good(void) {
    goodG2B(0);
    goodG2B(1);
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE415_Double_Free__malloc_free_struct_02_good();
    CWE415_Double_Free__malloc_free_struct_02_bad(0);
    return 0;
}
#endif
