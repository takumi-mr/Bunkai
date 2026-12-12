/* CWE-416: a write through a pointer after the block was freed in a loop. */
#include "std_testcase.h"

void CWE416_Use_After_Free__return_freed_ptr_02_bad(int n) {
    int *data = (int *)malloc(sizeof(int) * 4);
    int i;
    if (data == NULL) {
        return;
    }
    for (i = 0; i < n; i++) {
        data[0] = i;
        if (i == 2) {
            free(data);
        }
    }
}

static void goodG2B(int n) {
    int i;
    for (i = 0; i < n; i++) {
        int *data = (int *)malloc(sizeof(int) * 4);
        if (data == NULL) {
            return;
        }
        data[0] = i;
        free(data);
    }
}

void CWE416_Use_After_Free__return_freed_ptr_02_good(void) {
    goodG2B(3);
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE416_Use_After_Free__return_freed_ptr_02_good();
    CWE416_Use_After_Free__return_freed_ptr_02_bad(1);
    return 0;
}
#endif
