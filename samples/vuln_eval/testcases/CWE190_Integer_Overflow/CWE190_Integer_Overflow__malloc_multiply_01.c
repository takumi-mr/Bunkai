/* CWE-190: the size of the block is a product that may wrap around. */
#include "std_testcase.h"

void CWE190_Integer_Overflow__malloc_multiply_01_bad(unsigned int count) {
    unsigned int size = count * 24u;
    char *data = (char *)malloc(size);
    if (data != NULL) {
        memset(data, 0, 16);
        free(data);
    }
}

static void goodG2B(void) {
    unsigned int count = 10;
    char *data = (char *)malloc(count * 24u);
    if (data != NULL) {
        memset(data, 0, 16);
        free(data);
    }
}

static void goodB2G(unsigned int count) {
    char *data;
    if (count > 1000) {
        return;
    }
    data = (char *)malloc(count * 24u);
    if (data != NULL) {
        memset(data, 0, 16);
        free(data);
    }
}

void CWE190_Integer_Overflow__malloc_multiply_01_good(void) {
    goodG2B();
    goodB2G(5);
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE190_Integer_Overflow__malloc_multiply_01_good();
    CWE190_Integer_Overflow__malloc_multiply_01_bad(5);
    return 0;
}
#endif
