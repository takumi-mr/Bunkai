/* CWE-134: a word read into a block of the heap is the format. */
#include "std_testcase.h"
void CWE134_Uncontrolled_Format_String__char_heap_fscanf_05_bad(void) {
    char *data = malloc(100);
    if (data == NULL) return;
    if (fscanf(stdin, "%99s", data) == 1) printf(data);
    free(data);
}

static void goodG2B(void) {
    char *data = malloc(100);
    if (data == NULL) return;
    strcpy(data, "fixed text\n");
    printf(data);
    free(data);
}

void CWE134_Uncontrolled_Format_String__char_heap_fscanf_05_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE134_Uncontrolled_Format_String__char_heap_fscanf_05_good();
    CWE134_Uncontrolled_Format_String__char_heap_fscanf_05_bad();
    return 0;
}
#endif
