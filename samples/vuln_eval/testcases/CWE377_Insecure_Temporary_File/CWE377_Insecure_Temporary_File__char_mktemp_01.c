/* CWE-377: a name is made and the file is opened later. */
#include "std_testcase.h"
#include <unistd.h>

void CWE377_Insecure_Temporary_File__char_mktemp_01_bad(void) {
    char name[] = "/tmp/fileXXXXXX";
    if (mktemp(name) != NULL) {
        FILE *f = fopen(name, "w");
        if (f != NULL) {
            fclose(f);
        }
    }
}

static void goodG2B(void) {
    char name[] = "/tmp/fileXXXXXX";
    int fd = mkstemp(name);
    if (fd != -1) {
        close(fd);
    }
}

void CWE377_Insecure_Temporary_File__char_mktemp_01_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE377_Insecure_Temporary_File__char_mktemp_01_good();
    CWE377_Insecure_Temporary_File__char_mktemp_01_bad();
    return 0;
}
#endif
