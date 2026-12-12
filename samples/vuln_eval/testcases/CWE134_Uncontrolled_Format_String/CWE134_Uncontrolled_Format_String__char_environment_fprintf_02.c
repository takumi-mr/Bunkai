/* CWE-134: an environment variable is the format. */
#include "std_testcase.h"

void CWE134_Uncontrolled_Format_String__char_environment_fprintf_02_bad(void) {
    const char *data = getenv("ADD");
    if (data != NULL) fprintf(stdout, data);
}

static void goodB2G(void) {
    const char *data = getenv("ADD");
    if (data != NULL) fprintf(stdout, "%s", data);
}

void CWE134_Uncontrolled_Format_String__char_environment_fprintf_02_good(void) {
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE134_Uncontrolled_Format_String__char_environment_fprintf_02_good();
    CWE134_Uncontrolled_Format_String__char_environment_fprintf_02_bad();
    return 0;
}
#endif
