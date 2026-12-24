/* CWE-134: a parameter is copied into a global buffer that is a format elsewhere. */
#include "std_testcase.h"
static char banner[128];
static char title[128];

static void badSet(const char *text) {
    strncpy(banner, text, sizeof banner - 1);
}

static void badShow(void) {
    printf(banner);
}

void CWE134_Uncontrolled_Format_String__char_global_06_bad(void) {
    char *data = getenv("BANNER");
    if (data != NULL) badSet(data);
    badShow();
}

static void goodSet(const char *text) {
    strncpy(title, text, sizeof title - 1);
}

static void goodG2BShow(void) {
    printf(title);
}

static void goodG2B(void) {
    goodSet("welcome\n");
    goodG2BShow();
}

void CWE134_Uncontrolled_Format_String__char_global_06_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE134_Uncontrolled_Format_String__char_global_06_good();
    CWE134_Uncontrolled_Format_String__char_global_06_bad();
    return 0;
}
#endif
