/* CWE-242: gets() reads a line of any length. */
#include "std_testcase.h"

void CWE242_Dangerous_Function__gets_01_bad(void) {
    char buf[64];
    gets(buf);
    printLine(buf);
}

static void goodG2B(void) {
    char buf[64];
    if (fgets(buf, sizeof buf, stdin) != NULL) printLine(buf);
}

void CWE242_Dangerous_Function__gets_01_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE242_Dangerous_Function__gets_01_good();
    CWE242_Dangerous_Function__gets_01_bad();
    return 0;
}
#endif
