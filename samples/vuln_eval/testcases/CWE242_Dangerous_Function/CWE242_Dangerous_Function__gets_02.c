/* CWE-242: the call is in a helper that the test function passes its buffer to. */
#include "std_testcase.h"

static void badSink(char *data) {
    gets(data);
    printLine(data);
}

void CWE242_Dangerous_Function__gets_02_bad(void) {
    char data[32];
    badSink(data);
}

static void goodSink(char *data, int size) {
    if (fgets(data, size, stdin) != NULL) printLine(data);
}

void CWE242_Dangerous_Function__gets_02_good(void) {
    char data[32];
    goodSink(data, (int)sizeof data);
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE242_Dangerous_Function__gets_02_good();
    CWE242_Dangerous_Function__gets_02_bad();
    return 0;
}
#endif
