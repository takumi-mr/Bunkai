/* CWE-120: what is copied comes from outside, or is as long as the program says. */
#include "std_testcase.h"
void CWE120_Buffer_Overflow__strcpy_source_05_bad(void) {
    char buf[32];
    char *data = getenv("NAME");
    if (data != NULL) {
        strcpy(buf, data);
        printLine(buf);
    }
}

static void goodG2B(void) {
    char data[16];
    char buf[32];
    snprintf(data, sizeof data, "%d", 42);
    strcpy(buf, data);
    printLine(buf);
}

static void goodMeasured(void) {
    char buf[32];
    char *data = getenv("NAME");
    if (data != NULL && strlen(data) < sizeof buf) {
        strcpy(buf, data);
        printLine(buf);
    }
}

void CWE120_Buffer_Overflow__strcpy_source_05_good(void) {
    goodG2B();
    goodMeasured();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE120_Buffer_Overflow__strcpy_source_05_good();
    CWE120_Buffer_Overflow__strcpy_source_05_bad();
    return 0;
}
#endif
