/* CWE-78: a function of the program fills the buffer that is run. */
#include "std_testcase.h"
#include <unistd.h>

static int badSource(char *out, long size) {
    long n = read(0, out, size - 1);
    if (n < 0) return 0;
    out[n] = '\0';
    return 1;
}

void CWE78_OS_Command_Injection__out_parameter_05_bad(void) {
    char data[100];
    if (badSource(data, sizeof data)) system(data);
}

static int goodSource(char *out) {
    strcpy(out, "ls -la");
    return 1;
}

static void goodG2B(void) {
    char data[100];
    if (goodSource(data)) system(data);
}

void CWE78_OS_Command_Injection__out_parameter_05_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__out_parameter_05_good();
    CWE78_OS_Command_Injection__out_parameter_05_bad();
    return 0;
}
#endif
