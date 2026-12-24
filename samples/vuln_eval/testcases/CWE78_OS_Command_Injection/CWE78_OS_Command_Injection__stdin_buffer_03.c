/* CWE-78: bytes read into a buffer on the stack are run. */
#include "std_testcase.h"
#include <unistd.h>

void CWE78_OS_Command_Injection__stdin_buffer_03_bad(void) {
    char data[100];
    long n = read(0, data, sizeof data - 1);
    if (n > 0) {
        data[n] = '\0';
        system(data);
    }
}

static void goodG2B(void) {
    char data[100];
    strcpy(data, "ls -la");
    system(data);
}

static void goodB2G(void) {
    char data[100];
    long n = read(0, data, sizeof data - 1);
    if (n > 0) system("ls");
}

void CWE78_OS_Command_Injection__stdin_buffer_03_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__stdin_buffer_03_good();
    CWE78_OS_Command_Injection__stdin_buffer_03_bad();
    return 0;
}
#endif
