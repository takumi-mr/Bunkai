/* CWE-78: one function fills a global buffer, another runs it. */
#include "std_testcase.h"
#include <unistd.h>

static char command[100];
static char fixed[100];

static void badSource(void) {
    read(0, command, sizeof command - 1);
}

void CWE78_OS_Command_Injection__global_buffer_08_bad(void) {
    badSource();
    system(command);
}

static void goodSource(void) {
    strcpy(fixed, "ls -la");
}

static void goodG2B(void) {
    goodSource();
    system(fixed);
}

void CWE78_OS_Command_Injection__global_buffer_08_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__global_buffer_08_good();
    CWE78_OS_Command_Injection__global_buffer_08_bad();
    return 0;
}
#endif
