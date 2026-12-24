/* CWE-78: a returned value goes through two functions before it is run. */
#include "std_testcase.h"
static char *badSource(void) {
    return getenv("ADD_CMD");
}

static void badSink(const char *cmd) {
    system(cmd);
}

static void pass_on(const char *cmd) {
    printLine("running");
    badSink(cmd);
}

void CWE78_OS_Command_Injection__two_calls_06_bad(void) {
    char *data = badSource();
    if (data != NULL) pass_on(data);
}

static void goodG2BSink(const char *cmd) {
    system(cmd);
}

static void goodG2B(void) {
    goodG2BSink("ls -la");
}

void CWE78_OS_Command_Injection__two_calls_06_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__two_calls_06_good();
    CWE78_OS_Command_Injection__two_calls_06_bad();
    return 0;
}
#endif
