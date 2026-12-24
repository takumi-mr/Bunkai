/* CWE-78: a pointer to the command is kept in a global variable. */
#include "std_testcase.h"
static char *bad_command;
static char *good_command;

static void badSource(void) {
    bad_command = getenv("ADD_CMD");
}

static void badSink(void) {
    if (bad_command != NULL) system(bad_command);
}

void CWE78_OS_Command_Injection__global_pointer_10_bad(void) {
    badSource();
    badSink();
}

static void goodSource(void) {
    good_command = "ls -la";
}

static void goodG2BSink(void) {
    if (good_command != NULL) system(good_command);
}

static void goodG2B(void) {
    goodSource();
    goodG2BSink();
}

void CWE78_OS_Command_Injection__global_pointer_10_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__global_pointer_10_good();
    CWE78_OS_Command_Injection__global_pointer_10_bad();
    return 0;
}
#endif
