/* CWE-78: a command taken from the environment is run. */
#include "std_testcase.h"

void CWE78_OS_Command_Injection__char_environment_system_01_bad(void) {
    char *data = getenv("ADD_CMD");
    if (data != NULL) {
        system(data);
    }
}

static void goodG2B(void) {
    system("ls -la");
}

static void goodB2G(void) {
    char *data = getenv("ADD_CMD");
    if (data != NULL && strcmp(data, "ok") == 0) {
        system("echo ok");
    }
}

void CWE78_OS_Command_Injection__char_environment_system_01_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__char_environment_system_01_good();
    CWE78_OS_Command_Injection__char_environment_system_01_bad();
    return 0;
}
#endif
