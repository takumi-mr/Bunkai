/* CWE-78: a command is put together from a line of input, or from a number. */
#include "std_testcase.h"
#include <unistd.h>

void CWE78_OS_Command_Injection__formatted_04_bad(void) {
    char data[64];
    char cmd[128];
    if (fgets(data, sizeof data, stdin) != NULL) {
        snprintf(cmd, sizeof cmd, "ls %s", data);
        system(cmd);
    }
}

static void goodNumber(void) {
    char cmd[128];
    snprintf(cmd, sizeof cmd, "kill %d", getpid());
    system(cmd);
}

static void goodParsed(void) {
    char cmd[128];
    char *data = getenv("JOB");
    if (data != NULL) {
        snprintf(cmd, sizeof cmd, "kill %d", atoi(data));
        system(cmd);
    }
}

void CWE78_OS_Command_Injection__formatted_04_good(void) {
    goodNumber();
    goodParsed();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__formatted_04_good();
    CWE78_OS_Command_Injection__formatted_04_bad();
    return 0;
}
#endif
