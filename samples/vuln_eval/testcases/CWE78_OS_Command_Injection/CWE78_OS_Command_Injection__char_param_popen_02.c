/* CWE-78: the command is built from an argument of the function. */
#include "std_testcase.h"

static void badSink(const char *cmd) {
    FILE *p = popen(cmd, "r");
    if (p != NULL) {
        pclose(p);
    }
}

void CWE78_OS_Command_Injection__char_param_popen_02_bad(const char *name) {
    char cmd[128];
    snprintf(cmd, sizeof cmd, "ls %s", name);
    badSink(cmd);
}

static void goodG2B(void) {
    FILE *p = popen("ls /tmp", "r");
    if (p != NULL) {
        pclose(p);
    }
}

void CWE78_OS_Command_Injection__char_param_popen_02_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(int argc, char **argv) {
    const char *s = argc > 1 ? argv[1] : "x";
    CWE78_OS_Command_Injection__char_param_popen_02_good();
    CWE78_OS_Command_Injection__char_param_popen_02_bad(s);
    return 0;
}
#endif
