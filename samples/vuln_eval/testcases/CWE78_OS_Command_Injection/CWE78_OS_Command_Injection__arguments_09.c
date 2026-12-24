/* CWE-78: an argument of the program is appended to the command. */
#include "std_testcase.h"
void CWE78_OS_Command_Injection__arguments_09_bad(const char *name) {
    char cmd[256];
    strcpy(cmd, "ls ");
    strncat(cmd, name, 200);
    system(cmd);
}

static void goodG2B(void) {
    char cmd[256];
    strcpy(cmd, "ls ");
    strncat(cmd, "/tmp", 200);
    system(cmd);
}

void CWE78_OS_Command_Injection__arguments_09_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    CWE78_OS_Command_Injection__arguments_09_good();
    CWE78_OS_Command_Injection__arguments_09_bad(argv[1]);
    return 0;
}
#endif
