/* CWE-78: the command is kept in a field of a struct. */
#include "std_testcase.h"
struct request {
    int id;
    char *cmd;
};

static void badSource(struct request *r) {
    r->id = 1;
    r->cmd = getenv("ADD_CMD");
}

void CWE78_OS_Command_Injection__struct_field_07_bad(void) {
    struct request r;
    badSource(&r);
    if (r.cmd != NULL) system(r.cmd);
}

static void goodG2B(void) {
    struct request r;
    r.id = 1;
    r.cmd = "ls -la";
    if (r.id) system(r.cmd);
}

void CWE78_OS_Command_Injection__struct_field_07_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__struct_field_07_good();
    CWE78_OS_Command_Injection__struct_field_07_bad();
    return 0;
}
#endif
