/* CWE-78: a struct points at the buffer, which is filled afterwards. */
#include "std_testcase.h"
#include <unistd.h>

struct task {
    int id;
    char *cmd;
};

void CWE78_OS_Command_Injection__stored_pointer_12_bad(void) {
    char data[100];
    struct task t;
    long n;
    t.id = 1;
    t.cmd = data;
    n = read(0, data, sizeof data - 1);
    if (n > 0) {
        data[n] = '\0';
        printf("task %d\n", t.id);
        system(t.cmd);
    }
}

static void goodG2B(void) {
    char data[100];
    struct task t;
    t.id = 1;
    t.cmd = data;
    strcpy(data, "ls -la");
    printf("task %d\n", t.id);
    system(t.cmd);
}

void CWE78_OS_Command_Injection__stored_pointer_12_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__stored_pointer_12_good();
    CWE78_OS_Command_Injection__stored_pointer_12_bad();
    return 0;
}
#endif
