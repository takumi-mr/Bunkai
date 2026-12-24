/* CWE-78: a struct holds a value from outside and a fixed command; one of them is run. */
#include "std_testcase.h"
struct job {
    char *user;
    char *cmd;
};

static void fill(struct job *j) {
    j->user = getenv("JOB_USER");
    j->cmd = "ls -la";
}

static void badSink(struct job *j) {
    if (j->user != NULL) system(j->user);
}

void CWE78_OS_Command_Injection__other_field_11_bad(void) {
    struct job j;
    fill(&j);
    badSink(&j);
}

static void goodG2BSink(struct job *j) {
    if (j->user != NULL) system(j->cmd);
}

static void goodG2B(void) {
    struct job j;
    fill(&j);
    goodG2BSink(&j);
}

void CWE78_OS_Command_Injection__other_field_11_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__other_field_11_good();
    CWE78_OS_Command_Injection__other_field_11_bad();
    return 0;
}
#endif
