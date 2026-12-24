/* CWE-78: a message is read into an array inside a struct. */
#include "std_testcase.h"
#include <unistd.h>

struct message {
    long id;
    char text[64];
    char reply[64];
};

static int receive(struct message *m) {
    long n = read(0, m->text, sizeof m->text - 1);
    strcpy(m->reply, "ls -la");
    if (n < 0) return 0;
    m->text[n] = '\0';
    return 1;
}

static void badSink(struct message *m) {
    system(m->text);
}

void CWE78_OS_Command_Injection__inner_array_13_bad(void) {
    struct message m;
    if (receive(&m)) badSink(&m);
}

static void goodG2BSink(struct message *m) {
    system(m->reply);
}

static void goodG2B(void) {
    struct message m;
    if (receive(&m)) goodG2BSink(&m);
}

void CWE78_OS_Command_Injection__inner_array_13_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE78_OS_Command_Injection__inner_array_13_good();
    CWE78_OS_Command_Injection__inner_array_13_bad();
    return 0;
}
#endif
