/* CWE-134: a message from a socket is the format. */
#include "std_testcase.h"
#include <sys/socket.h>

static void badLog(const char *text) {
    fprintf(stderr, text);
}

void CWE134_Uncontrolled_Format_String__char_socket_recv_04_bad(void) {
    char data[100];
    long n = recv(3, data, sizeof data - 1, 0);
    if (n > 0) {
        data[n] = '\0';
        badLog(data);
    }
}

static void goodG2BLog(const char *text) {
    fprintf(stderr, text);
}

static void goodG2B(void) {
    char data[100];
    strcpy(data, "fixed text\n");
    goodG2BLog(data);
}

void CWE134_Uncontrolled_Format_String__char_socket_recv_04_good(void) {
    goodG2B();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE134_Uncontrolled_Format_String__char_socket_recv_04_good();
    CWE134_Uncontrolled_Format_String__char_socket_recv_04_bad();
    return 0;
}
#endif
