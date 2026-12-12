/* CWE-134: a line read from the console is the format. */
#include "std_testcase.h"

void CWE134_Uncontrolled_Format_String__char_console_printf_01_bad(void) {
    char data[100] = "";
    if (fgets(data, sizeof data, stdin) != NULL) printf(data);
}

static void goodG2B(void) {
    char data[100] = "constant";
    printf(data);
}

static void goodB2G(void) {
    char data[100] = "";
    if (fgets(data, sizeof data, stdin) != NULL) printf("%s", data);
}

void CWE134_Uncontrolled_Format_String__char_console_printf_01_good(void) {
    goodG2B();
    goodB2G();
}

#ifdef INCLUDEMAIN
int main(void) {
    CWE134_Uncontrolled_Format_String__char_console_printf_01_good();
    CWE134_Uncontrolled_Format_String__char_console_printf_01_bad();
    return 0;
}
#endif
