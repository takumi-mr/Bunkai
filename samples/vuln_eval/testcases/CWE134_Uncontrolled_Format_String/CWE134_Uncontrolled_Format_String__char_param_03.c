/* CWE-134: the format comes from the caller of the sink. */
#include "std_testcase.h"

static void badSink(const char *fmt) {
    printf(fmt);
}

void CWE134_Uncontrolled_Format_String__char_param_03_bad(const char *input) {
    badSink(input);
}

static void goodSink(const char *s) {
    printf("%s", s);
}

void CWE134_Uncontrolled_Format_String__char_param_03_good(const char *input) {
    goodSink(input);
    printf("done\n");
}

#ifdef INCLUDEMAIN
int main(int argc, char **argv) {
    const char *s = argc > 1 ? argv[1] : "x";
    CWE134_Uncontrolled_Format_String__char_param_03_good(s);
    CWE134_Uncontrolled_Format_String__char_param_03_bad(s);
    return 0;
}
#endif
