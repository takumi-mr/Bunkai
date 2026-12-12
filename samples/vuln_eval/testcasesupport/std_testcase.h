// A small stand-in for the support header of a Juliet-style test suite: the test cases are laid out
// as in the NIST Juliet suite (`testcases/CWE<n>_<name>/CWE<n>_..._<variant>.c`, a `_bad` function
// and `good` functions, `main` only under INCLUDEMAIN), but the code is written for this repository.
#ifndef STD_TESTCASE_H
#define STD_TESTCASE_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SRC_STR "0123456789abcdef0123456789abcdef0123456789abcdef"

static void printLine(const char *line) {
    puts(line);
}
#endif
