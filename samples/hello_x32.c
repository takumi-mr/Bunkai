#include <stdio.h>
#include <string.h>
long f(const char *s, long n) { return (long)strlen(s) + n + sizeof(long) * 100 + sizeof(void *); }
int main(int argc, char **argv) { printf("%ld\n", f(argv[0], argc)); return 0; }
