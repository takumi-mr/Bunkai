#include <stdio.h>
#include <string.h>
int main(int c, char **v){ char b[64]; strcpy_s(b, sizeof b, v[0]); printf("%s\n", b); return 0; }
