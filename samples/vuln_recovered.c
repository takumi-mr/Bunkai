/* A password in the code, and a generator seeded with the time. Only the decompiled code shows them. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int main(int argc, char **argv) {
    srand(time(0));
    if (argc > 1 && strcmp(argv[1], "S3cretPass") == 0)
        puts("access granted");
    printf("%d\n", rand());
    return 0;
}
