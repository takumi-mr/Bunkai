/* Calls into libgreet.so; the library sits next to the binary. */
int greet_add(int a, int b);
int greet_twice(int a);
int main(int argc, char **argv) { return greet_add(argc, 1) + greet_twice(argc); }
