/* Shared library for the link test: exports that app_dyn.c imports. */
int greet_add(int a, int b) { return a + b; }
int greet_twice(int a) { return greet_add(a, a); }
