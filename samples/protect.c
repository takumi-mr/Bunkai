// Freestanding code for the protection checks: a function with a buffer (a stack guard when
// the compiler is asked for one) and one with a frame of more than 4 KiB (stack probes).
// The files are linked without libc and stripped, so no symbol tells what they were built with.
void __stack_chk_fail(void) { for (;;) {} }

static void fill(char *p, int n, int v) {
  for (int i = 0; i < n; i++) p[i] = (char)v;
}

int guarded(int n) {
  char buf[32];
  fill(buf, 32, n);
  return buf[n & 31];
}

int big_frame(int n) {
  volatile char big[9000];
  fill((char *)big, 9000, n);
  return big[n % 9000];
}

int main(void) { return guarded(3) + big_frame(5); }
