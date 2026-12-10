__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) int __stdcall MessageBoxA(void*, const char*, const char*, unsigned);
static int f(int x){ int r=0; for(int i=0;i<x;i++) r+= i&1 ? i : -i; return r; }
void start(void){ if (f(10) > 3) MessageBoxA(0, "Hello from PE", "Kaiseki", 0); ExitProcess(0); }
