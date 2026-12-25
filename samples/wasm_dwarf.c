// WebAssembly with DWARF, for the tests of the loader and the decompiler:
//   clang --target=wasm32 -g -O0 -nostdlib -fdebug-compilation-dir=. -c wasm_dwarf.c -o wasm_dwarf.o
//   wasm-ld --no-entry --export=run wasm_dwarf.o -o wasm_dwarf.wasm
typedef struct {
    int x;
    int y;
} Point;

int counter = 5;

// removed by the linker; the debug sections still describe it
int unused(int value) { return value * 3; }

__attribute__((noinline)) int dot(const Point *a, const Point *b) {
    return a->x * b->x + a->y * b->y;
}

// `overloadable` mangles the name, as C++ does
__attribute__((overloadable, noinline)) int twice(int value) { return value * 2; }

int run(int n) {
    Point p = {n, n + 1};
    int total = 0;
    for (int i = 0; i < n; i++)
        total += dot(&p, &p) + i;
    return twice(total) + counter;
}
