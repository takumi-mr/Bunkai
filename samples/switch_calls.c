// A switch whose cases call different functions: the compilers turn it into a jump table
// on every architecture. The functions are kept apart (noinline, an empty asm).
#define F(k) __attribute__((noinline)) int f##k(int x) { __asm__ volatile(""); return x * (k + 2); }
F(0)
F(1)
F(2)
F(3)
F(4)
F(5)
F(6)
F(7)
F(8)
F(9)
F(10)
F(11)

int dispatch(int op, int x) {
    switch (op) {
    case 0: return f0(x) + 0;
    case 1: return f1(x) + 1;
    case 2: return f2(x) + 2;
    case 3: return f3(x) + 3;
    case 4: return f4(x) + 4;
    case 5: return f5(x) + 5;
    case 6: return f6(x) + 6;
    case 7: return f7(x) + 7;
    case 8: return f8(x) + 8;
    case 9: return f9(x) + 9;
    case 10: return f10(x) + 10;
    case 11: return f11(x) + 11;
    default: return -1;
    }
}

// the cases start at 20, so the table is indexed by `op - 20`
int dispatch_at(int op, int x) {
    switch (op) {
    case 20: return f0(x) + 20;
    case 21: return f1(x) + 21;
    case 22: return f2(x) + 22;
    case 23: return f3(x) + 23;
    case 24: return f4(x) + 24;
    case 25: return f5(x) + 25;
    case 26: return f6(x) + 26;
    case 27: return f7(x) + 27;
    case 28: return f8(x) + 28;
    case 29: return f9(x) + 29;
    case 30: return f10(x) + 30;
    case 31: return f11(x) + 31;
    default: return -1;
    }
}

int main(int argc, char **argv) {
    return dispatch(argc, 7) + dispatch_at(argc, 7);
}
