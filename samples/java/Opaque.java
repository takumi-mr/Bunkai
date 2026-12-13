// Sample for the Java decompiler: branches that always go one way (as obfuscators
// write them), next to some that only look as if they did.
public class Opaque {
    static int calls;

    static int next() {
        return ++calls;
    }

    // removable

    static int constant(int x) {
        int key = 7;
        if (key * 3 != 21) x += 1000;
        return x;
    }

    static int parity(int x) {
        if ((x * (x + 1)) % 2 != 0) x += 1000;
        if (((x * x - x) & 1) == 1) x += 2000;
        return x;
    }

    static int nested(int x) {
        if (x > 10) {
            if (x < 5) x += 1000;
        }
        return x;
    }

    static int counted(int n) {
        int sum = 0;
        for (int i = 0; i < n; i++) {
            if (i < 0) sum += 1000;
            sum += i;
        }
        return sum;
    }

    static int compared(int x, int y) {
        if (x < y) {
            x += y;
        } else if (x > y) {
            x -= y;
        } else {
            if (y != x) return 1000;
        }
        return x;
    }

    static int nullChecked(Object value) {
        if (value == null) return 0;
        Object copy = value;
        if (copy == null) return 1000;
        return copy.hashCode();
    }

    static int selected(int x) {
        int mode = 2;
        switch (mode) {
            case 1:
                return x + 1000;
            case 2:
                return x + 1;
            default:
                return x + 2000;
        }
    }

    // not removable

    static int reassigned(int x, int y) {
        if (x < y) {
            y--;
            if (y <= x) return 1;
        }
        return 0;
    }

    static int maybeNull(Object value, Object replacement) {
        if (value != null) value = replacement;
        if (value == null) return 1;
        return value.hashCode();
    }

    // overflow makes the square negative
    static int overflow(int x) {
        if (x * x < 0) return 1;
        return 0;
    }

    // NaN is neither
    static int nan(float x) {
        if (!(x < 0) && !(x >= 0)) return 1;
        return 0;
    }

    // the condition has to run for its call
    static int effect() {
        int zero = 0;
        if (next() * zero == 0) return calls;
        return -1;
    }

    // the value may change before the exception
    static int caught(String s) {
        int step = 0;
        try {
            step = 1;
            Integer.parseInt(s);
            step = 2;
        } catch (NumberFormatException e) {
            if (step == 0) return -1;
            if (step == 1) return 1;
        }
        return step;
    }

    static int finished(String s) {
        int done = 0;
        try {
            Integer.parseInt(s);
        } catch (NumberFormatException e) {
            done = 5;
        } finally {
            done++;
        }
        if (done == 1) return 100;
        return done;
    }

    static int wrapped(int x) {
        byte b = (byte) x;
        if (b > 100) return 1;
        long wide = x;
        if (wide + 1 > Integer.MAX_VALUE) return 2;
        return 0;
    }
}
