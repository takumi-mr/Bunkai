// Sample for the Java decompiler: constructs that are easy to get wrong.
public class Flow {
    int[] data = new int[4];
    long total;

    static int sum(int[] a) {
        int s = 0;
        for (int i = 0; i < a.length; i++) s += a[i];
        return s;
    }

    static boolean both(int a, int b) {
        return a > 0 && b > 0;
    }

    int order() {
        int i = 0;
        data[i++] = i++ + 10;
        return data[0] * 100 + i;
    }

    static int nan(float b) {
        int r = 0;
        if (b >= 2f) r += 4;
        if (!(b <= 2f)) r += 8;
        return r;
    }

    static int nested(int n) {
        int c = 0;
        for (int i = 0; i < n; i++) {
            for (int j = i; j < n; j++) {
                if (j == 3) continue;
                if (j == 7) break;
                c++;
            }
        }
        return c;
    }

    static int lines(java.io.BufferedReader in) throws java.io.IOException {
        String line;
        int n = 0;
        while ((line = in.readLine()) != null) n += line.length();
        return n;
    }

    synchronized void locked(Object lock) {
        synchronized (lock) {
            total++;
        }
    }

    // ways to print values that must stay valid Java
    static long written(int x, boolean flag, char c) {
        int negated = -(-x);
        long n = 31L * (flag ? 1 : 0);
        if (c < Integer.MAX_VALUE) n++;
        return negated + n;
    }

    static Runnable capture(int n, String s) {
        return () -> System.out.println(s + n + "!");
    }
}
