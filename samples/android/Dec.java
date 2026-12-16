package com.example;

import java.util.ArrayList;
import java.util.List;

/** Methods that the DEX decompiler is checked against (see samples/android/README.md). */
public class Dec {
    int count;
    static final String NAME = "dec";
    boolean flag;
    long total;

    public static int sum(int[] a) {
        int s = 0;
        for (int i = 0; i < a.length; i++) {
            s += a[i];
        }
        return s;
    }

    public static int max(int a, int b) {
        if (a > b) {
            return a;
        } else {
            return b;
        }
    }

    public boolean isBig(long v) {
        return v > 1000L && flag;
    }

    public String describe(int n) {
        switch (n) {
            case 0: return "zero";
            case 1: return "one";
            case 2: return "two";
            default: return "many:" + n;
        }
    }

    public int parse(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return -1;
        } finally {
            count++;
        }
    }

    public void guarded(Object lock) {
        synchronized (lock) {
            count += 2;
        }
    }

    public List<String> fill(int n) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            out.add(NAME + i);
        }
        return out;
    }

    public double mix(float f, double d, char c, byte b, short s) {
        double r = f * d + c - b / 2 + s;
        total += (long) r;
        return r;
    }

    public static char grade(int score) {
        return score >= 90 ? 'A' : score >= 60 ? 'B' : 'C';
    }

    public Runnable task(final String msg) {
        return () -> System.out.println(msg + count);
    }

    public int loop(int n) {
        int i = 0;
        while (true) {
            if (i * i > n) break;
            i++;
        }
        do { i--; } while (i > 10);
        return i;
    }

    public Object cast(Object o) {
        if (o instanceof String) {
            return ((String) o).length();
        }
        return null;
    }

    public int tidy(int[] a) {
        int n = 0;
        try {
            for (int x : a) {
                if (x < 0) {
                    return -1;
                }
                n += x;
            }
        } finally {
            count++;
        }
        return n;
    }

    public void both(Object lock, String s) {
        synchronized (lock) {
            try {
                count += s.length();
            } finally {
                total++;
            }
        }
    }

    public int locked(Object lock) {
        synchronized (lock) {
            if (flag) {
                return 1;
            }
            return count;
        }
    }

    public void plain() throws Exception {
        try {
            Thread.sleep(1L);
        } finally {
            flag = true;
        }
    }

    public java.util.function.IntBinaryOperator adder(int base) {
        return (x, y) -> {
            int s = x + y + base;
            return s * 2;
        };
    }

    public static Runnable hello() {
        return () -> System.out.println("hi");
    }

    public java.util.function.Function<String, Integer> len() {
        return String::length;
    }
}
