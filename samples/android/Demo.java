package com.example;
public class Demo implements Runnable {
    static final String TAG = "demo\n\"x\"";
    int count;
    long big = 0x123456789abcdefL;
    public void run() {
        for (int i = 0; i < 10; i++) { count += i * 3; }
        switch (count) { case 1: count = 5; break; case 2: count = 7; break; case 3: count = 9; break; default: count = -1; }
        switch (count) { case 100: count = 1; break; case 5000: count = 2; break; case 90000: count = 3; break; }
        int[] a = {1, 2, 3, 4};
        System.out.println(TAG + a.length + (big > 3 ? 1.5f : 2.5));
        try { Thread.sleep(1); } catch (InterruptedException e) { throw new RuntimeException(e); }
    }
    public static native int nat(String s);
}
