// Sample for the Java decompiler: exception handling in its usual shapes.
public class Throws {
    static int count;

    static int parse(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    static void report(String s) {
        try {
            System.out.println(Integer.parseInt(s));
        } catch (NumberFormatException e) {
            System.out.println("bad: " + e.getMessage());
        } catch (NullPointerException | IllegalStateException e) {
            count++;
        }
        count++;
    }

    static void ignore(String s) {
        try {
            Integer.parseInt(s);
        } catch (NumberFormatException e) {
        }
    }

    static int always(int[] a, int i) {
        try {
            return a[i];
        } finally {
            count++;
        }
    }

    static void both(String s) {
        try {
            Integer.parseInt(s);
        } catch (NumberFormatException e) {
            System.out.println(e);
        } finally {
            count++;
        }
        System.out.println("done");
    }

    static void nested(String s) {
        try {
            try {
                Integer.parseInt(s);
            } finally {
                System.out.println("inner");
            }
        } catch (RuntimeException e) {
            System.out.println("outer " + e);
        }
    }

    static int loop(String[] all) {
        int sum = 0;
        for (String s : all) {
            try {
                if (s == null) continue;
                if (s.isEmpty()) break;
                sum += Integer.parseInt(s);
            } catch (NumberFormatException e) {
                sum--;
            } finally {
                count++;
            }
        }
        return sum;
    }

    static int retry(String s) {
        int tries = 0;
        while (true) {
            try {
                return Integer.parseInt(s);
            } catch (NumberFormatException e) {
                if (++tries > 3) throw e;
                s = s.trim();
            }
        }
    }

    static void locked(StringBuilder out, Object lock) {
        synchronized (lock) {
            out.append('x');
        }
    }

    static int lockedReturn(StringBuilder out) {
        synchronized (out) {
            if (out.length() == 0) return 0;
            out.append('y');
        }
        return 1;
    }

    static String resource(java.io.File file) throws java.io.IOException {
        try (java.io.BufferedReader in = new java.io.BufferedReader(new java.io.FileReader(file))) {
            return in.readLine();
        }
    }
}
