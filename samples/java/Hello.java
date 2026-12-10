// Sample for the Java loader. Rebuild with samples/build.sh.
public class Hello implements Runnable {
    static int calls;
    private final String name;

    Hello(String name) {
        this.name = name;
    }

    static int fib(int n) {
        calls++;
        return n < 2 ? n : fib(n - 1) + fib(n - 2);
    }

    static String dense(int n) {
        switch (n) {
            case 0: return "zero";
            case 1: return "one";
            case 2: return "two";
            default: return "many";
        }
    }

    static int sparse(int n) {
        switch (n) {
            case 10: return 1;
            case 1000: return 2;
            case 100000: return 3;
            default: return 0;
        }
    }

    static int parse(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            System.out.println("not a number: " + s);
            return -1;
        } finally {
            calls++;
        }
    }

    static void print(int n) {
        System.out.println(n);
    }

    static void print(String s) {
        System.out.println(s);
    }

    @Override
    public void run() {
        print("こんにちは、" + name);
    }

    public static void main(String[] args) {
        Runnable r = () -> print(fib(10));
        r.run();
        new Hello("Bunkai").run();
        print(dense(args.length));
        print(sparse(parse("1000")));
    }
}
