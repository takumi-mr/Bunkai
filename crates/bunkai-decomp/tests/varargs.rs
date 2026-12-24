//! Functions with a variable number of arguments.

use bunkai_decomp::varargs::{Layout, recover};
use bunkai_decomp::{Options, decompile_func, ir, variadic};

fn c_of(text: &str, layout: Layout) -> String {
    let f = ir::parse_module(text).unwrap().remove(0);
    decompile_func(&recover(f, layout), &Options::default()).to_c()
}

/// `f(char *fmt, ...)` of x86-64: the registers go to `frame + 72`, and `body` follows.
fn x86(body: &str) -> String {
    let saves: String = ["rsi", "rdx", "rcx", "r8", "r9"]
        .iter()
        .zip((72..).step_by(8))
        .map(|(r, at)| {
            format!(
                "  %p{at} = getelementptr inbounds i8, ptr %frame, i64 {at}\n  store i64 %arg_{r}, ptr %p{at}, align 1\n"
            )
        })
        .collect();
    format!(
        "define i64 @f(i64 %arg_rdi, i64 %arg_rsi, i64 %arg_rdx, i64 %arg_rcx, i64 %arg_r8, i64 %arg_r9, ...) {{
entry:
  %frame = alloca [312 x i8], align 16
{saves}  %list = getelementptr inbounds i8, ptr %frame, i64 32
  %fp = getelementptr inbounds i8, ptr %frame, i64 36
  %over = getelementptr inbounds i8, ptr %frame, i64 40
  %save = getelementptr inbounds i8, ptr %frame, i64 48
  %area = getelementptr inbounds i8, ptr %frame, i64 64
  %area_n = ptrtoint ptr %area to i64
  %stack = getelementptr inbounds i8, ptr %frame, i64 256
  %stack_n = ptrtoint ptr %stack to i64
  %list_n = ptrtoint ptr %list to i64
{body}}}
"
    )
}

const START: &str = "  store i32 8, ptr %list, align 1
  store i32 48, ptr %fp, align 1
  store i64 %stack_n, ptr %over, align 1
  store i64 %area_n, ptr %save, align 1
";

#[test]
fn a_list_handed_on_is_a_variable_of_its_own() {
    let text = x86(&format!(
        "{START}  %r = call i64 @vprintf(i64 %arg_rdi, i64 %list_n, i64 %arg_rdx, i64 undef, i64 undef, i64 undef)
  ret i64 %r
"
    ));
    let c = c_of(&text, Layout::X86_64);
    assert!(c.contains("rdi, ...) {"), "{c}");
    assert!(c.contains("va_list args;"), "{c}");
    assert!(c.contains("va_start(args, rdi);"), "{c}");
    assert!(c.contains("vprintf(rdi, args)"), "{c}");
    assert!(!c.contains("frame"), "{c}");

    // and callers know that the parameter it names is a format
    let f = recover(ir::parse_module(&text).unwrap().remove(0), Layout::X86_64);
    let v = variadic(&f, &|_| None).unwrap();
    assert_eq!((v.named, v.format), (1, true));
}

#[test]
fn what_reads_the_saved_registers_goes_through_the_list() {
    let c = c_of(
        &x86(&format!(
            "{START}  %at = add i64 %area_n, %arg_rdi
  %p = inttoptr i64 %at to ptr
  %a = load i64, ptr %p, align 1
  %b = load i64, ptr %stack, align 1
  %r = add i64 %a, %b
  ret i64 %r
"
        )),
        Layout::X86_64,
    );
    assert!(c.contains("args[0].reg_save_area"), "{c}");
    assert!(c.contains("args[0].overflow_arg_area"), "{c}");
    assert!(!c.contains("frame"), "{c}");
}

#[test]
fn registers_saved_without_a_list_stay_parameters() {
    let text = x86("  ret i64 %arg_rdx\n");
    let c = c_of(&text, Layout::X86_64);
    assert!(!c.contains("..."), "{c}");
    assert!(c.contains("return rdx;"), "{c}");
}

#[test]
fn a_call_passes_what_the_format_takes() {
    let text = "@s = external global i8
define i64 @g(i64 %arg_rdi, i64 %arg_rsi, i64 %arg_rdx) {
entry:
  %r = call i64 (i64, i64, i64, i64, ...) @log(i64 ptrtoint (ptr @s to i64), i64 7, i64 %arg_rdx, i64 undef, double 1.5)
  ret i64 %r
}
";
    let f = ir::parse_module(text).unwrap().remove(0);
    let call = |format: &str| {
        let v = bunkai_decomp::Variadic {
            named: 1,
            format: true,
        };
        let o = Options {
            strings: std::sync::Arc::new([("s".to_string(), format.to_string())].into()),
            variadics: [("log".to_string(), v)].into(),
            ..Options::default()
        };
        decompile_func(&f, &o).to_c()
    };
    let c = call("%f of %d");
    assert!(c.contains(r#"log("%f of %d", 1.5, 7)"#), "{c}");
    let c = call("done");
    assert!(c.contains(r#"log("done")"#), "{c}");
}

#[test]
fn the_list_of_riscv_is_the_address_of_the_first_saved_register() {
    let regs: Vec<String> = (0..8).map(|k| format!("i64 %arg_a{k}")).collect();
    let saves: String = (1..8)
        .map(|k| {
            let at = 48 + 8 * k;
            format!("  %p{k} = getelementptr inbounds i8, ptr %frame, i64 {at}\n  store i64 %arg_a{k}, ptr %p{k}, align 1\n")
        })
        .collect();
    let text = format!(
        "define i64 @f({}) {{
entry:
  %frame = alloca [176 x i8], align 16
{saves}  %list = ptrtoint ptr %p1 to i64
  %r = call i64 @vprintf(i64 %arg_a0, i64 %list)
  ret i64 %r
}}
",
        regs.join(", ")
    );
    let c = c_of(&text, Layout::RiscV64);
    assert!(c.contains("a0, ...) {"), "{c}");
    assert!(c.contains("va_start(args, a0);"), "{c}");
    assert!(c.contains("vprintf(a0, args)"), "{c}");
    assert!(!c.contains("frame"), "{c}");
}
