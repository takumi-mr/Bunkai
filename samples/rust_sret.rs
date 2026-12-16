// Functions that return a structure too large for registers, for the sret tests.
#![no_std]
#![no_main]

use core::hint::black_box;

#[derive(Clone, Copy)]
pub struct Big {
    pub a: u64,
    pub b: u64,
    pub c: u64,
}

#[inline(never)]
pub fn make_big(x: u64) -> Big {
    Big {
        a: x,
        b: x << 1,
        c: x ^ 7,
    }
}

#[inline(never)]
pub fn wrap(x: u64) -> Big {
    make_big(black_box(x))
}

#[inline(never)]
pub fn sum(x: u64) -> u64 {
    let v = make_big(x);
    let v = black_box(&v);
    v.a ^ v.b ^ v.c
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let x = black_box(5);
    black_box(wrap(x));
    black_box(sum(x));
    loop {}
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
