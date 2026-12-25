//! Room for code that nests deeply.
//!
//! The statements of a decompiled function are a tree, and everything that reads one follows it
//! with recursion. A large function can nest deeper than the stack of an ordinary thread has room
//! for (1 MiB on the main thread on Windows, 2 MiB on the ones that Rust makes), and running out
//! ends the whole process, so such work gets a larger stack.

use std::cell::Cell;

/// Only what is used takes up memory.
const STACK: usize = 64 << 20;

thread_local!(static DEEP: Cell<bool> = const { Cell::new(false) });

/// Runs `f` with a stack for deeply nested code: on this thread if it has one, or else on
/// another, which this one waits for.
pub fn run<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    if DEEP.get() {
        return f();
    }
    // A worker of a pool must not wait for a thread that may need the pool. (Pools that run
    // such work are made by `pool`; others keep the stack they have.)
    if rayon::current_thread_index().is_some() {
        return f();
    }
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(s, || {
                DEEP.set(true);
                f()
            })
            .expect("a thread")
            .join()
            .unwrap_or_else(|e| std::panic::resume_unwind(e))
    })
}

/// A pool whose threads have such a stack.
pub(crate) fn pool() -> rayon::ThreadPoolBuilder {
    rayon::ThreadPoolBuilder::new()
        .stack_size(STACK)
        .start_handler(|_| DEEP.set(true))
}

/// Gives the threads of the pool that the whole process shares such a stack. Call it first in
/// `main`: a pool that is already in use stays as it is.
pub fn prepare_shared_pool() {
    let _ = pool().build_global();
}

#[cfg(test)]
mod tests {
    /// Takes about 1 KiB of the stack for each level.
    fn nest(levels: usize) -> usize {
        let room = std::hint::black_box([0u8; 1024]);
        if levels == 0 {
            return usize::from(room[0]);
        }
        1 + nest(std::hint::black_box(levels - 1)) + usize::from(room[1])
    }

    #[test]
    fn has_room_for_what_an_ordinary_thread_has_not() {
        const LEVELS: usize = 16 << 10;
        assert_eq!(super::run(|| nest(LEVELS)), LEVELS);
        assert_eq!(super::run(|| super::run(|| nest(LEVELS))), LEVELS);
        let pool = super::pool().num_threads(1).build().unwrap();
        assert_eq!(pool.install(|| super::run(|| nest(LEVELS))), LEVELS);
    }

    #[test]
    fn passes_a_panic_on() {
        let result = std::panic::catch_unwind(|| super::run(|| panic!("no")));
        assert_eq!(result.unwrap_err().downcast_ref(), Some(&"no"));
    }
}
