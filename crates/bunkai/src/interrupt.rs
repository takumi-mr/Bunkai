//! Ctrl+C for a long run: the first one asks it to end and report what it has, the second
//! ends the process.

use bunkai_vuln::ScanObserver;
use std::io::IsTerminal;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static ASKED: AtomicBool = AtomicBool::new(false);

/// Whether Ctrl+C was pressed since [`watch`].
pub fn asked() -> bool {
    ASKED.load(Ordering::SeqCst)
}

fn listen() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::thread::spawn(|| {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                loop {
                    if tokio::signal::ctrl_c().await.is_err() {
                        return;
                    }
                    if ASKED.swap(true, Ordering::SeqCst) {
                        std::process::exit(130);
                    }
                    eprintln!("\nstopping after the functions that run now (Ctrl+C again to quit)");
                }
            });
        });
    });
}

/// A scan observer that stops on Ctrl+C and shows the progress on a terminal.
pub fn watch() -> Arc<dyn ScanObserver> {
    listen();
    Arc::new(Watch {
        last: AtomicUsize::new(0),
        tty: std::io::stderr().is_terminal(),
    })
}

struct Watch {
    last: AtomicUsize,
    tty: bool,
}

impl ScanObserver for Watch {
    fn done(&self, done: usize, total: usize) {
        if !self.tty || total == 0 {
            return;
        }
        // about a hundred updates, from whichever thread gets there first
        let step = (total / 100).max(1);
        let last = self.last.load(Ordering::Relaxed);
        if done >= last + step || done == total {
            self.last.store(done, Ordering::Relaxed);
            eprint!("\rscanning {done}/{total}");
            if done == total {
                eprintln!();
            }
        }
    }
    fn cancelled(&self) -> bool {
        asked()
    }
}
