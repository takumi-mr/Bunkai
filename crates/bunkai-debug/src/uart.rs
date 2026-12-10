//! Interactive serial console (UART shells, bootloaders, boot logs).
//!
//! A background thread keeps reading so nothing the device prints is lost
//! between calls; callers consume the unread part with [`Console::read`] or
//! wait for a pattern with [`Console::expect`].

use crate::transport::Transport;
use regex::bytes::Regex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Keep at most this much unread output.
const MAX_UNREAD: usize = 1 << 20;

#[derive(Default)]
struct Shared {
    unread: Vec<u8>,
    dropped: usize,
    total: usize,
    error: Option<String>,
}

pub struct Console {
    writer: Box<dyn Transport>,
    shared: Arc<(Mutex<Shared>, Condvar)>,
    stop: Arc<AtomicBool>,
    name: String,
}

/// Result of a read / expect.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Output {
    pub text: String,
    /// `expect` only: whether the pattern was seen
    pub matched: Option<bool>,
    /// bytes discarded because the unread buffer overflowed
    pub dropped: usize,
}

impl Console {
    pub fn open(transport: Box<dyn Transport>) -> std::io::Result<Console> {
        let mut reader = transport.try_clone()?;
        let name = transport.describe();
        let shared = Arc::new((Mutex::new(Shared::default()), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (sh, st) = (shared.clone(), stop.clone());
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !st.load(Ordering::Relaxed) {
                match reader.read_timeout(&mut buf, Duration::from_millis(100)) {
                    Ok(0) => {}
                    Ok(n) => {
                        let (m, cv) = &*sh;
                        let mut s = m.lock().unwrap();
                        s.unread.extend_from_slice(&buf[..n]);
                        s.total += n;
                        if s.unread.len() > MAX_UNREAD {
                            let cut = s.unread.len() - MAX_UNREAD;
                            s.unread.drain(..cut);
                            s.dropped += cut;
                        }
                        cv.notify_all();
                    }
                    Err(e) => {
                        let (m, cv) = &*sh;
                        m.lock().unwrap().error = Some(e.to_string());
                        cv.notify_all();
                        break;
                    }
                }
            }
        });
        Ok(Console {
            writer: transport,
            shared,
            stop,
            name,
        })
    }

    pub fn describe(&self) -> String {
        self.name.clone()
    }

    pub fn write(&mut self, data: &[u8]) -> Result<(), String> {
        self.writer.write_all(data).map_err(|e| e.to_string())
    }

    /// Return unread output. Waits up to `timeout` for output to start, then
    /// until the line has been quiet for `idle`.
    pub fn read(&self, timeout: Duration, idle: Duration) -> Result<Output, String> {
        let (m, cv) = &*self.shared;
        let deadline = Instant::now() + timeout;
        let mut s = m.lock().unwrap();
        while s.unread.is_empty() && s.error.is_none() {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            s = cv.wait_timeout(s, deadline - now).unwrap().0;
        }
        // drain until quiet
        loop {
            let before = s.total;
            s = cv.wait_timeout(s, idle).unwrap().0;
            if s.total == before || Instant::now() >= deadline + idle * 10 {
                break;
            }
        }
        Self::take(&mut s, None)
    }

    /// Wait until `pattern` (a regex) appears in the unread output. Returns the
    /// output up to the end of the match (the rest stays unread). On timeout,
    /// returns everything unread with `matched: false`.
    pub fn expect(&self, pattern: &str, timeout: Duration) -> Result<Output, String> {
        let re = Regex::new(pattern).map_err(|e| e.to_string())?;
        let (m, cv) = &*self.shared;
        let deadline = Instant::now() + timeout;
        let mut s = m.lock().unwrap();
        loop {
            if let Some(found) = re.find(&s.unread) {
                let end = found.end();
                return Self::take(&mut s, Some(end));
            }
            if let Some(e) = &s.error {
                return Err(format!("serial: {e}"));
            }
            let now = Instant::now();
            if now >= deadline {
                let mut o = Self::take(&mut s, None)?;
                o.matched = Some(false);
                return Ok(o);
            }
            s = cv.wait_timeout(s, deadline - now).unwrap().0;
        }
    }

    fn take(s: &mut Shared, upto: Option<usize>) -> Result<Output, String> {
        let n = upto.unwrap_or(s.unread.len());
        let bytes: Vec<u8> = s.unread.drain(..n).collect();
        let dropped = std::mem::take(&mut s.dropped);
        if bytes.is_empty()
            && let Some(e) = &s.error
        {
            return Err(format!("serial: {e}"));
        }
        Ok(Output {
            text: String::from_utf8_lossy(&bytes).into_owned(),
            matched: upto.map(|_| true),
            dropped,
        })
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}
