//! GDB Remote Serial Protocol client.
//!
//! Works with anything that speaks RSP: gdbserver, QEMU (`-s` / `-gdb`),
//! OpenOCD, J-Link GDB Server, pyOCD, the Black Magic Probe (serial).
//! The register layout comes from the target description (`target.xml`).

use crate::target::{DebugTarget, Point, Register, StopReason, Thread, WatchKind};
use crate::transport::{Endpoint, Transport};
use regex::Regex;
use std::time::{Duration, Instant};

const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
struct RegDesc {
    name: String,
    bits: u32,
    regnum: usize,
    feature: String,
    group: String,
}

pub struct GdbRemote {
    t: Box<dyn Transport>,
    pending: Vec<u8>,
    no_ack: bool,
    packet_size: usize,
    features: String,
    arch: Option<String>,
    regs: Vec<RegDesc>,
    big_endian: bool,
    last_stop: Option<StopReason>,
    /// software / hardware breakpoints we inserted (address, Z type)
    breakpoints: std::collections::BTreeMap<u64, u8>,
    /// watchpoints we inserted
    watchpoints: std::collections::BTreeSet<(u64, u64, WatchKind)>,
    /// thread chosen with [`DebugTarget::select_thread`] since the last stop
    selected: Option<String>,
    /// the stub resumes threads with `vCont` (continue and step)
    vcont: bool,
    /// target console output (`O` packets) not yet collected
    console: String,
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &[u8]) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    s.chunks(2)
        .map(|c| {
            let t = std::str::from_utf8(c).map_err(|e| e.to_string())?;
            // `xx` marks unavailable register bytes
            if t == "xx" {
                Ok(0)
            } else {
                u8::from_str_radix(t, 16).map_err(|e| e.to_string())
            }
        })
        .collect()
}

pub fn signal_name(sig: u8) -> &'static str {
    // GDB's own signal numbering (target independent)
    match sig {
        0 => "none",
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGEMT",
        8 => "SIGFPE",
        9 => "SIGKILL",
        10 => "SIGBUS",
        11 => "SIGSEGV",
        12 => "SIGSYS",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        _ => "signal",
    }
}

fn reply_error(r: &[u8]) -> Option<String> {
    if r.len() == 3 && r[0] == b'E' {
        return Some(format!("target error {}", String::from_utf8_lossy(&r[1..])));
    }
    if r.starts_with(b"E.") {
        return Some(String::from_utf8_lossy(&r[2..]).into_owned());
    }
    None
}

impl GdbRemote {
    /// Connect to `endpoint` (see [`Endpoint::parse`]) and query the target.
    pub fn connect(endpoint: &str) -> Result<GdbRemote, String> {
        let ep = Endpoint::parse(endpoint)?;
        let t = ep.open().map_err(|e| format!("{endpoint}: {e}"))?;
        GdbRemote::with_transport(t)
    }

    pub fn with_transport(t: Box<dyn Transport>) -> Result<GdbRemote, String> {
        let mut g = GdbRemote {
            t,
            pending: vec![],
            no_ack: false,
            packet_size: 0x400,
            features: String::new(),
            arch: None,
            regs: vec![],
            big_endian: false,
            last_stop: None,
            breakpoints: Default::default(),
            watchpoints: Default::default(),
            selected: None,
            vcont: false,
            console: String::new(),
        };
        g.t.write_all(b"+").map_err(|e| e.to_string())?;
        let sup =
            g.command(b"qSupported:multiprocess-;swbreak+;hwbreak+;xmlRegisters=i386,arm,aarch64")?;
        g.features = String::from_utf8_lossy(&sup).into_owned();
        for f in g.features.clone().split(';') {
            if let Some(v) = f.strip_prefix("PacketSize=") {
                g.packet_size = usize::from_str_radix(v, 16).unwrap_or(0x400).max(64);
            }
        }
        if g.supports("QStartNoAckMode+") && g.command(b"QStartNoAckMode")? == b"OK" {
            g.no_ack = true;
        }
        // `?` first: gdbserver needs a current thread before describing registers
        let r = g.command(b"?")?;
        g.last_stop = Some(g.parse_stop(&r)?);
        if g.supports("qXfer:features:read+") {
            g.load_target_description()?;
        }
        let vc = String::from_utf8_lossy(&g.command(b"vCont?")?).into_owned();
        g.vcont =
            vc.starts_with("vCont") && ["c", "s"].iter().all(|a| vc.split(';').any(|x| x == *a));
        Ok(g)
    }

    fn supports(&self, feature: &str) -> bool {
        self.features.split(';').any(|f| f == feature)
    }

    /// Byte order used to decode register values (targets do not report it).
    pub fn set_big_endian(&mut self, big: bool) {
        self.big_endian = big;
    }

    /// Target console output received while running (`O` packets), then cleared.
    pub fn take_console(&mut self) -> String {
        std::mem::take(&mut self.console)
    }

    // ------------------------------------------------------------ framing

    fn read_byte(&mut self, deadline: Instant) -> Result<u8, String> {
        loop {
            if !self.pending.is_empty() {
                return Ok(self.pending.remove(0));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("timeout waiting for target reply".into());
            }
            let mut buf = [0u8; 4096];
            let n = self
                .t
                .read_timeout(&mut buf, deadline - now)
                .map_err(|e| e.to_string())?;
            self.pending.extend_from_slice(&buf[..n]);
        }
    }

    fn send_packet(&mut self, data: &[u8]) -> Result<(), String> {
        let mut body = Vec::with_capacity(data.len() + 4);
        for &b in data {
            if matches!(b, b'$' | b'#' | b'}' | b'*') {
                body.extend_from_slice(&[b'}', b ^ 0x20]);
            } else {
                body.push(b);
            }
        }
        let sum = body.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        let mut pkt = vec![b'$'];
        pkt.extend_from_slice(&body);
        pkt.extend_from_slice(format!("#{sum:02x}").as_bytes());
        for _ in 0..3 {
            self.t.write_all(&pkt).map_err(|e| e.to_string())?;
            if self.no_ack {
                return Ok(());
            }
            let deadline = Instant::now() + REPLY_TIMEOUT;
            loop {
                match self.read_byte(deadline)? {
                    b'+' => return Ok(()),
                    b'-' => break, // resend
                    b'$' => {
                        // reply without ack: keep it
                        self.pending.insert(0, b'$');
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
        Err("target keeps rejecting packets".into())
    }

    fn recv_packet(&mut self, timeout: Duration) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + timeout;
        loop {
            while self.read_byte(deadline)? != b'$' {}
            let mut raw = Vec::new();
            loop {
                let b = self.read_byte(deadline)?;
                if b == b'#' {
                    break;
                }
                raw.push(b);
            }
            let c = [self.read_byte(deadline)?, self.read_byte(deadline)?];
            let want = u8::from_str_radix(std::str::from_utf8(&c).unwrap_or("zz"), 16).ok();
            let sum = raw.iter().fold(0u8, |a, b| a.wrapping_add(*b));
            if !self.no_ack {
                let ok = want == Some(sum);
                self.t
                    .write_all(if ok { b"+" } else { b"-" })
                    .map_err(|e| e.to_string())?;
                if !ok {
                    continue;
                }
            }
            // undo escaping and run-length encoding
            let mut out = Vec::with_capacity(raw.len());
            let mut i = 0;
            while i < raw.len() {
                match raw[i] {
                    b'}' if i + 1 < raw.len() => {
                        out.push(raw[i + 1] ^ 0x20);
                        i += 2;
                    }
                    b'*' if i + 1 < raw.len() && !out.is_empty() => {
                        let n = raw[i + 1].saturating_sub(29) as usize;
                        let last = *out.last().unwrap();
                        out.extend(std::iter::repeat_n(last, n));
                        i += 2;
                    }
                    b => {
                        out.push(b);
                        i += 1;
                    }
                }
            }
            return Ok(out);
        }
    }

    /// Send a packet and return its reply.
    pub fn command(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        if std::env::var_os("BUNKAI_RSP_TRACE").is_some() {
            eprintln!("-> {}", String::from_utf8_lossy(data));
        }
        self.send_packet(data)?;
        let r = self.recv_packet(REPLY_TIMEOUT);
        if std::env::var_os("BUNKAI_RSP_TRACE").is_some() {
            eprintln!(
                "<- {:?}",
                r.as_ref()
                    .map(|r| String::from_utf8_lossy(&r[..r.len().min(120)]).into_owned())
            );
        }
        r
    }

    fn command_ok(&mut self, data: &[u8]) -> Result<(), String> {
        let r = self.command(data)?;
        if r == b"OK" {
            return Ok(());
        }
        Err(reply_error(&r).unwrap_or_else(|| {
            if r.is_empty() {
                format!(
                    "`{}` is not supported by the target",
                    String::from_utf8_lossy(data)
                        .split(':')
                        .next()
                        .unwrap_or("")
                )
            } else {
                format!("unexpected reply {}", String::from_utf8_lossy(&r))
            }
        }))
    }

    // ------------------------------------------------------------ queries

    fn qxfer(&mut self, object: &str, annex: &str) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let chunk = self.packet_size.saturating_sub(16).clamp(64, 0x3ff0);
        loop {
            let r = self.command(
                format!("qXfer:{object}:read:{annex}:{:x},{chunk:x}", out.len()).as_bytes(),
            )?;
            if let Some(e) = reply_error(&r) {
                return Err(e);
            }
            match r.first() {
                Some(b'm') => out.extend_from_slice(&r[1..]),
                Some(b'l') => {
                    out.extend_from_slice(&r[1..]);
                    return Ok(out);
                }
                _ => return Err(format!("qXfer:{object} not supported")),
            }
        }
    }

    fn load_target_description(&mut self) -> Result<(), String> {
        let mut regs = Vec::new();
        let mut next = 0usize;
        let mut arch = None;
        self.parse_description("target.xml", &mut regs, &mut next, &mut arch, "", 0)?;
        regs.sort_by_key(|r: &RegDesc| r.regnum);
        self.regs = regs;
        self.arch = arch;
        Ok(())
    }

    fn parse_description(
        &mut self,
        annex: &str,
        regs: &mut Vec<RegDesc>,
        next: &mut usize,
        arch: &mut Option<String>,
        feature: &str,
        depth: usize,
    ) -> Result<(), String> {
        if depth > 4 {
            return Ok(());
        }
        let xml = String::from_utf8_lossy(&self.qxfer("features", annex)?).into_owned();
        let tag = Regex::new(r#"<(architecture)>([^<]*)</architecture>|<(xi:include)\s[^>]*href="([^"]+)"|<(feature)\s[^>]*name="([^"]+)"|<(reg)\s([^>]*)>"#).unwrap();
        let attr = Regex::new(r#"(\w+)="([^"]*)""#).unwrap();
        let mut feature = feature.to_string();
        for c in tag.captures_iter(&xml) {
            if c.get(1).is_some() {
                *arch = Some(c[2].trim().to_string());
            } else if c.get(3).is_some() {
                let href = c[4].to_string();
                self.parse_description(&href, regs, next, arch, &feature, depth + 1)?;
            } else if c.get(5).is_some() {
                feature = c[6].to_string();
            } else if c.get(7).is_some() {
                let mut name = String::new();
                let mut bits = 0;
                let mut regnum = None;
                let mut group = String::new();
                for a in attr.captures_iter(&c[8]) {
                    match &a[1] {
                        "group" => group = a[2].to_string(),
                        "name" => name = a[2].to_string(),
                        "bitsize" => bits = a[2].parse().unwrap_or(0),
                        "regnum" => regnum = a[2].parse().ok(),
                        _ => {}
                    }
                }
                let n = regnum.unwrap_or(*next);
                *next = n + 1;
                regs.push(RegDesc {
                    name,
                    bits,
                    regnum: n,
                    feature: feature.clone(),
                    group,
                });
            }
        }
        Ok(())
    }

    fn parse_stop(&mut self, r: &[u8]) -> Result<StopReason, String> {
        let Some(&k) = r.first() else {
            return Err("empty stop reply".into());
        };
        let num = |s: &[u8]| {
            u8::from_str_radix(
                std::str::from_utf8(s.get(..2).unwrap_or(b"00")).unwrap_or("0"),
                16,
            )
            .unwrap_or(0)
        };
        Ok(match k {
            b'S' | b'T' => {
                let signal = num(&r[1..]);
                let mut info = vec![];
                let mut thread = None;
                if k == b'T' {
                    for kv in String::from_utf8_lossy(&r[3..])
                        .split(';')
                        .filter(|s| !s.is_empty())
                    {
                        let (key, val) = kv.split_once(':').unwrap_or((kv, ""));
                        if key == "thread" {
                            thread = Some(val.to_string());
                        } else if !key.chars().all(|c| c.is_ascii_hexdigit()) {
                            // register values (hex keys) are dropped; reasons such as swbreak are kept
                            info.push((key.to_string(), val.to_string()));
                        }
                    }
                }
                StopReason::Signal {
                    signal,
                    name: signal_name(signal).into(),
                    thread,
                    info,
                }
            }
            b'W' => StopReason::Exited { code: num(&r[1..]) },
            b'X' => StopReason::Terminated {
                signal: num(&r[1..]),
            },
            _ => {
                return Err(format!(
                    "unexpected stop reply {}",
                    String::from_utf8_lossy(r)
                ));
            }
        })
    }

    /// Wait for a stop reply, collecting console output on the way.
    fn wait_stop(&mut self, timeout: Duration) -> Result<Option<StopReason>, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let r = match self.recv_packet(left) {
                Ok(r) => r,
                Err(e) if e.starts_with("timeout") => return Ok(None),
                Err(e) => return Err(e),
            };
            if r.first() == Some(&b'O') && r.len() > 1 && r != b"OK" {
                self.console
                    .push_str(&String::from_utf8_lossy(&unhex(&r[1..])?));
                continue;
            }
            let s = self.parse_stop(&r)?;
            self.last_stop = Some(s.clone());
            return Ok(Some(s));
        }
    }

    fn resume(&mut self, cmd: &[u8], timeout: Duration) -> Result<StopReason, String> {
        if matches!(
            self.last_stop,
            Some(StopReason::Exited { .. } | StopReason::Terminated { .. })
        ) {
            return Err("the process has exited".into());
        }
        // A step moves only the current thread (the others stay stopped, as GDB's
        // scheduler locking does); a continue resumes all of them.
        let thread = self.selected.take().or_else(|| self.stop_thread());
        let points = self.pre_access_watchpoints(thread.as_deref())?;
        if !points.is_empty() {
            // Execute the faulting access once, then re-arm before continuing.
            let mut removed = Vec::new();
            let step = (|| {
                for (addr, len, kind) in points {
                    self.remove_watchpoint(addr, len, kind)?;
                    removed.push((addr, len, kind));
                }
                self.resume_with_breakpoints(b"s", REPLY_TIMEOUT, thread.as_deref())
            })();
            let mut restored = Ok(());
            for (addr, len, kind) in removed {
                restored = restored.and(self.set_watchpoint(addr, len, kind));
            }
            restored?;
            let stop = step?;
            if cmd == b"s"
                || !matches!(&stop, StopReason::Signal { signal: 5, info, .. } if info.is_empty())
            {
                return Ok(stop);
            }
            // A breakpoint at the next instruction must still fire.
            return self.run_until_stop(cmd, timeout, thread.as_deref());
        }
        self.resume_with_breakpoints(cmd, timeout, thread.as_deref())
    }

    fn pre_access_watchpoints(
        &mut self,
        thread: Option<&str>,
    ) -> Result<Vec<(u64, u64, WatchKind)>, String> {
        let Some(StopReason::Signal {
            signal: 5,
            info,
            thread: stopped,
            ..
        }) = &self.last_stop
        else {
            return Ok(vec![]);
        };
        let arch = self.arch.as_deref().unwrap_or_default();
        if stopped.as_deref() != thread {
            return Ok(vec![]);
        }
        let Some(hit) = info.iter().find_map(|(key, value)| {
            matches!(key.as_str(), "watch" | "rwatch" | "awatch")
                .then(|| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
                .flatten()
        }) else {
            return Ok(vec![]);
        };
        // RISC-V triggers and AArch64 watchpoints can trap before the access.
        // Physical Cortex-M probes may report it afterwards, unlike QEMU.
        if !(arch.starts_with("riscv")
            || arch.starts_with("aarch64")
            || (arch.starts_with("arm")
                && self.command(b"qqemu.sstepbits")?.starts_with(b"ENABLE=")))
        {
            return Ok(vec![]);
        }
        Ok(self
            .watchpoints
            .iter()
            .copied()
            .filter(|&(addr, len, _)| hit >= addr && hit - addr < len)
            .collect())
    }

    fn resume_with_breakpoints(
        &mut self,
        cmd: &[u8],
        timeout: Duration,
        thread: Option<&str>,
    ) -> Result<StopReason, String> {
        // Resuming from a breakpoint would hit it again: step over it with the
        // breakpoint removed first (what GDB does).
        if let Ok(pc) = self.pc()
            && let Some(&z) = self.breakpoints.get(&pc)
        {
            let k = self.breakpoint_kind(pc);
            self.command_ok(format!("z{z},{pc:x},{k}").as_bytes())?;
            self.send_resume(b"s", thread)?;
            let stepped = self
                .wait_stop(REPLY_TIMEOUT)?
                .ok_or("step over breakpoint timed out")?;
            self.command_ok(format!("Z{z},{pc:x},{k}").as_bytes())?;
            let trapped = matches!(stepped, StopReason::Signal { signal: 5, .. });
            if cmd == b"s" || !trapped {
                return Ok(stepped);
            }
        }
        self.run_until_stop(cmd, timeout, thread)
    }

    fn run_until_stop(
        &mut self,
        cmd: &[u8],
        timeout: Duration,
        thread: Option<&str>,
    ) -> Result<StopReason, String> {
        self.send_resume(cmd, thread)?;
        self.last_stop = Some(StopReason::Running);
        if let Some(s) = self.wait_stop(timeout)? {
            return Ok(s);
        }
        // still running: interrupt
        self.t.write_all(&[0x03]).map_err(|e| e.to_string())?;
        match self.wait_stop(REPLY_TIMEOUT)? {
            Some(_) => Ok(StopReason::Timeout),
            None => Err("target did not stop after interrupt".into()),
        }
    }

    /// The thread the last stop reply named.
    fn stop_thread(&self) -> Option<String> {
        match &self.last_stop {
            Some(StopReason::Signal { thread, .. }) => thread.clone(),
            _ => None,
        }
    }

    /// Send `c` or `s`: a step runs `thread` alone, a continue runs every thread.
    fn send_resume(&mut self, cmd: &[u8], thread: Option<&str>) -> Result<(), String> {
        match (self.vcont, cmd, thread) {
            (true, b"s", Some(t)) => self.send_packet(format!("vCont;s:{t}").as_bytes()),
            (true, b"s", None) => self.send_packet(b"vCont;s"),
            (true, _, _) => self.send_packet(b"vCont;c"),
            (false, _, t) => {
                // gdbserver runs the `Hg` thread, and every other one unless `Hc`
                // names a thread. Stubs without threads may refuse `Hc`, which
                // changes nothing for them.
                if let Some(t) = t {
                    let c = if cmd == b"s" { t } else { "0" };
                    let _ = self.command(format!("Hc{c}").as_bytes());
                }
                self.send_packet(cmd)
            }
        }
    }

    fn insert_breakpoint(&mut self, addr: u64, hardware: bool) -> Result<(), String> {
        let k = self.breakpoint_kind(addr);
        let a = addr & !1 | if k == 2 { 0 } else { addr & 1 };
        if let Some(&z) = self.breakpoints.get(&a) {
            if (z == 1) == hardware {
                return Ok(());
            }
            self.command_ok(format!("z{z},{a:x},{k}").as_bytes())?;
            self.breakpoints.remove(&a);
        }
        let z = if hardware {
            self.command_ok(format!("Z1,{a:x},{k}").as_bytes())
                .map_err(|e| format!("hardware breakpoint: {e}"))?;
            1
        } else {
            match self.command_ok(format!("Z0,{a:x},{k}").as_bytes()) {
                Ok(()) => 0,
                // e.g. code in flash: fall back to a hardware breakpoint
                Err(_) => self
                    .command_ok(format!("Z1,{a:x},{k}").as_bytes())
                    .map(|_| 1)?,
            }
        };
        self.breakpoints.insert(a, z);
        Ok(())
    }

    fn watch_type(on: WatchKind) -> u8 {
        match on {
            WatchKind::Write => 2,
            WatchKind::Read => 3,
            WatchKind::Access => 4,
        }
    }

    fn parse_threads_xml(xml: &str) -> Vec<(String, Option<String>)> {
        let tag = Regex::new(r#"<thread\s([^>]*?)/?>"#).unwrap();
        let attr = Regex::new(r#"(\w+)="([^"]*)""#).unwrap();
        tag.captures_iter(xml)
            .filter_map(|c| {
                let mut id = None;
                let mut name = None;
                for a in attr.captures_iter(&c[1]) {
                    match &a[1] {
                        "id" => id = Some(a[2].to_string()),
                        "name" => name = Some(a[2].to_string()).filter(|n| !n.is_empty()),
                        _ => {}
                    }
                }
                Some((id?, name))
            })
            .collect()
    }

    fn breakpoint_kind(&self, addr: u64) -> u32 {
        match self.arch.as_deref().unwrap_or("") {
            a if a.contains("i386") || a.contains("x86") => 1,
            a if a.starts_with("arm") && addr & 1 == 1 => 2, // Thumb
            _ => 4,
        }
    }

    fn word_bytes(&self) -> usize {
        match self.arch.as_deref().unwrap_or("") {
            a if a.contains("64") => 8,
            "" => 8,
            _ => 4,
        }
    }
}

impl DebugTarget for GdbRemote {
    fn describe(&self) -> String {
        format!("gdb-remote {}", self.t.describe())
    }

    fn architecture(&self) -> Option<String> {
        self.arch.clone()
    }

    fn stop_reason(&mut self) -> Result<StopReason, String> {
        Ok(self.last_stop.clone().unwrap_or(StopReason::Running))
    }

    fn registers(&mut self) -> Result<Vec<Register>, String> {
        let r = self.command(b"g")?;
        if let Some(e) = reply_error(&r) {
            return Err(e);
        }
        let raw = unhex(&r)?;
        if self.regs.is_empty() {
            return Ok(vec![Register {
                name: "g".into(),
                bits: (raw.len() * 8) as u32,
                value: None,
                raw: hex(&raw),
            }]);
        }
        let mut out = Vec::new();
        let mut off = 0;
        for d in &self.regs {
            let n = (d.bits as usize).div_ceil(8);
            if off + n > raw.len() {
                break;
            }
            let bytes = &raw[off..off + n];
            off += n;
            let value = (n <= 8).then(|| {
                let it: Box<dyn Iterator<Item = &u8>> = if self.big_endian {
                    Box::new(bytes.iter())
                } else {
                    Box::new(bytes.iter().rev())
                };
                it.fold(0u64, |a, b| (a << 8) | *b as u64)
            });
            out.push(Register {
                name: d.name.clone(),
                bits: d.bits,
                value,
                raw: hex(bytes),
            });
        }
        Ok(out)
    }

    fn pc(&mut self) -> Result<u64, String> {
        self.registers()?
            .into_iter()
            .find(|r| matches!(r.name.as_str(), "pc" | "rip" | "eip"))
            .and_then(|r| r.value)
            .ok_or_else(|| "pc register not found (no target description?)".into())
    }

    fn read_memory(&mut self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        let chunk = (self.packet_size / 2).saturating_sub(16).clamp(16, 0x800);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let a = addr + out.len() as u64;
            let n = chunk.min(len - out.len());
            let r = self.command(format!("m{a:x},{n:x}").as_bytes())?;
            if let Some(e) = reply_error(&r) {
                if out.is_empty() {
                    return Err(format!("cannot read 0x{a:x}: {e}"));
                }
                break;
            }
            let bytes = unhex(&r)?;
            if bytes.is_empty() {
                break;
            }
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    fn write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        let chunk = (self.packet_size / 2).saturating_sub(32).clamp(16, 0x800);
        for (i, c) in data.chunks(chunk).enumerate() {
            let a = addr + (i * chunk) as u64;
            self.command_ok(format!("M{a:x},{:x}:{}", c.len(), hex(c)).as_bytes())?;
        }
        Ok(())
    }

    fn set_breakpoint(&mut self, addr: u64) -> Result<(), String> {
        self.insert_breakpoint(addr, false)
    }

    fn remove_breakpoint(&mut self, addr: u64) -> Result<(), String> {
        let k = self.breakpoint_kind(addr);
        let a = addr & !1 | if k == 2 { 0 } else { addr & 1 };
        let z = self.breakpoints.remove(&a).unwrap_or(0);
        self.command_ok(format!("z{z},{a:x},{k}").as_bytes())
    }

    fn set_hw_breakpoint(&mut self, addr: u64) -> Result<(), String> {
        self.insert_breakpoint(addr, true)
    }

    fn set_watchpoint(&mut self, addr: u64, len: u64, on: WatchKind) -> Result<(), String> {
        if len == 0 {
            return Err("a watchpoint needs a length".into());
        }
        if self.watchpoints.contains(&(addr, len, on)) {
            return Ok(());
        }
        let z = Self::watch_type(on);
        self.command_ok(format!("Z{z},{addr:x},{len:x}").as_bytes())
            .map_err(|e| format!("{} watchpoint: {e}", on.name()))?;
        self.watchpoints.insert((addr, len, on));
        Ok(())
    }

    fn remove_watchpoint(&mut self, addr: u64, len: u64, on: WatchKind) -> Result<(), String> {
        if !self.watchpoints.contains(&(addr, len, on)) {
            return Err(format!(
                "no {} watchpoint of {len} bytes at 0x{addr:x}",
                on.name()
            ));
        }
        let z = Self::watch_type(on);
        self.command_ok(format!("z{z},{addr:x},{len:x}").as_bytes())?;
        self.watchpoints.remove(&(addr, len, on));
        Ok(())
    }

    fn points(&self) -> Vec<Point> {
        let b = self
            .breakpoints
            .iter()
            .map(|(&addr, &z)| Point::Breakpoint {
                addr,
                hardware: z == 1,
            });
        let w = self
            .watchpoints
            .iter()
            .map(|&(addr, len, on)| Point::Watchpoint { addr, len, on });
        b.chain(w).collect()
    }

    fn threads(&mut self) -> Result<Vec<Thread>, String> {
        let mut found: Vec<(String, Option<String>)> = vec![];
        if self.supports("qXfer:threads:read+")
            && let Ok(xml) = self.qxfer("threads", "")
        {
            found = Self::parse_threads_xml(&String::from_utf8_lossy(&xml));
        }
        if found.is_empty() {
            let mut r = self.command(b"qfThreadInfo")?;
            // a stub without threads answers with an empty packet
            while let Some(list) = r.strip_prefix(b"m") {
                for id in String::from_utf8_lossy(list).split(',') {
                    if !id.is_empty() {
                        found.push((id.to_string(), None));
                    }
                }
                r = self.command(b"qsThreadInfo")?;
            }
        }
        let current = match self.selected.clone().or_else(|| self.stop_thread()) {
            Some(t) => Some(t),
            None => {
                let r = self.command(b"qC")?;
                r.strip_prefix(b"QC")
                    .map(|t| String::from_utf8_lossy(t).into_owned())
            }
        };
        let same = |a: &str, b: &str| {
            let n = |s: &str| u64::from_str_radix(s.rsplit('.').next().unwrap_or(s), 16).ok();
            a == b || (n(a).is_some() && n(a) == n(b))
        };
        Ok(found
            .into_iter()
            .map(|(id, name)| Thread {
                current: current.as_deref().is_some_and(|c| same(c, &id)),
                id,
                name,
            })
            .collect())
    }

    fn select_thread(&mut self, id: &str) -> Result<(), String> {
        self.command_ok(format!("Hg{id}").as_bytes())
            .map_err(|e| format!("thread {id}: {e}"))?;
        self.selected = Some(id.to_string());
        Ok(())
    }

    fn cont(&mut self, timeout: Duration) -> Result<StopReason, String> {
        self.resume(b"c", timeout)
    }

    fn step(&mut self) -> Result<StopReason, String> {
        self.resume(b"s", REPLY_TIMEOUT)
    }

    fn monitor(&mut self, cmd: &str) -> Result<String, String> {
        self.send_packet(format!("qRcmd,{}", hex(cmd.as_bytes())).as_bytes())?;
        let mut out = String::new();
        loop {
            let r = self.recv_packet(Duration::from_secs(30))?;
            if r == b"OK" {
                return Ok(out);
            }
            if let Some(e) = reply_error(&r) {
                return Err(e);
            }
            if r.is_empty() {
                return Err("monitor commands are not supported by the target".into());
            }
            if r[0] == b'O' {
                out.push_str(&String::from_utf8_lossy(&unhex(&r[1..])?));
            } else {
                out.push_str(&String::from_utf8_lossy(&unhex(&r).unwrap_or(r)));
                return Ok(out);
            }
        }
    }

    fn load_bias(&mut self, file_entry: u64) -> Option<i64> {
        if !self.supports("qXfer:auxv:read+") {
            return None;
        }
        let auxv = self.qxfer("auxv", "").ok()?;
        let w = self.word_bytes();
        let word = |b: &[u8]| {
            let it: Box<dyn Iterator<Item = &u8>> = if self.big_endian {
                Box::new(b.iter())
            } else {
                Box::new(b.iter().rev())
            };
            it.fold(0u64, |a, x| (a << 8) | *x as u64)
        };
        for pair in auxv.chunks(w * 2) {
            if pair.len() < w * 2 {
                break;
            }
            const AT_ENTRY: u64 = 9;
            if word(&pair[..w]) == AT_ENTRY {
                return Some(word(&pair[w..]).wrapping_sub(file_entry) as i64);
            }
        }
        None
    }

    fn detach(&mut self) -> Result<(), String> {
        self.command_ok(b"D")
    }
}

impl GdbRemote {
    /// Names of the general purpose registers (core feature, without float / vector groups).
    pub fn core_register_names(&self) -> Vec<String> {
        let core: Vec<&RegDesc> = self
            .regs
            .iter()
            .filter(|r| r.feature.ends_with(".core") || r.feature.ends_with(".cpu"))
            .filter(|r| !matches!(r.group.as_str(), "float" | "vector") && r.bits <= 64)
            .collect();
        let pick = if core.is_empty() {
            self.regs.iter().collect()
        } else {
            core
        };
        pick.into_iter().map(|r| r.name.clone()).collect()
    }
}
