// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What every engine under test shares: the request format, the engine interface
//! and the worker process that loads one engine and measures it on command.
//!
//! The driver talks to a worker over stdin and stdout. Replies are one JSON object
//! per line after a marker, so that anything an engine prints is ignored.

use std::hint::black_box;
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Marks a protocol line on the worker's stdout.
pub const MARK: &str = "@@bench ";

/// One request, request side only.
pub struct Request {
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// "METHOD URI", header lines, an empty line, then the body as is.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let end = data
            .windows(2)
            .position(|w| w == b"\n\n")
            .ok_or("no empty line after the headers")?;
        let head = std::str::from_utf8(&data[..end]).map_err(|e| e.to_string())?;
        let mut lines = head.lines();
        let (method, uri) = lines
            .next()
            .and_then(|l| l.split_once(' '))
            .ok_or("bad request line")?;
        let headers = lines
            .map(|l| {
                l.split_once(": ")
                    .map(|(n, v)| (n.to_owned(), v.to_owned()))
                    .ok_or_else(|| format!("bad header line: {l}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Request {
            method: method.to_owned(),
            uri: uri.to_owned(),
            headers,
            body: data[end + 2..].to_vec(),
        })
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What loading a rule set reports.
#[derive(Default)]
pub struct Loaded {
    /// Directives or rules the engine could not take. Zero is not assumed.
    pub skipped: usize,
    /// The first few of them, for the report.
    pub skipped_sample: Vec<String>,
}

/// An engine under test. One process holds exactly one.
pub trait Engine: Sized {
    fn load(conf: &Path) -> Result<(Self, Loaded), String>;

    /// Runs phases 1 and 2 plus logging for one request on a new transaction.
    /// True when the engine wants to interrupt it.
    fn inspect(&self, request: &Request) -> Result<bool, String>;
}

/// The files a main configuration includes, in order, with `*` in the file name
/// expanded. The main file itself comes first. For engines without `Include`.
pub fn config_files(conf: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let text = std::fs::read_to_string(conf).map_err(|e| format!("{}: {e}", conf.display()))?;
    let mut files = vec![conf.to_path_buf()];
    for pattern in text.lines().filter_map(|l| l.strip_prefix("Include ")) {
        let path = Path::new(pattern.trim());
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let Some((prefix, suffix)) = name.split_once('*') else {
            files.push(path.to_path_buf());
            continue;
        };
        let dir = path.parent().unwrap_or(Path::new("."));
        let mut found: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(prefix) && n.ends_with(suffix))
            })
            .collect();
        found.sort();
        files.extend(found);
    }
    Ok(files)
}

fn clock_us(clock: libc::clockid_t) -> f64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t is a valid timespec for the duration of the call.
    unsafe { libc::clock_gettime(clock, &mut t) };
    t.tv_sec as f64 * 1e6 + t.tv_nsec as f64 / 1e3
}

/// CPU time of all threads of this process: an engine's own threads count.
fn cpu_us() -> f64 {
    clock_us(libc::CLOCK_PROCESS_CPUTIME_ID)
}

fn status_kb(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            let line = s.lines().find(|l| l.starts_with(key))?;
            line.split_whitespace().nth(1)?.parse().ok()
        })
        .unwrap_or(0)
}

fn reply(value: &Value) {
    let mut out = std::io::stdout().lock();
    // The engine may have left a partial line.
    let _ = writeln!(out, "\n{MARK}{value}");
    let _ = out.flush();
}

/// Reports a limit and ends the process.
fn give_up() -> ! {
    // The peak so far would be lost with the process.
    reply(&json!({"status": "limit", "peak_kb": status_kb("VmHWM:")}));
    std::process::exit(3);
}

/// Ends the process when one execution runs past its limit. The engine cannot be
/// interrupted from outside, so the process is the unit that is given up.
struct Watchdog {
    start: Instant,
    /// Milliseconds after `start` at which to give up; 0 when disarmed.
    deadline: Arc<AtomicU64>,
}

impl Watchdog {
    fn new() -> Self {
        let start = Instant::now();
        let deadline = Arc::new(AtomicU64::new(0));
        let watched = Arc::clone(&deadline);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(50));
                let at = watched.load(Ordering::Relaxed);
                if at != 0 && start.elapsed().as_millis() as u64 > at {
                    give_up();
                }
            }
        });
        Watchdog { start, deadline }
    }

    fn arm(&self, limit_ms: u64) {
        let at = self.start.elapsed().as_millis() as u64 + limit_ms;
        self.deadline.store(at, Ordering::Relaxed);
    }

    fn disarm(&self) {
        self.deadline.store(0, Ordering::Relaxed);
    }
}

/// The artificial slowdown of the harness's own negative control.
fn burn(us: f64) {
    let end = cpu_us() + us;
    while cpu_us() < end {
        std::hint::spin_loop();
    }
}

struct Session<E> {
    engine: E,
    watchdog: Watchdog,
    slow_us: f64,
}

struct Timed {
    flagged: bool,
    wall_us: f64,
}

impl<E: Engine> Session<E> {
    fn once(&self, request: &Request, limit_ms: u64) -> Result<Timed, String> {
        self.watchdog.arm(limit_ms);
        let start = Instant::now();
        if self.slow_us > 0.0 {
            burn(self.slow_us);
        }
        let flagged = self.engine.inspect(black_box(request));
        let wall_us = start.elapsed().as_secs_f64() * 1e6;
        self.watchdog.disarm();
        // The watchdog looks only every 50 ms.
        if wall_us > limit_ms as f64 * 1e3 {
            give_up();
        }
        Ok(Timed {
            flagged: flagged?,
            wall_us,
        })
    }

    /// Warm up for a fifth of `measure_ms`, then measure for `measure_ms`, each at
    /// least once, so a slow request costs two executions and no more.
    fn measure(&self, request: &Request, measure_ms: u64, limit_ms: u64) -> Result<Value, String> {
        let warm = Instant::now();
        let first = self.once(request, limit_ms)?;
        let mut max_us = first.wall_us;
        let again = || {
            let run = self.once(request, limit_ms)?;
            if run.flagged != first.flagged {
                return Err("the verdict changed between two executions".to_owned());
            }
            Ok(run.wall_us)
        };
        while warm.elapsed() < Duration::from_millis(measure_ms / 5) {
            max_us = max_us.max(again()?);
        }
        let (mut count, mut wall_us) = (0u64, 0.0);
        let cpu = cpu_us();
        let start = Instant::now();
        while count == 0 || start.elapsed() < Duration::from_millis(measure_ms) {
            let us = again()?;
            max_us = max_us.max(us);
            wall_us += us;
            count += 1;
        }
        Ok(json!({
            "status": "ok",
            "flagged": first.flagged,
            "cpu_us": (cpu_us() - cpu) / count as f64,
            "wall_us": wall_us / count as f64,
            "max_us": max_us,
            "iterations": count,
        }))
    }

    /// The frame that callgrind toggles collection on.
    #[inline(never)]
    fn profiled_request(&self, request: &Request) -> Result<bool, String> {
        self.engine.inspect(black_box(request))
    }
}

fn read_request(path: &str) -> Result<Request, String> {
    let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    Request::parse(&data).map_err(|e| format!("{path}: {e}"))
}

/// The main function of every worker binary.
///
/// `worker <conf>` serves the driver. `worker <conf> <request> <count>` is the
/// profile mode: one warm-up execution, then `count` inside the profiled frame.
pub fn worker<E: Engine>() {
    let args: Vec<String> = std::env::args().collect();
    let Some(conf) = args.get(1) else {
        eprintln!("usage: {} <conf> [<request> <count>]", args[0]);
        std::process::exit(2);
    };
    let start = Instant::now();
    let (engine, loaded) = match E::load(Path::new(conf)) {
        Ok(ok) => ok,
        Err(error) => {
            if args.len() > 3 {
                eprintln!("{conf}: {error}");
                std::process::exit(1);
            }
            reply(&json!({"status": "unavailable", "error": error}));
            return;
        }
    };
    let load_ms = start.elapsed().as_secs_f64() * 1e3;
    let session = Session {
        engine,
        watchdog: Watchdog::new(),
        slow_us: std::env::var("BENCH_SLOW_US")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0.0),
    };

    if let (Some(path), Some(count)) = (args.get(2), args.get(3)) {
        let count: u32 = count.parse().expect("count");
        let request = read_request(path).expect("request");
        session.engine.inspect(&request).expect("warm-up");
        for _ in 0..count {
            black_box(session.profiled_request(&request).expect("request"));
        }
        return;
    }

    reply(&json!({
        "status": "ok",
        "load_ms": load_ms,
        "rss_kb": status_kb("VmRSS:"),
        "skipped": loaded.skipped,
        "skipped_sample": loaded.skipped_sample,
    }));
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let mut words = line.split(' ');
        match words.next() {
            Some("run") => {
                let result = (|| {
                    let path = words.next().ok_or("no path")?;
                    let mut number =
                        || words.next().and_then(|w| w.parse().ok()).ok_or("no number");
                    let (measure_ms, limit_ms) = (number()?, number()?);
                    session.measure(&read_request(path)?, measure_ms, limit_ms)
                })();
                reply(&result.unwrap_or_else(|e: String| json!({"status": "error", "error": e})));
            }
            _ => break,
        }
    }
    reply(&json!({
        "status": "ok",
        "rss_kb": status_kb("VmRSS:"),
        "peak_kb": status_kb("VmHWM:"),
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Takes longer than the whole measuring time and counts its executions.
    struct Slow(AtomicU64);

    impl Engine for Slow {
        fn load(_: &Path) -> Result<(Self, Loaded), String> {
            Ok((Slow(AtomicU64::new(0)), Loaded::default()))
        }

        fn inspect(&self, _: &Request) -> Result<bool, String> {
            self.0.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(30));
            Ok(false)
        }
    }

    #[test]
    fn a_slow_request_costs_two_executions() {
        let session = Session {
            engine: Slow(AtomicU64::new(0)),
            watchdog: Watchdog::new(),
            slow_us: 0.0,
        };
        let request = Request::parse(b"GET /\n\n").unwrap();
        let result = session.measure(&request, 20, 10_000).unwrap();
        assert_eq!(result["iterations"], 1);
        assert_eq!(session.engine.0.load(Ordering::Relaxed), 2);
    }

    /// Gives another verdict on its second execution only.
    struct Unsteady(AtomicU64);

    impl Engine for Unsteady {
        fn load(_: &Path) -> Result<(Self, Loaded), String> {
            Ok((Unsteady(AtomicU64::new(0)), Loaded::default()))
        }

        fn inspect(&self, _: &Request) -> Result<bool, String> {
            std::thread::sleep(Duration::from_millis(1));
            Ok(self.0.fetch_add(1, Ordering::Relaxed) == 1)
        }
    }

    #[test]
    fn a_verdict_that_changes_during_the_warm_up_is_an_error() {
        let session = Session {
            engine: Unsteady(AtomicU64::new(0)),
            watchdog: Watchdog::new(),
            slow_us: 0.0,
        };
        let request = Request::parse(b"GET /\n\n").unwrap();
        assert!(session.measure(&request, 1000, 10_000).is_err());
    }
}
