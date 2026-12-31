// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Runs the engines round by round, interleaved per request, and writes the
//! result as JSON and as a table. Exit 1: a wrong verdict, an engine that could
//! not load or that failed on a request, or (with --baseline) a slower engine or
//! one that no longer gives a result. Exit 2: bad usage or setup.

mod report;
mod requests;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, ExitCode, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use bench_harness::MARK;
use report::{Cell, Expected, Spread};
use serde_json::{Value, json};

/// Engine name and worker binary. The order rotates during the run.
const ENGINES: [(&str, &str); 5] = [
    ("libmodsecurity", "engine-modsecurity"),
    ("libcoraza", "engine-coraza"),
    ("zentinel", "engine-zentinel"),
    ("barbacane", "engine-barbacane"),
    ("waf-engine", "engine-ours"),
];
/// The one engine that may report itself unavailable.
const NOT_WRITTEN: &str = "waf-engine";
const LOAD_LIMIT: Duration = Duration::from_secs(300);

struct Options {
    out: PathBuf,
    bin: PathBuf,
    conf: PathBuf,
    expected: PathBuf,
    versions: PathBuf,
    rounds: usize,
    measure_ms: u64,
    limit_ms: u64,
    engines: Vec<String>,
    requests: Vec<String>,
    expect: Vec<String>,
    slow: Vec<(String, String)>,
    baseline: Option<PathBuf>,
    /// Only write the request files there, for the profile mode.
    dump: Option<PathBuf>,
}

fn options(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut o = Options {
        out: "/out".into(),
        bin: "/opt/bench".into(),
        conf: "/opt/bench/rules/main.conf".into(),
        expected: "/opt/bench/expected.txt".into(),
        versions: "/opt/bench/versions.txt".into(),
        rounds: 5,
        measure_ms: 400,
        limit_ms: 20_000,
        engines: ENGINES.iter().map(|e| e.0.to_owned()).collect(),
        requests: requests::NAMES.iter().map(|n| (*n).to_owned()).collect(),
        expect: Vec::new(),
        slow: Vec::new(),
        baseline: None,
        dump: None,
    };
    let list = |value: &str, known: &[&str]| -> Result<Vec<String>, String> {
        value
            .split(',')
            .map(|v| {
                known
                    .contains(&v)
                    .then(|| v.to_owned())
                    .ok_or_else(|| format!("unknown name {v}; known: {}", known.join(", ")))
            })
            .collect()
    };
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("{flag} wants a value"))?;
        let number = || {
            value
                .parse::<u64>()
                .map_err(|e| format!("{flag} {value}: {e}"))
        };
        match flag.as_str() {
            "--out" => o.out = value.into(),
            "--rounds" => o.rounds = number()?.max(1) as usize,
            "--measure-ms" => o.measure_ms = number()?,
            "--limit-ms" => o.limit_ms = number()?.max(1),
            "--engines" => o.engines = list(&value, &ENGINES.map(|e| e.0))?,
            "--requests" => {
                let mut seen = BTreeSet::new();
                o.requests = list(&value, &requests::NAMES)?;
                o.requests.retain(|name| seen.insert(name.clone()));
            }
            "--expect" => {
                // A misspelled name would change no expectation and pass.
                let key = value.split('=').next().unwrap_or("");
                let (request, engine) = match key.split_once('@') {
                    Some((request, engine)) => (request, Some(engine)),
                    None => (key, None),
                };
                if !requests::NAMES.contains(&request)
                    || engine.is_some_and(|e| ENGINES.iter().all(|k| k.0 != e))
                {
                    return Err(format!("--expect {value}: unknown request or engine"));
                }
                o.expect.push(value);
            }
            "--slow" => {
                let (engine, us) = value
                    .split_once('=')
                    .ok_or("--slow wants engine=microseconds")?;
                list(engine, &ENGINES.map(|e| e.0))?;
                us.parse::<f64>()
                    .map_err(|e| format!("--slow {value}: {e}"))?;
                o.slow.push((engine.into(), us.into()));
            }
            "--baseline" => o.baseline = Some(value.into()),
            "--dump-requests" => o.dump = Some(value.into()),
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    Ok(o)
}

/// A running engine process.
struct Worker {
    child: Child,
    input: ChildStdin,
    replies: Receiver<Value>,
}

impl Worker {
    /// Starts it and returns it with its load report.
    fn start(o: &Options, engine: &str, binary: &str) -> Result<(Self, Value), String> {
        let log = std::fs::File::options()
            .create(true)
            .append(true)
            .open(o.out.join(format!("{engine}.stderr")))
            .map_err(|e| e.to_string())?;
        let mut command = Command::new(o.bin.join(binary));
        command
            .arg(&o.conf)
            .env_remove("BENCH_SLOW_US")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log);
        if let Some((_, us)) = o.slow.iter().find(|(e, _)| e == engine) {
            command.env("BENCH_SLOW_US", us);
        }
        let mut child = command.spawn().map_err(|e| format!("{binary}: {e}"))?;
        let input = child.stdin.take().ok_or("no stdin")?;
        let output = child.stdout.take().ok_or("no stdout")?;
        let (send, replies) = channel();
        std::thread::spawn(move || {
            let mut lines = BufReader::new(output).split(b'\n');
            while let Some(Ok(line)) = lines.next() {
                let line = String::from_utf8_lossy(&line);
                if let Some(v) = line
                    .strip_prefix(MARK)
                    .and_then(|l| serde_json::from_str(l).ok())
                    && send.send(v).is_err()
                {
                    break;
                }
            }
        });
        let mut worker = Worker {
            child,
            input,
            replies,
        };
        let loaded = worker.receive(LOAD_LIMIT);
        Ok((worker, loaded))
    }

    /// The next reply. A process that stays silent or dies gives a status too.
    fn receive(&mut self, timeout: Duration) -> Value {
        match self.replies.recv_timeout(timeout) {
            Ok(v) => v,
            Err(error) => {
                let _ = self.child.kill();
                let exit = self.child.wait().map(|s| s.to_string()).unwrap_or_default();
                json!({"status": "crashed", "error": format!("{error}; {exit}")})
            }
        }
    }

    fn ask(&mut self, command: &str, timeout: Duration) -> Value {
        // A dead process shows up in receive.
        let _ = writeln!(self.input, "{command}");
        self.receive(timeout)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Default)]
struct EngineStats {
    status: String,
    error: String,
    load_ms: Vec<f64>,
    rss_loaded: Vec<f64>,
    rss_end: Vec<f64>,
    peak: f64,
    skipped: u64,
    skipped_sample: Value,
    /// Set when a process did not end as asked after its last request.
    end_error: Option<String>,
}

/// A reply to "run" that says "ok" has to carry a verdict and a time.
fn checked(reply: Value) -> Value {
    if reply["status"] == "ok" && !(reply["flagged"].is_boolean() && reply["cpu_us"].is_number()) {
        return json!({"status": "error", "error": "the reply has no verdict or no time"});
    }
    reply
}

fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .map(|s| s.split(' ').take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_default()
}

fn cpu_model() -> String {
    let info = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    info.lines()
        .find(|l| l.starts_with("model name"))
        .and_then(|l| l.split_once(": "))
        .map(|(_, v)| v.to_owned())
        .unwrap_or_default()
}

fn run(o: &Options) -> Result<bool, String> {
    let text =
        |p: &PathBuf| std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
    let mut expected = Expected::parse(&text(&o.expected)?)?;
    for argument in &o.expect {
        expected.set(argument)?;
    }
    let baseline: Option<Value> = match &o.baseline {
        Some(p) => Some(serde_json::from_str(&text(p)?).map_err(|e| e.to_string())?),
        None => None,
    };
    let dir = o.dump.clone().unwrap_or_else(|| {
        std::env::temp_dir().join(format!("bench-requests-{}", std::process::id()))
    });
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    for name in &o.requests {
        std::fs::write(dir.join(name), requests::bytes(name)).map_err(|e| e.to_string())?;
    }
    if o.dump.is_some() {
        return Ok(true);
    }

    let engines: Vec<(&str, &str)> = ENGINES
        .into_iter()
        .filter(|(name, _)| o.engines.iter().any(|e| e == name))
        .collect();
    let load_start = loadavg();
    let mut stats: BTreeMap<&str, EngineStats> = BTreeMap::new();
    let mut cells: BTreeMap<(String, String), Cell> = BTreeMap::new();
    // A backstop behind the worker's own limit: two executions and the timed part.
    let patience = Duration::from_millis(3 * o.limit_ms + 2 * o.measure_ms + 10_000);

    for round in 0..o.rounds {
        let mut workers: BTreeMap<&str, Worker> = BTreeMap::new();
        for &(name, binary) in &engines {
            let stat = stats.entry(name).or_default();
            if stat.status == "unavailable" {
                continue;
            }
            // Nothing left to ask: an idle process would only distort the memory figure.
            if o.requests.iter().all(|request| {
                cells
                    .get(&(request.clone(), name.to_owned()))
                    .is_some_and(Cell::ended)
            }) {
                continue;
            }
            eprintln!(
                "round {} of {}: load {name}, load average {}",
                round + 1,
                o.rounds,
                loadavg()
            );
            let (worker, loaded) = Worker::start(o, name, binary)?;
            if loaded["status"] != "ok" {
                stat.status = "unavailable".into();
                stat.error = loaded["error"].as_str().unwrap_or("?").to_owned();
                continue;
            }
            stat.status = "ok".into();
            stat.load_ms.extend(loaded["load_ms"].as_f64());
            stat.rss_loaded.extend(loaded["rss_kb"].as_f64());
            stat.skipped = loaded["skipped"].as_u64().unwrap_or(0);
            stat.skipped_sample = loaded["skipped_sample"].clone();
            workers.insert(name, worker);
        }
        for (index, request) in o.requests.iter().enumerate() {
            // Each round and request starts with another engine.
            for turn in 0..engines.len() {
                let (name, binary) = engines[(round + index + turn) % engines.len()];
                if stats[name].status == "unavailable" {
                    continue;
                }
                let key = (request.clone(), name.to_owned());
                if cells.get(&key).is_some_and(Cell::ended) {
                    continue;
                }
                if !workers.contains_key(name) {
                    let (worker, loaded) = Worker::start(o, name, binary)?;
                    if loaded["status"] != "ok" {
                        // Only this engine is lost, not the results of the others.
                        let stat = stats.entry(name).or_default();
                        stat.status = "unavailable".into();
                        stat.error = format!(
                            "not again after a given up process: {}",
                            loaded["error"].as_str().unwrap_or("?")
                        );
                        continue;
                    }
                    workers.insert(name, worker);
                }
                let cell = cells.entry(key).or_default();
                let worker = workers.get_mut(name).ok_or("no worker")?;
                let command = format!(
                    "run {} {} {}",
                    dir.join(request).display(),
                    o.measure_ms,
                    o.limit_ms
                );
                let mut reply = checked(worker.ask(&command, patience));
                if cell.verdict_changed(&reply) {
                    reply = json!({"status": "error", "error": "the verdict changed between two rounds"});
                }
                let status = reply["status"].as_str().unwrap_or("error").to_owned();
                if status == "ok" {
                    cell.flagged = reply["flagged"].as_bool();
                    cell.cpu_us.extend(reply["cpu_us"].as_f64());
                    cell.wall_us.extend(reply["wall_us"].as_f64());
                    cell.max_us = cell.max_us.max(reply["max_us"].as_f64().unwrap_or(0.0));
                } else {
                    if let Some(stat) = stats.get_mut(name) {
                        stat.peak = stat.peak.max(reply["peak_kb"].as_f64().unwrap_or(0.0));
                    }
                    cell.detail = reply["error"].as_str().unwrap_or("").to_owned();
                    eprintln!("{request} {name}: {status} {}", cell.detail);
                    workers.remove(name);
                }
                cell.status = Some(status);
            }
        }
        for (name, worker) in &mut workers {
            let end = worker.ask("end", LOAD_LIMIT);
            if let Some(stat) = stats.get_mut(name) {
                stat.rss_end.extend(end["rss_kb"].as_f64());
                stat.peak = stat.peak.max(end["peak_kb"].as_f64().unwrap_or(0.0));
                if end["status"] != "ok" {
                    stat.end_error = Some(end["error"].as_str().unwrap_or("?").to_owned());
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);

    let spread = |v: &[f64]| Spread::of(v).map_or(Value::Null, Spread::json);
    // No value is not zero: a given up process reports no memory.
    let middle = |v: &[f64]| Spread::of(v).map_or(Value::Null, |s| json!(s.median));
    let engine_rows: Vec<Value> = engines
        .iter()
        .map(|&(name, _)| {
            let s = &stats[name];
            // A limit hit is longer than anything that finished.
            let longest = cells
                .iter()
                .filter(|((_, e), _)| e == name)
                .map(|((r, _), c)| {
                    let us = if c.status.as_deref() == Some("limit") {
                        o.limit_ms as f64 * 1e3
                    } else {
                        c.max_us
                    };
                    (us, r.as_str())
                })
                .filter(|(us, _)| *us > 0.0)
                .max_by(|a, b| a.0.total_cmp(&b.0));
            json!({
                "engine": name, "status": s.status, "error": s.error,
                "load_ms": spread(&s.load_ms),
                "rss_loaded_kb": middle(&s.rss_loaded),
                "rss_end_kb": middle(&s.rss_end),
                "peak_kb": (s.peak > 0.0).then_some(s.peak),
                "longest_us": longest.map(|l| l.0), "longest_request": longest.map(|l| l.1),
                "skipped": s.skipped, "skipped_sample": s.skipped_sample,
            })
        })
        .collect();
    let cell_rows: Vec<Value> = o
        .requests
        .iter()
        .flat_map(|r| engines.iter().map(move |e| (r.clone(), e.0.to_owned())))
        .filter_map(|key| {
            let c = cells.get(&key)?;
            Some(json!({
                "request": key.0, "engine": key.1,
                "status": c.status, "detail": c.detail, "flagged": c.flagged,
                "cpu_us": spread(&c.cpu_us), "wall_us": spread(&c.wall_us),
                "max_us": c.max_us, "rounds": c.cpu_us.len(),
            }))
        })
        .collect();
    let result = json!({
        "rounds": o.rounds, "measure_ms": o.measure_ms, "limit_ms": o.limit_ms,
        "host": {
            "cpu": cpu_model(),
            "cpus": std::thread::available_parallelism().map_or(0, |n| n.get()),
            "loadavg_start": load_start, "loadavg_end": loadavg(),
        },
        "versions": std::fs::read_to_string(&o.versions).unwrap_or_default().lines().collect::<Vec<_>>(),
        "slowed": o.slow,
        "engines": engine_rows, "cells": cell_rows,
    });
    let table = report::markdown(&result);
    let pretty = serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?;
    std::fs::write(o.out.join("results.json"), pretty).map_err(|e| e.to_string())?;
    std::fs::write(o.out.join("table.md"), &table).map_err(|e| e.to_string())?;
    println!("{table}");

    let mut good = true;
    for (name, stat) in &stats {
        if stat.status != "ok" && *name != NOT_WRITTEN {
            println!("FAIL: {name} did not load: {}", stat.error);
            good = false;
        }
        if let Some(error) = &stat.end_error {
            println!("FAIL: {name} did not end as asked: {error}");
            good = false;
        }
    }
    for line in report::wrong_verdicts(&cells, &expected) {
        println!("FAIL: wrong verdict: {line}");
        good = false;
    }
    if let Some(baseline) = baseline {
        for line in report::not_compared(&result, &baseline) {
            println!("not compared, no finished result in the baseline: {line}");
        }
        for line in report::regressions(&result, &baseline)? {
            println!("FAIL: against the baseline: {line}");
            good = false;
        }
    }
    Ok(good)
}

fn main() -> ExitCode {
    match options(std::env::args().skip(1)).and_then(|o| run(&o)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#""status":"ok","flagged":false,"cpu_us":10,"wall_us":10,"max_us":10"#;

    /// A shell stands in for the engine and the configuration is its script.
    fn outcome(
        dir: &std::path::Path,
        requests: &str,
        rounds: usize,
        load: &str,
        run: &str,
        end: &str,
    ) -> (bool, Value) {
        let script = format!(
            "say() {{ printf '@@bench {{%s}}\\n' \"$1\"; }}\n{load}\n\
             while read -r word rest; do case $word in run) {run} ;; *) {end} ;; esac; done\n"
        );
        std::fs::write(dir.join("engine.sh"), script).unwrap();
        let args = ["--engines", "zentinel", "--requests", requests];
        let mut o = options(args.map(str::to_owned).into_iter()).unwrap();
        o.rounds = rounds;
        o.out = dir.into();
        o.bin = dir.into();
        o.conf = dir.join("engine.sh");
        o.expected = dir.join("expected.txt");
        let good = super::run(&o).unwrap();
        let file = std::fs::read_to_string(dir.join("results.json")).unwrap();
        (good, serde_json::from_str(&file).unwrap())
    }

    #[test]
    fn only_a_whole_run_of_a_working_engine_passes() {
        let dir = std::env::temp_dir().join(format!("bench-driver-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink("/bin/sh", dir.join("engine-zentinel")).unwrap();
        std::fs::write(dir.join("expected.txt"), "1_get_small * clean\n").unwrap();
        let load = r#"say '"status":"ok"'"#;
        let one = "1_get_small";
        let run = format!("say '{GOOD}'");
        let end = r#"say '"status":"ok","rss_kb":100,"peak_kb":200'; exit 0"#;

        let (good, result) = outcome(&dir, one, 2, load, &run, end);
        assert!(good);
        assert_eq!(result["cells"][0]["rounds"], 2);
        assert_eq!(result["engines"][0]["rss_end_kb"], 100.0);

        for (what, load, run, end) in [
            (
                "not loaded",
                r#"say '"status":"unavailable"'"#,
                run.as_str(),
                end,
            ),
            ("died", load, "exit 9", end),
            ("no protocol", load, "echo nonsense; exit 0", end),
            (
                "no verdict",
                load,
                r#"say '"status":"ok","cpu_us":10'"#,
                end,
            ),
            (
                "no time",
                load,
                r#"say '"status":"ok","flagged":false'"#,
                end,
            ),
            ("died at the end", load, run.as_str(), "exit 9"),
        ] {
            assert!(!outcome(&dir, one, 2, load, run, end).0, "{what}");
        }

        // A given up process leaves no memory figure, which is not a figure of 0.
        // The second round has nothing to ask and starts no process.
        let limit = r#"say '"status":"limit"'"#;
        let (good, result) = outcome(&dir, one, 2, load, limit, end);
        assert!(good);
        assert_eq!(result["engines"][0]["rss_end_kb"], Value::Null);
        assert_eq!(result["engines"][0]["peak_kb"], Value::Null);
        let table = std::fs::read_to_string(dir.join("table.md")).unwrap();
        assert!(table.contains("| - | - |"), "{table}");

        // The process after a given up one does not load: a failure with results.
        let gone = dir.join("gone");
        let again = format!(
            r#"[ -e {0} ] && say '"status":"unavailable","error":"no"' || {load}"#,
            gone.display()
        );
        let limit = format!("touch {}; {limit}", gone.display());
        let (good, result) = outcome(&dir, "1_get_small,2_get_browser", 2, &again, &limit, end);
        assert!(!good);
        assert_eq!(result["engines"][0]["status"], "unavailable");
        assert_eq!(result["cells"].as_array().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_expectation_has_to_name_something() {
        let expect = |value: &str| options(["--expect", value].map(str::to_owned).into_iter());
        assert!(expect("1_get_small=flagged").is_ok());
        assert!(expect("1_get_small@zentinel=clean").is_ok());
        assert!(expect("1_get_smal=flagged").is_err());
        assert!(expect("1_get_small@zentinal=clean").is_err());

        let twice = ["--requests", "1_get_small,1_get_small"].map(str::to_owned);
        assert_eq!(options(twice.into_iter()).unwrap().requests.len(), 1);
    }
}
