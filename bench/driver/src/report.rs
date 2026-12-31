// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Spread, verdicts, the baseline comparison and the two outputs.

use std::collections::BTreeMap;
use std::fmt::Write;

use serde_json::{Value, json};

/// Median, lowest and highest of the rounds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spread {
    pub median: f64,
    pub min: f64,
    pub max: f64,
}

impl Spread {
    pub fn of(values: &[f64]) -> Option<Self> {
        let mut v = values.to_vec();
        v.sort_by(f64::total_cmp);
        let (&min, &max) = (v.first()?, v.last()?);
        let mid = v.len() / 2;
        let median = if v.len() % 2 == 1 {
            v[mid]
        } else {
            (v[mid - 1] + v[mid]) / 2.0
        };
        Some(Spread { median, min, max })
    }

    pub fn json(self) -> Value {
        json!({"median": self.median, "min": self.min, "max": self.max})
    }

    fn from_json(v: &Value) -> Option<Self> {
        Some(Spread {
            median: v.get("median")?.as_f64()?,
            min: v.get("min")?.as_f64()?,
            max: v.get("max")?.as_f64()?,
        })
    }

    /// Slower beyond the noise: the ranges do not overlap and the medians are
    /// more than a quarter apart.
    pub fn slower_than(self, baseline: Spread) -> bool {
        self.min > baseline.max && self.median > baseline.median * 1.25
    }
}

/// One engine on one request.
#[derive(Default)]
pub struct Cell {
    /// "ok", or why the engine gave no further result: "limit", "crashed", "error".
    pub status: Option<String>,
    pub detail: String,
    pub flagged: Option<bool>,
    pub cpu_us: Vec<f64>,
    pub wall_us: Vec<f64>,
    pub max_us: f64,
}

impl Cell {
    pub fn ended(&self) -> bool {
        self.status.as_deref().is_some_and(|s| s != "ok")
    }

    /// Whether a successful reply contradicts the verdict of an earlier round.
    pub fn verdict_changed(&self, reply: &Value) -> bool {
        reply["status"] == "ok"
            && self
                .flagged
                .is_some_and(|before| reply["flagged"] != before)
    }
}

/// Expected verdicts: "request engine|* flagged|clean".
#[derive(Default)]
pub struct Expected(BTreeMap<(String, String), bool>);

impl Expected {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let words: Vec<&str> = line.split_whitespace().collect();
            let [request, engine, verdict] = words[..] else {
                return Err(format!("bad expectation: {line}"));
            };
            map.insert((request.into(), engine.into()), verdict_of(verdict)?);
        }
        Ok(Expected(map))
    }

    /// The command line form, "request[@engine]=verdict". Without an engine it
    /// replaces every entry of the request.
    pub fn set(&mut self, argument: &str) -> Result<(), String> {
        let (key, verdict) = argument
            .split_once('=')
            .ok_or("--expect wants name=verdict")?;
        let flagged = verdict_of(verdict)?;
        match key.split_once('@') {
            Some((request, engine)) => {
                self.0.insert((request.into(), engine.into()), flagged);
            }
            None => {
                self.0.retain(|(request, _), _| request != key);
                self.0.insert((key.into(), "*".into()), flagged);
            }
        }
        Ok(())
    }

    pub fn get(&self, request: &str, engine: &str) -> Option<bool> {
        self.0
            .get(&(request.into(), engine.into()))
            .or_else(|| self.0.get(&(request.into(), "*".into())))
            .copied()
    }
}

fn verdict_of(word: &str) -> Result<bool, String> {
    match word {
        "flagged" => Ok(true),
        "clean" => Ok(false),
        _ => Err(format!("verdict is flagged or clean, not {word}")),
    }
}

fn word(flagged: bool) -> &'static str {
    if flagged { "flagged" } else { "clean" }
}

/// Every result that differs from what is expected or has no expectation, and
/// every engine that failed or crashed. A limit is a result, not a failure.
pub fn wrong_verdicts(
    cells: &BTreeMap<(String, String), Cell>,
    expected: &Expected,
) -> Vec<String> {
    let mut wrong = Vec::new();
    for ((request, engine), cell) in cells {
        if let Some(status @ ("error" | "crashed")) = cell.status.as_deref() {
            wrong.push(format!("{request} {engine}: {status}: {}", cell.detail));
        }
        let Some(got) = cell.flagged else { continue };
        match expected.get(request, engine) {
            Some(want) if want == got => {}
            Some(want) => wrong.push(format!(
                "{request} {engine}: expected {}, got {}",
                word(want),
                word(got)
            )),
            None => wrong.push(format!(
                "{request} {engine}: no expectation, got {}",
                word(got)
            )),
        }
    }
    wrong
}

/// Cells that are worse than in an earlier result file. An error when there is
/// nothing to compare, so that a wrong file does not pass.
pub fn regressions(current: &Value, baseline: &Value) -> Result<Vec<String>, String> {
    let cells = |v: &Value| {
        v["cells"]
            .as_array()
            .cloned()
            .ok_or("no cells in the result file")
    };
    let old = cells(baseline)?;
    let mut found = Vec::new();
    let mut compared = 0;
    for new in cells(current)? {
        let Some(before) = old
            .iter()
            .find(|c| c["request"] == new["request"] && c["engine"] == new["engine"])
        else {
            continue;
        };
        // The rounds before a limit or a failure are not a result.
        if before["status"] != "ok" {
            continue;
        }
        let Some(was) = Spread::from_json(&before["cpu_us"]) else {
            continue;
        };
        compared += 1;
        let name = format!(
            "{} {}",
            new["request"].as_str().unwrap_or("?"),
            new["engine"].as_str().unwrap_or("?")
        );
        match Spread::from_json(&new["cpu_us"]) {
            Some(now) if now.slower_than(was) => found.push(format!(
                "{name}: slower, {:.0} us against {:.0} us",
                now.median, was.median
            )),
            Some(_) if new["status"] == "ok" => {}
            _ => found.push(format!("{name}: no result now ({})", new["status"])),
        }
    }
    if compared == 0 {
        return Err("the baseline has no cell of this run".into());
    }
    Ok(found)
}

/// Finished cells without a finished counterpart in an earlier result file.
pub fn not_compared(current: &Value, baseline: &Value) -> Vec<String> {
    let finished = |v: &Value| -> Vec<Value> {
        let cells = v["cells"].as_array().into_iter().flatten();
        cells.filter(|c| c["status"] == "ok").cloned().collect()
    };
    let old = finished(baseline);
    finished(current)
        .iter()
        .filter(|new| {
            !old.iter()
                .any(|c| c["request"] == new["request"] && c["engine"] == new["engine"])
        })
        .map(|new| {
            format!(
                "{} {}",
                new["request"].as_str().unwrap_or("?"),
                new["engine"].as_str().unwrap_or("?")
            )
        })
        .collect()
}

fn micro(us: f64) -> String {
    if us >= 1e6 {
        format!("{:.2} s", us / 1e6)
    } else if us >= 1e4 {
        format!("{:.1} ms", us / 1e3)
    } else {
        format!("{us:.0} us")
    }
}

/// The short table.
pub fn markdown(result: &Value) -> String {
    let text = |v: &Value| v.as_str().unwrap_or("?").to_owned();
    let number = |v: &Value| v.as_f64().unwrap_or(0.0);
    let engines = result["engines"].as_array().cloned().unwrap_or_default();
    let cells = result["cells"].as_array().cloned().unwrap_or_default();
    let names: Vec<String> = engines.iter().map(|e| text(&e["engine"])).collect();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "CPU per request, median (min-max) of {} rounds. Load {} at start, {} at end, {} CPUs.\n",
        result["rounds"],
        text(&result["host"]["loadavg_start"]),
        text(&result["host"]["loadavg_end"]),
        result["host"]["cpus"],
    );
    let _ = writeln!(out, "| request | {} |", names.join(" | "));
    let _ = writeln!(out, "|---|{}", "---|".repeat(names.len()));
    let mut rows: Vec<String> = Vec::new();
    for cell in &cells {
        let request = text(&cell["request"]);
        if !rows.contains(&request) {
            rows.push(request);
        }
    }
    for request in rows {
        let _ = write!(out, "| {request} |");
        for engine in &names {
            let cell = cells
                .iter()
                .find(|c| c["request"] == request.as_str() && c["engine"] == engine.as_str());
            let shown = match cell {
                None => "-".into(),
                Some(c) if c["status"] != "ok" => text(&c["status"]),
                Some(c) => match Spread::from_json(&c["cpu_us"]) {
                    None => "-".into(),
                    Some(s) => {
                        let flag = if c["flagged"] == true { " F" } else { "" };
                        format!(
                            "{} ({}-{}){flag}",
                            micro(s.median),
                            micro(s.min),
                            micro(s.max)
                        )
                    }
                },
            };
            let _ = write!(out, " {shown} |");
        }
        out.push('\n');
    }
    let _ = writeln!(
        out,
        "\nF: flagged. limit: one execution ran past {} ms.\n",
        result["limit_ms"]
    );
    let _ = writeln!(
        out,
        "| engine | load ms | RSS loaded MB | RSS end MB | peak MB | longest request | rules skipped |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|---|---|");
    for e in &engines {
        if e["status"] != "ok" {
            let _ = writeln!(
                out,
                "| {} | no result: {} | | | | | |",
                text(&e["engine"]),
                text(&e["error"])
            );
            continue;
        }
        let megabytes = |v: &Value| {
            v.as_f64()
                .map_or("-".into(), |kb| format!("{:.0}", kb / 1024.0))
        };
        let longest = e["longest_us"].as_f64().map_or("-".into(), |us| {
            format!("{} {}", micro(us), text(&e["longest_request"]))
        });
        let _ = writeln!(
            out,
            "| {} | {:.0} | {} | {} | {} | {} | {} |",
            text(&e["engine"]),
            number(&e["load_ms"]["median"]),
            megabytes(&e["rss_loaded_kb"]),
            megabytes(&e["rss_end_kb"]),
            megabytes(&e["peak_kb"]),
            longest,
            e["skipped"],
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(flagged: bool) -> BTreeMap<(String, String), Cell> {
        let c = Cell {
            flagged: Some(flagged),
            ..Cell::default()
        };
        BTreeMap::from([(("r".to_owned(), "e".to_owned()), c)])
    }

    #[test]
    fn spread() {
        let s = Spread::of(&[3.0, 1.0, 2.0]).unwrap();
        assert_eq!((s.median, s.min, s.max), (2.0, 1.0, 3.0));
        assert_eq!(Spread::of(&[1.0, 3.0]).unwrap().median, 2.0);
        assert!(Spread::of(&[]).is_none());
    }

    #[test]
    fn verdicts() {
        let mut expected = Expected::parse("# c\nr * flagged\n").unwrap();
        assert!(wrong_verdicts(&cell(true), &expected).is_empty());
        assert_eq!(wrong_verdicts(&cell(false), &expected).len(), 1);
        expected.set("r@e=clean").unwrap();
        assert!(wrong_verdicts(&cell(false), &expected).is_empty());
        expected.set("r=flagged").unwrap();
        assert_eq!(wrong_verdicts(&cell(false), &expected).len(), 1);
        assert_eq!(wrong_verdicts(&cell(true), &Expected::default()).len(), 1);
        assert!(Expected::parse("r * maybe").is_err());
    }

    #[test]
    fn a_verdict_that_changes_between_rounds_is_noticed() {
        let clean = json!({"status": "ok", "flagged": false});
        assert!(!Cell::default().verdict_changed(&clean));
        for c in cell(false).values() {
            assert!(!c.verdict_changed(&clean));
            assert!(!c.verdict_changed(&json!({"status": "limit"})));
        }
        for c in cell(true).values() {
            assert!(c.verdict_changed(&clean));
        }
    }

    #[test]
    fn a_crash_without_a_verdict_is_wrong() {
        let expected = Expected::parse("r * flagged\n").unwrap();
        let ended = |status: &str| {
            let mut cells = cell(true);
            for c in cells.values_mut() {
                c.status = Some(status.into());
                c.flagged = None;
            }
            wrong_verdicts(&cells, &expected).len()
        };
        assert_eq!(ended("crashed"), 1);
        assert_eq!(ended("error"), 1);
        assert_eq!(ended("limit"), 0);
    }

    #[test]
    fn slower_is_beyond_the_noise() {
        let base = Spread {
            median: 100.0,
            min: 90.0,
            max: 130.0,
        };
        let near = Spread {
            median: 120.0,
            min: 100.0,
            max: 140.0,
        };
        let slow = Spread {
            median: 200.0,
            min: 180.0,
            max: 230.0,
        };
        assert!(!near.slower_than(base));
        assert!(slow.slower_than(base));
        let file = |s: Spread| json!({"cells": [{"request": "r", "engine": "e", "status": "ok", "cpu_us": s.json()}]});
        assert_eq!(regressions(&file(slow), &file(base)).unwrap().len(), 1);
        assert!(regressions(&file(near), &file(base)).unwrap().is_empty());
        assert!(regressions(&file(near), &json!({"cells": []})).is_err());

        // A baseline cell that ended at the limit after a good round.
        let mut limited = file(base);
        limited["cells"][0]["status"] = "limit".into();
        let mut both = file(slow);
        both["cells"]
            .as_array_mut()
            .unwrap()
            .push(json!({"request": "r2", "engine": "e", "status": "ok", "cpu_us": base.json()}));
        limited["cells"]
            .as_array_mut()
            .unwrap()
            .push(both["cells"][1].clone());
        assert!(regressions(&both, &limited).unwrap().is_empty());
        assert!(regressions(&limited, &limited).unwrap().is_empty());
        assert_eq!(not_compared(&both, &limited), ["r e"]);
        assert_eq!(not_compared(&both, &file(base)), ["r2 e"]);
        assert!(not_compared(&limited, &both).is_empty());
    }
}
