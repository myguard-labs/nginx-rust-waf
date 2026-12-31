// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The place for waf-engine. It reports itself unavailable until the engine can
//! evaluate a request: implement `load` and `inspect` with it then, and add the
//! dependency `waf-engine = { path = "../../../crates/engine" }`. The container
//! build copies only bench/, so run.sh has to copy the crate in as well.

use std::path::Path;

use bench_harness::{Engine, Loaded, Request, worker};

struct Ours;

impl Engine for Ours {
    fn load(_: &Path) -> Result<(Self, Loaded), String> {
        Err("waf-engine cannot evaluate a request yet".into())
    }

    fn inspect(&self, _: &Request) -> Result<bool, String> {
        Err("waf-engine cannot evaluate a request yet".into())
    }
}

fn main() {
    worker::<Ours>();
}
