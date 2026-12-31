// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! zentinel-modsec, used as a library. Nothing of it is copied here.

use std::path::Path;

use bench_harness::{Engine, Loaded, Request, worker};
use zentinel_modsec::ModSecurity;

struct Zentinel(ModSecurity);

impl Engine for Zentinel {
    fn load(conf: &Path) -> Result<(Self, Loaded), String> {
        let path = conf.to_str().ok_or("configuration path is not UTF-8")?;
        let engine = ModSecurity::from_file(path).map_err(|e| e.to_string())?;
        eprintln!("zentinel rules: {}", engine.rule_count());
        Ok((Zentinel(engine), Loaded::default()))
    }

    fn inspect(&self, request: &Request) -> Result<bool, String> {
        let text = |e: zentinel_modsec::Error| e.to_string();
        let mut t = self.0.new_transaction();
        t.set_client_addr("127.0.0.1", 40000);
        t.set_server_addr("127.0.0.1", 443);
        t.process_uri(&request.uri, &request.method, "HTTP/1.1")
            .map_err(text)?;
        for (n, v) in &request.headers {
            t.add_request_header(n, v).map_err(text)?;
        }
        t.process_request_headers().map_err(text)?;
        let mut flagged = t.intervention().is_some();
        if !flagged {
            if !request.body.is_empty() {
                t.append_request_body(&request.body).map_err(text)?;
            }
            t.process_request_body().map_err(text)?;
            flagged = t.intervention().is_some();
        }
        t.process_logging().map_err(text)?;
        Ok(flagged)
    }
}

fn main() {
    worker::<Zentinel>();
}
