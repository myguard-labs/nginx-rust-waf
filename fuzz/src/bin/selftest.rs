// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Shows that a crash, a hang and too much memory are caught. The faults exist only
//! with WAF_FUZZ_PLANT set, so that a long run does not find them. ci/selftest.sh
//! sets it.

#![no_main]

use std::hint::black_box;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
// Nothing of the engine is run here; a real target calls it.
use waf_engine as _;

static PLANT: LazyLock<bool> = LazyLock::new(|| std::env::var_os("WAF_FUZZ_PLANT").is_some());

fuzz_target!(|data: &[u8]| {
    if !*PLANT {
        return;
    }
    match data {
        b"fault:crash" => panic!("planted crash"),
        b"fault:hang" => loop {
            std::hint::spin_loop();
        },
        b"fault:memory" => drop(black_box(vec![1_u8; 1 << 30])),
        _ => {}
    }
});
