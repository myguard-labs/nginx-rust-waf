// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Compiles src/request.c with the headers and options of the nginx that the module is for.

use std::env;

fn main() {
    // Cargo says "release" also when the profile has debug assertions on, see src/fail.rs.
    let failing = env::var_os("CARGO_FEATURE_TEST_ALLOC_FAILURE").is_some();
    assert!(
        !failing || env::var("PROFILE").as_deref() != Ok("release"),
        "the feature test-alloc-failure is for test builds only, not for a release"
    );

    println!("cargo::rerun-if-changed=src/request.c");
    let include = env::var_os("DEP_NGINX_INCLUDE").expect("nginx-sys gives its include paths");
    // The pinned nginx-sys prints "cargo:metadata=cflags=", with one colon, and that arrives
    // under the name of the first. Without the typing error it is the second.
    let defines = env::var("DEP_NGINX_METADATA")
        .ok()
        .and_then(|text| text.strip_prefix("cflags=").map(str::to_owned))
        .or_else(|| env::var("DEP_NGINX_CFLAGS").ok())
        .expect("nginx-sys gives the -D options of nginx");

    // The warnings that nginx itself builds with.
    cc::Build::new()
        .file("src/request.c")
        .includes(env::split_paths(&include))
        .flags(defines.split_whitespace())
        .warnings(true)
        .extra_warnings(true)
        .flag("-Wno-unused-parameter")
        .warnings_into_errors(true)
        .compile("waf_request");
}
