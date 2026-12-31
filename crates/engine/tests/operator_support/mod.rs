// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Shared by the operator tests. `adapter` is the only part that knows the engine.

#![allow(dead_code, unused_macros)] // each test binary uses its own part

pub mod adapter;
pub mod checks;
pub mod crs;
pub mod vectors;

/// One test per line, ignored when the line ends in a reason. `IGNORED` and `NAMES`
/// let a guard test hold these lines against `adapter::PENDING`.
macro_rules! operator_tests {
    ($run:ident: $($test:ident $operator:literal $($reason:literal)?;)*) => {
        $(
            #[test]
            $(#[ignore = $reason])?
            fn $test() {
                $run($operator);
            }
        )*
        const NAMES: &[&str] = &[$($operator),*];
        const IGNORED: &[&str] = &[$($({
            let _ = $reason;
            $operator
        },)?)*];
    };
}
