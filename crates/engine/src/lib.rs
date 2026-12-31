// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The rule engine. It has no web server dependency. So far it loads rules, and has the
//! transformations and parsers for request bodies: nothing is inspected yet.

#![forbid(unsafe_code)]

pub mod body;
/// Reads rule files and turns them into a rule set.
pub mod seclang;
pub mod transform;
