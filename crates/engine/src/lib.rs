// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The rule engine. It has no web server dependency. So far it loads rules, and has the
//! transformations and operators of the CRS and parsers for request bodies: no rule is
//! evaluated and no request is inspected yet.

#![forbid(unsafe_code)]

pub mod body;
pub mod operators;
/// Reads rule files and turns them into a rule set.
pub mod seclang;
pub mod transform;
