// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The rule engine. It has no web server dependency. So far it has only the
//! transformations: no rule is parsed and no request is inspected yet.

#![forbid(unsafe_code)]

pub mod transform;
