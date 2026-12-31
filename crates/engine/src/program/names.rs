// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Finds the number of a key name from a request.

use ahash::AHashMap as HashMap;

use crate::seclang::{Key, Pool};

/// Names up to this long are put into lower case without an allocation.
const SHORT: usize = 64;

#[derive(Debug)]
pub(super) struct Names {
    numbers: HashMap<Box<[u8]>, u32>,
    /// The length of the longest name. A longer one from a request is not looked at.
    longest: usize,
}

impl Names {
    /// The names in `keys` are in lower case.
    pub fn new(keys: &Pool<Key, u8>) -> Self {
        Self {
            numbers: keys.iter().map(Box::from).zip(0..).collect(),
            longest: keys.iter().map(<[u8]>::len).max().unwrap_or(0),
        }
    }

    pub fn get(&self, name: &[u8]) -> Option<u32> {
        if name.len() > self.longest {
            return None;
        }
        let mut short = [0; SHORT];
        let number = match short.get_mut(..name.len()) {
            Some(lower) => {
                lower.copy_from_slice(name);
                lower.make_ascii_lowercase();
                self.numbers.get(lower)
            }
            None => self.numbers.get(&*name.to_ascii_lowercase()),
        };
        number.copied()
    }
}
