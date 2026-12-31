// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The map of `SecUnicodeMapFile`: the byte that `t:urlDecodeUni` gives for `%uHHHH`.
//!
//! The file has numbered code pages. A page starts with its number, and its entries,
//! `CODE:BYTE` in hex, follow up to the next word without a colon.

use std::fmt;

/// A larger map file is refused. The one that `ModSecurity` ships has 53 KB.
pub const MAX_FILE: usize = 1 << 20;

/// Entries of one code page: as many as there are codes.
const MAX_ENTRIES: usize = 1 << 16;

/// No byte for this code. Every other value fits in a byte.
const UNMAPPED: u16 = 0x100;

/// What libmodsecurity 3.0.19 maps to a full stop before it reads the file.
const PRESET: [u16; 4] = [0x3002, 0xff61, 0xff0e, 0x002e];

/// One code page, ready for use: a table of all codes, so a look up costs one read.
#[derive(Clone, PartialEq, Eq)]
pub struct UnicodeMap {
    table: Box<[u16]>,
}

impl UnicodeMap {
    /// Memory of a map in bytes.
    pub(crate) const HEAP_SIZE: usize = MAX_ENTRIES * size_of::<u16>();

    /// Reads one code page of a map file.
    ///
    /// # Errors
    ///
    /// See [`UnicodeMap::entries`].
    pub fn parse(file: &[u8], page: u32) -> Result<Self, String> {
        Self::entries(file, page).map(|entries| Self::new(&entries))
    }

    /// The entries of one code page, in the order of the file.
    ///
    /// The page is found as libmodsecurity 3.0.19 finds it: at the first word that starts
    /// with its number.
    ///
    /// # Errors
    ///
    /// For a file over [`MAX_FILE`], a page that has no entries in the file, an entry that
    /// is not `CODE:BYTE` and more entries than there are codes.
    pub fn entries(file: &[u8], page: u32) -> Result<Vec<(u16, u8)>, String> {
        if file.len() > MAX_FILE {
            return Err(format!("the file is larger than {MAX_FILE} bytes"));
        }
        let lines = file.split(|&b| b == b'\n').zip(1..);
        let words = lines.flat_map(|(line, number): (&[u8], u32)| {
            let words = line.split(|&b| matches!(b, b' ' | b'\t' | b'\r'));
            words
                .filter(|word| !word.is_empty())
                .map(move |word| (word, number))
        });
        let mut found = false;
        let mut entries = Vec::new();
        for (word, line) in words {
            found |= leading_number(word) == u64::from(page);
            let colon = memchr::memchr(b':', word);
            match colon {
                Some(colon) if found => {
                    let code = hex(&word[..colon], 4);
                    let byte = hex(&word[colon + 1..], 2);
                    let (Some(code), Some(byte)) = (code, byte) else {
                        return Err(format!("line {line}: not an entry CODE:BYTE"));
                    };
                    if entries.len() == MAX_ENTRIES {
                        return Err(format!("line {line}: more than {MAX_ENTRIES} entries"));
                    }
                    // Two digits are a byte.
                    entries.push((code, byte as u8));
                }
                None if !entries.is_empty() => break,
                _ => {}
            }
        }
        if entries.is_empty() {
            return Err(format!("code page {page} is not in the file"));
        }
        Ok(entries)
    }

    /// The table for these entries. The last entry of a code wins.
    pub(crate) fn new(entries: &[(u16, u8)]) -> Self {
        let mut table = vec![UNMAPPED; MAX_ENTRIES].into_boxed_slice();
        for code in PRESET {
            table[usize::from(code)] = u16::from(b'.');
        }
        for &(code, byte) in entries {
            table[usize::from(code)] = u16::from(byte);
        }
        Self { table }
    }

    /// The byte for a code, when the map has one.
    #[must_use]
    pub fn get(&self, code: u16) -> Option<u8> {
        u8::try_from(self.table[usize::from(code)]).ok()
    }
}

impl fmt::Debug for UnicodeMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries = self.table.iter().filter(|&&byte| byte != UNMAPPED).count();
        write!(f, "UnicodeMap({entries} entries)")
    }
}

/// The digits at the start, as `atol` reads them; 0 without one. Stops growing at the
/// largest number.
fn leading_number(word: &[u8]) -> u64 {
    let digits = word.iter().take_while(|b| b.is_ascii_digit());
    digits.fold(0, |n, &b| {
        n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    })
}

/// One to `most` hex digits.
fn hex(digits: &[u8], most: usize) -> Option<u16> {
    if digits.is_empty() || digits.len() > most {
        return None;
    }
    digits.iter().try_fold(0, |n, &b| {
        let digit = char::from(b).to_digit(16)?;
        Some(n << 4 | digit as u16)
    })
}
