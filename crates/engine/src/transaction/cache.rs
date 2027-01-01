// Copyright (C) 2027 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Results of shared transformation steps for immutable values, for one phase.

use ahash::RandomState;
use hashbrown::HashMap;

use crate::request::ValueId;

const BYTES: usize = 4 << 20;
pub(super) type Key = (ValueId, u32);
type Table = HashMap<Key, Output, RandomState>;

#[derive(Clone, Copy)]
pub(super) struct Span {
    start: u32,
    len: u32,
}

#[derive(Clone, Copy)]
pub(super) enum Output {
    Same,
    Changed(Span),
}

pub(super) struct Cache {
    cap: usize,
    table: Option<Table>,
    bytes: Vec<u8>,
    #[cfg(test)]
    pub applications: usize,
    #[cfg(test)]
    pub peak_bytes: usize,
}

impl Default for Cache {
    fn default() -> Self {
        Self::new(BYTES)
    }
}

impl Cache {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            table: None,
            bytes: Vec::new(),
            #[cfg(test)]
            applications: 0,
            #[cfg(test)]
            peak_bytes: 0,
        }
    }

    pub fn get(&self, key: Key) -> Option<Output> {
        self.table.as_ref()?.get(&key).copied()
    }

    pub fn bytes(&self, span: Span) -> &[u8] {
        let start = span.start as usize;
        &self.bytes[start..start + span.len as usize]
    }

    /// The cap covers both heap allocations, including spare capacity and the old
    /// allocation during growth. On failure the caller keeps the scratch result.
    pub fn record(&mut self, key: Key, changed: Option<&[u8]>) {
        let table_bytes = self.table.as_ref().map_or(0, Table::allocation_size);
        let len = changed.map_or(0, <[u8]>::len);
        if len > self.cap - table_bytes - self.bytes.len() {
            return;
        }
        if self.table.as_ref().is_none_or(|t| t.len() == t.capacity()) {
            // In the locked hashbrown 0.17.2, reserve_rehash_inner grows
            // a full table without deletions to twice its buckets. That
            // costs at most twice its old layout, including control bytes.
            // The first allocation has four buckets and fits in 256 bytes.
            let grow = (2 * table_bytes).max(256);
            if grow > self.cap - table_bytes - self.bytes.capacity() {
                return;
            }
            let table = self.table.get_or_insert_with(Table::default);
            if table.try_reserve(1).is_err() {
                return;
            }
            debug_assert!(table.allocation_size() <= grow);
            #[cfg(test)]
            {
                let peak = table_bytes + table.allocation_size() + self.bytes.capacity();
                self.peak_bytes = self.peak_bytes.max(peak);
            }
        }
        let output = if let Some(bytes) = changed {
            let start = self.bytes.len();
            let end = start + len;
            let capacity = self.bytes.capacity();
            if end > capacity {
                let table_bytes = self.table.as_ref().map_or(0, Table::allocation_size);
                let most = self.cap - table_bytes - capacity;
                if end > most {
                    return;
                }
                let reserve = end.max(256).max(2 * capacity).min(most);
                if self.bytes.try_reserve_exact(reserve - start).is_err() {
                    return;
                }
                debug_assert!(self.bytes.capacity() <= reserve);
                #[cfg(test)]
                {
                    let peak = table_bytes + capacity + self.bytes.capacity();
                    self.peak_bytes = self.peak_bytes.max(peak);
                }
            }
            self.bytes.extend_from_slice(bytes);
            Output::Changed(Span {
                start: start as u32,
                len: len as u32,
            })
        } else {
            Output::Same
        };
        if let Some(table) = &mut self.table {
            table.insert(key, output);
        }
    }

    #[cfg(test)]
    pub fn heap_bytes(&self) -> usize {
        self.table.as_ref().map_or(0, Table::allocation_size) + self.bytes.capacity()
    }
}
