// Copyright (C) 2027 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Allocator for the engine's isolated cache coverage tests.

#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

#[derive(Clone, Copy, Default)]
pub struct Probe {
    layout: Option<Layout>,
    fail_once: bool,
    pub last: Option<Layout>,
    pub attempts: usize,
    pub failures: usize,
}

thread_local! {
    static PROBE: Cell<Option<Probe>> = const { Cell::new(None) };
}

struct TestAllocator;

// SAFETY: this forwards the original requests to System. The one denied
// allocation returns null, as permitted by the GlobalAlloc contract.
unsafe impl GlobalAlloc for TestAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let deny = PROBE.try_with(|slot| {
            let Some(mut probe) = slot.get() else {
                return false;
            };
            if probe.layout.is_some_and(|expected| expected != layout) {
                return false;
            }
            probe.last = Some(layout);
            probe.attempts = probe.attempts.saturating_add(1);
            let deny = probe.fail_once && probe.failures == 0;
            probe.failures += usize::from(deny);
            slot.set(Some(probe));
            deny
        });
        if matches!(deny, Ok(true)) {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller supplies the GlobalAlloc::alloc contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller supplies the GlobalAlloc::alloc_zeroed contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the allocation came from System with this layout.
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: the System allocation and original request are unchanged.
        unsafe { System.realloc(pointer, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: TestAllocator = TestAllocator;

/// Observe fresh, uninitialized allocations on this thread during `action`.
/// An armed failure requires a layout and affects only its first match.
pub fn observe(layout: Option<Layout>, fail_once: bool, action: impl FnOnce()) -> Probe {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            PROBE.set(None);
        }
    }

    assert!(!fail_once || layout.is_some());
    assert!(PROBE.with(|slot| slot.get().is_none()));
    PROBE.set(Some(Probe {
        layout,
        fail_once,
        ..Probe::default()
    }));
    let _clear = Clear;
    action();
    PROBE.take().unwrap()
}
