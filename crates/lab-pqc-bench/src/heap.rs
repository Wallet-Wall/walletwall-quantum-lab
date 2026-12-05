//! A counting global allocator: heap bytes and allocation counts around one operation.
//!
//! Only heap memory obtained through the Rust global allocator is counted. Stack use, which is
//! where these implementations keep most of their working state, is NOT measured. The binary
//! that wants measurements installs the allocator (`#[global_allocator]`); without it every
//! measurement reports "not measured".

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Wraps the system allocator and counts every allocation.
pub struct CountingAlloc;

fn record_alloc(size: usize) {
    ACTIVE.store(true, Ordering::Relaxed);
    COUNT.fetch_add(1, Ordering::Relaxed);
    let now = CURRENT.fetch_add(size, Ordering::Relaxed) + size;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every method forwards to `System` with the caller's arguments unchanged and only
// updates atomic counters, so the GlobalAlloc contract is exactly that of `System`.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            record_alloc(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            record_alloc(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded unchanged.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
            record_alloc(new_size);
        }
        p
    }
}

/// Heap use attributable to one operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeapUse {
    /// Peak bytes above the level at the start of the operation.
    pub peak_bytes: usize,
    /// Number of allocations (including reallocations) during the operation.
    pub allocations: usize,
}

/// Run `op` once and report its heap use, or `None` when the counting allocator is not the
/// global allocator of this binary. Single-threaded use only.
pub fn measure<T>(op: impl FnOnce() -> T) -> (T, Option<HeapUse>) {
    // Make sure the allocator has seen at least one allocation if it is installed.
    drop(std::hint::black_box(vec![0u8; 1]));
    let installed = ACTIVE.load(Ordering::Relaxed);
    let base = CURRENT.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    COUNT.store(0, Ordering::Relaxed);
    let out = op();
    let peak = PEAK.load(Ordering::Relaxed);
    let count = COUNT.load(Ordering::Relaxed);
    let usage = installed.then(|| HeapUse {
        peak_bytes: peak.saturating_sub(base),
        allocations: count,
    });
    (out, usage)
}
