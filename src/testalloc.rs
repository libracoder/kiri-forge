//! Test-only allocation counter shared by the allocation benchmarks.
//!
//! A crate can have only one `#[global_allocator]`, so the counting
//! allocator lives here once instead of in every test module that wants to
//! count allocations. Every other test of the binary just pays one relaxed
//! add per allocation; the benches run with `--test-threads=1`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Allocations made since the process started.
pub(crate) static ALLOCS: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: every method forwards to `System` unchanged; the counter is only
// an atomic increment.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: forwards the caller's GlobalAlloc contract to `System`.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` was allocated by `System` for `l`.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: forwards the caller's contract to `System`.
        unsafe { System.realloc(p, l, n) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: forwards the caller's contract to `System`.
        unsafe { System.alloc_zeroed(l) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;
