//! A per-thread counting allocator for the allocation tests of assaytrum
//! (STEP-003). It hands each request to the system allocator and counts, on
//! each thread, the allocations made there, so tests that run in parallel
//! don't see each other's. It needs a target where std keeps thread-locals in
//! the platform's own thread-local storage, such as Linux, macOS and Windows,
//! where reading the count allocates nothing.

// No file in this crate can allow or expect clippy::disallowed_methods
// (ADR 0064).
#![forbid(clippy::disallowed_methods)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    /// The allocations made on this thread. A `Cell<u64>` has no destructor,
    /// so reading it never fails, even while the thread ends.
    static COUNT: Cell<u64> = const { Cell::new(0) };
}

/// The system allocator, counting the allocations of each thread: `alloc`,
/// `alloc_zeroed` and `realloc` each count one.
#[derive(Debug)]
pub struct Counting;

// SAFETY: each method hands its arguments to `System` unchanged and returns
// what `System` gives, so the contract of `GlobalAlloc` holds as it does for
// `System`.
#[expect(
    unsafe_code,
    reason = "GlobalAlloc has no safe form, and this impl is the crate's only unsafe code"
)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: the caller keeps the contract of `alloc`, which `System`
        // shares.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: as for `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, so from `System`, with
        // `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        // SAFETY: as for `dealloc`, and the caller keeps the contract of
        // `realloc` for `new_size`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Counts one allocation on this thread.
fn count() {
    COUNT.set(COUNT.get().saturating_add(1));
}

/// The allocations made on this thread so far.
pub fn allocations() -> u64 {
    COUNT.get()
}
