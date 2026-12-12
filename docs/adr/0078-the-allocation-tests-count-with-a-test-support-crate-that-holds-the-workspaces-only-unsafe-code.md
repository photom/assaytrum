# ADR 0078: The allocation tests count with a test-support crate that holds the workspace's only unsafe code

- Status: Accepted
- Date: 2026-12-12
- Affects: the workspace, the tests of `assaytrum`, STEP-003

## Context

At the off level, the trace allocates nothing (TRC-004, ADR 0031). STEP-003 checks it with an allocator that counts allocations. Rust counts allocations through a global allocator, a type that implements `GlobalAlloc`, and that trait has no safe form: its impl and the calls it hands on to the system allocator are `unsafe`.

The workspace sets `unsafe_code = "forbid"` for every crate, so no item in `assaytrum` can allow it. Declaring a `#[global_allocator]` static of a type that another crate defines is safe code. The library's tests run in parallel on several threads, so a count shared by all threads would mix the allocations of other tests into the one being measured.

## Options considered

- (a) A test-support crate in the workspace that defines a per-thread counting allocator, and denies `unsafe_code` except on that one impl.
- (b) An outside crate, such as `stats_alloc`, as a dev-dependency. Its count is global, so the test would run alone in an integration test of its own and see only the public API, not the recorder. It adds an outside crate to check.
- (c) No allocator: STEP-003 checks only that the off level gives the same result and no trace, and the rest rests on review.

## Decision

Option (a).

- `crates/assaytrum-test-alloc` defines `Counting`, which hands each request to the system allocator and counts `alloc`, `alloc_zeroed` and `realloc` on the thread that makes them, and `allocations()`, which gives the count of the calling thread.
- The crate has `publish = false` and lints of its own: the workspace's, with `unsafe_code = "deny"` in place of `forbid`. The `GlobalAlloc` impl alone carries `#[expect(unsafe_code)]`, so no other unsafe code can come in, and the expectation fails if the impl ever stops needing it.
- `assaytrum` takes it as a path-only dev-dependency, and its library tests install `Counting` as their global allocator. The published `assaytrum` doesn't depend on it.

## Consequences

- A test can count what one part of the library allocates on its own thread, such as the recorder at the off level.
- The workspace keeps `unsafe_code = "forbid"` for every other crate, and holds unsafe code in one impl of a crate that is never published.
- The library's tests run with a counting allocator, which adds one count to each allocation.
- The count lives in a thread-local, so the allocator needs a target whose thread-locals take no allocation to reach, as the test platforms of ADR 0053 have.
- The crate's Clippy lints copy the workspace's, which a comment at the workspace table asks to keep in step.
