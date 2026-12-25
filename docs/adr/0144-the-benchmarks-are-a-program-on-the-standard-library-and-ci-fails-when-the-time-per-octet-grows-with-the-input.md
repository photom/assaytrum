# ADR 0144: The benchmarks are a program on the standard library, and CI fails when the time per octet grows with the input

- Status: Accepted
- Date: 2026-12-25
- Affects: `crates/assaytrum/benches`, the CI workflow, and the tests of the hot paths

## Context

Two parts of assaytrum's own code read every octet that a sender writes: body canonicalization and the header section splitter. [ADR 0064](0064-rust-code-is-procedural-and-lints-types-and-size-limits-keep-it-efficient-and-reviewable.md) calls such code a hot path, asks for a benchmark of each, and leaves the harness and the way CI runs it open.

ADR 0064 also names the fault that matters most here: a search inside a loop over the same input, which takes time quadratic in a count that the sender controls. The limits of SAF-002 bound the count, but a caller may set them high, up to 100,000 header fields.

CI runs on GitHub-hosted runners. Their processors differ from run to run, and other work shares them, so the time that a benchmark takes on one run says little about the next.

## Options considered

For the harness:

- (a) A program of assaytrum's own, on `std::time::Instant` and `std::hint::black_box`, that Cargo runs with `harness = false`.
- (b) The crate `criterion` as a dev-dependency.
- (c) The benchmark support of the compiler, `#[bench]`.

For CI:

- (d) CI builds the benchmarks and doesn't run them.
- (e) CI compares each time with a time stored from an earlier run.
- (f) CI measures each case with a small and a large input in one run, and compares the times per octet.

## Decision

Options (a) and (f).

- `crates/assaytrum/benches/hot_paths.rs` holds a case for each hot path with ordinary input, and cases with input that a hostile sender would choose: empty lines, white space without end, the shortest header fields, one field with thousands of folds, and malformed lines.
- The cases call the public API: `Canonicalizer`, and `Check::header_section` with the trace off.
- `cargo bench` runs each case up to 51 times with 16 KiB and with 256 KiB, for about two seconds at most, and prints the time per octet of the fastest run for both sizes. Other work on the machine can only slow a run down, so the fastest one shows best what the code needs. The two sizes take turns, so both meet the same load. The program fails when an octet of the large input takes more than four times as long as one of the small input. Linear work gives a factor near 1, and quadratic work one near 16, the factor between the sizes.
- A CI job runs the program on each change. Its log holds the times, for a reader to compare. No limit applies to the times themselves.
- `cargo test --benches` runs each case once and measures nothing.

Option (b) gives statistics, charts and a comparison with the last run on the same machine. It takes the code to measure as a closure, which ADR 0064 doesn't allow, and even without its default features, version 0.8.2 brings 44 crates, itself included, into the build of the tests.

Option (c) needs a nightly toolchain and takes a closure too.

Option (d) would let a quadratic loop through. With option (e), a slower runner would fail a change that is fine, or the limit would be too wide to catch much.

## Consequences

Positive:

- Work that grows faster than the message fails the pull request that brings it in.
- The benchmarks add no crate, and a run takes about two seconds after the build.
- A new hot path needs one more entry in the list of cases.

Negative:

- A change that makes every octet slower by the same factor passes. A reader has to see it in the times.
- The program gives one number for each size, and no measure of the spread.
- The cases reach only code that the public API can start, so a time holds the work around the hot path too, such as the copy that a check keeps of the header section.

## References

- [ADR 0064](0064-rust-code-is-procedural-and-lints-types-and-size-limits-keep-it-efficient-and-reviewable.md), hot paths and closures
- [ADR 0078](0078-the-allocation-tests-count-with-a-test-support-crate-that-holds-the-workspaces-only-unsafe-code.md), the allocation tests
- [ADR 0121](0121-assaytrum-depends-on-cryptography-crates-with-p384-for-dkim2-zeroize-and-thiserror-and-writes-everything-else-itself.md), the outside crates
- [Limits](../reference/design/limits.md)
