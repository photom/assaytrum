//! The IDNA derived property value of each code point (RFC 5892 §2 and §3), written by
//! `crates/hallmark-tables` from the Unicode Character Database files of Unicode 12.0.0.
//! Don't edit it: `cargo run -p hallmark-tables` writes it again, and a test of that crate
//! fails when the two differ. The data is © Unicode, Inc. and comes under the Unicode
//! License v3 in `UNICODE-LICENSE`, beside this file.

use super::Derived;

/// The Unicode version of the table (ADR 0055).
pub(crate) const UNICODE_VERSION: &str = "12.0.0";

const P: Derived = Derived::Pvalid;
const J: Derived = Derived::ContextJ;
const O: Derived = Derived::ContextO;
const D: Derived = Derived::Disallowed;
const U: Derived = Derived::Unassigned;

/// The first code point of each run of code points that share a derived property value,
/// with that value, in ascending order. The first run starts at U+0000.
#[rustfmt::skip]
pub(super) static RUNS: [(u32, Derived); 5] = [
    (0x000000, D), (0x00002D, P), (0x0000B7, O), (0x000378, U), (0x00200C, J),
];
