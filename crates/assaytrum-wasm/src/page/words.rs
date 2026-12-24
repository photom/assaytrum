//! The outcomes and reasons of a check as words.
//!
//! Each enum turns into a union of string literals in TypeScript, so the page can't compile while
//! it leaves one out.

use wasm_bindgen::prelude::wasm_bindgen;

/// An SPF result, as RFC 7208 §2.6 names it.
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfOutcomeWord {
    /// No SPF record, or no domain to check.
    None = "none",
    /// The domain says nothing about the client.
    Neutral = "neutral",
    /// The client may use the domain.
    Pass = "pass",
    /// The client may not use the domain.
    Fail = "fail",
    /// The client probably may not use the domain.
    Softfail = "softfail",
    /// A DNS question failed.
    Temperror = "temperror",
    /// The records can't be used.
    Permerror = "permerror",
}

/// Why SPF gave its result. The variants are those of [`SpfReason`](assaytrum::SpfReason).
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfReasonWord {
    /// A mechanism matched.
    Matched = "matched",
    /// No mechanism matched.
    Default = "default",
    /// The domain isn't a valid name.
    NoValidDomain = "no_valid_domain",
    /// The domain publishes no SPF record.
    NoRecord = "no_record",
    /// The domain publishes several SPF records.
    SeveralRecords = "several_records",
    /// A DNS question failed.
    TemporaryFailure = "temporary_failure",
    /// The record doesn't parse.
    Syntax = "syntax",
    /// The record needs too many lookups.
    LookupLimit = "lookup_limit",
    /// Too many lookups found nothing.
    VoidLookupLimit = "void_lookup_limit",
    /// An `mx` term has too many hosts.
    MxLimit = "mx_limit",
    /// SPF reached a limit of the check.
    CheckLimit = "check_limit",
    /// An `include` or `redirect` gave the result.
    Nested = "nested",
    /// A reason that this crate has no word for.
    Other = "other",
}
