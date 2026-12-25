//! The outcomes and reasons of a check as words.
//!
//! Each enum turns into a union of string literals in TypeScript, so the compiler rejects a word
//! that isn't in the enum.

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

/// The result of one DKIM signature, as RFC 6376 §3.9 names it.
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimOutcomeWord {
    /// The signature verified.
    Success = "success",
    /// The signature can't verify.
    Permfail = "permfail",
    /// The key couldn't be fetched.
    Tempfail = "tempfail",
}

/// Why a DKIM signature gave its result. The variants are those of
/// [`DkimReason`](assaytrum::DkimReason).
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimReasonWord {
    /// The signature verified.
    Verified = "verified",
    /// The DKIM-Signature field can't be used.
    Field = "field",
    /// No key record can be used.
    Key = "key",
    /// The body hash didn't match.
    BodyHash = "body_hash",
    /// The signature didn't match the header fields.
    Signature = "signature",
    /// The signature reached a limit.
    Limit = "limit",
    /// The key question failed.
    KeyTemporaryFailure = "key_temporary_failure",
    /// A reason that this crate has no word for.
    Other = "other",
}

/// The state of DKIM2, as draft-12 §14.1 names it. `localpass` isn't a pass.
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dkim2StateWord {
    /// The message has no DKIM2 fields.
    None = "none",
    /// Every check passed.
    Pass = "pass",
    /// Every check passed, and nobody can rebuild an earlier body.
    Localpass = "localpass",
    /// A check failed.
    Fail = "fail",
    /// The fields or the keys can't be used.
    Permerror = "permerror",
    /// A DNS question failed.
    Temperror = "temperror",
}

/// Why DKIM2 gave its state. The variants are those of [`Dkim2Reason`](assaytrum::Dkim2Reason).
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dkim2ReasonWord {
    /// The message has no DKIM2 fields.
    NoFields = "no_fields",
    /// Every check passed.
    Verified = "verified",
    /// A system replaced the body and gave no way back.
    NullRecipe = "null_recipe",
    /// The DKIM2 fields aren't valid.
    Fields = "fields",
    /// A timestamp check failed.
    Timestamps = "timestamps",
    /// The chain of custody is broken.
    ChainOfCustody = "chain_of_custody",
    /// The message awaits the next signature.
    AwaitingSignature = "awaiting_signature",
    /// A key can't be used.
    Keys = "keys",
    /// A signature didn't verify.
    Signatures = "signatures",
    /// A hash didn't match.
    Hashes = "hashes",
    /// The From field isn't authentic.
    AuthenticFrom = "authentic_from",
    /// A system changed the body and kept the From field.
    FromUnchanged = "from_unchanged",
    /// The message reached a limit.
    Limit = "limit",
    /// A reason that this crate has no word for.
    Other = "other",
}

/// The result of DMARC. The variants are those of [`DmarcOutcome`](assaytrum::DmarcOutcome).
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcOutcomeWord {
    /// An aligned identifier passed.
    Pass = "pass",
    /// No aligned identifier passed.
    Fail = "fail",
    /// The domain publishes no DMARC record.
    None = "none",
    /// A DNS question failed.
    Temperror = "temperror",
    /// DMARC reached a limit.
    Permerror = "permerror",
    /// DMARC can't tell which domain the message claims.
    Threat = "threat",
    /// DMARC doesn't apply.
    NotApplied = "not_applied",
}

/// Whether an identifier aligns with the domain in From.
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlignmentWord {
    /// The domains align.
    Aligned = "aligned",
    /// The domains don't align.
    NotAligned = "not_aligned",
    /// The organizational domain is unknown.
    Unknown = "unknown",
    /// A status that this crate has no word for.
    Other = "other",
}

/// Why DMARC gave its result: the variants of [`DmarcReason`](assaytrum::DmarcReason), with those
/// of [`NotApplied`](assaytrum::NotApplied) in place of its own variant for them.
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcReasonWord {
    /// An aligned identifier passed.
    AlignedPass = "aligned_pass",
    /// No aligned identifier passed.
    NoAlignedPass = "no_aligned_pass",
    /// The domain publishes no DMARC record.
    NoRecord = "no_record",
    /// A DNS question failed.
    TemporaryFailure = "temporary_failure",
    /// The public suffix of a domain is unknown.
    SuffixUnavailable = "suffix_unavailable",
    /// A temporary error kept SPF or a DKIM signature from finishing.
    UnfinishedResult = "unfinished_result",
    /// DMARC reached a limit.
    Limit = "limit",
    /// The From field is a threat (RFC 9989 §11.5).
    Threat = "threat",
    /// The message has no From field.
    NoFrom = "no_from",
    /// The From field names no mailbox.
    NoMailbox = "no_mailbox",
    /// The From field has an address literal.
    DomainLiteral = "domain_literal",
    /// The domain publishes several DMARC records.
    SeveralRecords = "several_records",
    /// The record has no valid policy.
    NoValidPolicy = "no_valid_policy",
    /// A reason that this crate has no word for.
    Other = "other",
}
