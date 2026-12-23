//! The `dkim` results of an Authentication-Results field (RFC 8601 §2.7.1). Each typed reason
//! selects a result value and a fixed phrase, the text of RFC 6376 §6.1 where that names the
//! failure (AR-002, ADR 0056).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the function that writes the results comes later")
)]

use super::writer::ResultItems;
use crate::{DkimFieldCheck, DkimKeyCheck, DkimReason, DkimResult, DkimResults, Limit};

/// One result for each DKIM-Signature field that the check read, in header order, and one for all
/// the fields after `dkim_signature_count` (ADR 0114). A message without such a field gives `none`,
/// and a header limit that stopped DKIM gives one `permerror`.
pub(super) fn dkim(results: &DkimResults) -> Vec<ResultItems> {
    if results.stopped.is_some() {
        let mut items = ResultItems::new("dkim", "permerror");
        items.reason("header limit reached");
        return vec![items];
    }
    if results.signatures.is_empty() {
        return vec![ResultItems::new("dkim", "none")];
    }
    let mut written = Vec::new();
    let mut not_checked: u64 = 0;
    for result in &results.signatures {
        if result.reason == DkimReason::Limit(Limit::DkimSignatureCount) {
            not_checked = not_checked.saturating_add(1);
        } else {
            written.push(signature(result));
        }
    }
    if not_checked > 0 {
        let mut items = ResultItems::new("dkim", "permerror");
        items.comment(&format!("signatures not checked: {not_checked}"));
        items.reason("limit reached");
        written.push(items);
    }
    written
}

/// The result of one DKIM-Signature field, with the tags that tell it apart from the others.
fn signature(result: &DkimResult) -> ResultItems {
    let (value, phrase) = dkim_reason(&result.reason);
    let mut items = ResultItems::new("dkim", value);
    if result.testing {
        items.comment("key in test mode");
    }
    match result.unsigned_body {
        Some(0) | None => {}
        Some(octets) => items.comment(&format!("{octets} body octets unsigned")),
    }
    items.reason(phrase);
    if let Some(domain) = &result.domain {
        items.address("header.d", &domain.written.bytes);
    }
    if let Some(identity) = &result.identity {
        items.address("header.i", &identity.bytes);
    }
    if let Some(algorithm) = &result.algorithm {
        items.word("header.a", &algorithm.bytes);
    }
    if let Some(selector) = &result.selector {
        items.word("header.s", &selector.bytes);
    }
    items
}

/// The result value and the phrase of a DKIM reason.
fn dkim_reason(reason: &DkimReason) -> (&'static str, &'static str) {
    match reason {
        DkimReason::Verified => ("pass", "signature verified"),
        DkimReason::Field { check, .. } => field_check(*check),
        DkimReason::Key { check, .. } => ("permerror", key_check(*check)),
        DkimReason::BodyHash { .. } => ("fail", "body hash did not verify"),
        DkimReason::Signature { .. } => ("fail", "signature did not verify"),
        DkimReason::Limit(_) => ("permerror", "limit reached"),
        DkimReason::KeyTemporaryFailure { .. } => ("temperror", "key unavailable"),
    }
}

/// The result value and the phrase of a DKIM-Signature field that failed `check`: `fail` for the
/// checks against the clock, and `neutral` for a field that can't be processed.
fn field_check(check: DkimFieldCheck) -> (&'static str, &'static str) {
    match check {
        DkimFieldCheck::Expired => ("fail", "signature expired"),
        DkimFieldCheck::FutureTimestamp => ("fail", "timestamp in the future"),
        DkimFieldCheck::Syntax => ("neutral", "signature syntax error"),
        DkimFieldCheck::MissingTag => ("neutral", "signature missing required tag"),
        DkimFieldCheck::Version => ("neutral", "incompatible version"),
        DkimFieldCheck::Algorithm => ("neutral", "unsupported algorithm"),
        DkimFieldCheck::Canonicalization => ("neutral", "unsupported canonicalization"),
        DkimFieldCheck::DomainMismatch => ("neutral", "domain mismatch"),
        DkimFieldCheck::FromNotSigned => ("neutral", "From field not signed"),
        DkimFieldCheck::TimeOrder => ("neutral", "expiration not after timestamp"),
        DkimFieldCheck::Name => ("neutral", "invalid domain or selector"),
    }
}

/// The phrase of a key that failed `check`.
fn key_check(check: DkimKeyCheck) -> &'static str {
    match check {
        DkimKeyCheck::NoKey => "no key for signature",
        DkimKeyCheck::Syntax => "key syntax error",
        DkimKeyCheck::Revoked => "key revoked",
        DkimKeyCheck::KeyAlgorithm => "inappropriate key algorithm",
        DkimKeyCheck::HashAlgorithm => "inappropriate hash algorithm",
        DkimKeyCheck::DomainMismatch => "domain mismatch",
        DkimKeyCheck::KeySize => "key size out of range",
        DkimKeyCheck::ExponentSize => "key exponent too large",
    }
}

#[cfg(test)]
mod tests {
    use super::super::writer::line;
    use super::dkim;
    use crate::{
        Data, DkimFieldCheck, DkimKeyCheck, DkimOutcome, DkimReason, DkimResult, DkimResults,
        Domain, HeaderLimit, Limit, Parties, Position,
    };

    /// The sender as the only party.
    const SENDER: Parties = Parties {
        caller: false,
        dns: false,
        sender: true,
    };

    /// The position of a step.
    fn step() -> Position {
        Position { path: vec![1] }
    }

    /// The data `text` from the sender.
    fn data(text: &str) -> Data {
        Data {
            bytes: text.as_bytes().to_vec(),
            from: SENDER,
        }
    }

    /// The result of a signature with no tag, for `reason`. The writer reads the reason, not the
    /// outcome.
    fn bare(reason: DkimReason) -> DkimResult {
        DkimResult {
            domain: None,
            identity: None,
            selector: None,
            algorithm: None,
            outcome: DkimOutcome::Permfail,
            reason,
            testing: false,
            key_records: Vec::new(),
            unsigned_body: None,
            position: step(),
        }
    }

    /// The results that the field writes for `signatures`.
    fn lines(signatures: Vec<DkimResult>) -> Vec<String> {
        let mut written = Vec::new();
        for items in dkim(&DkimResults {
            signatures,
            stopped: None,
        }) {
            written.push(line(items));
        }
        written
    }

    /// RFC 8601 §2.7.1, AR-002 and ADR 0056: the result and the phrase of a field that failed.
    #[test]
    fn arh_048_each_dkim_field_check() {
        for (check, expected) in [
            (DkimFieldCheck::Expired, "fail reason=\"signature expired\""),
            (
                DkimFieldCheck::FutureTimestamp,
                "fail reason=\"timestamp in the future\"",
            ),
            (
                DkimFieldCheck::Syntax,
                "neutral reason=\"signature syntax error\"",
            ),
            (
                DkimFieldCheck::MissingTag,
                "neutral reason=\"signature missing required tag\"",
            ),
            (
                DkimFieldCheck::Version,
                "neutral reason=\"incompatible version\"",
            ),
            (
                DkimFieldCheck::Algorithm,
                "neutral reason=\"unsupported algorithm\"",
            ),
            (
                DkimFieldCheck::Canonicalization,
                "neutral reason=\"unsupported canonicalization\"",
            ),
            (
                DkimFieldCheck::DomainMismatch,
                "neutral reason=\"domain mismatch\"",
            ),
            (
                DkimFieldCheck::FromNotSigned,
                "neutral reason=\"From field not signed\"",
            ),
            (
                DkimFieldCheck::TimeOrder,
                "neutral reason=\"expiration not after timestamp\"",
            ),
            (
                DkimFieldCheck::Name,
                "neutral reason=\"invalid domain or selector\"",
            ),
        ] {
            let reason = DkimReason::Field {
                check,
                step: step(),
            };
            assert_eq!(lines(vec![bare(reason)]), [format!("dkim={expected}")]);
        }
    }

    /// RFC 8601 §2.7.1, AR-002 and ADR 0056: the result and the phrase of the other reasons.
    #[test]
    fn arh_049_each_dkim_key_check_and_reason() {
        for (check, phrase) in [
            (DkimKeyCheck::NoKey, "no key for signature"),
            (DkimKeyCheck::Syntax, "key syntax error"),
            (DkimKeyCheck::Revoked, "key revoked"),
            (DkimKeyCheck::KeyAlgorithm, "inappropriate key algorithm"),
            (DkimKeyCheck::HashAlgorithm, "inappropriate hash algorithm"),
            (DkimKeyCheck::DomainMismatch, "domain mismatch"),
            (DkimKeyCheck::KeySize, "key size out of range"),
            (DkimKeyCheck::ExponentSize, "key exponent too large"),
        ] {
            let reason = DkimReason::Key {
                check,
                step: step(),
            };
            let expected = format!("dkim=permerror reason=\"{phrase}\"");
            assert_eq!(lines(vec![bare(reason)]), [expected]);
        }
        let unavailable = DkimReason::KeyTemporaryFailure {
            description: Some(b"description".to_vec()),
            limit: None,
        };
        for (reason, expected) in [
            (DkimReason::Verified, "pass reason=\"signature verified\""),
            (
                DkimReason::BodyHash { step: step() },
                "fail reason=\"body hash did not verify\"",
            ),
            (
                DkimReason::Signature { step: step() },
                "fail reason=\"signature did not verify\"",
            ),
            (
                DkimReason::Limit(Limit::KeyRecordCount),
                "permerror reason=\"limit reached\"",
            ),
            (unavailable, "temperror reason=\"key unavailable\""),
        ] {
            assert_eq!(lines(vec![bare(reason)]), [format!("dkim={expected}")]);
        }
    }

    /// RFC 8601 §2.7.1, §6.3.1 and §6.3.2, DKV-006 and DKV-009: the tags and the comments of each
    /// signature, in header order.
    #[test]
    fn arh_050_dkim_properties_and_comments() {
        let mut upper = bare(DkimReason::Verified);
        upper.domain = Some(Domain::new("例え.test".as_bytes(), "例え.test", SENDER).unwrap());
        upper.identity = Some(data("ü@例え.test"));
        upper.algorithm = Some(data("rsa-sha256"));
        upper.selector = Some(data("sel1"));
        upper.testing = true;
        upper.unsigned_body = Some(5);
        let mut lower = bare(DkimReason::Verified);
        lower.identity = Some(data("a b@void.test"));
        lower.algorithm = Some(data("rsa/sha"));
        lower.selector = Some(data("例え"));
        lower.unsigned_body = Some(0);
        assert_eq!(
            lines(vec![upper, lower]),
            [
                "dkim=pass (key in test mode) (5 body octets unsigned) \
                 reason=\"signature verified\" header.d=例え.test header.i=ü@例え.test \
                 header.a=rsa-sha256 header.s=sel1",
                "dkim=pass reason=\"signature verified\" header.i=\"a b@void.test\" \
                 header.a=\"rsa/sha\" header.s=\"例え\"",
            ]
        );
    }

    /// DKV-004, SAF-002 and ADR 0114: the signatures after `dkim_signature_count` share one result.
    #[test]
    fn arh_056_signatures_past_the_limit() {
        let mut verified = bare(DkimReason::Verified);
        verified.selector = Some(data("sel1"));
        let limited = DkimReason::Limit(Limit::DkimSignatureCount);
        let first = "dkim=pass reason=\"signature verified\" header.s=sel1";
        for count in [1, 984] {
            let mut signatures = vec![verified.clone()];
            for _ in 0..count {
                signatures.push(bare(limited.clone()));
            }
            let shared = format!(
                "dkim=permerror (signatures not checked: {count}) reason=\"limit reached\""
            );
            assert_eq!(lines(signatures), [first.to_owned(), shared]);
        }
    }

    /// RFC 8601 §2.7.1 and SAF-002: no signature, and a header limit before any signature.
    #[test]
    fn arh_051_dkim_without_signatures() {
        assert_eq!(lines(Vec::new()), ["dkim=none"]);
        let mut written = Vec::new();
        for items in dkim(&DkimResults {
            signatures: Vec::new(),
            stopped: Some(HeaderLimit::HeaderFieldCount),
        }) {
            written.push(line(items));
        }
        assert_eq!(written, ["dkim=permerror reason=\"header limit reached\""]);
    }
}
