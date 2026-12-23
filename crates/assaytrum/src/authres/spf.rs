//! The `spf` results of an Authentication-Results field (RFC 8601 §2.7.2). Each typed reason
//! selects a fixed phrase (AR-002, ADR 0056).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the function that writes the results comes later")
)]

use super::writer::ResultItems;
use crate::spf::evaluation::outcome_keyword;
use crate::{SpfIdentity, SpfReason, SpfResult};

/// The `spf` result of one identity (RFC 8601 §2.7.2).
pub(super) fn spf(result: &SpfResult) -> ResultItems {
    let mut items = ResultItems::new("spf", outcome_keyword(result.outcome));
    items.reason(spf_reason(&result.reason));
    let written = &result.domain.written.bytes;
    match result.identity {
        // A client may send only ASCII in HELO (RFC 6531 §3.7.1), and a message that isn't
        // internationalized can't hold a field with UTF-8 (RFC 6532 §3).
        SpfIdentity::Helo if !written.is_ascii() => {}
        SpfIdentity::Helo => items.address("smtp.helo", written),
        // Without a lookup form, the text can be a whole MAIL FROM that doesn't parse, and a local
        // part never enters the field.
        SpfIdentity::MailFrom if result.domain.lookup.is_none() => {}
        SpfIdentity::MailFrom => items.address("smtp.mailfrom", written),
    }
    items
}

/// The phrase of an SPF reason.
fn spf_reason(reason: &SpfReason) -> &'static str {
    match reason {
        SpfReason::Matched { .. } => "mechanism matched",
        SpfReason::Default => "no mechanism matched",
        SpfReason::NoValidDomain => "no valid domain",
        SpfReason::NoRecord => "no SPF record",
        SpfReason::SeveralRecords => "several SPF records",
        SpfReason::TemporaryFailure { .. } => "DNS temporary failure",
        SpfReason::Syntax(_) => "SPF record syntax error",
        SpfReason::LookupLimit { .. } => "too many DNS lookups",
        SpfReason::VoidLookupLimit { .. } => "too many void lookups",
        SpfReason::MxLimit { .. } => "too many MX records",
        SpfReason::CheckLimit { .. } => "limit reached",
        SpfReason::Nested { .. } => "error in included or redirected record",
    }
}

#[cfg(test)]
mod tests {
    use super::super::writer::line;
    use super::spf;
    use crate::{
        Data, Domain, Limit, ParseError, Parties, Position, QuestionType, SpfIdentity, SpfOutcome,
        SpfReason, SpfResult,
    };

    /// The sender as the only party.
    const SENDER: Parties = Parties {
        caller: false,
        dns: false,
        sender: true,
    };

    /// The position of a term.
    fn term() -> Position {
        Position { path: vec![1] }
    }

    /// The domain that the input wrote as `written`.
    fn domain(written: &str) -> Domain {
        match Domain::new(written.as_bytes(), written, SENDER) {
            Ok(domain) => domain,
            Err((domain, _)) => domain,
        }
    }

    /// An SPF result for the domain written as `written`.
    fn spf_result(
        identity: SpfIdentity,
        written: &str,
        outcome: SpfOutcome,
        reason: SpfReason,
    ) -> SpfResult {
        SpfResult {
            identity,
            domain: domain(written),
            outcome,
            reason,
            explanation: Some(Data {
                bytes: b"explanation".to_vec(),
                from: SENDER,
            }),
            position: term(),
        }
    }

    /// Checks that the field says `value` and `phrase` for a result of the MAIL FROM identity.
    fn says(outcome: SpfOutcome, reason: SpfReason, value: &str, phrase: &str) {
        let result = spf_result(SpfIdentity::MailFrom, "sender.test", outcome, reason);
        let expected = format!("spf={value} reason=\"{phrase}\" smtp.mailfrom=sender.test");
        assert_eq!(line(spf(&result)), expected);
    }

    /// RFC 8601 §2.7.2, AR-002 and ADR 0056.
    #[test]
    fn arh_044_each_spf_reason() {
        let matched = SpfReason::Matched { term: term() };
        for (outcome, value) in [
            (SpfOutcome::Pass, "pass"),
            (SpfOutcome::Fail, "fail"),
            (SpfOutcome::Softfail, "softfail"),
            (SpfOutcome::Neutral, "neutral"),
        ] {
            says(outcome, matched.clone(), value, "mechanism matched");
        }
        let default = "no mechanism matched";
        says(SpfOutcome::Neutral, SpfReason::Default, "neutral", default);
        says(
            SpfOutcome::None,
            SpfReason::NoRecord,
            "none",
            "no SPF record",
        );
        let failure = SpfReason::TemporaryFailure {
            record_type: QuestionType::Txt,
            name: b"name.test".to_vec(),
            description: Some(b"description".to_vec()),
            limit: None,
        };
        says(
            SpfOutcome::Temperror,
            failure,
            "temperror",
            "DNS temporary failure",
        );
        let syntax = SpfReason::Syntax(ParseError {
            rule: "rule".to_owned(),
            offset: 1,
            input: "input".to_owned(),
            limit: None,
        });
        let limit = SpfReason::CheckLimit {
            limit: Limit::DnsQuestionCount,
            term: None,
        };
        let nested = "error in included or redirected record";
        for (reason, phrase) in [
            (SpfReason::SeveralRecords, "several SPF records"),
            (syntax, "SPF record syntax error"),
            (
                SpfReason::LookupLimit { term: term() },
                "too many DNS lookups",
            ),
            (
                SpfReason::VoidLookupLimit { term: term() },
                "too many void lookups",
            ),
            (SpfReason::MxLimit { term: term() }, "too many MX records"),
            (limit, "limit reached"),
            (SpfReason::Nested { term: term() }, nested),
        ] {
            says(SpfOutcome::Permerror, reason, "permerror", phrase);
        }
    }

    /// RFC 8601 §2.7.2: the property of each identity, and no local part.
    #[test]
    fn arh_045_spf_properties() {
        let cases = [
            (SpfIdentity::Helo, "mx.test", " smtp.helo=mx.test"),
            (SpfIdentity::Helo, "mx_1.test", " smtp.helo=\"mx_1.test\""),
            (SpfIdentity::Helo, "例え.test", ""),
            (
                SpfIdentity::Helo,
                "[192.0.2.1]",
                " smtp.helo=\"[192.0.2.1]\"",
            ),
            (SpfIdentity::MailFrom, "mx.test", " smtp.mailfrom=mx.test"),
            (
                SpfIdentity::MailFrom,
                "例え.test",
                " smtp.mailfrom=例え.test",
            ),
            (SpfIdentity::MailFrom, "<user@sender..test>", ""),
        ];
        for (identity, written, property) in cases {
            let reason = SpfReason::NoValidDomain;
            let result = spf_result(identity, written, SpfOutcome::None, reason);
            let expected = format!("spf=none reason=\"no valid domain\"{property}");
            assert_eq!(line(spf(&result)), expected);
        }
    }
}
