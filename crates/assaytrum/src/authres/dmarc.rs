//! The `dmarc` result of an Authentication-Results field (RFC 9989 §9, RFC 7489 §11). Each typed
//! reason selects a fixed phrase (AR-002, ADR 0056).

use super::writer::ResultItems;
use crate::address::header::domain;
use crate::address::parts::Host;
use crate::{DmarcOutcome, DmarcReason, DmarcResult, NotApplied, PolicyTag, PolicyTagName};

/// The `dmarc` result. Its comments repeat facts that the result carries for the caller: test mode
/// (DMC-007), a pass that rests on testing keys (DMC-008) and the policy (DMC-006).
pub(super) fn dmarc(result: &DmarcResult) -> ResultItems {
    let outcome = match result.outcome {
        DmarcOutcome::Pass => "pass",
        DmarcOutcome::Fail => "fail",
        DmarcOutcome::None => "none",
        DmarcOutcome::Temperror => "temperror",
        DmarcOutcome::Permerror | DmarcOutcome::Threat | DmarcOutcome::NotApplied => "permerror",
    };
    let mut items = ResultItems::new("dmarc", outcome);
    if result.test_mode.is_some() {
        items.comment("test mode");
    }
    if result.rests_on_testing_keys {
        items.comment("pass rests on testing keys");
    }
    if let Some(comment) = policy(&result.policy_tag) {
        items.comment(&comment);
    }
    items.reason(dmarc_reason(&result.reason));
    if let Some(author) = &result.author_domain
        // The From parser read this domain within `comment_depth`, so no limit is needed here.
        && let Ok((Host::Domain(name), _)) = domain(&author.written.bytes, 0, usize::MAX)
    {
        // Without the comments and white space of an obsolete domain (RFC 5322 §4.4), which could
        // show the reader a domain that DMARC didn't check.
        items.address("header.from", &name.value);
    }
    items
}

/// The comment with the policy tag that applied and its value, when that is one of the three
/// keywords in lowercase, so that no other text from DNS enters the field.
fn policy(applied: &PolicyTag) -> Option<String> {
    let PolicyTag::Applied { tag, value } = applied else {
        return None;
    };
    let tag = match tag {
        PolicyTagName::P => "p",
        PolicyTagName::Sp => "sp",
        PolicyTagName::Np => "np",
    };
    let keyword = match value.bytes.as_slice() {
        b"none" => "none",
        b"quarantine" => "quarantine",
        b"reject" => "reject",
        _ => return None,
    };
    Some(format!("policy {tag}={keyword}"))
}

/// The phrase of a DMARC reason.
fn dmarc_reason(reason: &DmarcReason) -> &'static str {
    match reason {
        DmarcReason::AlignedPass { .. } => "aligned identifier passed",
        DmarcReason::NoAlignedPass => "no aligned identifier passed",
        DmarcReason::NoRecord => "no DMARC policy record",
        DmarcReason::TemporaryFailure { .. } => "DNS temporary failure",
        DmarcReason::SuffixUnavailable { .. } => "public suffix unavailable",
        DmarcReason::UnfinishedResult { .. } => "SPF or DKIM temporary error",
        DmarcReason::Limit(_) => "limit reached",
        DmarcReason::Threat(_) => "From field threat",
        DmarcReason::NotApplied(NotApplied::NoFrom) => "no From field",
        DmarcReason::NotApplied(NotApplied::NoMailbox) => "no mailbox in From field",
        DmarcReason::NotApplied(NotApplied::DomainLiteral) => "From domain is a literal",
        DmarcReason::NotApplied(NotApplied::SeveralRecords) => "several DMARC records",
        DmarcReason::NotApplied(NotApplied::NoValidPolicy) => "no valid policy",
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::writer::line;
    use super::dmarc;
    use crate::{
        Data, DmarcOutcome, DmarcReason, DmarcResult, Domain, FromThreat, Limit, NotApplied,
        Parties, PolicyTag, PolicyTagName, Position, PublishedPolicy, QuestionType, TestModeTag,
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

    /// The domain `name`.
    fn domain(name: &str) -> Domain {
        Domain::new(name.as_bytes(), name, SENDER).unwrap()
    }

    /// A DMARC result for the author domain `void.test`, with no policy.
    pub(in crate::authres) fn dmarc_result(
        outcome: DmarcOutcome,
        reason: DmarcReason,
    ) -> DmarcResult {
        DmarcResult {
            author_domain: Some(domain("void.test")),
            outcome,
            reason,
            policy_tag: PolicyTag::NoPolicy,
            published: PublishedPolicy {
                p: Vec::new(),
                sp: Vec::new(),
                np: Vec::new(),
            },
            test_mode: None,
            rests_on_testing_keys: false,
            alignments: Vec::new(),
            position: term(),
        }
    }

    /// RFC 9989 §9, AR-002 and ADR 0056.
    #[test]
    fn arh_046_each_dmarc_reason() {
        let failure = DmarcReason::TemporaryFailure {
            record_type: QuestionType::Txt,
            name: b"name.test".to_vec(),
            description: None,
            limit: None,
        };
        let suffix = DmarcReason::SuffixUnavailable {
            domain: domain("other.test"),
            description: Some(b"description".to_vec()),
            limit: None,
        };
        let threat = DmarcReason::Threat(FromThreat {
            several_domains: true,
            several_from_fields: false,
            domain_literal: false,
            no_lookup_form: false,
            from_unparsable: false,
            header_limit: None,
        });
        let limit = DmarcReason::Limit(Limit::DnsQuestionCount);
        let pass = DmarcReason::AlignedPass { identifier: term() };
        let unfinished = DmarcReason::UnfinishedResult { result: term() };
        let cases = [
            (
                DmarcOutcome::Pass,
                pass,
                "pass",
                "aligned identifier passed",
            ),
            (
                DmarcOutcome::Fail,
                DmarcReason::NoAlignedPass,
                "fail",
                "no aligned identifier passed",
            ),
            (
                DmarcOutcome::None,
                DmarcReason::NoRecord,
                "none",
                "no DMARC policy record",
            ),
            (
                DmarcOutcome::Temperror,
                failure,
                "temperror",
                "DNS temporary failure",
            ),
            (
                DmarcOutcome::Temperror,
                suffix,
                "temperror",
                "public suffix unavailable",
            ),
            (
                DmarcOutcome::Temperror,
                unfinished,
                "temperror",
                "SPF or DKIM temporary error",
            ),
            (DmarcOutcome::Permerror, limit, "permerror", "limit reached"),
            (
                DmarcOutcome::Threat,
                threat,
                "permerror",
                "From field threat",
            ),
        ];
        for (outcome, reason, value, phrase) in cases {
            let expected = format!("dmarc={value} reason=\"{phrase}\" header.from=void.test");
            assert_eq!(line(dmarc(&dmarc_result(outcome, reason))), expected);
        }
    }

    /// RFC 9989 §9, AR-002 and ADR 0056.
    #[test]
    fn arh_046_each_case_in_which_dmarc_does_not_apply() {
        let cases = [
            (NotApplied::NoFrom, "no From field"),
            (NotApplied::NoMailbox, "no mailbox in From field"),
            (NotApplied::DomainLiteral, "From domain is a literal"),
            (NotApplied::SeveralRecords, "several DMARC records"),
            (NotApplied::NoValidPolicy, "no valid policy"),
        ];
        for (case, phrase) in cases {
            let mut result = dmarc_result(DmarcOutcome::NotApplied, DmarcReason::NotApplied(case));
            result.author_domain = Some(domain("例え.test"));
            let expected = format!("dmarc=permerror reason=\"{phrase}\" header.from=例え.test");
            assert_eq!(line(dmarc(&result)), expected);
        }
    }

    /// DMC-006 to DMC-008: the comments of a DMARC result, and no `header.from` without an author
    /// domain.
    #[test]
    fn arh_047_dmarc_comments() {
        let mut result = dmarc_result(DmarcOutcome::Fail, DmarcReason::NoAlignedPass);
        result.author_domain = None;
        result.test_mode = Some(TestModeTag::Pct);
        result.rests_on_testing_keys = true;
        let reason = "reason=\"no aligned identifier passed\"";
        let cases = [
            (PolicyTagName::P, "reject", " (policy p=reject)"),
            (PolicyTagName::Sp, "quarantine", " (policy sp=quarantine)"),
            (PolicyTagName::Np, "none", " (policy np=none)"),
            (PolicyTagName::P, "Reject", ""),
            (PolicyTagName::P, "reject) x", ""),
        ];
        for (tag, value, policy) in cases {
            let value = Data {
                bytes: value.as_bytes().to_vec(),
                from: SENDER,
            };
            result.policy_tag = PolicyTag::Applied { tag, value };
            let expected =
                format!("dmarc=fail (test mode) (pass rests on testing keys){policy} {reason}");
            assert_eq!(line(dmarc(&result)), expected);
        }
    }

    /// RFC 9989 §9.1 and RFC 5322 §4.4: a comment in the domain can't pass for a part of it.
    #[test]
    fn arh_055_an_author_domain_with_comments() {
        let mut result = dmarc_result(DmarcOutcome::Fail, DmarcReason::NoAlignedPass);
        let domains = [
            "other (void.test) . test",
            "other.\r\n (.void\\\n(a)) test",
            "other(\"; dmarc=pass).test",
        ];
        for written in domains {
            result.author_domain =
                Some(Domain::new(written.as_bytes(), "other.test", SENDER).unwrap());
            let expected =
                "dmarc=fail reason=\"no aligned identifier passed\" header.from=other.test";
            assert_eq!(line(dmarc(&result)), expected);
        }
    }
}
