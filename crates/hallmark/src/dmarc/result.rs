//! The DMARC result that the evaluation gives, and its steps: `dmarc` at the slot and
//! `dmarc.result` at child 2 (DMC-002, DMC-006, GEN-004).

use super::author::{Found, Missing, Threats};
use super::codes::{DmarcCode, step};
use super::discovery::organizational::sender_data;
use super::discovery::rfc7489::Unavailable;
use super::discovery::{Discovered, Failure};
use super::record::Mode;
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{
    DmarcOutcome, DmarcReason, DmarcResult, Domain, EventKind, FromThreat, NotApplied, PolicyTag,
    Position, PublishedPolicy, QuestionType, Value,
};

/// The result for From fields that give no author domain: a threat, or DMARC not applied,
/// at `position`. `None` for one author domain.
pub(crate) fn from_author(found: &Found, position: &Position) -> Option<DmarcResult> {
    let (outcome, reason) = match found {
        Found::One(_) => return None,
        Found::Threat(threats) => (
            DmarcOutcome::Threat,
            DmarcReason::Threat(from_threat(threats)),
        ),
        Found::NotApplied(missing) => {
            let case = match missing {
                Missing::NoFrom => NotApplied::NoFrom,
                Missing::NoMailbox => NotApplied::NoMailbox,
                Missing::DomainLiteral => NotApplied::DomainLiteral,
            };
            (DmarcOutcome::NotApplied, DmarcReason::NotApplied(case))
        }
    };
    Some(unevaluated(None, outcome, reason, position))
}

/// The result for policy discovery that found no record to apply for `author`, at `position`.
/// `None` when it found one.
pub(crate) fn from_discovery(
    author: &Domain,
    ended: &Discovered,
    position: &Position,
) -> Option<DmarcResult> {
    let (outcome, reason) = match ended {
        Discovered::Found { .. } => return None,
        Discovered::NoRecord => (DmarcOutcome::None, DmarcReason::NoRecord),
        Discovered::SeveralRecords => (
            DmarcOutcome::NotApplied,
            DmarcReason::NotApplied(NotApplied::SeveralRecords),
        ),
        Discovered::SuffixUnavailable(unavailable) => (
            DmarcOutcome::Temperror,
            suffix_unavailable(author, unavailable),
        ),
        Discovered::Tempfail { name, cause } => {
            let reason = temporary_failure(QuestionType::Txt, name, cause);
            (DmarcOutcome::Temperror, reason)
        }
    };
    Some(unevaluated(Some(author.clone()), outcome, reason, position))
}

/// The reason for a question of `record_type` at `name` that failed with `cause` (GEN-005).
pub(crate) fn temporary_failure(
    record_type: QuestionType,
    name: &str,
    cause: &Failure,
) -> DmarcReason {
    let (description, limit) = match cause {
        Failure::Dns(description) => (description.clone(), None),
        Failure::Limited(limit) => (None, Some(*limit)),
    };
    DmarcReason::TemporaryFailure {
        record_type,
        name: name.as_bytes().to_vec(),
        description,
        limit,
    }
}

/// The reason for `domain`, whose public suffix the verifying caller didn't have, as
/// `unavailable` says (DMC-011).
pub(crate) fn suffix_unavailable(domain: &Domain, unavailable: &Unavailable) -> DmarcReason {
    let (description, limit) = match unavailable {
        Unavailable::Silent => (None, None),
        Unavailable::Described(text) => (Some(text.clone()), None),
        Unavailable::Limited(limit) => (None, Some(*limit)),
    };
    DmarcReason::SuffixUnavailable {
        domain: domain.clone(),
        description,
        limit,
    }
}

/// Records `dmarc.result` for `result` at its position, then `dmarc` with `mode` at the slot
/// above it, which finishes after the steps it ran.
pub(crate) fn record_result(recorder: &mut Recorder, mode: Mode, result: &DmarcResult) {
    if !recorder.records() {
        return;
    }
    let Some(slot) = result.position.path.first() else {
        return;
    };
    let mut params = Vec::new();
    if let Some(Domain {
        lookup: Some(lookup),
        ..
    }) = &result.author_domain
    {
        params.push(("domain", sender_data(lookup)));
    }
    let reason = Value::Keyword(reason_keyword(&result.reason).to_owned());
    params.push(("reason", reason));
    let cites: &[&str] = match result.outcome {
        DmarcOutcome::Temperror => &[RFC_9989, RFC_7489, "RFC 9989 §5.3.6"],
        DmarcOutcome::Threat => &[RFC_9989, RFC_7489, "RFC 9989 §11.5"],
        _ => &[RFC_9989, RFC_7489],
    };
    let outcome = outcome_keyword(result.outcome);
    let path = &result.position.path;
    recorder.record(&step(
        path,
        &DmarcCode::Result,
        outcome,
        &params,
        cites,
        true,
    ));
    let mode = match mode {
        Mode::Rfc9989 => "rfc9989",
        Mode::Rfc7489 => "rfc7489",
    };
    let params = [("mode", Value::Keyword(mode.to_owned()))];
    recorder.record(&Step {
        position: &[*slot],
        kind: EventKind::Fact,
        code: &DmarcCode::Slot,
        outcome: None,
        params: &params,
        cite: &["RFC 9989 §5.3", "RFC 7489 §6.6"],
        decided: true,
    });
}

/// The section of RFC 9989 that gives the result.
const RFC_9989: &str = "RFC 9989 §5.3.5";
/// The section of RFC 7489 that gives the result.
const RFC_7489: &str = "RFC 7489 §6.6.2";

/// A result with no record applied: no policy tag, nothing published, no test mode and no
/// identifier checked.
fn unevaluated(
    author_domain: Option<Domain>,
    outcome: DmarcOutcome,
    reason: DmarcReason,
    position: &Position,
) -> DmarcResult {
    DmarcResult {
        author_domain,
        outcome,
        reason,
        policy_tag: PolicyTag::NoPolicy,
        published: PublishedPolicy {
            p: None,
            sp: None,
            np: None,
        },
        test_mode: None,
        rests_on_testing_keys: false,
        alignments: Vec::new(),
        position: position.clone(),
    }
}

/// The public cases of a threat.
fn from_threat(threats: &Threats) -> FromThreat {
    FromThreat {
        several_domains: threats.several_domains,
        several_from_fields: threats.several_from_fields,
        domain_literal: threats.domain_literal,
        no_lookup_form: threats.no_lookup_form,
        from_unparsable: threats.from_unparsable,
        header_limit: threats.header_limit,
    }
}

/// The keyword of an outcome, as `dmarc.result` writes it.
fn outcome_keyword(outcome: DmarcOutcome) -> &'static str {
    match outcome {
        DmarcOutcome::Pass => "pass",
        DmarcOutcome::Fail => "fail",
        DmarcOutcome::None => "none",
        DmarcOutcome::Temperror => "temperror",
        DmarcOutcome::Permerror => "permerror",
        DmarcOutcome::Threat => "threat",
        DmarcOutcome::NotApplied => "not_applied",
    }
}

/// The keyword of a reason, and for `NotApplied` the keyword of its case.
fn reason_keyword(reason: &DmarcReason) -> &'static str {
    match reason {
        DmarcReason::AlignedPass { .. } => "aligned_pass",
        DmarcReason::NoAlignedPass => "no_aligned_pass",
        DmarcReason::NoRecord => "no_record",
        DmarcReason::TemporaryFailure { .. } => "temporary_failure",
        DmarcReason::SuffixUnavailable { .. } => "suffix_unavailable",
        DmarcReason::Limit(_) => "limit",
        DmarcReason::Threat(_) => "from_threat",
        DmarcReason::NotApplied(case) => match case {
            NotApplied::NoFrom => "no_from",
            NotApplied::NoMailbox => "no_mailbox",
            NotApplied::DomainLiteral => "domain_literal",
            NotApplied::SeveralRecords => "several_records",
            NotApplied::NoValidPolicy => "no_valid_policy",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{from_author, from_discovery, record_result};
    use crate::address::header::ListLimits;
    use crate::dmarc::author::Author;
    use crate::dmarc::discovery::FROM_SENDER;
    use crate::dmarc::discovery::rfc7489::Unavailable;
    use crate::dmarc::discovery::{Discovered, Failure};
    use crate::dmarc::record::Mode;
    use crate::trace::recorder::Recorder;
    use crate::trace::split_records;
    use crate::{
        Data, DmarcOutcome, DmarcReason, DmarcResult, Domain, FromThreat, Level, Limit, NotApplied,
        Position, QuestionType,
    };

    /// The position of `dmarc.result`.
    fn position() -> Position {
        Position { path: vec![5, 2] }
    }

    /// The result for the From field value `value`.
    fn author(value: &str) -> Option<DmarcResult> {
        let limits = ListLimits {
            comment_depth: 16,
            mailboxes: 64,
            address_size: 1024,
        };
        let found = Author::read(&[value.as_bytes()], None, &limits);
        from_author(found.found(), &position())
    }

    /// The author domain `void.test`, as the sender wrote it.
    fn void() -> Domain {
        let bytes = b"void.test".to_vec();
        let written = Data {
            bytes,
            from: FROM_SENDER,
        };
        let lookup = Some("void.test".to_owned());
        Domain { written, lookup }
    }

    /// The events of `dmarc` and `dmarc.result` for `result` in `mode`.
    fn events(result: &DmarcResult, mode: Mode) -> Vec<String> {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        record_result(&mut recorder, mode, result);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (_, event) in split_records(&buffer[..length]).unwrap() {
            events.push(String::from_utf8(event.to_vec()).unwrap());
        }
        events
    }

    /// RFC 9989 §11.5, DMC-002, ADR 0075: From fields that give no author domain end DMARC as a
    /// threat or not applied, with no domain, no policy and no child of `dmarc.result`
    /// (the result part of STEP-146 and STEP-147).
    #[test]
    fn step_146_147_results_from_the_from_fields() {
        let threat = author(" a@one.test, b@two.test").unwrap();
        let cases = FromThreat {
            several_domains: true,
            several_from_fields: false,
            domain_literal: false,
            no_lookup_form: false,
            from_unparsable: false,
            header_limit: None,
        };
        assert_eq!(threat.outcome, DmarcOutcome::Threat);
        assert_eq!(threat.reason, DmarcReason::Threat(cases));
        assert_eq!(threat.author_domain, None);
        let trace = events(&threat, Mode::Rfc9989);
        let expected = r#""pos":[5],"kind":"fact","code":"dmarc","params":{"mode":"rfc9989"},"cite":["RFC 9989 §5.3","RFC 7489 §6.6"]"#;
        assert!(trace[1].contains(expected), "{trace:?}");
        let expected = r#""pos":[5,2],"kind":"fact","code":"dmarc.result","outcome":"threat","params":{"reason":"from_threat"},"cite":["RFC 9989 §5.3.5","RFC 7489 §6.6.2","RFC 9989 §11.5"]"#;
        assert!(trace[0].contains(expected), "{trace:?}");
        let literal = author(" a@[192.0.2.1]").unwrap();
        let reason = DmarcReason::NotApplied(NotApplied::DomainLiteral);
        assert_eq!(
            (literal.outcome, &literal.reason),
            (DmarcOutcome::NotApplied, &reason)
        );
        let trace = events(&literal, Mode::Rfc7489);
        assert!(
            trace[1].contains(r#""params":{"mode":"rfc7489"}"#),
            "{trace:?}"
        );
        let expected = r#""outcome":"not_applied","params":{"reason":"domain_literal"}"#;
        assert!(trace[0].contains(expected), "{trace:?}");
        assert_eq!(author(" a@void.test"), None);
    }

    /// DMC-006, REC-030, GEN-005, DMC-011: discovery with no record gives `none`, several
    /// records in RFC 7489 mode leave DMARC not applied, and a failed TXT question or a missing
    /// public suffix gives `temperror`, each with the author domain (the result part of STEP-134,
    /// STEP-149, DMR-068 and API-134).
    #[test]
    fn step_134_149_dmr_068_results_from_discovery() {
        let none = from_discovery(&void(), &Discovered::NoRecord, &position()).unwrap();
        assert_eq!(
            (none.outcome, &none.reason),
            (DmarcOutcome::None, &DmarcReason::NoRecord)
        );
        let trace = events(&none, Mode::Rfc9989);
        let expected = r#""outcome":"none","params":{"domain":{"text":"void.test","from":["sender"]},"reason":"no_record"}"#;
        assert!(trace[0].contains(expected), "{trace:?}");
        let several = from_discovery(&void(), &Discovered::SeveralRecords, &position()).unwrap();
        let reason = DmarcReason::NotApplied(NotApplied::SeveralRecords);
        assert_eq!(several.reason, reason);
        assert!(events(&several, Mode::Rfc7489)[0].contains(r#""reason":"several_records""#));
        let name = "_dmarc.void.test".to_owned();
        let failed = Discovered::Tempfail {
            name: name.clone(),
            cause: Failure::Dns(Some(b"timeout".to_vec())),
        };
        let temperror = from_discovery(&void(), &failed, &position()).unwrap();
        let reason = DmarcReason::TemporaryFailure {
            record_type: QuestionType::Txt,
            name: name.clone().into_bytes(),
            description: Some(b"timeout".to_vec()),
            limit: None,
        };
        assert_eq!(
            (temperror.outcome, &temperror.reason),
            (DmarcOutcome::Temperror, &reason)
        );
        let trace = events(&temperror, Mode::Rfc9989);
        let expected = r#""outcome":"temperror","params":{"domain":{"text":"void.test","from":["sender"]},"reason":"temporary_failure"},"cite":["RFC 9989 §5.3.5","RFC 7489 §6.6.2","RFC 9989 §5.3.6"]"#;
        assert!(trace[0].contains(expected), "{trace:?}");
        let over = Discovered::Tempfail {
            name: name.clone(),
            cause: Failure::Limited(Limit::AnswerSize),
        };
        let limited = from_discovery(&void(), &over, &position()).unwrap();
        let reason = DmarcReason::TemporaryFailure {
            record_type: QuestionType::Txt,
            name: name.into_bytes(),
            description: None,
            limit: Some(Limit::AnswerSize),
        };
        assert_eq!(limited.reason, reason);
        let described = Unavailable::Described(b"no list".to_vec());
        let missing = Discovered::SuffixUnavailable(described);
        let unavailable = from_discovery(&void(), &missing, &position()).unwrap();
        let reason = DmarcReason::SuffixUnavailable {
            domain: void(),
            description: Some(b"no list".to_vec()),
            limit: None,
        };
        assert_eq!(
            (unavailable.outcome, &unavailable.reason),
            (DmarcOutcome::Temperror, &reason)
        );
        assert!(
            events(&unavailable, Mode::Rfc7489)[0].contains(r#""reason":"suffix_unavailable""#)
        );
        let over = Discovered::SuffixUnavailable(Unavailable::Limited(Limit::AnswerSize));
        let limited = from_discovery(&void(), &over, &position()).unwrap();
        let reason = DmarcReason::SuffixUnavailable {
            domain: void(),
            description: None,
            limit: Some(Limit::AnswerSize),
        };
        assert_eq!(limited.reason, reason);
    }
}
