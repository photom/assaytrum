//! The DMARC result that the evaluation gives, and its steps: `dmarc` at the slot and
//! `dmarc.result` at child 2 (DMC-002, DMC-006, GEN-004).

use super::alignment::{Alignment, Outcome};
use super::author::{Found, Missing, Threats};
use super::codes::{DmarcCode, step};
use super::discovery::organizational::{OrgDomain, sender_data};
use super::discovery::rfc7489::Unavailable;
use super::discovery::{Discovered, Failure};
use super::policy::{Aligned, Decision, Existence, Pending, TagName};
use super::record::{Mode, Record, TestMode, published_values, valid_value};
use crate::address::same_name;
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{
    Data, DmarcOutcome, DmarcReason, DmarcResult, Domain, EventKind, FromThreat, Limit, NotApplied,
    Parties, PolicyTag, PolicyTagName, Position, PublishedPolicy, QuestionType, TestModeTag, Value,
};

/// What the From fields give the evaluation.
pub(crate) enum FromFields<'a> {
    /// No author domain: the result.
    Result(Box<DmarcResult>),
    /// The one author domain, for policy discovery, and its lookup form.
    Domain { domain: &'a Domain, lookup: &'a str },
}

/// What policy discovery gives the evaluation.
pub(crate) enum AfterDiscovery {
    /// No record applies: the result.
    Result(Box<DmarcResult>),
    /// The record that applies, at `_dmarc.` `at`, and its text.
    Found {
        at: String,
        text: Vec<u8>,
        record: Record,
    },
}

/// The result for From fields that give no author domain: a threat, or DMARC not applied,
/// at `position`; or the one author domain.
pub(crate) fn from_author<'a>(found: &'a Found, position: &Position) -> FromFields<'a> {
    let (outcome, reason) = match found {
        Found::One { domain, lookup } => return FromFields::Domain { domain, lookup },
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
    FromFields::Result(Box::new(unevaluated(None, outcome, reason, position)))
}

/// The result for policy discovery that found no record to apply for `author`, at `position`;
/// or the record that applies.
pub(crate) fn from_discovery(
    author: &Domain,
    ended: Discovered,
    position: &Position,
) -> AfterDiscovery {
    let (outcome, reason) = match ended {
        Discovered::Found { at, text, record } => {
            return AfterDiscovery::Found { at, text, record };
        }
        Discovered::NoRecord => (DmarcOutcome::None, DmarcReason::NoRecord),
        Discovered::SeveralRecords => (
            DmarcOutcome::NotApplied,
            DmarcReason::NotApplied(NotApplied::SeveralRecords),
        ),
        Discovered::SuffixUnavailable(unavailable) => (
            DmarcOutcome::Temperror,
            suffix_unavailable(author, &unavailable),
        ),
        Discovered::Tempfail { name, cause } => failed(QuestionType::Txt, &name, &cause),
    };
    let result = unevaluated(Some(author.clone()), outcome, reason, position);
    AfterDiscovery::Result(Box::new(result))
}

/// What the evaluation knows once a record applies to the author domain.
pub(crate) struct Applied<'a> {
    /// The author domain.
    pub(crate) author: &'a Domain,
    /// The record's text, as published.
    pub(crate) text: &'a [u8],
    /// The record that applies.
    pub(crate) record: &'a Record,
    /// What the policy tags decided, with the existence answer when they needed it.
    pub(crate) policy: Settled<'a>,
    /// The alignment of the authenticated identifiers.
    pub(crate) alignment: &'a Alignment,
}

/// The policy tags, settled: decided without the existence question, or waiting for it with
/// its answer now come (REC-032).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Settled<'a> {
    /// The policy needed no existence question.
    Decided(Decision),
    /// The policy waited for the existence question, and this is its answer.
    Answered(Pending, ExistenceAnswer<'a>),
}

/// The answer to the question whether the author domain exists (REC-032).
#[derive(Debug, Clone, Copy)]
pub(crate) enum ExistenceAnswer<'a> {
    /// Records, or none of that type.
    Exists,
    /// The name doesn't exist.
    Absent,
    /// The question at `name` failed, for `cause`.
    Failed { name: &'a str, cause: &'a Failure },
}

/// The result once a record applies, at `position`: `pass`, `fail`, `temperror`, or not
/// applied for a missing or invalid policy tag with no valid `rua` (RFC 9989 §5.3.5, §5.3.6,
/// REC-032). `None` while alignment waits for an organizational domain.
pub(crate) fn evaluated(applied: &Applied<'_>, position: &Position) -> Option<DmarcResult> {
    if let Settled::Decided(Decision::NotApplied) = applied.policy {
        // DMARC doesn't apply (RFC 9989 §4.10.1), so alignment and test mode don't count.
        let reason = DmarcReason::NotApplied(NotApplied::NoValidPolicy);
        let mut result = unevaluated(
            Some(applied.author.clone()),
            DmarcOutcome::NotApplied,
            reason,
            position,
        );
        result.published = published_policy(applied);
        return Some(result);
    }
    let outcome = applied.alignment.outcome()?;
    let alignments = applied.alignment.checked()?;
    let decision = decided(applied.policy, &outcome);
    let failure = match applied.policy {
        Settled::Answered(_, ExistenceAnswer::Failed { name, cause }) => Some((name, cause)),
        _ => None,
    };
    let (outcome, reason, rests_on_testing_keys) = match (decision, outcome, failure) {
        (
            _,
            Outcome::AlignedPass {
                first,
                testing_only,
            },
            _,
        ) => {
            let identifier = applied.alignment.identifier(first)?.result.clone();
            let reason = DmarcReason::AlignedPass { identifier };
            (DmarcOutcome::Pass, reason, testing_only)
        }
        // Only a failed existence question gives `Temperror` (ADR 0076).
        (Decision::Temperror, Outcome::NoAlignedPass, Some((name, cause))) => {
            let name = match name.strip_suffix('.') {
                Some(relative) => relative,
                None => name,
            };
            let (outcome, reason) = failed(QuestionType::A, name, cause);
            (outcome, reason, false)
        }
        (Decision::Temperror, Outcome::NoAlignedPass, None) => return None,
        (_, Outcome::NoAlignedPass, _) => (DmarcOutcome::Fail, DmarcReason::NoAlignedPass, false),
        (_, Outcome::Unfinished { first }, _) => {
            let result = applied.alignment.unfinished(first)?.result.clone();
            let reason = DmarcReason::UnfinishedResult { result };
            (DmarcOutcome::Temperror, reason, false)
        }
        (_, Outcome::Unknown(org), _) => {
            let (outcome, reason) = unknown_org(&org, applied)?;
            (outcome, reason, false)
        }
    };
    let test_mode = match applied.record.test_mode {
        Some(TestMode::T) => Some(TestModeTag::T),
        Some(TestMode::Pct) => Some(TestModeTag::Pct),
        None => None,
    };
    Some(DmarcResult {
        author_domain: Some(applied.author.clone()),
        outcome,
        reason,
        policy_tag: policy_tag(applied, decision),
        published: published_policy(applied),
        test_mode,
        rests_on_testing_keys,
        alignments,
        position: position.clone(),
    })
}

impl ExistenceAnswer<'_> {
    /// The answer, as the policy needs it.
    fn kind(&self) -> Existence {
        match self {
            ExistenceAnswer::Exists => Existence::Exists,
            ExistenceAnswer::Absent => Existence::Absent,
            ExistenceAnswer::Failed { .. } => Existence::Failed,
        }
    }
}

/// What the policy tags decide with alignment's `outcome`: the decision they settled on, or
/// the pending one with the answer to the existence question (ADR 0076). The result and the
/// `dmarc.policy` step both take it from here.
pub(crate) fn decided(policy: Settled<'_>, outcome: &Outcome) -> Decision {
    match policy {
        Settled::Decided(decision) => decision,
        Settled::Answered(pending, answer) => pending.decide(answer.kind(), aligned(outcome)),
    }
}

/// What alignment gave, as far as the policy needs it (ADR 0076).
fn aligned(outcome: &Outcome) -> Aligned {
    match outcome {
        Outcome::AlignedPass { .. } => Aligned::Pass,
        Outcome::NoAlignedPass => Aligned::NoPass,
        // A later check may find an aligned pass, so the result doesn't rest on the policy
        // (ADR 0134).
        Outcome::Unfinished { .. } | Outcome::Unknown(_) => Aligned::Unknown,
    }
}

/// Every policy tag of the record, as published (REC-032).
fn published_policy(applied: &Applied<'_>) -> PublishedPolicy {
    PublishedPolicy {
        p: published(applied, b"p"),
        sp: published(applied, b"sp"),
        np: published(applied, b"np"),
    }
}

/// The reason for an organizational domain that relaxed alignment needed and that is unknown
/// (RFC 9989 §4.10.2, DMC-011). A missing suffix names the domain as the input wrote it: the
/// author domain, or the first identifier with that domain (ADS-002, TRC-013).
fn unknown_org(org: &OrgDomain, applied: &Applied<'_>) -> Option<(DmarcOutcome, DmarcReason)> {
    let author = applied.author;
    let reason = match org {
        OrgDomain::Unknown { name, cause } => return Some(failed(QuestionType::Txt, name, cause)),
        OrgDomain::SuffixUnavailable {
            domain,
            unavailable,
        } => {
            if is_author(author, domain) {
                suffix_unavailable(author, unavailable)
            } else {
                let written = applied.alignment.written_of(domain)?.clone();
                let lookup = Some(domain.clone());
                suffix_unavailable(&Domain { written, lookup }, unavailable)
            }
        }
        OrgDomain::Found(_) => return None,
    };
    Some((DmarcOutcome::Temperror, reason))
}

/// The outcome and reason for a question of `record_type` at `name` that failed with
/// `cause`: `permerror` when the check refused it, past `dns_question_count` (SAF-002), and
/// otherwise `temperror` (GEN-005).
fn failed(record_type: QuestionType, name: &str, cause: &Failure) -> (DmarcOutcome, DmarcReason) {
    match cause {
        Failure::Limited(Limit::DnsQuestionCount) => (
            DmarcOutcome::Permerror,
            DmarcReason::Limit(Limit::DnsQuestionCount),
        ),
        Failure::Dns(_) | Failure::Limited(_) => (
            DmarcOutcome::Temperror,
            temporary_failure(record_type, name, cause),
        ),
    }
}

/// Whether `domain`, in lookup form without a final dot, is the author domain (ADS-003).
fn is_author(author: &Domain, domain: &str) -> bool {
    same_name(author.lookup.as_deref(), Some(domain))
}

/// The policy tag that applied, with its value as published (DMC-006, REC-032).
fn policy_tag(applied: &Applied<'_>, decision: Decision) -> PolicyTag {
    match decision {
        Decision::Applied { tag: Some(tag), .. } => {
            let (name, text): (_, &[u8]) = match tag {
                TagName::P => (PolicyTagName::P, b"p"),
                TagName::Sp => (PolicyTagName::Sp, b"sp"),
                TagName::Np => (PolicyTagName::Np, b"np"),
            };
            match valid_value(applied.text, applied.record, text) {
                Some(value) => PolicyTag::Applied {
                    tag: name,
                    value: dns_data(value),
                },
                None => PolicyTag::NoPolicy,
            }
        }
        Decision::Applied { tag: None, .. } => PolicyTag::InvalidTag,
        Decision::Undetermined { .. } | Decision::Temperror => PolicyTag::Undetermined,
        Decision::NotApplied => PolicyTag::NoPolicy,
    }
}

/// The value of the policy tag `name` as published, if the record has it.
fn published(applied: &Applied<'_>, name: &[u8]) -> Vec<Data> {
    let mut values = Vec::new();
    for value in published_values(applied.text, applied.record, name) {
        values.push(dns_data(value));
    }
    values
}

/// `bytes`, as a DNS publisher wrote them.
fn dns_data(bytes: &[u8]) -> Data {
    let from = Parties {
        caller: false,
        dns: true,
        sender: false,
    };
    Data {
        bytes: bytes.to_vec(),
        from,
    }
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

/// `dmarc.author`, child 1 of the `dmarc` slot ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
pub(crate) const AUTHOR: u64 = 1;

/// `dmarc.result`, child 2 of the `dmarc` slot ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
pub(crate) const RESULT: u64 = 2;

/// `dmarc.discovery`, child 1 of `dmarc.result` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
pub(crate) const DISCOVERY: u64 = 1;

/// `dmarc.record`, child 2 of `dmarc.result`, when discovery found a record
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
pub(crate) const RECORD: u64 = 2;

/// `dmarc.alignment`, child 3 of `dmarc.result`, when alignment ran ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
pub(crate) const ALIGNMENT: u64 = 3;

/// `dmarc.policy`, child 4 of `dmarc.result`, when discovery found a record
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
pub(crate) const POLICY: u64 = 4;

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
    if let DmarcReason::AlignedPass { identifier } = &result.reason {
        params.push(("identifier", Value::Position(identifier.clone())));
    }
    if let DmarcReason::UnfinishedResult { result } = &result.reason {
        params.push(("result", Value::Position(result.clone())));
    }
    if let DmarcReason::Limit(limit) = &result.reason {
        params.push(("limit", Value::Keyword(limit.name().to_owned())));
    }
    if result.outcome == DmarcOutcome::Pass {
        let testing = Value::Boolean(result.rests_on_testing_keys);
        params.push(("testing_keys", testing));
    }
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
            p: Vec::new(),
            sp: Vec::new(),
            np: Vec::new(),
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
        DmarcReason::UnfinishedResult { .. } => "unfinished_result",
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
    use super::{
        AfterDiscovery, Applied, ExistenceAnswer, FromFields, Settled, dns_data, evaluated,
        from_author, from_discovery, record_result,
    };
    use crate::address::header::ListLimits;
    use crate::dmarc::alignment::{Alignment, Candidates, Identifier, Kind};
    use crate::dmarc::author::Author;
    use crate::dmarc::discovery::FROM_SENDER;
    use crate::dmarc::discovery::rfc7489::{SuffixLookup, Unavailable};
    use crate::dmarc::discovery::{Discovered, Failure};
    use crate::dmarc::policy::{Existence, Prepared, prepare};
    use crate::dmarc::record::Mode;
    use crate::dmarc::record::parse;
    use crate::dns::Answer;
    use crate::dns::codes::Lookup;
    use crate::trace::recorder::Recorder;
    use crate::trace::split_records;
    use crate::{
        AlignmentMode, AlignmentStatus, PolicyTag, PolicyTagName, SuffixAnswer, TestModeTag,
    };
    use crate::{
        Data, DmarcOutcome, DmarcReason, DmarcResult, Domain, FromThreat, Level, Limit, NotApplied,
        Position, QuestionType,
    };

    /// The answer to a TXT question of a tree walk: the record
    /// `v=DMARC1; p=reject` at `_dmarc.void.test`, no records at
    /// `_dmarc.sub.void.test` and `_dmarc.test`, and a temporary failure
    /// elsewhere.
    fn walk_answer(name: &str) -> Answer {
        match name {
            "_dmarc.void.test" => Answer::Records(vec![crate::dns::Record::Txt(vec![
                b"v=DMARC1; p=reject".to_vec(),
            ])]),
            "_dmarc.sub.void.test" | "_dmarc.test" => Answer::NoRecords,
            _ => Answer::TemporaryFailure(None),
        }
    }

    /// The public suffix answer for `domain`: one label for `mail.void.test`, and none
    /// available elsewhere.
    fn suffix_answer(domain: &str) -> SuffixAnswer {
        if domain == "mail.void.test" {
            SuffixAnswer::Suffix {
                labels: 1,
                list: None,
            }
        } else {
            SuffixAnswer::Unavailable(None)
        }
    }

    /// The position of `dmarc.result`.
    fn position() -> Position {
        Position { path: vec![5, 2] }
    }

    /// The result for the From field value `value`, or the author domain as written and its
    /// lookup form.
    fn author(value: &str) -> Result<DmarcResult, (Vec<u8>, String)> {
        let limits = ListLimits {
            comment_depth: 16,
            mailbox_count: 64,
            address_size: 1024,
        };
        let values = [value.as_bytes()];
        let found = Author::read(&values, None, &limits);
        match from_author(found.found(), &position()) {
            FromFields::Result(result) => Ok(*result),
            FromFields::Domain { domain, lookup } => {
                Err((domain.written.bytes.clone(), lookup.to_owned()))
            }
        }
    }

    /// The result for `ended` at the author domain `void.test`, where no record applies.
    fn discovered(ended: Discovered) -> DmarcResult {
        match from_discovery(&void(), ended, &position()) {
            AfterDiscovery::Result(result) => *result,
            AfterDiscovery::Found { at, .. } => panic!("{at}"),
        }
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

    /// RFC 9989 §4.10.1: discovery that found the record that applies hands it on, with where
    /// it was found and its text, instead of a result (the result part of STEP-131).
    #[test]
    fn step_131_discovery_hands_on_the_record() {
        let (text, record) = (
            b"v=DMARC1; p=reject",
            parse(b"v=DMARC1; p=reject", Mode::Rfc9989),
        );
        let (at, text, record) = ("void.test".to_owned(), text.to_vec(), record.unwrap());
        let found = Discovered::Found {
            at: at.clone(),
            text: text.clone(),
            record: record.clone(),
        };
        let AfterDiscovery::Found {
            at: kept,
            text: read,
            record: parsed,
        } = from_discovery(&void(), found, &position())
        else {
            panic!("no record");
        };
        assert_eq!((kept, read, parsed), (at, text, record));
    }

    /// RFC 9989 §11.5, DMC-002, ADR 0075: From fields that give no author domain end DMARC as a
    /// threat or not applied, with no domain, no policy and no child of `dmarc.result`
    /// (the result part of STEP-146 and STEP-147).
    #[test]
    fn step_146_147_results_from_the_from_fields() {
        let one = author(" a@VOID.test").unwrap_err();
        assert_eq!(one, (b"VOID.test".to_vec(), "VOID.test".to_owned()));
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
        assert!(author(" a@void.test").is_err());
    }

    /// DMC-006, REC-030, GEN-005, DMC-011: discovery with no record gives `none`, several
    /// records in RFC 7489 mode leave DMARC not applied, and a failed TXT question or a missing
    /// public suffix gives `temperror`, each with the author domain (the result part of STEP-134,
    /// STEP-149, DMR-068 and API-134).
    #[test]
    fn step_134_149_dmr_068_results_from_discovery() {
        let none = discovered(Discovered::NoRecord);
        assert_eq!(
            (none.outcome, &none.reason),
            (DmarcOutcome::None, &DmarcReason::NoRecord)
        );
        let trace = events(&none, Mode::Rfc9989);
        let expected = r#""outcome":"none","params":{"domain":{"text":"void.test","from":["sender"]},"reason":"no_record"}"#;
        assert!(trace[0].contains(expected), "{trace:?}");
        let several = discovered(Discovered::SeveralRecords);
        let reason = DmarcReason::NotApplied(NotApplied::SeveralRecords);
        assert_eq!(several.reason, reason);
        assert!(events(&several, Mode::Rfc7489)[0].contains(r#""reason":"several_records""#));
        let name = "_dmarc.void.test".to_owned();
        let failed = Discovered::Tempfail {
            name: name.clone(),
            cause: Failure::Dns(Some(b"timeout".to_vec())),
        };
        let temperror = discovered(failed);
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
        let limited = discovered(over);
        let reason = DmarcReason::TemporaryFailure {
            record_type: QuestionType::Txt,
            name: name.into_bytes(),
            description: None,
            limit: Some(Limit::AnswerSize),
        };
        assert_eq!(limited.reason, reason);
        let described = Unavailable::Described(b"no list".to_vec());
        let missing = Discovered::SuffixUnavailable(described);
        let unavailable = discovered(missing);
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
        let limited = discovered(over);
        let reason = DmarcReason::SuffixUnavailable {
            domain: void(),
            description: None,
            limit: Some(Limit::AnswerSize),
        };
        assert_eq!(limited.reason, reason);
    }

    /// What a record gives once it applies to `author`, for `identifiers` that pass: the record
    /// `text` in `mode`, found at the author domain when `at_author`, and how the A question at
    /// the author domain ended when the policy waits for it.
    fn applied(
        author: &str,
        (text, mode, at_author): (&str, Mode, bool),
        identifiers: Vec<Identifier>,
        existence: Option<Existence>,
    ) -> DmarcResult {
        let record = parse(text.as_bytes(), mode).unwrap();
        let candidates = Candidates::passed(identifiers);
        let mut alignment = Alignment::start(author, candidates, &record, mode);
        loop {
            let mut asked = Vec::new();
            for domain in alignment.suffix_questions() {
                asked.push(domain.to_owned());
            }
            if asked.is_empty() {
                break;
            }
            for domain in asked {
                let answer = suffix_answer(&domain);
                alignment.answer_suffix(&domain, &SuffixLookup::Answer(&answer), true);
            }
        }
        let recorder = Recorder::new(Level::Full, None, 1 << 20);
        loop {
            let names = alignment.questions();
            if names.is_empty() {
                break;
            }
            for name in names {
                let answer = walk_answer(&name);
                alignment.answer(&name, &Lookup::Answer(&answer), &recorder);
            }
        }
        let cause = Failure::Dns(None);
        let answer = match existence {
            Some(Existence::Exists) => ExistenceAnswer::Exists,
            Some(Existence::Absent) => ExistenceAnswer::Absent,
            Some(Existence::Failed) => ExistenceAnswer::Failed {
                name: author,
                cause: &cause,
            },
            None => ExistenceAnswer::Exists,
        };
        let policy = match prepare(&record, at_author, mode) {
            Prepared::Decided(decision) => Settled::Decided(decision),
            Prepared::Pending(pending) => Settled::Answered(pending, answer),
        };
        let domain = Domain {
            written: Data {
                bytes: author.as_bytes().to_vec(),
                from: FROM_SENDER,
            },
            lookup: Some(author.to_owned()),
        };
        let parts = Applied {
            author: &domain,
            text: text.as_bytes(),
            record: &record,
            policy,
            alignment: &alignment,
        };
        evaluated(&parts, &position()).unwrap()
    }

    /// A DKIM identifier at `[3,place]`, from a key with `t=y` when `testing`.
    fn dkim(domain: &str, place: u64, testing: bool) -> Identifier {
        Identifier {
            kind: Kind::Dkim { testing },
            domain: domain.to_owned(),
            written: Data {
                bytes: domain.as_bytes().to_vec(),
                from: FROM_SENDER,
            },
            result: Position {
                path: vec![3, place],
            },
        }
    }

    /// RFC 9989 §5.3.5, DMC-005 to DMC-008, REC-032: a record that applies gives `pass` with the
    /// first aligned identifier, `fail` when none aligned, the policy tag with its published
    /// value, every policy tag as published, test mode, and each identifier with its status
    /// (the result part of STEP-130, POL-001 and POL-023).
    #[test]
    fn step_130_pol_001_pass_and_fail() {
        let bis = ("v=DMARC1; p=reject; sp=quarantine", Mode::Rfc9989, true);
        let pass = applied("void.test", bis, vec![dkim("void.test", 1, false)], None);
        let identifier = Position { path: vec![3, 1] };
        assert_eq!(pass.outcome, DmarcOutcome::Pass);
        assert_eq!(pass.reason, DmarcReason::AlignedPass { identifier });
        let reject = PolicyTag::Applied {
            tag: PolicyTagName::P,
            value: dns_data(b"reject"),
        };
        assert_eq!(pass.policy_tag, reject);
        assert_eq!(pass.published.sp, [dns_data(b"quarantine")]);
        assert!(pass.published.np.is_empty() && pass.test_mode.is_none());
        assert_eq!(pass.alignments[0].status, AlignmentStatus::Aligned);
        assert_eq!(pass.alignments[0].mode, AlignmentMode::Relaxed);
        let trace = events(&pass, Mode::Rfc9989);
        let expected = r#""outcome":"pass","params":{"domain":{"text":"void.test","from":["sender"]},"reason":"aligned_pass","identifier":[3,1],"testing_keys":false}"#;
        assert!(trace[0].contains(expected), "{trace:?}");
        let testing = applied("void.test", bis, vec![dkim("void.test", 1, true)], None);
        assert!(testing.rests_on_testing_keys);
        let strict = ("v=DMARC1; p=reject; adkim=s; t=y", Mode::Rfc9989, true);
        let fail = applied(
            "void.test",
            strict,
            vec![dkim("mail.void.test", 1, false)],
            None,
        );
        assert_eq!(
            (fail.outcome, &fail.reason),
            (DmarcOutcome::Fail, &DmarcReason::NoAlignedPass)
        );
        assert_eq!(fail.alignments[0].status, AlignmentStatus::NotAligned);
        assert_eq!(fail.alignments[0].mode, AlignmentMode::Strict);
        assert_eq!(fail.test_mode, Some(TestModeTag::T));
        assert!(events(&fail, Mode::Rfc9989)[0].contains(r#""reason":"no_aligned_pass"}"#));
    }

    /// RFC 9989 §4.10.1, §5.3.5, REC-032, ADR 0023, ADR 0024, ADR 0076: an invalid policy tag
    /// gives the policy `none` with a valid `rua`, so the result `fail` names the tag
    /// `InvalidTag`, and leaves DMARC not applied without one, with the tags as published but no
    /// test mode and no alignment; a repeated tag lists every copy; a failed A question gives
    /// `pass` with the tag undetermined after an aligned pass (the result part of STEP-141,
    /// STEP-143, DMR-015, DMR-030, DMR-033, DMR-046 and DMR-106).
    #[test]
    fn step_141_143_dmr_015_030_106_invalid_tags_and_not_applied() {
        let invalid = (
            "v=DMARC1; p=reject; sp=bogus; rua=mailto:dmarc@void.test",
            Mode::Rfc9989,
            true,
        );
        let none = applied("void.test", invalid, vec![], None);
        assert_eq!(
            (none.outcome, none.policy_tag.clone()),
            (DmarcOutcome::Fail, PolicyTag::InvalidTag)
        );
        assert_eq!(none.published.p, [dns_data(b"reject")]);
        assert_eq!(none.published.sp, [dns_data(b"bogus")]);
        let twice = (
            "v=DMARC1; p=reject; p=none; rua=mailto:dmarc@void.test",
            Mode::Rfc9989,
            true,
        );
        let repeated = applied("void.test", twice, vec![], None);
        assert_eq!(
            repeated.published.p,
            [dns_data(b"reject"), dns_data(b"none")]
        );
        let bare = applied("void.test", ("v=DMARC1", Mode::Rfc9989, true), vec![], None);
        let reason = DmarcReason::NotApplied(NotApplied::NoValidPolicy);
        assert_eq!(
            (bare.outcome, &bare.reason),
            (DmarcOutcome::NotApplied, &reason)
        );
        assert_eq!(bare.policy_tag, PolicyTag::NoPolicy);
        let bogus = ("v=DMARC1; p=bogus; t=y", Mode::Rfc9989, true);
        let signed = vec![dkim("void.test", 1, false)];
        let ignored = applied("void.test", bogus, signed, None);
        assert_eq!(ignored.outcome, DmarcOutcome::NotApplied);
        assert_eq!(ignored.published.p, [dns_data(b"bogus")]);
        assert_eq!((ignored.test_mode, ignored.alignments.len()), (None, 0));
        let np = ("v=DMARC1; p=reject; np=reject", Mode::Rfc9989, false);
        let aligned = vec![dkim("sub.void.test", 1, false)];
        let undetermined = applied("sub.void.test", np, aligned, Some(Existence::Failed));
        assert_eq!(undetermined.outcome, DmarcOutcome::Pass);
        assert_eq!(undetermined.policy_tag, PolicyTag::Undetermined);
    }

    /// RFC 9989 §5.3.6, §4.10.2, RFC 7489 §3.2, REC-032, DMC-011, ADS-002, ADR 0076: a failed A
    /// question gives `temperror` with no aligned pass; an unknown organizational domain gives
    /// `temperror`, naming a missing suffix as the input wrote the domain; and with both the A
    /// question and alignment unknown, alignment gives the reason (the result part of STEP-162,
    /// STEP-165, DMR-043, DMR-098 and DMR-107).
    #[test]
    fn step_162_165_dmr_043_098_107_temperror() {
        let np = ("v=DMARC1; p=reject; np=reject", Mode::Rfc9989, false);
        let failed = Some(Existence::Failed);
        let temperror = applied("sub.void.test", np, vec![], failed);
        let reason = DmarcReason::TemporaryFailure {
            record_type: QuestionType::A,
            name: b"sub.void.test".to_vec(),
            description: None,
            limit: None,
        };
        assert_eq!(
            (temperror.outcome, &temperror.reason),
            (DmarcOutcome::Temperror, &reason)
        );
        assert_eq!(temperror.policy_tag, PolicyTag::Undetermined);
        let older = ("v=DMARC1; p=reject", Mode::Rfc7489, true);
        let unknown = applied(
            "mail.void.test",
            older,
            vec![dkim("void.test", 1, false)],
            None,
        );
        let reason = DmarcReason::SuffixUnavailable {
            domain: Domain {
                written: Data {
                    bytes: b"void.test".to_vec(),
                    from: FROM_SENDER,
                },
                lookup: Some("void.test".to_owned()),
            },
            description: None,
            limit: None,
        };
        assert_eq!(
            (unknown.outcome, &unknown.reason),
            (DmarcOutcome::Temperror, &reason)
        );
        assert_eq!(unknown.alignments[0].status, AlignmentStatus::Unknown);
        let mut upper = dkim("x.void.test", 1, false);
        upper.written.bytes = b"X.void.test".to_vec();
        let found = applied("mail.void.test", older, vec![upper], None);
        let DmarcReason::SuffixUnavailable { domain, .. } = found.reason else {
            panic!("{found:?}");
        };
        assert_eq!(domain.written.bytes, b"X.void.test");
        assert_eq!(domain.lookup.as_deref(), Some("x.void.test"));
        let walks = vec![dkim("mail.void.test", 1, false)];
        let both = applied("sub.void.test", np, walks, failed);
        let DmarcReason::TemporaryFailure {
            record_type, name, ..
        } = both.reason
        else {
            panic!("{both:?}");
        };
        assert_eq!(
            (record_type, name),
            (QuestionType::Txt, b"_dmarc.mail.void.test".to_vec())
        );
        assert_eq!(both.policy_tag, PolicyTag::Undetermined);
        assert_eq!(both.alignments[0].status, AlignmentStatus::Unknown);
    }
}
