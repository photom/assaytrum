//! The policy tag and test mode of the record that applies (RFC 9989 §4.7,
//! §4.10.1, RFC 7489 §6.6.3, REC-032, DMC-007): `p` for the author domain's
//! own record; for a subdomain, `np` when it doesn't exist and the record
//! has a valid `np`, else `sp`, else `p`; and the rule of §4.10.1 for an
//! invalid policy tag (ADR 0023). Whether the author domain exists comes
//! from an A question, which the check asks only when `np` can change the
//! policy (ADR 0076). assaytrum computes no policy beyond naming the tag.

use super::codes::{DmarcCode, step};
use super::discovery::FROM_SENDER;
use super::record::{self, Mode, Policy, Record, Request, TestMode};
use crate::dns::QuestionType;
use crate::dns::codes::{Lookup, dns_data, record_lookup};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, EventKind, Limit, Value};

/// `dns.a`, the question whether the author domain exists, child 1 of `dmarc.policy`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const EXISTENCE: u64 = 1;

/// `dmarc.pct_ignored`, child 2 of `dmarc.policy` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const PCT_IGNORED: u64 = 2;

/// The name of a policy tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TagName {
    #[expect(clippy::min_ident_chars, reason = "the tag's name")]
    P,
    Sp,
    Np,
}

/// The rule that chose the policy, as the trace names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// The author domain's own record, which gives `p`.
    AuthorDomain,
    /// A subdomain that exists, or whose record has no `np` that applies.
    Subdomain,
    /// A subdomain that doesn't exist, whose record has a valid `np`.
    Nonexistent,
    /// The rule of RFC 9989 §4.10.1 for an invalid policy tag, which gives
    /// `none` when `rua` holds a valid URI.
    InvalidTag,
}

/// The answer to the question whether the author domain exists (ADR 0076).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Existence {
    /// Records, or none of that type: the name exists.
    Exists,
    /// The name doesn't exist (RFC 9989 §3.2.13).
    Absent,
    /// The question failed.
    Failed,
}

/// The policy that applies, or why none does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// The policy `policy`, from the tag `tag`, which is absent under the
    /// rule of §4.10.1, by the rule `rule`.
    Applied {
        tag: Option<TagName>,
        policy: Request,
        rule: Rule,
        test_mode: Option<TestMode>,
    },
    /// The question whether the author domain exists failed, and the result
    /// doesn't rest on its answer: an identifier aligned and passed, which
    /// gives `pass`, or alignment can't tell whether one did, which gives
    /// alignment's `temperror`. The result comes from alignment either way.
    Undetermined { test_mode: Option<TestMode> },
    /// The question whether the author domain exists failed, no identifier
    /// aligned and passed, and every organizational domain that alignment
    /// needed is known: `temperror` (GEN-005).
    Temperror,
    /// An invalid policy tag, and `rua` holds no valid URI: DMARC isn't
    /// applied (§4.10.1).
    NotApplied,
}

/// The policy of a record, before the answer to the existence question when
/// `np` can change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Prepared {
    /// The policy needs no question.
    Decided(Decision),
    /// The policy needs to know whether the author domain exists: the check
    /// asks for its A records (ADR 0076).
    Pending(Pending),
}

/// A policy that waits for the answer to the existence question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pending {
    /// The value of the valid `np`, for a domain that doesn't exist.
    nonexistent: Request,
    /// The tag and value for a domain that exists: `sp`, else `p`.
    existing: (TagName, Request),
    test_mode: Option<TestMode>,
}

/// The policy of `record`, found at the author domain when `at_author`, in
/// `mode`: decided, or waiting for the existence question when the record
/// was found above the author domain and has a valid `np`, which only RFC
/// 9989 mode reads (ADR 0076).
pub(crate) fn prepare(record: &Record, at_author: bool, mode: Mode) -> Prepared {
    let test_mode = record.test_mode;
    // A missing or invalid `p`, or an invalid `sp` or `np`, starts the rule
    // of §4.10.1 (ADR 0023). RFC 7489 mode has no `np`.
    let (Policy::Valid(policy), false, false) = (
        record.policy,
        record.subdomain_policy == Policy::Invalid,
        record.nonexistent_policy == Policy::Invalid,
    ) else {
        let decision = if record.rua.is_empty() {
            Decision::NotApplied
        } else {
            Decision::Applied {
                tag: None,
                policy: Request::None,
                rule: Rule::InvalidTag,
                test_mode,
            }
        };
        return Prepared::Decided(decision);
    };
    if at_author {
        return Prepared::Decided(Decision::Applied {
            tag: Some(TagName::P),
            policy,
            rule: Rule::AuthorDomain,
            test_mode,
        });
    }
    let existing = match record.subdomain_policy {
        Policy::Valid(subdomain) => (TagName::Sp, subdomain),
        Policy::Absent | Policy::Invalid => (TagName::P, policy),
    };
    match (mode, record.nonexistent_policy) {
        (Mode::Rfc9989, Policy::Valid(nonexistent)) => Prepared::Pending(Pending {
            nonexistent,
            existing,
            test_mode,
        }),
        _ => {
            let (tag, policy) = existing;
            Prepared::Decided(Decision::Applied {
                tag: Some(tag),
                policy,
                rule: Rule::Subdomain,
                test_mode,
            })
        }
    }
}

/// What alignment gave, as far as the policy needs it (ADR 0076): the
/// policy needs only these three cases, not the identifier or the
/// organizational domain that alignment's outcome carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Aligned {
    /// An identifier aligned and passed.
    Pass,
    /// No identifier aligned and passed.
    NoPass,
    /// An organizational domain that relaxed alignment needed is unknown, so
    /// alignment can't tell whether an identifier aligned (RFC 9989 §4.10.2).
    Unknown,
}

impl Pending {
    /// The policy with the answer to the existence question, and what alignment
    /// gave. A failed question leaves the tag undetermined unless the result
    /// rests on its answer, which only a message with no aligned pass does
    /// (ADR 0076).
    pub(crate) fn decide(self, existence: Existence, aligned: Aligned) -> Decision {
        let test_mode = self.test_mode;
        let (tag, policy, rule) = match existence {
            Existence::Absent => (TagName::Np, self.nonexistent, Rule::Nonexistent),
            Existence::Exists => (self.existing.0, self.existing.1, Rule::Subdomain),
            Existence::Failed if aligned == Aligned::NoPass => return Decision::Temperror,
            Existence::Failed => return Decision::Undetermined { test_mode },
        };
        Decision::Applied {
            tag: Some(tag),
            policy,
            rule,
            test_mode,
        }
    }
}

/// Records the `dmarc.policy` step of `decision` at `position`, for
/// `record`, read from `text` in `mode`, then the `dns.a` of the question
/// whether `author`, in lookup form, exists, when the check asked it, and a
/// `dmarc.pct_ignored` for a `pct` that reads as 100 (REC-032, DMC-007,
/// ADR 0023, ADR 0076).
pub(crate) fn policy_steps(
    recorder: &mut Recorder,
    position: &[u64],
    (text, record, mode): (&[u8], &Record, Mode),
    decision: Decision,
    (author, asked): (&str, Option<&Lookup<'_>>),
) {
    if !recorder.records() {
        return;
    }
    let mut params = Vec::new();
    let mut cite = vec![match mode {
        Mode::Rfc9989 => "RFC 9989 §4.10.1",
        Mode::Rfc7489 => "RFC 7489 §6.6.3",
    }];
    // The check refused the existence question, past `dns_question_count`,
    // so it has no lookup step, and the step names the limit (SAF-002).
    let refused = matches!(asked, Some(Lookup::Limited(Limit::DnsQuestionCount)));
    if refused {
        params.push((
            "limit",
            Value::Keyword(Limit::DnsQuestionCount.name().to_owned()),
        ));
    }
    // A policy step that leaves DMARC unapplied, or gives `temperror` or
    // `limit`, decides the result.
    let (outcome, deciding) = match decision {
        Decision::Applied {
            tag, policy, rule, ..
        } => {
            if let Some(tag) = tag {
                let name = tag_text(tag);
                params.push(("tag", Value::Keyword(name.to_owned())));
                if let Some(value) = record::valid_value(text, record, name.as_bytes()) {
                    params.push(("value", dns_data(value)));
                }
            }
            params.push(("policy", keyword(request_text(policy))));
            params.push(("rule", keyword(rule_text(rule))));
            match rule {
                Rule::Nonexistent => cite.push("RFC 9989 §3.2.13"),
                Rule::InvalidTag => invalid_tag_cite(mode, &mut cite),
                Rule::AuthorDomain | Rule::Subdomain => {}
            }
            ("applied", false)
        }
        Decision::Undetermined { .. } => {
            cite.push("RFC 9989 §5.3.6");
            ("undetermined", false)
        }
        Decision::Temperror if refused => ("limit", true),
        Decision::Temperror => {
            cite.push("RFC 9989 §5.3.6");
            ("temperror", true)
        }
        Decision::NotApplied => {
            params.push(("rule", keyword(rule_text(Rule::InvalidTag))));
            invalid_tag_cite(mode, &mut cite);
            ("not_applied", true)
        }
    };
    if let Some(test_mode) = record.test_mode {
        let name = match test_mode {
            TestMode::T => "t",
            TestMode::Pct => "pct",
        };
        params.push(("test_mode", keyword(name)));
        cite.push("RFC 9989 §4.7");
    }
    let code = &DmarcCode::Policy;
    recorder.record(&step(position, code, outcome, &params, &cite, deciding));
    record_existence(recorder, position, (author, asked), decision);
    if let Some(pct) = record::ignored_pct(text, record) {
        let params = [("pct", dns_data(pct))];
        let child = [position, &[PCT_IGNORED]].concat();
        recorder.record(&Step {
            position: &child,
            kind: EventKind::Fact,
            code: &DmarcCode::PctIgnored,
            outcome: None,
            params: &params,
            cite: &["RFC 9989 Appendix A.6"],
            decided: false,
        });
    }
}

/// Records the `dns.a` of the question whether `author`, in lookup form,
/// exists, under the `dmarc.policy` step at `position`, when the check asked
/// it: a refused question has no step (SAF-002). Its answer decided the
/// policy, unless the result didn't need it (ADR 0076).
fn record_existence(
    recorder: &mut Recorder,
    position: &[u64],
    (author, asked): (&str, Option<&Lookup<'_>>),
    decision: Decision,
) {
    let Some(lookup) = asked else {
        return;
    };
    if let Lookup::Limited(Limit::DnsQuestionCount) = lookup {
        return;
    }
    let needed = !matches!(decision, Decision::Undetermined { .. });
    let name = Data {
        bytes: author.as_bytes().to_vec(),
        from: FROM_SENDER,
    };
    let child = [position, &[EXISTENCE]].concat();
    record_lookup(recorder, &child, QuestionType::A, &name, lookup, needed);
}

/// Adds the cite of the rule of RFC 9989 §4.10.1 for an invalid policy tag,
/// which RFC 7489 mode follows too (ADR 0023).
fn invalid_tag_cite(mode: Mode, cite: &mut Vec<&'static str>) {
    if mode == Mode::Rfc7489 {
        cite.push("RFC 9989 §4.10.1");
    }
}

/// A keyword parameter.
fn keyword(text: &str) -> Value {
    Value::Keyword(text.to_owned())
}

/// The name of a policy tag as the trace records it.
fn tag_text(tag: TagName) -> &'static str {
    match tag {
        TagName::P => "p",
        TagName::Sp => "sp",
        TagName::Np => "np",
    }
}

/// A policy as the trace records it.
fn request_text(policy: Request) -> &'static str {
    match policy {
        Request::None => "none",
        Request::Quarantine => "quarantine",
        Request::Reject => "reject",
    }
}

/// A rule as the trace records it.
fn rule_text(rule: Rule) -> &'static str {
    match rule {
        Rule::AuthorDomain => "author_domain",
        Rule::Subdomain => "subdomain",
        Rule::Nonexistent => "nonexistent",
        Rule::InvalidTag => "invalid_tag",
    }
}

#[cfg(test)]
mod tests {
    use super::policy_steps;
    use super::{Aligned, Decision, Existence, Pending, Prepared, Rule, TagName, prepare};
    use crate::Level;
    use crate::dmarc::record::{Mode, Record, Request, TestMode, parse};
    use crate::dns::Answer;
    use crate::dns::codes::Lookup;
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};

    /// The record `text` in `mode`.
    fn record(text: &str, mode: Mode) -> Record {
        parse(text.as_bytes(), mode).unwrap()
    }

    /// The decision for `text` in `mode`, at the author domain or above it,
    /// which needs no existence question.
    fn decided(text: &str, at_author: bool, mode: Mode) -> Decision {
        match prepare(&record(text, mode), at_author, mode) {
            Prepared::Decided(decision) => decision,
            Prepared::Pending(pending) => panic!("{text}: {pending:?}"),
        }
    }

    /// The pending policy for `text` in RFC 9989 mode above the author
    /// domain.
    fn pending(text: &str) -> Pending {
        match prepare(&record(text, Mode::Rfc9989), false, Mode::Rfc9989) {
            Prepared::Pending(pending) => pending,
            Prepared::Decided(decision) => panic!("{text}: {decision:?}"),
        }
    }

    /// An applied policy.
    fn applied(tag: TagName, policy: Request, rule: Rule, test: Option<TestMode>) -> Decision {
        Decision::Applied {
            tag: Some(tag),
            policy,
            rule,
            test_mode: test,
        }
    }

    /// The policy `none` by the rule of §4.10.1.
    fn rule_none(test_mode: Option<TestMode>) -> Decision {
        Decision::Applied {
            tag: None,
            policy: Request::None,
            rule: Rule::InvalidTag,
            test_mode,
        }
    }

    /// RFC 9989 §4.10.1, REC-032, ADR 0023, ADR 0076: an invalid or missing
    /// policy tag gives `none` with a valid `rua`, and no DMARC without one,
    /// while the record's other tags keep their values, and asks no existence
    /// question (DMR-030 to DMR-034, DMR-040, DMR-051, DMR-052).
    #[test]
    fn dmr_030_to_034_and_040_invalid_policy_tags() {
        let bis = Mode::Rfc9989;
        let rua = "rua=mailto:dmarc@void.test";
        assert_eq!(decided("v=DMARC1", true, bis), Decision::NotApplied);
        assert_eq!(
            decided(&format!("v=DMARC1; {rua}"), true, bis),
            rule_none(None)
        );
        let sp = "v=DMARC1; p=reject; sp=bogus";
        assert_eq!(decided(sp, true, bis), Decision::NotApplied);
        assert_eq!(decided(&format!("{sp}; {rua}"), true, bis), rule_none(None));
        let np = format!("v=DMARC1; p=reject; np=bogus; {rua}");
        assert_eq!(decided(&np, true, bis), rule_none(None));
        let kept = format!("v=DMARC1; p=bogus; adkim=s; t=y; {rua}");
        assert_eq!(decided(&kept, true, bis), rule_none(Some(TestMode::T)));
        let no_uri = "v=DMARC1; p=bogus; rua=not a uri";
        assert_eq!(decided(no_uri, true, bis), Decision::NotApplied);
        let one = "v=DMARC1; p=bogus; rua=not a uri, mailto:dmarc@void.test";
        assert_eq!(decided(one, true, bis), rule_none(None));
        // `np` can't change the policy of a record with an invalid `p`.
        let invalid_p = format!("v=DMARC1; p=bogus; np=reject; {rua}");
        assert_eq!(decided(&invalid_p, false, bis), rule_none(None));
    }

    /// RFC 9989 §4.7 and §4.10.1, ADR 0076: the tag for a subdomain, and when
    /// the policy waits for the existence question (DMR-035, DMR-036,
    /// DMR-041, DMR-042, DMR-044, DMR-045).
    #[test]
    fn dmr_035_to_045_subdomains() {
        let bis = Mode::Rfc9989;
        let sp_none = applied(TagName::Sp, Request::None, Rule::Subdomain, None);
        assert_eq!(decided("v=DMARC1; p=reject; sp=none", false, bis), sp_none);
        let with_np = "v=DMARC1; p=reject; sp=quarantine; np=none";
        let np = applied(TagName::Np, Request::None, Rule::Nonexistent, None);
        assert_eq!(
            pending(with_np).decide(Existence::Absent, Aligned::NoPass),
            np
        );
        let sp = applied(TagName::Sp, Request::Quarantine, Rule::Subdomain, None);
        assert_eq!(
            pending(with_np).decide(Existence::Exists, Aligned::NoPass),
            sp
        );
        let only_p = "v=DMARC1; p=reject; np=none";
        let own_p = applied(TagName::P, Request::Reject, Rule::AuthorDomain, None);
        assert_eq!(decided(only_p, true, bis), own_p);
        let subdomain_p = applied(TagName::P, Request::Reject, Rule::Subdomain, None);
        assert_eq!(
            pending(only_p).decide(Existence::Exists, Aligned::NoPass),
            subdomain_p
        );
        assert_eq!(decided(with_np, false, Mode::Rfc7489), sp);
    }

    /// ADR 0076, GEN-005: a failed existence question gives `temperror`
    /// without an aligned pass, and an undetermined tag with one or when
    /// alignment can't tell (DMR-043, DMR-046, STEP-165).
    #[test]
    fn dmr_043_046_step_165_a_failed_existence_question() {
        let with_np = pending("v=DMARC1; p=reject; sp=quarantine; np=none");
        assert_eq!(
            with_np.decide(Existence::Failed, Aligned::NoPass),
            Decision::Temperror
        );
        let undetermined = Decision::Undetermined { test_mode: None };
        assert_eq!(
            with_np.decide(Existence::Failed, Aligned::Pass),
            undetermined
        );
        assert_eq!(
            with_np.decide(Existence::Failed, Aligned::Unknown),
            undetermined
        );
    }

    /// RFC 9989 §4.7, RFC 9989 Appendix A.6, DMC-007: test mode from `t=y`
    /// in RFC 9989 mode and from `pct=0` in RFC 7489 mode, and not from the
    /// other mode's tag (POL-001 to POL-005, POL-007 to POL-009).
    #[test]
    fn pol_001_to_009_test_mode() {
        let bis = Mode::Rfc9989;
        let older = Mode::Rfc7489;
        let cases = [
            ("v=DMARC1; p=reject; t=y", bis, true, Some(TestMode::T)),
            ("v=DMARC1; p=reject", bis, true, None),
            ("v=DMARC1; p=none; t=y", bis, true, Some(TestMode::T)),
            (
                "v=DMARC1; p=reject; sp=quarantine; t=y",
                bis,
                false,
                Some(TestMode::T),
            ),
            (
                "v=DMARC1; p=reject; pct=0",
                older,
                true,
                Some(TestMode::Pct),
            ),
            ("v=DMARC1; p=reject; pct=100", older, true, None),
            ("v=DMARC1; p=reject; pct=0", bis, true, None),
            ("v=DMARC1; p=reject; t=y", older, true, None),
        ];
        for (text, mode, at_author, expected) in cases {
            let Decision::Applied { test_mode, .. } = decided(text, at_author, mode) else {
                panic!("{text}");
            };
            assert_eq!(test_mode, expected, "{text} {mode:?}");
        }
    }

    /// The events of the policy steps of `text` in `mode`, with `decision`
    /// and, when the check asked, the author domain and the answer to the A
    /// question at it, below `[5,2,4]`.
    fn steps(text: &str, mode: Mode, decision: Decision, asked: Option<(&str, &Answer)>) -> Events {
        let record = record(text, mode);
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let (author, lookup) = match asked {
            Some((author, answer)) => (author, Some(Lookup::Answer(answer))),
            None => ("void.test", None),
        };
        let parts = (text.as_bytes(), &record, mode);
        let question = (author, lookup.as_ref());
        policy_steps(&mut recorder, &POLICY, parts, decision, question);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            if position.starts_with(&POLICY) {
                events.push((position, String::from_utf8(event.to_vec()).unwrap()));
            }
        }
        events
    }

    /// The position of `dmarc.policy` for the first author domain.
    const POLICY: [u64; 3] = [5, 2, 4];

    /// The events of a trace, by position.
    type Events = Vec<(Vec<u64>, String)>;

    /// The event at `[5,2,4]` and `tail`.
    fn at<'a>(events: &'a Events, tail: &[u64]) -> &'a str {
        let position = [POLICY.as_slice(), tail].concat();
        for (found, text) in events {
            if *found == position {
                return text;
            }
        }
        panic!("no event at {position:?} in {events:?}");
    }

    /// The `dmarc.policy` subtree of STEP-131, STEP-140 to STEP-144 and
    /// STEP-162: the step with its tag, value, policy, rule and test mode, the
    /// `dns.a` of the existence question at child 1, and `dmarc.pct_ignored`
    /// at child 2 (REC-032, DMC-007, ADR 0023, ADR 0076, POL-006). The rest of
    /// those scenarios, the result and the other steps, needs the evaluation.
    #[test]
    fn step_131_and_140_to_144_and_162_the_policy_subtree() {
        let bis = Mode::Rfc9989;
        let older = Mode::Rfc7489;
        let text = "v=DMARC1; p=reject";
        let decision = decided(text, false, bis);
        let events = steps(text, bis, decision, None);
        let expected = r#""code":"dmarc.policy","outcome":"applied","params":{"tag":"p","value":{"text":"reject","from":["dns"]},"policy":"reject","rule":"subdomain"},"cite":["RFC 9989 §4.10.1"]"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        assert_eq!(events.len(), 1);
        let text = "v=DMARC1; p=reject; p=none; rua=mailto:dmarc@void.test";
        let events = steps(text, bis, decided(text, true, bis), None);
        let expected = r#""outcome":"applied","params":{"policy":"none","rule":"invalid_tag"}"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        let text = "v=DMARC1";
        let events = steps(text, bis, decided(text, true, bis), None);
        let expected = r#""outcome":"not_applied","params":{"rule":"invalid_tag"}"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        let text = "v=DMARC1; p=reject; sp=quarantine; np=none";
        let gone = Answer::NameNotFound;
        let decision = pending(text).decide(Existence::Absent, Aligned::NoPass);
        let events = steps(text, bis, decision, Some(("gone.void.test", &gone)));
        let expected = r#""outcome":"applied","params":{"tag":"np","value":{"text":"none","from":["dns"]},"policy":"none","rule":"nonexistent"},"cite":["RFC 9989 §4.10.1","RFC 9989 §3.2.13"]"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        let expected = r#""code":"dns.a","outcome":"nxdomain","params":{"name":{"text":"gone.void.test","from":["sender"]}}"#;
        assert!(at(&events, &[1]).contains(expected), "{events:?}");
        let failure = Answer::TemporaryFailure(None);
        let decision = pending(text).decide(Existence::Failed, Aligned::Pass);
        let events = steps(text, bis, decision, Some(("sub.void.test", &failure)));
        let expected = r#""outcome":"undetermined","cite":["RFC 9989 §4.10.1","RFC 9989 §5.3.6"]"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        assert!(at(&events, &[1]).contains(r#""outcome":"tempfail""#));
        let decision = pending(text).decide(Existence::Failed, Aligned::NoPass);
        let events = steps(text, bis, decision, Some(("sub.void.test", &failure)));
        let expected = r#""outcome":"temperror","cite":["RFC 9989 §4.10.1","RFC 9989 §5.3.6"]"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        assert!(at(&events, &[1]).contains(r#""outcome":"tempfail""#));
        let text = "v=DMARC1; p=reject; pct=50";
        let events = steps(text, older, decided(text, true, older), None);
        let expected = r#""rule":"author_domain"},"cite":["RFC 7489 §6.6.3"]"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        let expected = r#""code":"dmarc.pct_ignored","params":{"pct":{"text":"50","from":["dns"]}},"cite":["RFC 9989 Appendix A.6"]"#;
        assert!(at(&events, &[2]).contains(expected), "{events:?}");
        let text = "v=DMARC1; p=reject; pct=0";
        let events = steps(text, older, decided(text, true, older), None);
        let expected = r#""rule":"author_domain","test_mode":"pct"},"cite":["RFC 7489 §6.6.3","RFC 9989 §4.7"]"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        assert_eq!(events.len(), 1);
        // RFC 7489 mode follows the rule of RFC 9989 §4.10.1 too (ADR 0023).
        let text = "v=DMARC1; p=bogus; rua=mailto:dmarc@void.test";
        let events = steps(text, older, decided(text, true, older), None);
        let expected = r#""rule":"invalid_tag"},"cite":["RFC 7489 §6.6.3","RFC 9989 §4.10.1"]"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
    }
}
