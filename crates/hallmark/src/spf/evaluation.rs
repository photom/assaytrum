//! The evaluation of one SPF identity: `check_host()` from the identity
//! (RFC 7208 §4), with its trace steps. The record lookup and the terms come
//! in the next changes.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the check comes in a later change")
)]

use super::codes::SpfCode;
use super::{SpfIdentity, SpfOutcome, SpfReason, SpfResult};
use crate::dns::QuestionType;
use crate::idna::facts::RuleFacts;
use crate::idna::lookup::NoLookupForm;
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, Domain, EventKind, Position, Value};
use std::net::IpAddr;

/// One identity to check: `<ip>`, and `<sender>` as its local part and its
/// `<domain>` (RFC 7208 §4.1, ADS-023).
pub(crate) struct Identity {
    /// HELO or MAIL FROM.
    pub(crate) kind: SpfIdentity,
    /// The SMTP client's address.
    pub(crate) client: IpAddr,
    /// The local part as written, or `postmaster` (RFC 7208 §4.3).
    pub(crate) local: Vec<u8>,
    /// The `<domain>`, or the domain and the rule it broke when it has no
    /// lookup form, as [`Domain::new`] gives them.
    pub(crate) domain: Result<Domain, (Domain, NoLookupForm)>,
}

/// The `spf::Evaluation` of one identity.
pub(crate) struct Evaluation {
    #[cfg_attr(
        test,
        expect(dead_code, reason = "the record lookup reads it in the next change")
    )]
    subject: Subject,
    state: State,
}

/// What the evaluation checks, fixed when it starts.
struct Subject {
    kind: SpfIdentity,
    client: IpAddr,
    /// The local part of `<sender>`, for the identity step.
    local: Vec<u8>,
    domain: Domain,
}

/// Where the evaluation stands.
enum State {
    /// It waits for the TXT answer at this name, the lookup form of
    /// `<domain>` (RFC 7208 §4.4).
    Lookup(String),
    /// The result.
    Done(SpfResult),
}

impl Evaluation {
    /// Starts `check_host()` for `identity` (RFC 7208 §4.3). A `<domain>`
    /// without a lookup form, or with a single label, gives `none` at once.
    pub(crate) fn start(identity: Identity, recorder: &mut Recorder) -> Evaluation {
        let Identity {
            kind,
            client,
            local,
            domain,
        } = identity;
        let (domain, broken) = match domain {
            Ok(domain) => (domain, None),
            Err((domain, rule)) => (domain, Some(rule)),
        };
        let subject = Subject {
            kind,
            client,
            local,
            domain,
        };
        let state = match (&subject.domain.lookup, broken) {
            (Some(name), None) if name.trim_end_matches('.').contains('.') => {
                State::Lookup(name.clone())
            }
            (_, rule) => State::Done(subject.invalid(rule, recorder)),
        };
        Evaluation { subject, state }
    }

    /// The question the evaluation waits for, by type and name.
    pub(crate) fn question(&self) -> Option<(QuestionType, &str)> {
        match &self.state {
            State::Lookup(name) => Some((QuestionType::Txt, name)),
            State::Done(_) => None,
        }
    }

    /// The result, once there is one.
    pub(crate) fn result(&self) -> Option<&SpfResult> {
        match &self.state {
            State::Done(result) => Some(result),
            State::Lookup(_) => None,
        }
    }
}

impl Subject {
    /// Ends with `none` for a `<domain>` that fails initial processing: the
    /// rule it broke, or `single_label` (RFC 7208 §4.3, ADS-004), which cites
    /// §2.3 on HELO: only the outermost `check_host()` gets here so far.
    fn invalid(&self, broken: Option<NoLookupForm>, recorder: &mut Recorder) -> SpfResult {
        if !recorder.records() {
            return self.finish(SpfOutcome::None, SpfReason::NoValidDomain, recorder);
        }
        let mut cites = vec!["RFC 7208 §4.3"];
        let mut params = Vec::new();
        match broken {
            Some(rule) => {
                let facts = rule.facts();
                rule_params(&facts, &mut params);
                cites.extend_from_slice(facts.cites);
            }
            None => {
                params.push(("rule", Value::Keyword("single_label".to_owned())));
                if self.kind == SpfIdentity::Helo {
                    cites.push("RFC 7208 §2.3");
                }
            }
        }
        let position = [self.slot(), 1, 1];
        let invalid_step = step(&position, &SpfCode::DomainInvalid, "none", &params, &cites);
        recorder.record(&Step {
            decided: true,
            ..invalid_step
        });
        self.finish(SpfOutcome::None, SpfReason::NoValidDomain, recorder)
    }

    /// The result: records the outermost `check_host()` step, then the
    /// identity's step.
    fn finish(&self, outcome: SpfOutcome, reason: SpfReason, recorder: &mut Recorder) -> SpfResult {
        let slot = self.slot();
        let keyword = outcome_keyword(outcome);
        if recorder.records() {
            let params = [("domain", Value::Data(self.domain_data()))];
            let position = [slot, 1];
            let cite = ["RFC 7208 §4"];
            let check_host = step(&position, &SpfCode::CheckHost, keyword, &params, &cite);
            recorder.record(&Step {
                decided: true,
                ..check_host
            });
            let (code, cite) = match self.kind {
                SpfIdentity::Helo => (&SpfCode::Helo, "RFC 7208 §2.3"),
                SpfIdentity::MailFrom => (&SpfCode::MailFrom, "RFC 7208 §2.4"),
            };
            let params = [
                ("ip", Value::Address(self.client)),
                ("sender", Value::Data(self.sender())),
                ("domain", Value::Data(self.domain_data())),
            ];
            let position = [slot];
            recorder.record(&step(&position, code, keyword, &params, &[cite]));
        }
        SpfResult {
            identity: self.kind,
            domain: self.domain.clone(),
            outcome,
            reason,
            explanation: None,
            position: Position { path: vec![slot] },
        }
    }

    /// `<domain>` as check_host() uses it: the lookup form, or the name as
    /// written when it has none (ADS-002, ADS-023).
    fn domain_data(&self) -> Data {
        let bytes = match &self.domain.lookup {
            Some(name) => name.as_bytes().to_vec(),
            None => self.domain.written.bytes.clone(),
        };
        Data {
            bytes,
            from: self.domain.written.from,
        }
    }

    /// `<sender>` (ADS-023), with the parties of `<domain>`: the trace has no
    /// party for the `postmaster` that hallmark puts in (RFC 7208 §4.3).
    fn sender(&self) -> Data {
        let domain = self.domain_data();
        let bytes = [self.local.as_slice(), b"@", &domain.bytes].concat();
        Data { bytes, ..domain }
    }

    /// The identity's slot under the root (Trace codes, Slots under the root).
    fn slot(&self) -> u64 {
        match self.kind {
            SpfIdentity::Helo => 1,
            SpfIdentity::MailFrom => 2,
        }
    }
}

/// A fact step of `code` at `position`, which doesn't decide its parent.
fn step<'a>(
    position: &'a [u64],
    code: &'static SpfCode,
    outcome: &'static str,
    params: &'a [(&'static str, Value)],
    cite: &'a [&'static str],
) -> Step<'a> {
    Step {
        position,
        kind: EventKind::Fact,
        code,
        outcome: Some(outcome),
        params,
        cite,
        decided: false,
    }
}

/// The parameters of a broken domain name rule: `rule`, and `label` and
/// `code_point` when the rule names them (Trace codes, Domain name rules).
fn rule_params(facts: &RuleFacts, params: &mut Vec<(&'static str, Value)>) {
    params.push(("rule", Value::Keyword(facts.keyword.to_owned())));
    if let Some(label) = facts.label {
        params.push(("label", Value::Count(wide(label))));
    }
    if let Some(code_point) = facts.code_point {
        params.push(("code_point", Value::Count(u64::from(code_point))));
    }
}

/// The outcome keyword of an SPF result (RFC 7208 §2.6).
fn outcome_keyword(outcome: SpfOutcome) -> &'static str {
    match outcome {
        SpfOutcome::None => "none",
        SpfOutcome::Neutral => "neutral",
        SpfOutcome::Pass => "pass",
        SpfOutcome::Fail => "fail",
        SpfOutcome::Softfail => "softfail",
        SpfOutcome::Temperror => "temperror",
        SpfOutcome::Permerror => "permerror",
    }
}

/// A count as the trace writes it.
fn wide(count: usize) -> u64 {
    crate::trace::wide(count)
}

#[cfg(test)]
mod tests {
    use super::{Evaluation, Identity};
    use crate::dns::QuestionType;
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Domain, Level, Parties, SpfIdentity, SpfOutcome, SpfReason, SpfResult};

    /// The sender as the party that controls envelope values.
    const SENDER: Parties = Parties {
        caller: false,
        dns: false,
        sender: true,
    };

    /// The identity `kind` with `local@domain` from the client 192.0.2.1.
    fn identity(kind: SpfIdentity, local: &str, domain: &str) -> Identity {
        Identity {
            kind,
            client: "192.0.2.1".parse().unwrap(),
            local: local.as_bytes().to_vec(),
            domain: Domain::new(domain.as_bytes(), domain, SENDER),
        }
    }

    /// Starts the evaluation at the full level, and gives the evaluation and
    /// each event by its position.
    fn run(identity: Identity) -> (Evaluation, Vec<(Vec<u64>, String)>) {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let evaluation = Evaluation::start(identity, &mut recorder);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, record) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(record, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(record.to_vec()).unwrap()));
        }
        (evaluation, events)
    }

    /// The event at `position`.
    fn event<'a>(events: &'a [(Vec<u64>, String)], position: &[u64]) -> Option<&'a str> {
        for (found, text) in events {
            if found == position {
                return Some(text);
            }
        }
        None
    }

    /// The result's outcome and reason.
    fn outcome(evaluation: &Evaluation) -> (SpfOutcome, &SpfReason) {
        let SpfResult {
            outcome, reason, ..
        } = evaluation.result().unwrap();
        (*outcome, reason)
    }

    /// RFC 7208 §2.3 and §4.3, ADS-023: a single-label `<domain>` gives
    /// `none` for either identity, and a name without a lookup form gives the
    /// rule it broke (STEP-081, SPR-008).
    #[test]
    fn step_081_and_spr_008_a_domain_that_fails_initial_processing() {
        let (helo, events) = run(identity(SpfIdentity::Helo, "postmaster", "localhost"));
        assert_eq!(
            outcome(&helo),
            (SpfOutcome::None, &SpfReason::NoValidDomain)
        );
        assert!(helo.question().is_none());
        let invalid = event(&events, &[1, 1, 1]).unwrap();
        let cites = r#""rule":"single_label"},"cite":["RFC 7208 §4.3","RFC 7208 §2.3"]"#;
        assert!(invalid.contains(cites), "{invalid}");
        assert!(event(&events, &[1, 1, 2]).is_none());
        assert!(
            event(&events, &[1, 1])
                .unwrap()
                .contains(r#""outcome":"none""#)
        );
        let (mail, events) = run(identity(SpfIdentity::MailFrom, "user", "localhost"));
        assert_eq!(
            outcome(&mail),
            (SpfOutcome::None, &SpfReason::NoValidDomain)
        );
        assert!(mail.question().is_none());
        assert!(event(&events, &[2, 1, 2]).is_none());
        let invalid = event(&events, &[2, 1, 1]).unwrap();
        assert!(invalid.contains(r#""rule":"single_label"},"cite":["RFC 7208 §4.3"]"#));
        let top = event(&events, &[2]).unwrap();
        let sender = r#""ip":"192.0.2.1","sender":{"text":"user@localhost","from":["sender"]}"#;
        assert!(top.contains(sender), "{top}");
        let long = format!("{}.void.test", "a".repeat(64));
        let (broken, events) = run(identity(SpfIdentity::MailFrom, "user", &long));
        assert_eq!(outcome(&broken).0, SpfOutcome::None);
        let invalid = event(&events, &[2, 1, 1]).unwrap();
        let rule = r#""rule":"label_length","label":1},"cite":["RFC 7208 §4.3","RFC 1035 §2.3.4"]"#;
        assert!(invalid.contains(rule), "{invalid}");
        // A multi-label <domain> asks for its TXT records instead, in lookup form (§4.4).
        let (valid, events) = run(identity(SpfIdentity::MailFrom, "user", "café.Test"));
        assert_eq!(
            valid.question(),
            Some((QuestionType::Txt, "xn--caf-dma.Test"))
        );
        assert!(valid.result().is_none() && events.len() == 1);
    }
}
