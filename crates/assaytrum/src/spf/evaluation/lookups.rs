//! The mechanisms that ask DNS questions (RFC 7208 §5): the target name of a
//! term, its question and its answer, and the limits of §4.6.4: `exists`,
//! `a`, the MX answer of `mx` and the PTR answer of `ptr`, whose names
//! `exchanges` validates, and the targets of `include` and `redirect`, whose
//! frames `frames` runs. A target that holds `%{p}` waits for the lookups
//! that `validation` runs before it expands.

use super::frames::{Inner, Waits, term_child};
use super::terms::{
    TERM_LIMIT, TERM_LOOKUP, TERM_TARGET, Terms, VOID_LIMIT, in_ip4, in_ip6, outcome_of, range,
    record_term,
};
use super::validation::Resume;
use super::{Evaluation, State, step};
use crate::dns::codes::{Lookup, record_lookup};
use crate::dns::{Answer, QuestionType, Record};
use crate::spf::codes::SpfCode;
use crate::spf::macros::{self, NameProblem, Values};
use crate::spf::record::Mechanism;
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::TraceOnly;
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, Limit, Parties, Position, Value};
use core::ops::Range;
use std::net::IpAddr;

/// The most terms that cause DNS lookups in one evaluation (RFC 7208 §4.6.4).
const LOOKUP_LIMIT: u64 = 10;

/// The cite of the limits.
const LIMITS: &str = "RFC 7208 §4.6.4";

/// A term that waits for the answer to its question.
pub(super) struct Pending {
    /// The type of the question.
    pub(super) record_type: QuestionType,
    /// The name asked, in lookup form without a final dot.
    pub(super) name: String,
    /// The name as the trace gives it, after the cut, with its parties.
    pub(super) asked: Shown,
    /// The term's position in the trace.
    pub(super) position: Vec<u64>,
    /// The term's directive in the record.
    pub(super) directive: usize,
    /// The term's target in lookup form without a final dot: the name asked,
    /// except for `ptr`, which asks at the client's reverse name and compares
    /// its validated names with the target (RFC 7208 §5.5).
    pub(super) target: String,
    /// What makes the term match.
    test: Test,
}

/// What makes a term match its answer (RFC 7208 §5.3, §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Test {
    /// `exists`: any record.
    Exists,
    /// `a`: an address in the client's network, of these CIDR lengths.
    Address { ip4: u8, ip6: u8 },
    /// `mx`: an address of an exchange in the client's network.
    Mx { ip4: u8, ip6: u8 },
    /// `include`: the inner `check_host()` gives `pass` (§5.2).
    Include,
    /// `ptr`: a validated name of the client is the target or below it (§5.5).
    Ptr,
}

/// A name as the trace shows it, after the cut, with the parties of its
/// value. Only the trace reads the bytes, so the check keeps them only when
/// the recorder records (TRC-004).
pub(super) struct Shown {
    pub(super) from: Parties,
    pub(super) bytes: TraceOnly<Vec<u8>>,
}

impl Shown {
    /// `bytes` with the parties `from`, keeping the bytes when `recording`.
    pub(super) fn new(bytes: &[u8], from: Parties, recording: bool) -> Shown {
        let bytes = match recording {
            true => TraceOnly::Kept(bytes.to_vec()),
            false => TraceOnly::Dropped,
        };
        Shown { from, bytes }
    }

    /// The bytes, when the check kept them.
    pub(super) fn bytes(&self) -> Option<&[u8]> {
        match &self.bytes {
            TraceOnly::Kept(bytes) => Some(bytes),
            TraceOnly::Dropped => None,
        }
    }
}

/// What the walk does after it starts a term that asks DNS questions.
pub(super) enum Start {
    /// Go on with the next term.
    Next,
    /// Run the lookups of `%{p}` for the directive at this index, whose
    /// target holds it (RFC 7208 §7.3).
    Validate(usize),
    /// Wait for the answer to this question.
    Ask(Pending),
    /// Start the inner `check_host()` of the `include` at this directive, for
    /// its target in lookup form or the rule the target broke, and the target
    /// as the trace gives it (RFC 7208 §5.2).
    Include(usize, Inner),
    /// End with this result.
    End(SpfOutcome, SpfReason),
}

/// How a target name came out of expansion (RFC 7208 §7.3, REC-015).
pub(super) enum Target {
    /// The name to ask, in lookup form without a final dot, and as the trace
    /// gives it.
    Valid(String, Shown),
    /// The name broke this rule, after the cut, and the term matches nothing.
    /// An invalid `include` or `redirect` target is still the `<domain>` of
    /// its inner `check_host()` (RFC 7208 §4.3), so the name comes at every
    /// level.
    Invalid(&'static str, Data),
    /// The domain-spec doesn't expand. The parse accepted it, so this doesn't
    /// happen.
    Broken,
}

/// The first lookup that `%{p}` in a target makes, `dns.ptr`, child 1 of `spf.target`, and the base
/// of the address lookups of its names, at this child + j for the j-th name, counted from 1 in the
/// order of the answer ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
pub(super) const FIRST_P_LOOKUP: u64 = 1;

impl Evaluation {
    /// Starts the directive at `index`, which asks DNS questions: counts it
    /// toward the limit of 10 (RFC 7208 §4.6.4), then expands its target and
    /// asks its question. A target that holds `%{p}` waits for its lookups
    /// first, and the term still counts once.
    pub(super) fn start_lookup(
        &mut self,
        terms: &Terms,
        index: usize,
        position: &[u64],
        recorder: &mut Recorder,
    ) -> Start {
        let Some(found) = terms.record.directives.get(index) else {
            return Start::Next;
        };
        let Some((written, _)) = test_of(&found.mechanism) else {
            return Start::Next;
        };
        self.counters.lookups += 1;
        if self.counters.lookups > LOOKUP_LIMIT {
            self.record_limit(position, recorder);
            let text = range(&terms.text, &found.term);
            let counters = self.counters;
            let outcome = "permerror";
            record_term(
                recorder,
                position,
                text,
                &found.mechanism,
                found.qualifier,
                outcome,
                counters,
            );
            let term = Position {
                path: position.to_vec(),
            };
            return Start::End(SpfOutcome::Permerror, SpfReason::LookupLimit { term });
        }
        // The default <domain> is a name, not a macro-string, so it holds no
        // macro to expand.
        if let Some(spec) = written
            && macro_letters(range(&terms.text, spec)).contains(&b'p')
        {
            return Start::Validate(index);
        }
        self.expand_term(terms, index, position, None, recorder)
    }

    /// Expands the target of the directive at `index`, with `validated` for
    /// `%{p}`, and asks its question.
    pub(super) fn expand_term(
        &self,
        terms: &Terms,
        index: usize,
        position: &[u64],
        validated: Option<&str>,
        recorder: &mut Recorder,
    ) -> Start {
        let Some(found) = terms.record.directives.get(index) else {
            return Start::Next;
        };
        let Some((written, test)) = test_of(&found.mechanism) else {
            return Start::Next;
        };
        // A term without a domain-spec takes the current <domain> (§5.3).
        let domain = &self.frame.domain;
        let spec = match written {
            Some(spec) => range(&terms.text, spec),
            None => domain.bytes.as_slice(),
        };
        let letters = match written {
            Some(_) => macro_letters(spec),
            None => Vec::new(),
        };
        let text = range(&terms.text, &found.term);
        let child = (position, &[TERM_TARGET][..]);
        let record_type = question_type(test, self.subject.client);
        let default = written.is_none();
        match (
            self.target(spec, default, &letters, child, validated, recorder),
            test,
        ) {
            (Target::Valid(name, asked), Test::Include) => {
                Start::Include(index, Inner::Valid(name, asked.from))
            }
            (Target::Invalid(rule, domain), Test::Include) => {
                Start::Include(index, Inner::Invalid(rule, domain))
            }
            (Target::Valid(target, asked), _) => {
                let (name, asked) = match test {
                    Test::Ptr => self.reverse(recorder.records()),
                    _ => (target.clone(), asked),
                };
                Start::Ask(Pending {
                    record_type,
                    name,
                    asked,
                    position: position.to_vec(),
                    directive: index,
                    target,
                    test,
                })
            }
            (Target::Invalid(..) | Target::Broken, _) => {
                let counters = self.counters;
                let outcome = "no_match";
                record_term(
                    recorder,
                    position,
                    text,
                    &found.mechanism,
                    found.qualifier,
                    outcome,
                    counters,
                );
                Start::Next
            }
        }
    }

    /// The client's reverse name, which `ptr` asks at, and the name as the
    /// trace gives it, from the sender's address (DNS-008), kept when
    /// `recording`.
    fn reverse(&self, recording: bool) -> (String, Shown) {
        let name = reverse_name(self.subject.client);
        let asked = Shown::new(name.as_bytes(), FROM_SENDER, recording);
        (name, asked)
    }

    /// Starts the `redirect` of a record whose mechanisms didn't match and
    /// that holds no `all` (RFC 7208 §6.1): counts it toward the limit of 10
    /// (§4.6.4), expands its target, and starts the inner `check_host()`. A
    /// target that holds `%{p}` waits for its lookups first.
    pub(super) fn start_redirect(&mut self, terms: Terms, recorder: &mut Recorder) {
        let Some((index, span, value)) = terms.redirect_term() else {
            self.state = State::Terms(terms);
            return;
        };
        let position = self.frame.at(&[term_child(index)]);
        self.counters.lookups += 1;
        if self.counters.lookups > LOOKUP_LIMIT {
            let text = range(&terms.text, &span);
            self.record_limit(&position, recorder);
            self.record_redirect(&position, text, "permerror", recorder);
            let term = Position { path: position };
            return self.end(
                SpfOutcome::Permerror,
                SpfReason::LookupLimit { term },
                recorder,
            );
        }
        if macro_letters(range(&terms.text, &value)).contains(&b'p') {
            return self.start_validation(Resume::Redirect(terms, position));
        }
        self.expand_redirect(terms, None, recorder);
    }

    /// Expands the target of the record's `redirect`, with `validated` for
    /// `%{p}`, and starts the inner `check_host()` (RFC 7208 §6.1).
    pub(super) fn expand_redirect(
        &mut self,
        terms: Terms,
        validated: Option<&str>,
        recorder: &mut Recorder,
    ) {
        let Some((index, span, value)) = terms.redirect_term() else {
            self.state = State::Terms(terms);
            return;
        };
        let position = self.frame.at(&[term_child(index)]);
        let text = range(&terms.text, &span);
        let spec = range(&terms.text, &value);
        let letters = macro_letters(spec);
        let child = (position.as_slice(), &[TERM_TARGET][..]);
        let target = self.target(spec, false, &letters, child, validated, recorder);
        let inner = match target {
            Target::Valid(name, asked) => Inner::Valid(name, asked.from),
            Target::Invalid(rule, domain) => Inner::Invalid(rule, domain),
            Target::Broken => {
                self.record_redirect(&position, text, "permerror", recorder);
                let term = Position { path: position };
                return self.end(SpfOutcome::Permerror, SpfReason::Nested { term }, recorder);
            }
        };
        // Only the trace reads the text, when the inner check_host() returns.
        let text = match recorder.records() {
            true => TraceOnly::Kept(text.to_vec()),
            false => TraceOnly::Dropped,
        };
        self.push_frame(Waits::Redirect { text }, &position, inner, recorder);
    }

    /// Records `spf.limit.lookups` for the term at `term`, as its first child.
    fn record_limit(&self, term: &[u64], recorder: &mut Recorder) {
        if !recorder.records() {
            return;
        }
        let child = [term, &[TERM_LIMIT]].concat();
        let params = [
            (
                "term",
                Value::Position(Position {
                    path: term.to_vec(),
                }),
            ),
            ("count", Value::Count(self.counters.lookups)),
        ];
        let limit = step(
            &child,
            &SpfCode::LimitLookups,
            "permerror",
            &params,
            &[LIMITS],
        );
        recorder.record(&Step {
            decided: true,
            ..limit
        });
    }

    /// Expands the target of a term, cuts it to 253 characters and checks it
    /// (RFC 7208 §7.3, REC-015, ADS-023), and records `spf.target` at `tail`
    /// below `parent` with the name after the cut. Only the local part and the
    /// HELO name can bring a byte outside ASCII.
    pub(super) fn target(
        &self,
        spec: &[u8],
        default: bool,
        letters: &[u8],
        (parent, tail): (&[u64], &[u64]),
        validated: Option<&str>,
        recorder: &mut Recorder,
    ) -> Target {
        let subject = &self.subject;
        let domain = &self.frame.domain;
        // The parse accepted the domain-spec, so it expands. The default
        // <domain> stays as it is.
        let expanded = if default {
            spec.to_vec()
        } else {
            let Some(expanded) = self.expand(spec, &domain.bytes, validated) else {
                return Target::Broken;
            };
            expanded
        };
        // The default domain carries the parties of <domain>.
        let from = if default {
            domain.from
        } else {
            Parties {
                caller: false,
                dns: true,
                sender: envelope(letters),
            }
        };
        let checked = if expanded.is_ascii() {
            match macros::target(&expanded) {
                Ok(name) => Ok(name),
                Err(NameProblem::EmptyLabel(_)) => Err(("empty_label", "RFC 7208 §4.3")),
                Err(NameProblem::LongLabel(_)) => Err(("label_length", "RFC 7208 §4.3")),
            }
        } else if !subject.local.is_ascii() && (letters.contains(&b's') || letters.contains(&b'l'))
        {
            Err(("local_part_not_ascii", "RFC 8616 §4"))
        } else {
            // The other values are ASCII, so `%{h}` brought the byte.
            Err(("helo_not_ascii", "RFC 8616 §4"))
        };
        let name = match checked {
            Ok(name) => name,
            Err(_) => macros::cut(&expanded),
        };
        let asked = Shown::new(name, from, recorder.records());
        if recorder.records() {
            let mut params = vec![
                (
                    "spec",
                    Value::Data(Data {
                        bytes: spec.to_vec(),
                        from: if default { domain.from } else { FROM_DNS },
                    }),
                ),
                ("name", Value::Data(data(name, from))),
            ];
            let (outcome, cites) = match checked {
                Ok(_) => ("valid", vec!["RFC 7208 §7.3"]),
                Err((rule, cite)) => {
                    params.push(("rule", Value::Keyword(rule.to_owned())));
                    ("invalid", vec!["RFC 7208 §7.3", cite])
                }
            };
            let position = [parent, tail].concat();
            recorder.record(&step(&position, &SpfCode::Target, outcome, &params, &cites));
        }
        let name = match checked {
            Ok(name) => name,
            Err((rule, _)) => return Target::Invalid(rule, data(name, from)),
        };
        let lookup = match name.strip_suffix(b".") {
            Some(relative) => relative,
            None => name,
        };
        // The name is ASCII, so it is UTF-8.
        match String::from_utf8(lookup.to_vec()) {
            Ok(text) => Target::Valid(text, asked),
            Err(_) => Target::Broken,
        }
    }

    /// The expansion of a `domain-spec` with the values of the evaluation,
    /// where `domain` is `<domain>` as check_host() uses it and `validated`
    /// the name for `%{p}`, or `None` for `unknown` (RFC 7208 §7.3).
    pub(super) fn expand(
        &self,
        spec: &[u8],
        domain: &[u8],
        validated: Option<&str>,
    ) -> Option<Vec<u8>> {
        let subject = &self.subject;
        // `%{o}` is the domain of <sender>, and `%{d}` the current <domain>.
        let sender = subject.domain_data();
        let values = Values {
            local: &subject.local,
            sender_domain: &sender.bytes,
            domain,
            client: subject.client,
            helo: &subject.helo,
            validated,
            receiver: subject.receiver.as_deref(),
            time: subject.time,
        };
        macros::expand(spec, &values)
    }

    /// Takes the answer to the question a term waits for, and goes on with the
    /// walk or ends the evaluation (RFC 7208 §5.7, §4.6.4).
    pub(super) fn answer_lookup(
        &mut self,
        terms: Terms,
        pending: Pending,
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) {
        let Some(found) = terms.record.directives.get(pending.directive) else {
            return self.run_terms(terms, recorder);
        };
        let position = pending.position.as_slice();
        let term = Position {
            path: position.to_vec(),
        };
        if let (Test::Mx { ip4, ip6 }, Lookup::Answer(Answer::Records(records))) =
            (pending.test, lookup)
            && !records.is_empty()
        {
            return self.start_exchanges(terms, pending, lookup, records, (ip4, ip6), recorder);
        }
        if let (Test::Ptr, Lookup::Answer(Answer::Records(records))) = (pending.test, lookup)
            && !records.is_empty()
        {
            return self.start_names(terms, pending, lookup, records, recorder);
        }
        let client = self.subject.client.to_canonical();
        let kind = Kind::of(lookup, pending.test, client);
        let void = matches!(kind, Kind::Void);
        let over = void && self.counters.void_lookups >= u64::from(self.subject.void_limit);
        if void {
            self.counters.void_lookups += 1;
        }
        let decided = matches!(kind, Kind::Found | Kind::Failed(..)) || over;
        let child = (position, TERM_LOOKUP);
        if let Kind::Refused = kind {
            record_check_limit(recorder, child, Some(&term));
        } else if let Some(bytes) = pending.asked.bytes() {
            let question = (pending.record_type, bytes, pending.asked.from);
            record_lookup(recorder, child, question, lookup, decided);
        }
        if over {
            self.record_void_limit(position, recorder);
        }
        let (outcome, end) = match kind {
            Kind::Found => (
                "match",
                Some((outcome_of(found.qualifier), SpfReason::Matched { term })),
            ),
            Kind::Void if over => (
                "permerror",
                Some((SpfOutcome::Permerror, SpfReason::VoidLookupLimit { term })),
            ),
            Kind::Void | Kind::NoMatch => ("no_match", None),
            Kind::Failed(description, limit) => {
                let reason = SpfReason::TemporaryFailure {
                    record_type: pending.record_type,
                    name: pending.name.into_bytes(),
                    description,
                    limit,
                };
                ("temperror", Some((SpfOutcome::Temperror, reason)))
            }
            Kind::Refused => {
                let limit = Limit::DnsQuestionCount;
                let reason = SpfReason::CheckLimit {
                    limit,
                    term: Some(term),
                };
                ("permerror", Some((SpfOutcome::Permerror, reason)))
            }
        };
        let text = range(&terms.text, &found.term);
        let counters = self.counters;
        record_term(
            recorder,
            position,
            text,
            &found.mechanism,
            found.qualifier,
            outcome,
            counters,
        );
        match end {
            Some((outcome, reason)) => self.end(outcome, reason, recorder),
            None => self.run_terms(terms, recorder),
        }
    }

    /// Records `spf.limit.void_lookups` as the last child of the term at
    /// `term`, after its lookup.
    pub(super) fn record_void_limit(&self, term: &[u64], recorder: &mut Recorder) {
        if !recorder.records() {
            return;
        }
        let limit = u64::from(self.subject.void_limit);
        let params = [
            (
                "term",
                Value::Position(Position {
                    path: term.to_vec(),
                }),
            ),
            ("count", Value::Count(self.counters.void_lookups)),
            ("limit", Value::Count(limit)),
        ];
        let last = [term, &[VOID_LIMIT]].concat();
        let limit = step(
            &last,
            &SpfCode::LimitVoidLookups,
            "permerror",
            &params,
            &[LIMITS],
        );
        recorder.record(&Step {
            decided: true,
            ..limit
        });
    }
}

/// `bytes` with the parties `from`.
fn data(bytes: &[u8], from: Parties) -> Data {
    Data {
        bytes: bytes.to_vec(),
        from,
    }
}

/// Records `spf.limit.check` at child `child` of `parent`, where the DNS
/// question that went past `dns_question_count` would have its lookup, for
/// the term at `term`, or for the record's own TXT question when `term` is
/// `None` (SAF-002).
pub(super) fn record_check_limit(
    recorder: &mut Recorder,
    (parent, child): (&[u64], u64),
    term: Option<&Position>,
) {
    if !recorder.records() {
        return;
    }
    let position = [parent, &[child]].concat();
    let mut params = Vec::new();
    if let Some(term) = term {
        params.push(("term", Value::Position(term.clone())));
    }
    let limit = Limit::DnsQuestionCount.name().to_owned();
    params.push(("limit", Value::Keyword(limit)));
    let limit = step(&position, &SpfCode::LimitCheck, "permerror", &params, &[]);
    recorder.record(&Step {
        decided: true,
        ..limit
    });
}

/// What an answer means for a term (RFC 7208 §4.6.4, §5).
enum Kind {
    /// Records found that make the term match.
    Found,
    /// Addresses found, none of them in the client's network.
    NoMatch,
    /// No name or no records: a void lookup.
    Void,
    /// A temporary failure, with the resolver's description or the limit the
    /// answer went over.
    Failed(Option<Vec<u8>>, Option<Limit>),
    /// The check refused the question, past `dns_question_count` (SAF-002).
    Refused,
}

impl Kind {
    /// What `lookup` means for a term.
    fn of(lookup: &Lookup<'_>, test: Test, client: IpAddr) -> Kind {
        match lookup {
            Lookup::Answer(Answer::Records(records)) if !records.is_empty() => match test {
                Test::Exists => Kind::Found,
                // The names decide an `mx` or `ptr` term, never its answer alone.
                Test::Mx { .. } | Test::Ptr | Test::Include => Kind::NoMatch,
                Test::Address { ip4, ip6 } if in_network(records, client, ip4, ip6) => Kind::Found,
                Test::Address { .. } => Kind::NoMatch,
            },
            Lookup::Answer(Answer::Records(_) | Answer::NameNotFound | Answer::NoRecords) => {
                Kind::Void
            }
            Lookup::Limited(Limit::DnsQuestionCount) => Kind::Refused,
            // A DNS error on the PTR question makes `ptr` match nothing (§5.5),
            // and an answer over a limit counts as one.
            Lookup::Answer(Answer::TemporaryFailure(_)) | Lookup::Limited(_)
                if test == Test::Ptr =>
            {
                Kind::NoMatch
            }
            Lookup::Answer(Answer::TemporaryFailure(description)) => {
                Kind::Failed(description.clone(), None)
            }
            Lookup::Limited(limit) => Kind::Failed(None, Some(*limit)),
        }
    }
}

/// The domain-spec of a mechanism that asks DNS questions and what makes it
/// match, or `None` for one that the next changes run.
fn test_of(mechanism: &Mechanism) -> Option<(Option<&Range<usize>>, Test)> {
    match mechanism {
        Mechanism::Exists(spec) => Some((Some(spec), Test::Exists)),
        Mechanism::Include(spec) => Some((Some(spec), Test::Include)),
        Mechanism::A { domain, ip4, ip6 } => {
            let test = Test::Address {
                ip4: *ip4,
                ip6: *ip6,
            };
            Some((domain.as_ref(), test))
        }
        Mechanism::Mx { domain, ip4, ip6 } => {
            let test = Test::Mx {
                ip4: *ip4,
                ip6: *ip6,
            };
            Some((domain.as_ref(), test))
        }
        Mechanism::Ptr(domain) => Some((domain.as_ref(), Test::Ptr)),
        Mechanism::All | Mechanism::Ip4(..) | Mechanism::Ip6(..) => None,
    }
}

/// The type of a term's question: `a` asks for the client's family, `exists`
/// always for A, `mx` for MX and `ptr` for PTR (RFC 7208 §5).
fn question_type(test: Test, client: IpAddr) -> QuestionType {
    match (test, client.to_canonical()) {
        (Test::Mx { .. }, _) => QuestionType::Mx,
        (Test::Ptr, _) => QuestionType::Ptr,
        (Test::Address { .. }, IpAddr::V6(_)) => QuestionType::Aaaa,
        _ => QuestionType::A,
    }
}

/// Whether an address in `records` is in the client's network, with the
/// CIDR length of the record's family (RFC 7208 §5.3, §5.6).
fn in_network(records: &[Record], client: IpAddr, ip4: u8, ip6: u8) -> bool {
    for record in records {
        let inside = match record {
            Record::A(address) => in_ip4(client, *address, ip4),
            Record::Aaaa(address) => in_ip6(client, *address, ip6),
            Record::Txt(_) | Record::Mx { .. } | Record::Ptr(_) => false,
        };
        if inside {
            return true;
        }
    }
    false
}

/// The parties of a value that a DNS publisher controls (TRC-013).
pub(super) const FROM_DNS: Parties = Parties {
    caller: false,
    dns: true,
    sender: false,
};

/// The parties of the client's reverse name, which the sender's address
/// gives (DNS-008).
pub(super) const FROM_SENDER: Parties = Parties {
    caller: false,
    dns: false,
    sender: true,
};

/// The reverse name of the client in lookup form: under `in-addr.arpa` for
/// an IPv4 address, IPv4-mapped ones included, and under `ip6.arpa` for an
/// IPv6 one (RFC 1035 §3.5, RFC 3596 §2.5).
pub(super) fn reverse_name(client: IpAddr) -> String {
    match client.to_canonical() {
        IpAddr::V4(address) => {
            let [first, second, third, fourth] = address.octets();
            format!("{fourth}.{third}.{second}.{first}.in-addr.arpa")
        }
        IpAddr::V6(address) => {
            let mut name = String::with_capacity(72);
            for octet in address.octets().iter().rev() {
                push_nibble(&mut name, octet & 0x0f);
                push_nibble(&mut name, octet >> 4);
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

/// Appends the hexadecimal digit of `nibble` and a dot to `name`.
fn push_nibble(name: &mut String, nibble: u8) {
    if let Some(digit) = char::from_digit(u32::from(nibble), 16) {
        name.push(digit);
        name.push('.');
    }
}

/// Whether the macro letters `letters` expand a value from the envelope:
/// `s`, `l`, `o`, `d` and `h` do (TRC-013).
pub(super) fn envelope(letters: &[u8]) -> bool {
    for letter in letters {
        if matches!(letter, b's' | b'l' | b'o' | b'd' | b'h') {
            return true;
        }
    }
    false
}

/// The letters of the macros in a `domain-spec`, in lowercase, without the
/// escapes `%%`, `%_` and `%-` (RFC 7208 §7.1).
pub(super) fn macro_letters(spec: &[u8]) -> Vec<u8> {
    let mut letters = Vec::new();
    let mut index = 0;
    while let Some(&octet) = spec.get(index) {
        index += 1;
        if octet != b'%' {
            continue;
        }
        if spec.get(index) == Some(&b'{')
            && let Some(letter) = spec.get(index + 1)
        {
            letters.push(letter.to_ascii_lowercase());
        }
        // An escape or a macro: the next octet is no `%` that starts another.
        index += 1;
    }
    letters
}
