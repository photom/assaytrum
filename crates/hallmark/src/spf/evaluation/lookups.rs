//! The mechanisms that ask DNS questions (RFC 7208 §5): the target name of a
//! term, its question and its answer, and the limits of §4.6.4: `exists`,
//! `a`, the MX answer of `mx`, whose exchanges `exchanges` runs, and the
//! targets of `include` and `redirect`, whose frames `frames` runs. `ptr` and
//! `%{p}` come in the next changes.

use super::frames::Waits;
use super::terms::{Terms, in_ip4, in_ip6, outcome_of, range, record_term};
use super::{Evaluation, State, step, wide};
use crate::dns::codes::{Lookup, record_lookup};
use crate::dns::{Answer, QuestionType, Record};
use crate::spf::codes::SpfCode;
use crate::spf::macros::{self, NameProblem, Values};
use crate::spf::record::Mechanism;
use crate::spf::{SpfOutcome, SpfReason};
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
    pub(super) asked: Data,
    /// The term's position in the trace.
    pub(super) position: Vec<u64>,
    /// The term's directive in the record.
    pub(super) directive: usize,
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
}

/// What the walk does after it starts a term that asks DNS questions.
pub(super) enum Start {
    /// Go on with the next term.
    Next,
    /// Stop at this term, which the next changes run.
    Later,
    /// Wait for the answer to this question.
    Ask(Pending),
    /// Start the inner `check_host()` of the `include` at this directive, for
    /// its target in lookup form or the rule the target broke, and the target
    /// as the trace gives it (RFC 7208 §5.2).
    Include(usize, Result<String, &'static str>, Data),
    /// End with this result.
    End(SpfOutcome, SpfReason),
}

/// How a target name came out of expansion (RFC 7208 §7.3, REC-015).
enum Target {
    /// The name to ask, in lookup form without a final dot, and as the trace
    /// gives it.
    Valid(String, Data),
    /// The name broke this rule, after the cut, and the term matches nothing.
    Invalid(&'static str, Data),
    /// The domain-spec doesn't expand. The parse accepted it, so this doesn't
    /// happen.
    Broken,
}

impl Evaluation {
    /// Starts the directive at `index`, which asks DNS questions: counts it
    /// toward the limit of 10 (RFC 7208 §4.6.4), then expands its target and
    /// asks its question.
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
        let Some((written, test)) = test_of(&found.mechanism) else {
            return Start::Later;
        };
        // A term without a domain-spec takes the current <domain> (§5.3).
        let domain = &self.frame.domain;
        let spec = match written {
            Some(spec) => range(&terms.text, spec),
            None => domain.bytes.as_slice(),
        };
        // The default <domain> is a name, not a macro-string, so it holds no
        // macro to expand.
        let letters = match written {
            Some(_) => macro_letters(spec),
            None => Vec::new(),
        };
        if letters.contains(&b'p') {
            return Start::Later;
        }
        self.counters.lookups += 1;
        let text = range(&terms.text, &found.term);
        let child = [position, &[1]].concat();
        if self.counters.lookups > LOOKUP_LIMIT {
            self.record_limit(&child, position, recorder);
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
        // `a` asks for the client's family, and `exists` always for A (§5).
        let record_type = match (test, self.subject.client.to_canonical()) {
            (Test::Mx { .. }, _) => QuestionType::Mx,
            (Test::Address { .. }, IpAddr::V6(_)) => QuestionType::Aaaa,
            _ => QuestionType::A,
        };
        match (
            self.target(spec, written.is_none(), &letters, &child, recorder),
            test,
        ) {
            (Target::Valid(name, asked), Test::Include) => Start::Include(index, Ok(name), asked),
            (Target::Invalid(rule, asked), Test::Include) => {
                Start::Include(index, Err(rule), asked)
            }
            (Target::Valid(name, asked), _) => Start::Ask(Pending {
                record_type,
                name,
                asked,
                position: position.to_vec(),
                directive: index,
                test,
            }),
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

    /// Starts the `redirect` of a record whose mechanisms didn't match and
    /// that holds no `all` (RFC 7208 §6.1): counts it toward the limit of 10
    /// (§4.6.4), expands its target, and starts the inner `check_host()`.
    pub(super) fn start_redirect(&mut self, terms: Terms, recorder: &mut Recorder) {
        let Some((index, span, value)) = terms.redirect_term() else {
            self.state = State::Terms(terms);
            return;
        };
        let position = self.frame.at(&[5 + wide(index)]);
        let text = range(&terms.text, &span).to_vec();
        let spec = range(&terms.text, &value);
        let letters = macro_letters(spec);
        if letters.contains(&b'p') {
            self.state = State::Terms(terms);
            return;
        }
        self.counters.lookups += 1;
        let child = [position.as_slice(), &[1]].concat();
        let term = Position {
            path: position.clone(),
        };
        if self.counters.lookups > LOOKUP_LIMIT {
            self.record_limit(&child, &position, recorder);
            self.record_redirect(&position, &text, "permerror", recorder);
            return self.end(
                SpfOutcome::Permerror,
                SpfReason::LookupLimit { term },
                recorder,
            );
        }
        let (target, domain) = match self.target(spec, false, &letters, &child, recorder) {
            Target::Valid(name, asked) => (Ok(name), asked),
            Target::Invalid(rule, asked) => (Err(rule), asked),
            Target::Broken => {
                self.record_redirect(&position, &text, "permerror", recorder);
                return self.end(SpfOutcome::Permerror, SpfReason::Nested { term }, recorder);
            }
        };
        self.push_frame(
            Waits::Redirect { text },
            &position,
            target,
            domain,
            recorder,
        );
    }

    /// Records `spf.limit.lookups` for the term at `term`, as its first child.
    fn record_limit(&self, child: &[u64], term: &[u64], recorder: &mut Recorder) {
        if !recorder.records() {
            return;
        }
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
            child,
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
    /// (RFC 7208 §7.3, REC-015, ADS-023), and records `spf.target` at
    /// `position` with the name after the cut. Only the local part and the
    /// HELO name can bring a byte outside ASCII.
    fn target(
        &self,
        spec: &[u8],
        default: bool,
        letters: &[u8],
        position: &[u64],
        recorder: &mut Recorder,
    ) -> Target {
        let subject = &self.subject;
        let domain = &self.frame.domain;
        // The parse accepted the domain-spec, so it expands. The default
        // <domain> stays as it is.
        let expanded = if default {
            spec.to_vec()
        } else {
            let Some(expanded) = self.expand(spec, &domain.bytes) else {
                return Target::Broken;
            };
            expanded
        };
        // `s`, `l`, `o`, `d` and `h` expand values from the envelope (TRC-013).
        let mut envelope = false;
        for letter in letters {
            envelope |= matches!(letter, b's' | b'l' | b'o' | b'd' | b'h');
        }
        // The default domain carries the parties of <domain>.
        let from = if default {
            domain.from
        } else {
            Parties {
                caller: false,
                dns: true,
                sender: envelope,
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
        let asked = Data {
            bytes: name.to_vec(),
            from,
        };
        if recorder.records() {
            let mut params = vec![
                (
                    "spec",
                    Value::Data(Data {
                        bytes: spec.to_vec(),
                        from: if default { domain.from } else { FROM_DNS },
                    }),
                ),
                ("name", Value::Data(asked.clone())),
            ];
            let (outcome, cites) = match checked {
                Ok(_) => ("valid", vec!["RFC 7208 §7.3"]),
                Err((rule, cite)) => {
                    params.push(("rule", Value::Keyword(rule.to_owned())));
                    ("invalid", vec!["RFC 7208 §7.3", cite])
                }
            };
            recorder.record(&step(position, &SpfCode::Target, outcome, &params, &cites));
        }
        let name = match checked {
            Ok(name) => name,
            Err((rule, _)) => return Target::Invalid(rule, asked),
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
    /// where `domain` is `<domain>` as check_host() uses it (RFC 7208 §7.3).
    fn expand(&self, spec: &[u8], domain: &[u8]) -> Option<Vec<u8>> {
        let subject = &self.subject;
        // `%{o}` is the domain of <sender>, and `%{d}` the current <domain>.
        let sender = subject.domain_data();
        let values = Values {
            local: &subject.local,
            sender_domain: &sender.bytes,
            domain,
            client: subject.client,
            helo: &subject.helo,
            validated: None,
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
        let child = [position, &[2]].concat();
        let term = Position {
            path: position.to_vec(),
        };
        if let (Test::Mx { ip4, ip6 }, Lookup::Answer(Answer::Records(records))) =
            (pending.test, lookup)
            && !records.is_empty()
        {
            return self.start_exchanges(terms, pending, lookup, records, (ip4, ip6), recorder);
        }
        let client = self.subject.client.to_canonical();
        let kind = Kind::of(lookup, pending.test, client);
        let void = matches!(kind, Kind::Void);
        let over = void && self.counters.void_lookups >= u64::from(self.subject.void_limit);
        if void {
            self.counters.void_lookups += 1;
        }
        let decided = matches!(kind, Kind::Found | Kind::Failed(..)) || over;
        record_lookup(
            recorder,
            &child,
            pending.record_type,
            &pending.asked,
            lookup,
            decided,
        );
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
        let last = [term, &[3]].concat();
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
}

impl Kind {
    /// What `lookup` means for a term.
    fn of(lookup: &Lookup<'_>, test: Test, client: IpAddr) -> Kind {
        match lookup {
            Lookup::Answer(Answer::Records(records)) if !records.is_empty() => match test {
                Test::Exists => Kind::Found,
                // The exchanges decide an `mx` term, never its MX answer alone.
                Test::Mx { .. } | Test::Include => Kind::NoMatch,
                Test::Address { ip4, ip6 } if in_network(records, client, ip4, ip6) => Kind::Found,
                Test::Address { .. } => Kind::NoMatch,
            },
            Lookup::Answer(Answer::Records(_) | Answer::NameNotFound | Answer::NoRecords) => {
                Kind::Void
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
        Mechanism::All | Mechanism::Ptr(_) | Mechanism::Ip4(..) | Mechanism::Ip6(..) => None,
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
const FROM_DNS: Parties = Parties {
    caller: false,
    dns: true,
    sender: false,
};

/// The letters of the macros in a `domain-spec`, in lowercase, without the
/// escapes `%%`, `%_` and `%-` (RFC 7208 §7.1).
fn macro_letters(spec: &[u8]) -> Vec<u8> {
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
