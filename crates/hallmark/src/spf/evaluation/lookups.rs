//! The mechanisms that ask DNS questions (RFC 7208 §5): the target name of a
//! term, its question and its answer, and the limits of §4.6.4. `exists`
//! comes first. `a`, `mx`, `include`, `ptr` and `%{p}` come in the next
//! changes.

use super::terms::{Terms, outcome_of, range, record_term};
use super::{Evaluation, step};
use crate::dns::codes::{Lookup, dns_data, record_lookup};
use crate::dns::{Answer, QuestionType};
use crate::spf::codes::SpfCode;
use crate::spf::macros::{self, NameProblem, Values};
use crate::spf::record::Mechanism;
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, Limit, Parties, Position, Value};

/// The most terms that cause DNS lookups in one evaluation (RFC 7208 §4.6.4).
const LOOKUP_LIMIT: u64 = 10;

/// The cite of the limits.
const LIMITS: &str = "RFC 7208 §4.6.4";

/// A term that waits for the answer to its question.
pub(super) struct Pending {
    /// The question, by type and name in lookup form.
    pub(super) record_type: QuestionType,
    pub(super) name: String,
    /// The name as the trace gives it, with its parties.
    asked: Data,
    /// The term's position, and its directive in the record.
    position: Vec<u64>,
    directive: usize,
}

/// What the walk does after it starts a term that asks DNS questions.
pub(super) enum Start {
    /// Go on with the next term.
    Next,
    /// Stop at this term, which the next changes run.
    Later,
    /// Wait for the answer to this question.
    Ask(Pending),
    /// End with this result.
    End(SpfOutcome, SpfReason),
}

/// How a target name came out of expansion (RFC 7208 §7.3, REC-015).
enum Target {
    /// The name to ask, in lookup form without a final dot, and as the trace
    /// gives it.
    Valid(String, Data),
    /// The term matches nothing.
    Invalid,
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
        let Mechanism::Exists(spec) = &found.mechanism else {
            return Start::Later;
        };
        let spec = range(&terms.text, spec);
        let letters = macro_letters(spec);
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
        match self.target(spec, &letters, &child, recorder) {
            Target::Valid(name, asked) if name.is_empty() => Start::Ask(Pending {
                record_type: QuestionType::A,
                name,
                asked,
                position: position.to_vec(),
                directive: index,
            }),
            Target::Valid(..) => Start::Later,
            Target::Invalid => {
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
        letters: &[u8],
        position: &[u64],
        recorder: &mut Recorder,
    ) -> Target {
        let subject = &self.subject;
        let domain = subject.domain_data();
        let values = Values {
            local: &subject.local,
            sender_domain: &domain.bytes,
            domain: &domain.bytes,
            client: subject.client,
            helo: &subject.helo,
            validated: None,
            receiver: subject.receiver.as_deref(),
            time: subject.time,
        };
        // The parse accepted the domain-spec, so it expands.
        let Some(expanded) = macros::expand(spec, &values) else {
            return Target::Invalid;
        };
        // `s`, `l`, `o`, `d` and `h` expand values from the envelope (TRC-013).
        let mut envelope = false;
        for letter in letters {
            envelope |= matches!(letter, b's' | b'l' | b'o' | b'd' | b'h');
        }
        let from = Parties {
            caller: false,
            dns: true,
            sender: envelope,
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
                ("spec", dns_data(spec)),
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
        let Ok(name) = checked else {
            return Target::Invalid;
        };
        let lookup = match name.strip_suffix(b".") {
            Some(relative) => relative,
            None => name,
        };
        match String::from_utf8(lookup.to_vec()) {
            Ok(text) => Target::Valid(text, asked),
            Err(_) => Target::Invalid,
        }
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
        let (mechanism, qualifier) = (found.mechanism.clone(), found.qualifier);
        let text = range(&terms.text, &found.term).to_vec();
        let position = pending.position.as_slice();
        let child = [position, &[2]].concat();
        let term = Position {
            path: position.to_vec(),
        };
        let kind = Kind::of(lookup);
        let void = matches!(kind, Kind::Void);
        let over = void && self.counters.void_lookups >= u64::from(self.subject.void_limit);
        if void {
            self.counters.void_lookups += 1;
        }
        let decided = !void || over;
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
                Some((outcome_of(qualifier), SpfReason::Matched { term })),
            ),
            Kind::Void if over => (
                "permerror",
                Some((SpfOutcome::Permerror, SpfReason::VoidLookupLimit { term })),
            ),
            Kind::Void => ("no_match", None),
            Kind::Failed(description, limit) => {
                let reason = SpfReason::TemporaryFailure {
                    record_type: pending.record_type,
                    name: pending.asked.bytes,
                    description,
                    limit,
                };
                ("temperror", Some((SpfOutcome::Temperror, reason)))
            }
        };
        record_term(
            recorder,
            position,
            &text,
            &mechanism,
            qualifier,
            outcome,
            self.counters,
        );
        match end {
            Some((outcome, reason)) => self.end(outcome, reason, recorder),
            None => self.run_terms(terms, recorder),
        }
    }

    /// Records `spf.limit.void_lookups` as the last child of the term at
    /// `term`, after its lookup.
    fn record_void_limit(&self, term: &[u64], recorder: &mut Recorder) {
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
    /// Records found.
    Found,
    /// No name or no records: a void lookup.
    Void,
    /// A temporary failure, with the resolver's description or the limit the
    /// answer went over.
    Failed(Option<Vec<u8>>, Option<Limit>),
}

impl Kind {
    /// What `lookup` means for a term.
    fn of(lookup: &Lookup<'_>) -> Kind {
        match lookup {
            Lookup::Answer(Answer::Records(records)) if !records.is_empty() => Kind::Found,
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
