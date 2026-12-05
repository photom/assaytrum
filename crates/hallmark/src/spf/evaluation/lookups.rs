//! The mechanisms that ask DNS questions (RFC 7208 §5): the limit of 10 terms
//! and the target name of a term (§4.6.4, §7.3). `exists` comes first, and
//! its question and answer come in the next change, with `a`, `mx`,
//! `include`, `ptr` and `%{p}` after it.

use super::terms::{Terms, range, record_term};
use super::{Evaluation, step};
use crate::dns::codes::dns_data;
use crate::spf::codes::SpfCode;
use crate::spf::macros::{self, NameProblem, Values};
use crate::spf::record::Mechanism;
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, Parties, Position, Value};

/// The most terms that cause DNS lookups in one evaluation (RFC 7208 §4.6.4).
const LOOKUP_LIMIT: u64 = 10;

/// The cite of the limits.
const LIMITS: &str = "RFC 7208 §4.6.4";

/// What the walk does after it starts a term that asks DNS questions.
pub(super) enum Start {
    /// Go on with the next term.
    Next,
    /// Stop at this term, which the next changes run.
    Later,
    /// Stop after this term, which started: it counted toward the limit and
    /// its target is valid, and its question comes in the next change.
    Started,
    /// End with this result.
    End(SpfOutcome, SpfReason),
}

/// How a target name came out of expansion (RFC 7208 §7.3, REC-015).
enum Target {
    /// The name is valid, and a question can go out for it.
    Valid,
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
            Target::Valid => Start::Started,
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
        if recorder.records() {
            let asked = Data {
                bytes: name.to_vec(),
                from,
            };
            let mut params = vec![("spec", dns_data(spec)), ("name", Value::Data(asked))];
            let (outcome, cites) = match checked {
                Ok(_) => ("valid", vec!["RFC 7208 §7.3"]),
                Err((rule, cite)) => {
                    params.push(("rule", Value::Keyword(rule.to_owned())));
                    ("invalid", vec!["RFC 7208 §7.3", cite])
                }
            };
            recorder.record(&step(position, &SpfCode::Target, outcome, &params, &cites));
        }
        match checked {
            Ok(_) => Target::Valid,
            Err(_) => Target::Invalid,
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
