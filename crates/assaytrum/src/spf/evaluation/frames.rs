//! The frames of `check_host()` (RFC 7208 §4): where each one records its
//! steps, its `<domain>`, and the outer frames that wait while an `include`
//! (§5.2) or a `redirect` (§6.1) runs its inner `check_host()`. The frames sit on an explicit
//! stack, so no frame stays on the call stack while the evaluation waits for
//! an answer (PAR-005). Within one call, the limit of 10 terms that cause
//! lookups bounds how deep the frames that need no answer can go (§4.6.4).

use super::terms::{INNER_CHECK_HOST, Terms, outcome_of, range, record_term};
use super::{Evaluation, State, outcome_keyword, step, wide};
use crate::dns::codes::dns_data;
use crate::spf::codes::SpfCode;
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::TraceOnly;
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, Parties, Position, Value};

/// One `check_host()`: the position of its step, and its `<domain>` as it
/// uses it, with the parties of the value it came from.
#[derive(Clone)]
pub(super) struct Frame {
    pub(super) base: Vec<u64>,
    pub(super) domain: Data,
    /// The `domain-spec` of the record's `exp=` and the number of its terms,
    /// once the record parsed and when it has one (RFC 7208 §6.2).
    pub(super) exp: Option<(Vec<u8>, u64)>,
}

impl Suspended {
    /// The position of the term that waits.
    pub(super) fn position(&self) -> &[u64] {
        &self.position
    }
}

impl Frame {
    /// The position `tail` below the frame's step.
    pub(super) fn at(&self, tail: &[u64]) -> Vec<u64> {
        [self.base.as_slice(), tail].concat()
    }
}

/// An outer `check_host()` that waits for the inner one that its `include`
/// or `redirect` started.
pub(super) struct Suspended {
    frame: Frame,
    /// The term's position.
    position: Vec<u64>,
    waits: Waits,
}

/// The `<domain>` of an inner `check_host()`: a target in lookup form, with
/// the parties of its value, or the target as the trace gives it and the
/// rule it broke, which ends the inner `check_host()` at once (RFC 7208
/// §4.3).
pub(super) enum Inner {
    Valid(String, Parties),
    Invalid(&'static str, Data),
}

/// The term that waits for an inner `check_host()`.
pub(super) enum Waits {
    /// An `include`, with the walk it goes on with and its directive.
    Include { terms: Terms, directive: usize },
    /// A `redirect`, with its text in the record, which only the trace reads.
    Redirect { text: TraceOnly<Vec<u8>> },
}

// The children of `spf.check_host`, which `record_check_host` records for every frame and
// `Subject::finish` for the outermost.

/// `spf.domain_invalid`, child 1 of `spf.check_host` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
pub(super) const DOMAIN_INVALID: u64 = 1;

/// `dns.txt`, the record lookup, child 2 of `spf.check_host` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
pub(super) const RECORD_LOOKUP: u64 = 2;

/// `spf.records`, child 3 of `spf.check_host` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
pub(super) const RECORDS: u64 = 3;

/// `spf.parse`, child 4 of `spf.check_host` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
pub(super) const PARSE: u64 = 4;

/// The base of `spf.term`, child 4 + i of `spf.check_host` for the i-th term of the record,
/// counted from 1 ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
const TERM_BASE: u64 = 4;

/// The base of `spf.default`, child 5 + n of `spf.check_host`, where the record has n terms
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
pub(super) const DEFAULT_BASE: u64 = 5;

/// The base of `spf.explanation`, child 6 + n of `spf.check_host`, where the record has n terms
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
pub(super) const EXPLANATION_BASE: u64 = 6;

/// The child of `spf.check_host` that holds the `spf.term` of the term at `index`, counted from
/// 0 among the terms of the record: 4 + i, with i = index + 1.
pub(super) fn term_child(index: usize) -> u64 {
    let i = wide(index) + 1;
    TERM_BASE + i
}

impl Evaluation {
    /// Starts the inner `check_host()` of the `include` at `directive`, for
    /// the target `name` in lookup form, and suspends the outer one (RFC 7208
    /// §5.2). The inner frame's step is the term's second child, after
    /// `spf.target`.
    pub(super) fn start_include(
        &mut self,
        terms: Terms,
        directive: usize,
        position: &[u64],
        inner: Inner,
        recorder: &mut Recorder,
    ) {
        let waits = Waits::Include { terms, directive };
        self.push_frame(waits, position, inner, recorder);
    }

    /// Suspends the current `check_host()` for the term at `position`, and
    /// starts the inner one for the target in lookup form, or for the rule
    /// the target broke. The inner frame's step is the term's second child,
    /// after `spf.target`.
    pub(super) fn push_frame(
        &mut self,
        waits: Waits,
        position: &[u64],
        inner: Inner,
        recorder: &mut Recorder,
    ) {
        // The inner <domain> is the target in lookup form, without the final
        // dot that a domain-spec may end in (§7.3), and with its parties.
        let (domain, target) = match inner {
            Inner::Valid(name, from) => {
                let bytes = name.as_bytes().to_vec();
                (Data { bytes, from }, Ok(name))
            }
            Inner::Invalid(rule, domain) => (domain, Err(rule)),
        };
        let inner = Frame {
            base: [position, &[INNER_CHECK_HOST]].concat(),
            domain,
            exp: None,
        };
        let outer = core::mem::replace(&mut self.frame, inner);
        self.outer.push(Suspended {
            frame: outer,
            position: position.to_vec(),
            waits,
        });
        // An invalid <domain>, or one with a single label, gives none (§4.3).
        match target {
            Ok(name) if name.trim_end_matches('.').contains('.') => {
                self.state = State::Lookup(name);
            }
            Ok(_) => self.domain_invalid("single_label", recorder),
            Err(rule) => self.domain_invalid(rule, recorder),
        }
    }

    /// Ends the current `check_host()` with `none` for an invalid `<domain>`
    /// (RFC 7208 §4.3), which broke `rule`.
    fn domain_invalid(&mut self, rule: &'static str, recorder: &mut Recorder) {
        if recorder.records() {
            let params = [("rule", Value::Keyword(rule.to_owned()))];
            let position = self.frame.at(&[DOMAIN_INVALID]);
            let cite = ["RFC 7208 §4.3"];
            let invalid = step(&position, &SpfCode::DomainInvalid, "none", &params, &cite);
            recorder.record(&Step {
                decided: true,
                ..invalid
            });
        }
        self.end(SpfOutcome::None, SpfReason::NoValidDomain, recorder);
    }

    /// Records the step of the current `check_host()` with its result.
    pub(super) fn record_check_host(
        &self,
        outcome: &'static str,
        decided: bool,
        recorder: &mut Recorder,
    ) {
        if !recorder.records() {
            return;
        }
        let params = [("domain", Value::Data(self.frame.domain.clone()))];
        let cite = ["RFC 7208 §4"];
        let check_host = step(
            &self.frame.base,
            &SpfCode::CheckHost,
            outcome,
            &params,
            &cite,
        );
        recorder.record(&Step {
            decided,
            ..check_host
        });
    }

    /// Ends an inner `check_host()` with `outcome`, goes back to the frame
    /// that waits for it, and hands the result to its `include` or
    /// `redirect` term.
    pub(super) fn return_frame(
        &mut self,
        outer: Suspended,
        outcome: SpfOutcome,
        reason: SpfReason,
        recorder: &mut Recorder,
    ) {
        let Suspended {
            frame,
            position,
            waits,
        } = outer;
        match waits {
            Waits::Include { terms, directive } => {
                self.return_include(
                    frame,
                    terms,
                    (position, directive),
                    (outcome, reason),
                    recorder,
                );
            }
            Waits::Redirect { text } => {
                self.return_redirect(frame, &position, &text, outcome, reason, recorder);
            }
        }
    }

    /// Goes back from the inner `check_host()` of an `include` and maps its
    /// result into the term (RFC 7208 §5.2): `pass` matches, `fail`,
    /// `softfail` and `neutral` don't, `temperror` stays, and `permerror` and
    /// `none` give `permerror`.
    fn return_include(
        &mut self,
        frame: Frame,
        terms: Terms,
        (position, directive): (Vec<u64>, usize),
        (outcome, reason): (SpfOutcome, SpfReason),
        recorder: &mut Recorder,
    ) {
        let keyword = outcome_keyword(outcome);
        // A void lookup over its limit, and a question past a limit of the
        // check, keep their own reason.
        let keep = matches!(
            reason,
            SpfReason::VoidLookupLimit { .. } | SpfReason::CheckLimit { .. }
        );
        let (term_outcome, mapped) = match outcome {
            SpfOutcome::Pass => ("match", None),
            SpfOutcome::Fail | SpfOutcome::Softfail | SpfOutcome::Neutral => ("no_match", None),
            SpfOutcome::Temperror => ("temperror", Some(SpfOutcome::Temperror)),
            SpfOutcome::Permerror | SpfOutcome::None => ("permerror", Some(SpfOutcome::Permerror)),
        };
        self.record_check_host(keyword, term_outcome != "no_match", recorder);
        self.frame = frame;
        let Some(found) = terms.record.directives.get(directive) else {
            return self.run_terms(terms, recorder);
        };
        let text = range(&terms.text, &found.term);
        let counters = self.counters;
        let qualifier = found.qualifier;
        record_term(
            recorder,
            &position,
            text,
            &found.mechanism,
            qualifier,
            term_outcome,
            counters,
        );
        let term = Position { path: position };
        match (term_outcome, mapped) {
            ("match", _) => self.end(outcome_of(qualifier), SpfReason::Matched { term }, recorder),
            (_, Some(mapped)) if keep => self.end(mapped, reason, recorder),
            (_, Some(mapped)) => self.end(mapped, SpfReason::Nested { term }, recorder),
            _ => self.run_terms(terms, recorder),
        }
    }

    /// Goes back from the inner `check_host()` of a `redirect`, whose result
    /// becomes the outer one (RFC 7208 §6.1): `none` gives `permerror`, and a
    /// `temperror` or `permerror` names the term, except a void lookup over its
    /// limit and a question past a limit of the check, which keep their own
    /// reason.
    fn return_redirect(
        &mut self,
        frame: Frame,
        position: &[u64],
        text: &TraceOnly<Vec<u8>>,
        outcome: SpfOutcome,
        reason: SpfReason,
        recorder: &mut Recorder,
    ) {
        self.record_check_host(outcome_keyword(outcome), true, recorder);
        self.frame = frame;
        let term = Position {
            path: position.to_vec(),
        };
        let (mapped, reason, term_outcome) = match outcome {
            _ if matches!(
                reason,
                SpfReason::VoidLookupLimit { .. } | SpfReason::CheckLimit { .. }
            ) =>
            {
                (SpfOutcome::Permerror, reason, "permerror")
            }
            SpfOutcome::None | SpfOutcome::Permerror => (
                SpfOutcome::Permerror,
                SpfReason::Nested { term },
                "permerror",
            ),
            SpfOutcome::Temperror => (outcome, SpfReason::Nested { term }, "temperror"),
            _ => (outcome, reason, "applied"),
        };
        // The check keeps the text whenever the recorder records.
        if let TraceOnly::Kept(text) = text {
            self.record_redirect(position, text, term_outcome, recorder);
        }
        self.end(mapped, reason, recorder);
    }

    /// Records the `spf.term` step of a `redirect` with `outcome`, which
    /// decides its `check_host()` (RFC 7208 §6.1).
    pub(super) fn record_redirect(
        &self,
        position: &[u64],
        text: &[u8],
        outcome: &'static str,
        recorder: &mut Recorder,
    ) {
        if !recorder.records() {
            return;
        }
        let params = [
            ("text", dns_data(text)),
            ("name", Value::Keyword("redirect".to_owned())),
            ("lookups", Value::Count(self.counters.lookups)),
            ("void_lookups", Value::Count(self.counters.void_lookups)),
        ];
        let term = step(
            position,
            &SpfCode::Term,
            outcome,
            &params,
            &["RFC 7208 §6.1"],
        );
        recorder.record(&Step {
            decided: true,
            ..term
        });
    }
}
