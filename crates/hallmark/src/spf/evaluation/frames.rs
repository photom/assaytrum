//! The frames of `check_host()` (RFC 7208 §4): where each one records its
//! steps, its `<domain>`, and the outer frames that wait while an `include`
//! runs its inner `check_host()` (§5.2). The frames sit on an explicit
//! stack, so no frame stays on the call stack while the evaluation waits for
//! an answer (PAR-005). Within one call, the limit of 10 terms that cause
//! lookups bounds how deep the frames that need no answer can go (§4.6.4).

use super::terms::{Terms, outcome_of, range, record_term};
use super::{Evaluation, State, step};
use crate::spf::codes::SpfCode;
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, Position, Value};

/// One `check_host()`: the position of its step, and its `<domain>` as it
/// uses it, with the parties of the value it came from.
pub(super) struct Frame {
    pub(super) base: Vec<u64>,
    pub(super) domain: Data,
}

impl Frame {
    /// The position `tail` below the frame's step.
    pub(super) fn at(&self, tail: &[u64]) -> Vec<u64> {
        [self.base.as_slice(), tail].concat()
    }
}

/// An outer `check_host()` that waits for the inner one that its `include`
/// started.
pub(super) struct Suspended {
    frame: Frame,
    terms: Terms,
    /// The `include` term's position and its directive in the record.
    position: Vec<u64>,
    directive: usize,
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
        target: Result<String, &'static str>,
        domain: Data,
        recorder: &mut Recorder,
    ) {
        // The inner <domain> is the target in lookup form, without the final
        // dot that a domain-spec may end in (§7.3), and with its parties.
        let domain = match &target {
            Ok(name) => Data {
                bytes: name.as_bytes().to_vec(),
                from: domain.from,
            },
            Err(_) => domain,
        };
        let inner = Frame {
            base: [position, &[2]].concat(),
            domain,
        };
        let outer = core::mem::replace(&mut self.frame, inner);
        self.outer.push(Suspended {
            frame: outer,
            terms,
            position: position.to_vec(),
            directive,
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
            let position = self.frame.at(&[1]);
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
    /// that waits for it, and maps the result into its `include` term (RFC
    /// 7208 §5.2): `pass` matches, `fail`, `softfail` and `neutral` don't,
    /// `temperror` stays, and `permerror` and `none` give `permerror`.
    pub(super) fn return_include(
        &mut self,
        outer: Suspended,
        outcome: SpfOutcome,
        keyword: &'static str,
        recorder: &mut Recorder,
    ) {
        let (term_outcome, mapped) = match outcome {
            SpfOutcome::Pass => ("match", None),
            SpfOutcome::Fail | SpfOutcome::Softfail | SpfOutcome::Neutral => ("no_match", None),
            SpfOutcome::Temperror => ("temperror", Some(SpfOutcome::Temperror)),
            SpfOutcome::Permerror | SpfOutcome::None => ("permerror", Some(SpfOutcome::Permerror)),
        };
        self.record_check_host(keyword, term_outcome != "no_match", recorder);
        let Suspended {
            frame,
            terms,
            position,
            directive,
        } = outer;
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
            (_, Some(mapped)) => self.end(mapped, SpfReason::Nested { term }, recorder),
            _ => self.run_terms(terms, recorder),
        }
    }
}
