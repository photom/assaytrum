//! The lookups of `%{p}` (RFC 7208 §7.3): the PTR question at the client's
//! reverse name, then the address questions of the first 10 names, which
//! validate them as `ptr` does (§5.5, §4.6.4). An address error skips its
//! name, and a PTR error leaves no name. Every answer is in before the pick,
//! so the result doesn't depend on the order in which they arrive (TRC-012).
//! Each name keeps what its answer means, and the steps of the names show the
//! answers that the check hands over once every answer is in, when the trace
//! records (DNS-007, ADR 0101).
//! The lookups add nothing to the counts of §4.6.4. Their steps sit under the
//! `spf.target` step of a term or an explanation, or for the text of an
//! explanation, after its `dns.txt` step.

use super::exchanges::{
    Exchange, Outcome, VALIDATES, keep, ptr_names, questions_of, shown, waits, within,
};
use super::explanation::{EXPLANATION_TARGET, REFUSED, TEXT_P_LOOKUP, record_explanation};
use super::lookups::{FIRST_P_LOOKUP, FROM_DNS, FROM_SENDER, record_check_limit, reverse_name};
use super::terms::{TERM_TARGET, Terms, range, record_term};
use super::{Evaluation, Shown, State};
use crate::dns::codes::{Lookup, record_lookup};
use crate::dns::{Answer, QuestionType};
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::recorder::Recorder;
use crate::{Limit, Position};

/// A target or an explanation that waits for the lookups of `%{p}`.
pub(super) struct Validation {
    /// What goes on once the name is known, and where.
    resume: Resume,
    /// The lookups under way.
    phase: Phase,
}

/// What holds `%{p}`. A term's position is the result's too. An explanation
/// reaches no result, so it holds only the child of the frame at which its
/// `spf.explanation` step goes, and its place is built only when the
/// recorder records (TRC-004).
pub(super) enum Resume {
    /// The target of the directive at this index, in this walk, of the term
    /// at this position.
    Directive(Terms, usize, Vec<u64>),
    /// The target of the record's `redirect`, in this walk, at this position.
    Redirect(Terms, Vec<u64>),
    /// The `exp=` target of a `fail` with this reason, at this child of the
    /// frame (RFC 7208 §6.2).
    Explanation(SpfReason, Vec<u8>, u64),
    /// The fetched text of an explanation, for a `fail` with this reason, at
    /// this child of the frame.
    Text(SpfReason, Vec<u8>, u64),
}

/// The lookups of `%{p}` with every answer in, whose steps wait for the
/// address answers that the check hands over (DNS-007, ADR 0101).
pub(super) struct Validated {
    resume: Resume,
    record_type: QuestionType,
    names: Vec<Exchange>,
}

impl Validated {
    /// The address questions whose answers the steps of the names show, in
    /// the order of the PTR answer.
    pub(super) fn questions(&self) -> Vec<(QuestionType, &str)> {
        shown(self.record_type, &self.names, None)
    }
}

/// The lookups under way.
enum Phase {
    /// The PTR question at the client's reverse name.
    Reverse(String),
    /// The address questions of the names, of this type.
    Names(QuestionType, Vec<Exchange>),
}

impl Validation {
    /// The questions the lookups still wait for.
    pub(super) fn questions(&self) -> Vec<(QuestionType, &str)> {
        match &self.phase {
            Phase::Reverse(name) => vec![(QuestionType::Ptr, name.as_str())],
            Phase::Names(record_type, names) => questions_of(*record_type, names),
        }
    }

    /// Whether the lookups wait for this question.
    pub(super) fn waits_for(&self, record_type: QuestionType, name: &str) -> bool {
        match &self.phase {
            Phase::Reverse(asked) => {
                record_type == QuestionType::Ptr && asked.eq_ignore_ascii_case(name)
            }
            Phase::Names(asked, names) => record_type == *asked && waits(names, name),
        }
    }
}

impl Evaluation {
    /// Starts the lookups of `%{p}` for what `resume` names. The PTR question
    /// at the client's reverse name goes first (RFC 7208 §7.3).
    pub(super) fn start_validation(&mut self, resume: Resume) {
        let phase = Phase::Reverse(reverse_name(self.subject.client));
        self.state = State::Validating(Validation { resume, phase });
    }

    /// Takes an answer for the lookups of `%{p}`. Once every answer is in,
    /// the target or the text that waited expands with the name they give.
    pub(super) fn answer_validation(
        &mut self,
        mut validation: Validation,
        name: &str,
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) {
        let (record_type, mut names) = match validation.phase {
            Phase::Reverse(_) if matches!(lookup, Lookup::Limited(Limit::DnsQuestionCount)) => {
                return self.refused(validation.resume, recorder);
            }
            Phase::Reverse(reverse) => {
                // The place of the step is one level down, so it is built
                // only when the recorder records (TRC-004).
                if recorder.records() {
                    let (parent, first) = self.steps(&validation.resume);
                    let asked = (QuestionType::Ptr, reverse.as_bytes(), FROM_SENDER);
                    record_lookup(recorder, (&parent, first), asked, lookup, false);
                }
                let names = match lookup {
                    Lookup::Answer(Answer::Records(records)) => ptr_names(records),
                    // A PTR error, or no name, gives `unknown` (§7.3). An answer
                    // over a limit such as `answer_size` counts as an error,
                    // as in `ptr`.
                    Lookup::Answer(_) | Lookup::Limited(_) => Vec::new(),
                };
                if names.is_empty() {
                    return self.resume(validation.resume, None, recorder);
                }
                validation.phase = Phase::Names(self.address_type(), names);
                self.state = State::Validating(validation);
                return;
            }
            Phase::Names(record_type, names) => (record_type, names),
        };
        let client = self.subject.client.to_canonical();
        keep(&mut names, (name, lookup), (client, &VALIDATES));
        if waits_for_any(&names) {
            validation.phase = Phase::Names(record_type, names);
            self.state = State::Validating(validation);
            return;
        }
        let validated = Validated {
            resume: validation.resume,
            record_type,
            names,
        };
        if recorder.records() && !validated.questions().is_empty() {
            self.state = State::Shown(Shown::Names(validated));
            return;
        }
        self.names_answered(validated, &[], recorder);
    }

    /// Records the steps of the names of `validated`, with `lookups`, the
    /// answers to the questions of [`Validated::questions`] in that order, and
    /// expands what waited with the name they give.
    pub(super) fn names_answered(
        &mut self,
        validated: Validated,
        lookups: &[Lookup<'_>],
        recorder: &mut Recorder,
    ) {
        let Validated {
            resume,
            record_type,
            names,
        } = validated;
        self.record_names(&resume, (record_type, &names), lookups, recorder);
        let picked = self.pick(&names);
        // A refused name could change the pick, unless `<domain>` itself
        // validated, which the pick takes first (§7.3).
        let settled = match picked.as_deref() {
            Some(name) => name.as_bytes().eq_ignore_ascii_case(self.domain()),
            None => false,
        };
        if refused_any(&names) && !settled {
            return self.refused(resume, recorder);
        }
        self.resume(resume, picked.as_deref(), recorder);
    }

    /// `<domain>` as written, without a final dot.
    fn domain(&self) -> &[u8] {
        let written = self.frame.domain.bytes.as_slice();
        match written.strip_suffix(b".") {
            Some(relative) => relative,
            None => written,
        }
    }

    /// Ends the lookups of `%{p}` for what `resume` names, at `position`,
    /// once the check refused one of their questions, past
    /// `dns_question_count` (SAF-002). A target ends the evaluation with
    /// `permerror` through `spf.limit.check`, in place of its `spf.target`
    /// step, and an explanation leaves the `fail` without one (RFC 7208 §6.2).
    fn refused(&mut self, resume: Resume, recorder: &mut Recorder) {
        let term = match resume {
            Resume::Explanation(reason, _, child) => {
                record_explanation(recorder, (&self.frame.base, child), None, REFUSED);
                return self.explained(reason, None, recorder);
            }
            Resume::Text(reason, text, child) => {
                let at = (self.frame.base.as_slice(), child);
                record_explanation(recorder, at, Some(&text), REFUSED);
                return self.explained(reason, None, recorder);
            }
            // The limit's step goes out before its term's, as a child's does.
            Resume::Directive(terms, index, position) => {
                let term = Position { path: position };
                record_check_limit(recorder, (&term.path, TERM_TARGET), Some(&term));
                if let Some(found) = terms.record.directives.get(index) {
                    let text = range(&terms.text, &found.term);
                    let (mechanism, qualifier) = (&found.mechanism, found.qualifier);
                    let (outcome, counters) = ("permerror", self.counters);
                    record_term(
                        recorder, &term.path, text, mechanism, qualifier, outcome, counters,
                    );
                }
                term
            }
            Resume::Redirect(terms, position) => {
                let term = Position { path: position };
                record_check_limit(recorder, (&term.path, TERM_TARGET), Some(&term));
                if let Some((_, span, _)) = terms.redirect_term() {
                    let text = range(&terms.text, &span);
                    self.record_redirect(&term.path, text, "permerror", recorder);
                }
                term
            }
        };
        let limit = Limit::DnsQuestionCount;
        let reason = SpfReason::CheckLimit {
            limit,
            term: Some(term),
        };
        self.end(SpfOutcome::Permerror, reason, recorder);
    }

    /// The name for `%{p}` among the validated ones: `<domain>`, then the
    /// first below it, then the first, in the order of the PTR answer
    /// (RFC 7208 §7.3, REC-014).
    fn pick(&self, names: &[Exchange]) -> Option<String> {
        let domain = self.domain();
        let mut below = None;
        let mut first = None;
        for exchange in names {
            if !matches!(exchange.outcome, Some(Outcome::Match)) {
                continue;
            }
            let name = exchange.name.as_bytes();
            if name.eq_ignore_ascii_case(domain) {
                return Some(exchange.name.clone());
            }
            if below.is_none() && within(name, domain) {
                below = Some(&exchange.name);
            }
            if first.is_none() {
                first = Some(&exchange.name);
            }
        }
        match (below, first) {
            (Some(name), _) | (None, Some(name)) => Some(name.clone()),
            (None, None) => None,
        }
    }

    /// Expands what waited, with `validated` for `%{p}`, or `unknown` without
    /// one, and goes on.
    fn resume(&mut self, resume: Resume, validated: Option<&str>, recorder: &mut Recorder) {
        match resume {
            Resume::Redirect(terms, _) => self.expand_redirect(terms, validated, recorder),
            Resume::Explanation(reason, spec, child) => {
                self.explain_target(reason, child, &spec, validated, recorder);
            }
            Resume::Text(reason, text, child) => {
                self.explain_text(reason, child, &text, validated, recorder);
            }
            Resume::Directive(terms, index, position) => {
                let start = self.expand_term(&terms, index, &position, validated, recorder);
                if let Some(terms) = self.follow(terms, start, &position, recorder) {
                    self.run_terms(terms, recorder);
                }
            }
        }
    }

    /// Where the steps of the lookups go, for what `resume` names: after
    /// `dns.txt` from child 3 for the text of an explanation, and under
    /// `spf.target` from child 1 for a target. Only the trace reads it.
    fn steps(&self, resume: &Resume) -> (Vec<u64>, u64) {
        match resume {
            Resume::Text(_, _, child) => (self.frame.at(&[*child]), TEXT_P_LOOKUP),
            Resume::Explanation(_, _, child) => {
                (self.frame.at(&[*child, EXPLANATION_TARGET]), FIRST_P_LOOKUP)
            }
            Resume::Directive(_, _, position) | Resume::Redirect(_, position) => (
                [position.as_slice(), &[TERM_TARGET]].concat(),
                FIRST_P_LOOKUP,
            ),
        }
    }

    /// Records the address steps of the names, in the order of the PTR answer,
    /// after the PTR step of the lookups of `%{p}` for what `resume` names. It
    /// builds their place only when the recorder records (TRC-004). A refused
    /// question has no lookup step (SAF-002). `lookups` holds the answers to
    /// the questions of [`Validated::questions`] in that order.
    fn record_names(
        &self,
        resume: &Resume,
        names: (QuestionType, &[Exchange]),
        lookups: &[Lookup<'_>],
        recorder: &mut Recorder,
    ) {
        if !recorder.records() {
            return;
        }
        let (parent, first) = self.steps(resume);
        record_name_steps((&parent, first), names, lookups, recorder);
    }
}

/// Whether a name of `names` still waits for its answer.
fn waits_for_any(names: &[Exchange]) -> bool {
    for exchange in names {
        if exchange.outcome.is_none() {
            return true;
        }
    }
    false
}

/// Whether the check refused the question of a name of `names`, past
/// `dns_question_count` (SAF-002).
fn refused_any(names: &[Exchange]) -> bool {
    for exchange in names {
        if let Some(Outcome::Refused) = &exchange.outcome {
            return true;
        }
    }
    false
}

/// Records the address steps of `names` under `parent`, in the order of the
/// PTR answer, after the PTR step at `first`. A refused question has no
/// lookup step (SAF-002). `lookups` holds the answers to the questions of
/// [`Validated::questions`] in that order.
fn record_name_steps(
    (parent, first): (&[u64], u64),
    (record_type, names): (QuestionType, &[Exchange]),
    lookups: &[Lookup<'_>],
    recorder: &mut Recorder,
) {
    let mut lookups = lookups.iter();
    for exchange in names {
        match exchange.outcome {
            Some(Outcome::Match | Outcome::Miss | Outcome::Failed(..)) => {}
            Some(Outcome::Refused) | None => continue,
        }
        let Some(lookup) = lookups.next() else {
            return;
        };
        let j = exchange.index + 1;
        let asked = (record_type, exchange.name.as_bytes(), FROM_DNS);
        record_lookup(recorder, (parent, first + j), asked, lookup, false);
    }
}
