//! The lookups of `%{p}` (RFC 7208 §7.3): the PTR question at the client's
//! reverse name, then the address questions of the first 10 names, which
//! validate them as `ptr` does (§5.5, §4.6.4). An address error skips its
//! name, and a PTR error leaves no name. Every answer is in before the pick,
//! so the result doesn't depend on the order in which they arrive (TRC-012).
//! The lookups add nothing to the counts of §4.6.4. Their steps sit under the
//! `spf.target` step of a term or an explanation, or for the text of an
//! explanation, after its `dns.txt` step.

use super::exchanges::{Exchange, keep, ptr_names, questions_of, validates, waits, within};
use super::explanation::{EXPLANATION_TARGET, TEXT_P_LOOKUP};
use super::lookups::{FIRST_P_LOOKUP, FROM_DNS, FROM_SENDER, reverse_name};
use super::terms::{TERM_TARGET, Terms};
use super::{Evaluation, State};
use crate::Data;
use crate::dns::codes::{Lookup, record_lookup};
use crate::dns::{Answer, QuestionType};
use crate::spf::SpfReason;
use crate::trace::recorder::Recorder;

/// A target or an explanation that waits for the lookups of `%{p}`.
pub(super) struct Validation {
    /// What goes on once the name is known.
    resume: Resume,
    /// The position of the term or of the `spf.explanation` step.
    position: Vec<u64>,
    /// The lookups under way.
    phase: Phase,
}

/// What holds `%{p}`.
pub(super) enum Resume {
    /// The target of the directive at this index, in this walk.
    Directive(Terms, usize),
    /// The target of the record's `redirect`, in this walk.
    Redirect(Terms),
    /// The `exp=` target of a `fail` with this reason (RFC 7208 §6.2).
    Explanation(SpfReason, Vec<u8>),
    /// The fetched text of an explanation, for a `fail` with this reason.
    Text(SpfReason, Vec<u8>),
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
    /// Starts the lookups of `%{p}` for what `resume` names, at `position`:
    /// the term, or the `spf.explanation` step. The PTR question at the
    /// client's reverse name goes first (RFC 7208 §7.3).
    pub(super) fn start_validation(&mut self, resume: Resume, position: &[u64]) {
        let phase = Phase::Reverse(reverse_name(self.subject.client));
        let validation = Validation {
            resume,
            position: position.to_vec(),
            phase,
        };
        self.state = State::Validating(validation);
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
            Phase::Reverse(reverse) => {
                let asked = Data {
                    bytes: reverse.into_bytes(),
                    from: FROM_SENDER,
                };
                let (parent, first) = steps(&validation.resume, &validation.position);
                let child = [parent.as_slice(), &[first]].concat();
                record_lookup(recorder, &child, QuestionType::Ptr, &asked, lookup, false);
                let names = match lookup {
                    Lookup::Answer(Answer::Records(records)) => ptr_names(records),
                    // A PTR error, or no name, gives `unknown` (§7.3). An answer
                    // over a limit such as `answer_size` counts as an error,
                    // as in `ptr`. `dns_question_count` ends the check through
                    // `spf.limit.check` instead, but leaves an explanation
                    // unexplained, as any problem does (SAF-002, §6.2).
                    Lookup::Answer(_) | Lookup::Limited(_) => Vec::new(),
                };
                if names.is_empty() {
                    let position = validation.position;
                    return self.resume(validation.resume, &position, None, recorder);
                }
                validation.phase = Phase::Names(self.address_type(), names);
                self.state = State::Validating(validation);
                return;
            }
            Phase::Names(record_type, names) => (record_type, names),
        };
        keep(&mut names, name, lookup);
        if waits_for_any(&names) {
            validation.phase = Phase::Names(record_type, names);
            self.state = State::Validating(validation);
            return;
        }
        let (parent, first) = steps(&validation.resume, &validation.position);
        record_names((&parent, first), record_type, &names, recorder);
        let picked = self.pick(&names);
        let position = validation.position;
        self.resume(validation.resume, &position, picked.as_deref(), recorder);
    }

    /// The name for `%{p}` among the validated ones: `<domain>`, then the
    /// first below it, then the first, in the order of the PTR answer
    /// (RFC 7208 §7.3, REC-014).
    fn pick(&self, names: &[Exchange]) -> Option<String> {
        let client = self.subject.client.to_canonical();
        let written = self.frame.domain.bytes.as_slice();
        let domain = match written.strip_suffix(b".") {
            Some(relative) => relative,
            None => written,
        };
        let mut below = None;
        let mut first = None;
        for exchange in names {
            let Some(stored) = &exchange.answer else {
                continue;
            };
            if !validates(stored, client) {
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
    fn resume(
        &mut self,
        resume: Resume,
        position: &[u64],
        validated: Option<&str>,
        recorder: &mut Recorder,
    ) {
        match resume {
            Resume::Redirect(terms) => self.expand_redirect(terms, validated, recorder),
            Resume::Explanation(reason, spec) => {
                self.explain_target(reason, position, &spec, validated, recorder);
            }
            Resume::Text(reason, text) => {
                self.explain_text(reason, position, &text, validated, recorder);
            }
            Resume::Directive(terms, index) => {
                let start = self.expand_term(&terms, index, position, validated, recorder);
                if let Some(terms) = self.follow(terms, start, position, recorder) {
                    self.run_terms(terms, recorder);
                }
            }
        }
    }
}

/// Where the steps of the lookups go, for what `resume` names at `position`:
/// after `dns.txt` from child 3 for the text of an explanation, and under
/// `spf.target` from child 1 for a target.
fn steps(resume: &Resume, position: &[u64]) -> (Vec<u64>, u64) {
    match resume {
        Resume::Text(..) => (position.to_vec(), TEXT_P_LOOKUP),
        Resume::Explanation(..) => {
            let target = [position, &[EXPLANATION_TARGET]].concat();
            (target, FIRST_P_LOOKUP)
        }
        Resume::Directive(..) | Resume::Redirect(..) => {
            let target = [position, &[TERM_TARGET]].concat();
            (target, FIRST_P_LOOKUP)
        }
    }
}

/// Whether a name of `names` still waits for its answer.
fn waits_for_any(names: &[Exchange]) -> bool {
    for exchange in names {
        if exchange.answer.is_none() {
            return true;
        }
    }
    false
}

/// Records the address steps of the names under `parent`, in the order of
/// the PTR answer, after its PTR step at `first`.
fn record_names(
    (parent, first): (&[u64], u64),
    record_type: QuestionType,
    names: &[Exchange],
    recorder: &mut Recorder,
) {
    if !recorder.records() {
        return;
    }
    for exchange in names {
        let Some(stored) = &exchange.answer else {
            continue;
        };
        let j = exchange.index + 1;
        let child = [parent, &[first + j]].concat();
        let asked = Data {
            bytes: exchange.name.as_bytes().to_vec(),
            from: FROM_DNS,
        };
        record_lookup(
            recorder,
            &child,
            record_type,
            &asked,
            &stored.lookup(),
            false,
        );
    }
}
