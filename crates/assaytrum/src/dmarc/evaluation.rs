//! The DMARC evaluation of one message (DMC-002): it reads the author domain from the From
//! fields, runs policy discovery, and gives the result with its steps under the `dmarc` slot.
//! A result decided before a record applies ends it there. A record that applies goes on to
//! alignment and the policy, once the authenticated identifiers have come.

use super::alignment::{Alignment, Candidates};
use super::author::Author;
use super::discovery::rfc7489::{self, SuffixLookup};
use super::discovery::{Discovered, Failure, TreeWalk, WalkSteps};
use super::policy::{Decision, Pending, Prepared, policy_steps, prepare};
use super::record::{Mode, Record, record_steps};
use super::result::{
    ALIGNMENT, AUTHOR, AfterDiscovery, Applied, DISCOVERY, ExistenceAnswer, FromFields, POLICY,
    RECORD, RESULT, Settled, decided, evaluated, from_author, from_discovery, record_result,
};
use crate::address::header::ListLimits;
use crate::dns::Answer;
use crate::dns::codes::Lookup;
use crate::trace::TraceOnly;
use crate::trace::recorder::Recorder;
use crate::{DmarcResult, Domain, HeaderLimit, Position, QuestionType};

/// The position of the `dmarc` slot under the root.
pub(crate) const SLOT: u64 = 5;

/// The position of `dmarc.discovery`.
const DISCOVERY_POSITION: [u64; 3] = [SLOT, RESULT, DISCOVERY];

/// Policy discovery in the mode in use.
enum Discovery {
    /// The DNS tree walk of RFC 9989 §4.10.1.
    Walk(TreeWalk),
    /// RFC 7489 §6.6.3, with the public suffix of the author domain.
    Rfc7489(rfc7489::Discovery),
}

/// The author domain and the record that applies to it.
struct Applying {
    domain: Domain,
    /// The author domain in lookup form.
    lookup: String,
    text: Vec<u8>,
    record: Record,
    /// The steps of policy discovery, which wait for the TXT answers that the check hands
    /// over once the evaluation has its result (DNS-007, ADR 0101).
    discovery: TraceOnly<WalkSteps>,
}

/// The policy of the record that applies (REC-032, ADR 0076).
enum Tags {
    /// Decided without the question whether the author domain exists.
    Decided(Decision),
    /// Waits for the answer to the A question at the author domain.
    Asking(Pending),
    /// What the answer to the A question gave, which the policy reads.
    Answered(Pending, AuthorExistence),
}

/// Whether the author domain exists, as the answer to the A question at it gave. The
/// evaluation keeps this, and no copy of the answer (RFC 9989 §3.2.13, ADR 0101).
enum AuthorExistence {
    /// NXDOMAIN: the author domain doesn't exist.
    Absent,
    /// Records, or none of that type: the author domain exists.
    Exists,
    /// The question failed, or the check refused it.
    Failed(Failure),
}

/// A record that applies with its result, and what its last steps show: the alignment, with
/// the SPF failure for the hint of DMC-009, and the decision of the policy.
struct Concluded {
    applying: Applying,
    alignment: Alignment,
    spf_failure: TraceOnly<Option<Position>>,
    decision: Decision,
    result: DmarcResult,
    /// Whether the A question at the author domain went out, so that the `dns.a` step shows
    /// its answer.
    asked: bool,
}

/// A result whose steps wait for the answers that the check hands over (DNS-007, ADR 0101).
enum Awaiting {
    /// Discovery gave the result, with the steps of the tree walk.
    Discovered(WalkSteps, Box<DmarcResult>),
    /// A record applies.
    Concluded(Box<Concluded>),
}

impl Awaiting {
    /// The questions whose answers the steps show, in the order of the steps: the TXT
    /// questions of discovery, then those of alignment's walks, then the A question at the
    /// author domain when it went out.
    fn questions(&self) -> Vec<(QuestionType, &str)> {
        let concluded = match self {
            Awaiting::Discovered(steps, _) => return steps.questions(),
            Awaiting::Concluded(concluded) => concluded,
        };
        let mut questions = match &concluded.applying.discovery {
            TraceOnly::Kept(steps) => steps.questions(),
            TraceOnly::Dropped => Vec::new(),
        };
        questions.extend(concluded.alignment.hand_over());
        if concluded.asked {
            questions.push((QuestionType::A, concluded.applying.lookup.as_str()));
        }
        questions
    }
}

/// Where the evaluation stands.
enum State {
    /// Policy discovery runs for the author domain, `lookup` in lookup form.
    Discovering {
        domain: Domain,
        lookup: String,
        discovery: Discovery,
    },
    /// Discovery found the record that applies, and the evaluation waits for the identifiers.
    /// The A question at the author domain goes out now when the policy needs it.
    Found(Applying, Tags),
    /// Alignment runs, with the policy and the SPF failure for the hint of DMC-009.
    Aligning {
        applying: Applying,
        policy: Tags,
        alignment: Alignment,
        spf_failure: TraceOnly<Option<Position>>,
    },
    /// The result, whose steps wait for the answers that the check hands over, when the trace
    /// records (DNS-007, ADR 0101).
    AwaitingHandOver(Awaiting),
    /// The result, with its steps recorded.
    Done(DmarcResult),
    /// Only while the evaluation moves from one state to the next.
    Moving,
}

/// What SPF and DKIM give, which comes once they have results (DMC-005, DMC-013).
enum Identifiers {
    Waiting,
    /// The identifiers and the unfinished results, and the SPF result for MAIL FROM when it
    /// gave `fail` or `softfail`, for the hint of DMC-009.
    Given {
        candidates: Candidates,
        spf_failure: TraceOnly<Option<Position>>,
    },
}

/// The DMARC evaluation of one message.
pub(crate) struct Evaluation {
    mode: Mode,
    state: State,
    identifiers: Identifiers,
}

impl Evaluation {
    /// Starts the evaluation in `mode` from `values`, the From field values in header order,
    /// with `header_limit`, the header limit that stopped the splitter, if one did. It records
    /// `dmarc.author`, and ends at once when the From fields give no author domain.
    pub(crate) fn start(
        values: &[&[u8]],
        header_limit: Option<HeaderLimit>,
        (limits, mode): (&ListLimits, Mode),
        recorder: &mut Recorder,
    ) -> Evaluation {
        let author = Author::read(values, header_limit, limits);
        author.record(recorder, &[SLOT, AUTHOR]);
        let state = match from_author(author.found(), &result_position()) {
            FromFields::Result(result) => finish(recorder, mode, *result),
            FromFields::Domain { domain, lookup } => {
                let position = &DISCOVERY_POSITION;
                let discovery = match mode {
                    Mode::Rfc9989 => Discovery::Walk(TreeWalk::start(lookup, position)),
                    Mode::Rfc7489 => {
                        Discovery::Rfc7489(rfc7489::Discovery::start(lookup, position))
                    }
                };
                State::Discovering {
                    domain: domain.clone(),
                    lookup: lookup.to_owned(),
                    discovery,
                }
            }
        };
        let identifiers = Identifiers::Waiting;
        Evaluation {
            mode,
            state,
            identifiers,
        }
    }

    /// Takes the authenticated identifiers and the unfinished results, `candidates`, with
    /// `spf_failure`, the SPF result for MAIL FROM when it gave `fail` or `softfail` (DMC-005,
    /// DMC-009, DMC-013).
    pub(crate) fn identifiers(
        &mut self,
        candidates: Candidates,
        spf_failure: TraceOnly<Option<Position>>,
        recorder: &mut Recorder,
    ) {
        if let Identifiers::Waiting = self.identifiers {
            self.identifiers = Identifiers::Given {
                candidates,
                spf_failure,
            };
            self.advance(recorder);
        }
    }

    /// The name of the A question at the author domain, while the policy waits for its answer
    /// (REC-032, ADR 0076).
    pub(crate) fn existence_question(&self) -> Option<&str> {
        match &self.state {
            State::Found(applying, Tags::Asking(_))
            | State::Aligning {
                applying,
                policy: Tags::Asking(_),
                ..
            } => Some(&applying.lookup),
            _ => None,
        }
    }

    /// Takes the answer to the A question at `name`, without regard to case.
    pub(crate) fn answer_existence(
        &mut self,
        name: &str,
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) {
        let (State::Found(applying, policy)
        | State::Aligning {
            applying, policy, ..
        }) = &mut self.state
        else {
            return;
        };
        let Tags::Asking(pending) = policy else {
            return;
        };
        if !applying.lookup.eq_ignore_ascii_case(name) {
            return;
        }
        let existence = match lookup {
            Lookup::Answer(Answer::TemporaryFailure(description)) => {
                AuthorExistence::Failed(Failure::Dns(description.clone()))
            }
            Lookup::Limited(limit) => AuthorExistence::Failed(Failure::Limited(*limit)),
            // RFC 9989 §3.2.13: only NXDOMAIN says that a name doesn't exist.
            Lookup::Answer(Answer::NameNotFound) => AuthorExistence::Absent,
            Lookup::Answer(Answer::Records(_) | Answer::NoRecords) => AuthorExistence::Exists,
        };
        *policy = Tags::Answered(*pending, existence);
        self.advance(recorder);
    }

    /// The TXT questions the evaluation waits for.
    pub(crate) fn questions(&self) -> Vec<String> {
        let mut names = Vec::new();
        if let State::Aligning { alignment, .. } = &self.state {
            return alignment.questions();
        }
        if let State::Discovering { discovery, .. } = &self.state {
            let name = match discovery {
                Discovery::Walk(walk) => walk.question(),
                Discovery::Rfc7489(discovery) => discovery.question(),
            };
            if let Some(name) = name {
                names.push(name);
            }
        }
        names
    }

    /// The domains whose public suffix answer the evaluation waits for, in RFC 7489 mode.
    pub(crate) fn suffix_questions(&self) -> Vec<&str> {
        let mut domains = Vec::new();
        if let State::Aligning { alignment, .. } = &self.state {
            return alignment.suffix_questions();
        }
        if let State::Discovering {
            discovery: Discovery::Rfc7489(discovery),
            ..
        } = &self.state
            && let Some(domain) = discovery.suffix_question()
        {
            domains.push(domain);
        }
        domains
    }

    /// Takes the answer to the TXT question at `name`, without regard to case.
    pub(crate) fn answer(&mut self, name: &str, lookup: &Lookup<'_>, recorder: &mut Recorder) {
        if let State::Aligning { alignment, .. } = &mut self.state {
            alignment.answer(name, lookup, recorder);
            self.advance(recorder);
            return;
        }
        let State::Discovering { discovery, .. } = &mut self.state else {
            return;
        };
        let ended = match discovery {
            Discovery::Walk(walk) => match walk.question() {
                Some(asked) if asked.eq_ignore_ascii_case(name) => walk.answer(lookup, recorder),
                _ => None,
            },
            Discovery::Rfc7489(discovery) => match discovery.question() {
                Some(asked) if asked.eq_ignore_ascii_case(name) => {
                    discovery.answer(lookup, recorder)
                }
                _ => None,
            },
        };
        if let Some(ended) = ended {
            self.discovered(ended, recorder);
        }
    }

    /// Takes the public suffix answer for `domain`, in RFC 7489 mode.
    pub(crate) fn answer_suffix(
        &mut self,
        domain: &str,
        lookup: &SuffixLookup<'_>,
        recorder: &mut Recorder,
    ) {
        if let State::Aligning { alignment, .. } = &mut self.state {
            alignment.answer_suffix(domain, lookup, recorder.records());
            self.advance(recorder);
            return;
        }
        let State::Discovering {
            discovery: Discovery::Rfc7489(discovery),
            ..
        } = &mut self.state
        else {
            return;
        };
        let waits = match discovery.suffix_question() {
            Some(asked) => asked.eq_ignore_ascii_case(domain),
            None => false,
        };
        if !waits {
            return;
        }
        if let Some(ended) = discovery.answer_suffix(lookup, recorder) {
            self.discovered(ended, recorder);
        }
    }

    /// The result, once the evaluation has one.
    pub(crate) fn result(&self) -> Option<&DmarcResult> {
        match &self.state {
            State::Done(result) => Some(result),
            State::Discovering { .. }
            | State::Found(..)
            | State::Aligning { .. }
            | State::AwaitingHandOver(_)
            | State::Moving => None,
        }
    }

    /// Moves on from how discovery ended: to the record that applies, or to the result.
    fn discovered(&mut self, ended: Discovered, recorder: &mut Recorder) {
        if !matches!(self.state, State::Discovering { .. }) {
            return;
        }
        let State::Discovering {
            domain,
            lookup,
            discovery,
        } = core::mem::replace(&mut self.state, State::Moving)
        else {
            return;
        };
        let steps = match discovery {
            // A check that doesn't record has no steps (TRC-004).
            _ if !recorder.records() => TraceOnly::Dropped,
            Discovery::Walk(walk) => TraceOnly::Kept(walk.steps(&ended)),
            Discovery::Rfc7489(discovery) => TraceOnly::Kept(discovery.steps(&ended)),
        };
        self.state = match from_discovery(&domain, ended, &result_position()) {
            AfterDiscovery::Result(result) => match steps {
                TraceOnly::Kept(steps) => {
                    State::AwaitingHandOver(Awaiting::Discovered(steps, result))
                }
                TraceOnly::Dropped => finish(recorder, self.mode, *result),
            },
            AfterDiscovery::Found { at, text, record } => {
                let at_author = at.eq_ignore_ascii_case(without_dot(&lookup));
                let policy = match prepare(&record, at_author, self.mode) {
                    Prepared::Decided(decision) => Tags::Decided(decision),
                    Prepared::Pending(pending) => Tags::Asking(pending),
                };
                let applying = Applying {
                    domain,
                    lookup,
                    text,
                    record,
                    discovery: steps,
                };
                State::Found(applying, policy)
            }
        };
        self.advance(recorder);
    }

    /// Moves the evaluation on as far as what it has lets it.
    fn advance(&mut self, recorder: &mut Recorder) {
        let state = core::mem::replace(&mut self.state, State::Moving);
        self.state = match state {
            State::Found(applying, Tags::Decided(Decision::NotApplied)) => {
                // DMARC doesn't apply (RFC 9989 §4.10.1): an empty alignment stands in, unread.
                let none = Candidates::passed(Vec::new());
                let alignment =
                    Alignment::start(&applying.lookup, none, &applying.record, self.mode);
                let policy = Tags::Decided(Decision::NotApplied);
                self.aligned(applying, policy, (alignment, TraceOnly::Dropped), recorder)
            }
            State::Found(applying, policy) => match &mut self.identifiers {
                Identifiers::Given {
                    candidates,
                    spf_failure,
                } => {
                    let given = Candidates {
                        identifiers: core::mem::take(&mut candidates.identifiers),
                        unfinished: core::mem::take(&mut candidates.unfinished),
                    };
                    let alignment =
                        Alignment::start(&applying.lookup, given, &applying.record, self.mode);
                    let spf_failure = core::mem::replace(spf_failure, TraceOnly::Dropped);
                    self.aligned(applying, policy, (alignment, spf_failure), recorder)
                }
                Identifiers::Waiting => State::Found(applying, policy),
            },
            State::Aligning {
                applying,
                policy,
                alignment,
                spf_failure,
            } => self.aligned(applying, policy, (alignment, spf_failure), recorder),
            other => other,
        };
    }

    /// The result once alignment has its outcome and the policy what it needs, or alignment
    /// still running. `spf_failure` is the SPF result for MAIL FROM when it gave `fail` or
    /// `softfail` (DMC-009).
    fn aligned(
        &self,
        applying: Applying,
        policy: Tags,
        (alignment, spf_failure): (Alignment, TraceOnly<Option<Position>>),
        recorder: &mut Recorder,
    ) -> State {
        let ready = match (&policy, alignment.outcome()) {
            (Tags::Decided(decision), Some(outcome)) => {
                Some((Settled::Decided(*decision), outcome))
            }
            (Tags::Answered(pending, existence), Some(outcome)) => {
                let answer = existence_answer(existence, &applying.lookup);
                Some((Settled::Answered(*pending, answer), outcome))
            }
            // The result waits for alignment, and for the A answer, which the result names
            // the tag of, as the check waits for every question it handed out.
            (Tags::Decided(_) | Tags::Answered(..), None) | (Tags::Asking(_), _) => None,
        };
        let found = match ready {
            Some((settled, outcome)) => {
                let applied = Applied {
                    author: &applying.domain,
                    text: &applying.text,
                    record: &applying.record,
                    policy: settled,
                    alignment: &alignment,
                };
                match evaluated(&applied, &result_position()) {
                    Some(result) => Some((result, decided(settled, &outcome))),
                    None => None,
                }
            }
            None => None,
        };
        let Some((result, decision)) = found else {
            return State::Aligning {
                applying,
                policy,
                alignment,
                spf_failure,
            };
        };
        let concluded = Concluded {
            applying,
            alignment,
            spf_failure,
            decision,
            result,
            asked: matches!(policy, Tags::Answered(..)),
        };
        self.ended(concluded, recorder)
    }

    /// Ends the evaluation with the steps of `concluded`, or, when the trace records and some
    /// of them show answers, waits for the check to hand those over: the TXT answers of
    /// discovery and of alignment's walks, and the A answer when the question went out
    /// (DNS-007, ADR 0101). Discovery has steps whenever the trace records.
    fn ended(&self, concluded: Concluded, recorder: &mut Recorder) -> State {
        let walked = matches!(concluded.applying.discovery, TraceOnly::Kept(_));
        if (concluded.asked || walked) && recorder.records() {
            return State::AwaitingHandOver(Awaiting::Concluded(Box::new(concluded)));
        }
        State::Done(self.conclude(concluded, &[], recorder))
    }

    /// The questions whose answers the steps of the evaluation show, once it has its result
    /// and waits for the check to hand them over (DNS-007, ADR 0101).
    pub(crate) fn hand_over(&self) -> Option<Vec<(QuestionType, &str)>> {
        match &self.state {
            State::AwaitingHandOver(awaiting) => Some(awaiting.questions()),
            _ => None,
        }
    }

    /// Takes `lookups`, the answers to the questions of [`Evaluation::hand_over`] in that
    /// order, records the steps that wait for them, and ends with the result.
    pub(crate) fn answers(&mut self, lookups: &[Lookup<'_>], recorder: &mut Recorder) {
        if !matches!(self.state, State::AwaitingHandOver(_)) {
            return;
        }
        let State::AwaitingHandOver(awaiting) = core::mem::replace(&mut self.state, State::Moving)
        else {
            return;
        };
        let result = match awaiting {
            Awaiting::Discovered(steps, result) => {
                steps.record(lookups, recorder);
                record_result(recorder, self.mode, &result);
                *result
            }
            Awaiting::Concluded(concluded) => self.conclude(*concluded, lookups, recorder),
        };
        self.state = State::Done(result);
    }

    /// Records the steps of a record that applies and its result, and gives the result: the
    /// steps of the tree walk when they wait, `dmarc.record`, `dmarc.alignment` when alignment
    /// ran, with the SPF failure for its hint, `dmarc.policy` with the A question when it went
    /// out, and `dmarc.result` (DMC-005, DMC-006, DMC-009, REC-032). `lookups` holds the
    /// answers that the steps show, in the order of [`Evaluation::hand_over`].
    fn conclude(
        &self,
        concluded: Concluded,
        lookups: &[Lookup<'_>],
        recorder: &mut Recorder,
    ) -> DmarcResult {
        let Concluded {
            applying,
            alignment,
            spf_failure,
            decision,
            result,
            asked,
        } = concluded;
        let rest = match &applying.discovery {
            TraceOnly::Kept(steps) => steps.record(lookups, recorder),
            TraceOnly::Dropped => lookups,
        };
        let parts = (applying.text.as_slice(), &applying.record);
        record_steps(recorder, &[SLOT, RESULT, RECORD], parts, self.mode);
        // DMARC doesn't apply (RFC 9989 §4.10.1), so alignment didn't run.
        let rest = if matches!(decision, Decision::NotApplied) {
            rest
        } else {
            let position = [SLOT, RESULT, ALIGNMENT];
            alignment.record(recorder, &position, spf_failure.kept(), rest)
        };
        let answer = if asked { rest.first() } else { None };
        let parts = (applying.text.as_slice(), &applying.record, self.mode);
        let question = (applying.lookup.as_str(), answer);
        policy_steps(recorder, &[SLOT, RESULT, POLICY], parts, decision, question);
        record_result(recorder, self.mode, &result);
        result
    }
}

/// The answer to the A question at `name`, as the policy reads it from `existence`, with the
/// cause of a failed question (RFC 9989 §3.2.13, GEN-005).
fn existence_answer<'a>(existence: &'a AuthorExistence, name: &'a str) -> ExistenceAnswer<'a> {
    match existence {
        AuthorExistence::Failed(cause) => ExistenceAnswer::Failed { name, cause },
        AuthorExistence::Absent => ExistenceAnswer::Absent,
        AuthorExistence::Exists => ExistenceAnswer::Exists,
    }
}

/// `domain` without a final dot.
fn without_dot(domain: &str) -> &str {
    match domain.strip_suffix('.') {
        Some(relative) => relative,
        None => domain,
    }
}

/// The DMARC evaluation of a message from its first state, in which it waits for the end of
/// the header section (ADR 0101).
pub(crate) enum Dmarc {
    /// The header section hasn't ended.
    Header,
    /// The evaluation runs, or has its result.
    Running(Box<Evaluation>),
}

impl Dmarc {
    /// Starts the evaluation once the header section ends, as [`Evaluation::start`] does.
    pub(crate) fn start(
        &mut self,
        values: &[&[u8]],
        header_limit: Option<HeaderLimit>,
        context: (&ListLimits, Mode),
        recorder: &mut Recorder,
    ) {
        if let Dmarc::Header = self {
            let evaluation = Evaluation::start(values, header_limit, context, recorder);
            *self = Dmarc::Running(Box::new(evaluation));
        }
    }

    /// Whether the evaluation runs and waits for the authenticated identifiers.
    pub(crate) fn waits_for_identifiers(&self) -> bool {
        match self {
            Dmarc::Header => false,
            Dmarc::Running(evaluation) => {
                matches!(evaluation.identifiers, Identifiers::Waiting)
            }
        }
    }

    /// Takes the authenticated identifiers, as [`Evaluation::identifiers`] does.
    pub(crate) fn identifiers(
        &mut self,
        candidates: Candidates,
        spf_failure: TraceOnly<Option<Position>>,
        recorder: &mut Recorder,
    ) {
        if let Dmarc::Running(evaluation) = self {
            evaluation.identifiers(candidates, spf_failure, recorder);
        }
    }

    /// The questions the evaluation waits for, by type and name: TXT for discovery and
    /// alignment, and A at the author domain for the policy (REC-032).
    pub(crate) fn questions(&self) -> Vec<(QuestionType, String)> {
        let mut questions = Vec::new();
        if let Dmarc::Running(evaluation) = self {
            for name in evaluation.questions() {
                questions.push((QuestionType::Txt, name));
            }
            if let Some(name) = evaluation.existence_question() {
                questions.push((QuestionType::A, name.to_owned()));
            }
        }
        questions
    }

    /// Takes `lookup`, the answer to the question of `record_type` at `name`.
    pub(crate) fn answer(
        &mut self,
        (record_type, name): (QuestionType, &str),
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) {
        let Dmarc::Running(evaluation) = self else {
            return;
        };
        match record_type {
            QuestionType::Txt => evaluation.answer(name, lookup, recorder),
            QuestionType::A => evaluation.answer_existence(name, lookup, recorder),
            QuestionType::Aaaa | QuestionType::Mx | QuestionType::Ptr => {}
        }
    }

    /// The domains whose public suffix answer the evaluation waits for, in RFC 7489 mode.
    pub(crate) fn suffix_questions(&self) -> Vec<String> {
        let mut domains = Vec::new();
        if let Dmarc::Running(evaluation) = self {
            for domain in evaluation.suffix_questions() {
                domains.push(domain.to_owned());
            }
        }
        domains
    }

    /// Takes `lookup`, the public suffix answer for `domain`.
    pub(crate) fn answer_suffix(
        &mut self,
        domain: &str,
        lookup: &SuffixLookup<'_>,
        recorder: &mut Recorder,
    ) {
        if let Dmarc::Running(evaluation) = self {
            evaluation.answer_suffix(domain, lookup, recorder);
        }
    }

    /// The questions whose answers the last steps of the evaluation show, as
    /// [`Evaluation::hand_over`] gives them.
    pub(crate) fn hand_over(&self) -> Option<Vec<(QuestionType, &str)>> {
        match self {
            Dmarc::Header => None,
            Dmarc::Running(evaluation) => evaluation.hand_over(),
        }
    }

    /// Takes `lookups`, the answers to the questions of [`Dmarc::hand_over`] in that order, as
    /// [`Evaluation::answers`] does.
    pub(crate) fn answers(&mut self, lookups: &[Lookup<'_>], recorder: &mut Recorder) {
        if let Dmarc::Running(evaluation) = self {
            evaluation.answers(lookups, recorder);
        }
    }

    /// The result, once the evaluation has one.
    pub(crate) fn result(&self) -> Option<&DmarcResult> {
        match self {
            Dmarc::Header => None,
            Dmarc::Running(evaluation) => evaluation.result(),
        }
    }
}

/// The position of `dmarc.result`.
fn result_position() -> Position {
    Position {
        path: vec![SLOT, RESULT],
    }
}

/// Records `result` with the slot, and ends the evaluation with it.
fn finish(recorder: &mut Recorder, mode: Mode, result: DmarcResult) -> State {
    record_result(recorder, mode, &result);
    State::Done(result)
}

#[cfg(test)]
mod tests {
    use super::Evaluation;
    use crate::address::header::ListLimits;
    use crate::dmarc::alignment::{Candidates, Identifier, Kind, Source, Unfinished};
    use crate::dmarc::discovery::FROM_SENDER;
    use crate::dmarc::discovery::rfc7489::SuffixLookup;
    use crate::dmarc::record::Mode;
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::trace::recorder::Recorder;
    use crate::trace::{TraceOnly, event_position, split_records};
    use crate::{
        Data, DmarcOutcome, DmarcReason, Level, Limit, NotApplied, PolicyTag, Position,
        QuestionType, SuffixAnswer,
    };

    /// When the identifiers come.
    enum Given {
        Never,
        Before(Vec<Identifier>),
        After(Vec<Identifier>),
        /// Before, with unfinished results.
        Both(Vec<Identifier>, Vec<Unfinished>),
    }

    /// What one run of the evaluation gave: the TXT names, the A names and the suffix domains
    /// asked, the evaluation, and its events by position.
    struct Run {
        asked: Vec<String>,
        evaluation: Evaluation,
        events: Vec<(Vec<u64>, String)>,
    }

    /// Runs the evaluation in `mode` for the From field `value`. The TXT question at
    /// `_dmarc.void.test` finds `record` when there is one, the questions at the names in
    /// `failing` fail, and other names have no records. Each public suffix answer is `suffix`.
    fn run(
        value: &str,
        mode: Mode,
        (record, failing): (Option<&str>, &[&str]),
        (suffix, given): (&SuffixAnswer, Given),
    ) -> Run {
        run_at(Level::Full, value, (mode, record, failing), (suffix, given))
    }

    /// `run`, with the trace at `level`.
    fn run_at(
        level: Level,
        value: &str,
        (mode, record, failing): (Mode, Option<&str>, &[&str]),
        (suffix, given): (&SuffixAnswer, Given),
    ) -> Run {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let limits = ListLimits {
            comment_depth: 16,
            mailbox_count: 64,
            address_size: 1024,
        };
        let values: [&[u8]; 1] = [value.as_bytes()];
        let mut evaluation = Evaluation::start(&values, None, (&limits, mode), &mut recorder);
        let later = match given {
            Given::Never => None,
            Given::Before(list) => {
                let given = Candidates::passed(list);
                evaluation.identifiers(given, TraceOnly::Kept(None), &mut recorder);
                None
            }
            Given::Both(identifiers, unfinished) => {
                let given = Candidates {
                    identifiers,
                    unfinished,
                };
                evaluation.identifiers(given, TraceOnly::Kept(None), &mut recorder);
                None
            }
            Given::After(list) => Some(list),
        };
        let mut asked = Vec::new();
        loop {
            let names = evaluation.questions();
            let mut domains = Vec::new();
            for domain in evaluation.suffix_questions() {
                domains.push(domain.to_owned());
            }
            let existence = match evaluation.existence_question() {
                Some(name) => vec![name.to_owned()],
                None => Vec::new(),
            };
            if names.is_empty() && domains.is_empty() && existence.is_empty() {
                break;
            }
            for name in existence {
                let answer = answer_at(&name, record, failing);
                // An answer at a name under `big.` goes over `answer_size`.
                let lookup = match name.starts_with("big.") {
                    true => Lookup::Limited(Limit::AnswerSize),
                    false => Lookup::Answer(&answer),
                };
                evaluation.answer_existence(&name, &lookup, &mut recorder);
                asked.push(name);
            }
            for domain in domains {
                evaluation.answer_suffix(&domain, &SuffixLookup::Answer(suffix), &mut recorder);
                asked.push(domain);
            }
            for name in names {
                let answer = answer_at(&name, record, failing);
                evaluation.answer(&name, &Lookup::Answer(&answer), &mut recorder);
                asked.push(name);
            }
        }
        if let Some(list) = later {
            assert_eq!(evaluation.result(), None);
            let given = Candidates::passed(list);
            evaluation.identifiers(given, TraceOnly::Kept(None), &mut recorder);
        }
        hand_over(&mut evaluation, (record, failing), &mut recorder);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        Run {
            asked,
            evaluation,
            events,
        }
    }

    /// Hands `evaluation` the answers to the names it lists once it has its result, as the
    /// check does from its question table, with the answers of [`answer_at`]: an answer at a
    /// name under `big.` goes over `answer_size`.
    fn hand_over(
        evaluation: &mut Evaluation,
        (record, failing): (Option<&str>, &[&str]),
        recorder: &mut Recorder,
    ) {
        let Some(questions) = evaluation.hand_over() else {
            return;
        };
        let mut names = Vec::new();
        for (_, name) in questions {
            names.push(name.to_owned());
        }
        let mut answers = Vec::new();
        for name in &names {
            answers.push(answer_at(name, record, failing));
        }
        let mut lookups = Vec::new();
        for (name, answer) in names.iter().zip(&answers) {
            match name.starts_with("big.") {
                true => lookups.push(Lookup::Limited(Limit::AnswerSize)),
                false => lookups.push(Lookup::Answer(answer)),
            }
        }
        evaluation.answers(&lookups, recorder);
    }

    /// The answer at `name`.
    fn answer_at(name: &str, record: Option<&str>, failing: &[&str]) -> Answer {
        match (record, failing.contains(&name)) {
            (_, true) => Answer::TemporaryFailure(None),
            _ if name.starts_with("gone.") => Answer::NameNotFound,
            (Some(text), false) if name == "_dmarc.void.test" => {
                Answer::Records(vec![Record::Txt(vec![text.as_bytes().to_vec()])])
            }
            _ => Answer::NoRecords,
        }
    }

    /// The event of `run` at `position`, if there is one.
    fn at<'a>(run: &'a Run, position: &[u64]) -> Option<&'a str> {
        for (found, text) in &run.events {
            if found == position {
                return Some(text);
            }
        }
        None
    }

    const ONE_LABEL: SuffixAnswer = SuffixAnswer::Suffix {
        labels: 1,
        list: None,
    };

    /// RFC 9989 §11.5, DMC-002, ADR 0075: From fields that give no author domain end the
    /// evaluation at once, with no DNS question (STEP-146, STEP-147).
    #[test]
    fn step_146_147_no_author_domain() {
        let threat = run(
            " a@one.test, b@two.test",
            Mode::Rfc9989,
            (None, &[]),
            (&ONE_LABEL, Given::Never),
        );
        assert!(threat.asked.is_empty());
        let result = threat.evaluation.result().unwrap();
        assert_eq!(result.outcome, DmarcOutcome::Threat);
        assert!(
            at(&threat, &[5, 1])
                .unwrap()
                .contains(r#""outcome":"threat""#)
        );
        assert!(
            at(&threat, &[5, 2])
                .unwrap()
                .contains(r#""reason":"from_threat""#)
        );
        assert!(at(&threat, &[5]).is_some());
        let literal = run(
            " a@[192.0.2.1]",
            Mode::Rfc7489,
            (None, &[]),
            (&ONE_LABEL, Given::Never),
        );
        let reason = DmarcReason::NotApplied(NotApplied::DomainLiteral);
        assert_eq!(literal.evaluation.result().unwrap().reason, reason);
        assert!(literal.asked.is_empty());
    }

    /// RFC 9989 §4.10.1, RFC 7489 §6.6.3, DMC-011, GEN-005: discovery that finds no record, a
    /// failed TXT question, or no public suffix ends the evaluation with `none` or `temperror`,
    /// and a record found waits for the rest (STEP-149, DMR-068).
    #[test]
    fn step_149_dmr_068_results_from_discovery() {
        let none = run(
            " a@mail.void.test",
            Mode::Rfc9989,
            (None, &[]),
            (&ONE_LABEL, Given::Never),
        );
        assert_eq!(
            none.asked,
            ["_dmarc.mail.void.test", "_dmarc.void.test", "_dmarc.test"]
        );
        assert_eq!(
            none.evaluation.result().unwrap().outcome,
            DmarcOutcome::None
        );
        assert!(
            at(&none, &[5, 2, 1])
                .unwrap()
                .contains(r#""code":"dmarc.discovery""#)
        );
        let failing: &[&str] = &["_dmarc.void.test"];
        let tempfail = run(
            " a@void.test",
            Mode::Rfc9989,
            (None, failing),
            (&ONE_LABEL, Given::Never),
        );
        assert_eq!(
            tempfail.evaluation.result().unwrap().outcome,
            DmarcOutcome::Temperror
        );
        assert!(
            at(&tempfail, &[5, 2, 1, 2])
                .unwrap()
                .contains(r#""outcome":"tempfail""#)
        );
        assert!(
            at(&tempfail, &[5, 2])
                .unwrap()
                .contains(r#""reason":"temporary_failure""#)
        );
        assert_eq!(at(&tempfail, &[5, 2, 1, 3]), None);
        let missing = SuffixAnswer::Unavailable(None);
        let unavailable = run(
            " a@a.void.test",
            Mode::Rfc7489,
            (None, &[]),
            (&missing, Given::Never),
        );
        let result = unavailable.evaluation.result().unwrap();
        assert_eq!(result.outcome, DmarcOutcome::Temperror);
        assert!(unavailable.asked.contains(&"a.void.test".to_owned()));
        let found = run(
            " a@void.test",
            Mode::Rfc9989,
            (Some("v=DMARC1; p=reject"), &[]),
            (&ONE_LABEL, Given::Never),
        );
        assert_eq!(found.evaluation.result(), None);
        assert!(found.evaluation.questions().is_empty());
        assert_eq!(at(&found, &[5, 2]), None);
    }

    /// A DKIM identifier with `domain` that passed, at `[3,1]`.
    fn dkim(domain: &str) -> Identifier {
        Identifier {
            kind: Kind::Dkim { testing: false },
            domain: domain.to_owned(),
            written: Data {
                bytes: domain.as_bytes().to_vec(),
                from: FROM_SENDER,
            },
            result: Position { path: vec![3, 1] },
        }
    }

    const REJECT: Option<&str> = Some("v=DMARC1; p=reject");

    /// RFC 9989 §5.3, §4.4, §4.10.1, DMC-005, TRC-012: a record that applies goes through
    /// alignment and the policy to `pass` or `fail`, with the steps of the record, alignment
    /// and the policy, whether the identifiers come before discovery ends or after it
    /// (STEP-130, STEP-131).
    #[test]
    fn step_130_131_pass_and_fail() {
        let given = Given::Before(vec![dkim("void.test")]);
        let pass = run(
            " a@void.test",
            Mode::Rfc9989,
            (REJECT, &[]),
            (&ONE_LABEL, given),
        );
        assert_eq!(
            pass.evaluation.result().unwrap().outcome,
            DmarcOutcome::Pass
        );
        let expected = [
            (
                vec![5, 2],
                r#""outcome":"pass","params":{"domain":{"text":"void.test","from":["sender"]},"reason":"aligned_pass","identifier":[3,1]"#,
            ),
            (vec![5, 2, 2], r#""code":"dmarc.record""#),
            (vec![5, 2, 2, 2], r#""code":"dmarc.tag""#),
            (
                vec![5, 2, 3],
                r#""outcome":"aligned_pass","params":{"aspf":"relaxed","adkim":"relaxed","identifiers":1}"#,
            ),
            (vec![5, 2, 3, 2], r#""outcome":"aligned""#),
            (
                vec![5, 2, 4],
                r#""outcome":"applied","params":{"tag":"p","value":{"text":"reject","from":["dns"]},"policy":"reject","rule":"author_domain"}"#,
            ),
        ];
        for (position, text) in expected {
            let found = at(&pass, &position).unwrap();
            assert!(found.contains(text), "{position:?}: {found}");
        }
        for position in [vec![5, 2, 1, 1], vec![5, 2, 3, 1], vec![5, 2, 3, 3]] {
            assert_eq!(at(&pass, &position), None);
        }
        assert!(
            at(&pass, &[5, 2, 2, 1])
                .unwrap()
                .contains(r#""name":{"text":"v""#)
        );
        let given = Given::After(Vec::new());
        let fail = run(
            " a@mail.void.test",
            Mode::Rfc9989,
            (REJECT, &[]),
            (&ONE_LABEL, given),
        );
        assert_eq!(
            fail.evaluation.result().unwrap().outcome,
            DmarcOutcome::Fail
        );
        let alignment = at(&fail, &[5, 2, 3]).unwrap();
        assert!(alignment.contains(r#""outcome":"no_aligned_pass""#));
        assert!(alignment.contains(r#""identifiers":0"#));
        let policy = at(&fail, &[5, 2, 4]).unwrap();
        assert!(policy.contains(r#""tag":"p""#) && policy.contains(r#""rule":"subdomain""#));
        assert_eq!(at(&fail, &[5, 2, 4, 1]), None);
    }

    /// RFC 9989 §4.10.1, REC-032: a record with no valid policy tag and no valid `rua` leaves
    /// DMARC not applied without waiting for the identifiers, and records no alignment
    /// (STEP-141, DMR-030, DMR-106).
    #[test]
    fn step_141_dmr_030_not_applied() {
        let bare = Some("v=DMARC1");
        let none = run(
            " a@void.test",
            Mode::Rfc9989,
            (bare, &[]),
            (&ONE_LABEL, Given::Never),
        );
        let reason = DmarcReason::NotApplied(NotApplied::NoValidPolicy);
        assert_eq!(none.evaluation.result().unwrap().reason, reason);
        assert!(
            at(&none, &[5, 2, 4])
                .unwrap()
                .contains(r#""outcome":"not_applied""#)
        );
        assert!(
            at(&none, &[5, 2, 4])
                .unwrap()
                .contains(r#""rule":"invalid_tag""#)
        );
        assert_eq!(at(&none, &[5, 2, 3]), None);
    }

    /// RFC 9989 §4.10.2, RFC 7489 §3.1, DMC-010: relaxed alignment asks its questions through
    /// the evaluation, the walks' TXT questions in RFC 9989 mode and the public suffix
    /// questions in RFC 7489 mode, and their answers reach it (DMR-092, DMR-108).
    #[test]
    fn dmr_092_108_relaxed_alignment_through_the_evaluation() {
        let given = Given::Before(vec![dkim("void.test")]);
        let walked = run(
            " a@mail.void.test",
            Mode::Rfc9989,
            (REJECT, &[]),
            (&ONE_LABEL, given),
        );
        assert_eq!(
            walked.evaluation.result().unwrap().outcome,
            DmarcOutcome::Pass
        );
        assert!(walked.asked.contains(&"_dmarc.test".to_owned()));
        let given = Given::Before(vec![dkim("void.test")]);
        let older = run(
            " a@mail.void.test",
            Mode::Rfc7489,
            (REJECT, &[]),
            (&ONE_LABEL, given),
        );
        assert_eq!(
            older.evaluation.result().unwrap().outcome,
            DmarcOutcome::Pass
        );
        assert!(older.asked.contains(&"mail.void.test".to_owned()));
        assert!(older.asked.contains(&"void.test".to_owned()));
    }

    const WITH_NP: Option<&str> = Some("v=DMARC1; p=reject; sp=quarantine; np=none");

    /// RFC 9989 §4.7, §3.2.13, §5.3.6, REC-032, ADR 0076: a record above the author domain
    /// with a valid `np` sends the A question at the author domain as soon as the record is
    /// found. A name that doesn't exist takes `np`, one that exists takes `sp`, and a failed
    /// question gives `pass` with the tag undetermined after an aligned pass, and `temperror`
    /// without one (STEP-142, STEP-143, STEP-162, DMR-042, DMR-043, DMR-046).
    #[test]
    fn step_142_143_162_dmr_042_the_existence_question() {
        let none = (&ONE_LABEL, Given::After(Vec::new()));
        let gone = run(" a@gone.void.test", Mode::Rfc9989, (WITH_NP, &[]), none);
        assert!(gone.asked.contains(&"gone.void.test".to_owned()));
        assert_eq!(
            gone.evaluation.result().unwrap().outcome,
            DmarcOutcome::Fail
        );
        let policy = at(&gone, &[5, 2, 4]).unwrap();
        assert!(policy.contains(r#""tag":"np""#) && policy.contains(r#""rule":"nonexistent""#));
        assert!(
            at(&gone, &[5, 2, 4, 1])
                .unwrap()
                .contains(r#""outcome":"nxdomain""#)
        );
        let none = (&ONE_LABEL, Given::After(Vec::new()));
        let exists = run(" a@sub.void.test", Mode::Rfc9989, (WITH_NP, &[]), none);
        assert!(at(&exists, &[5, 2, 4]).unwrap().contains(r#""tag":"sp""#));
        let failing: &[&str] = &["sub.void.test"];
        let signed = (&ONE_LABEL, Given::Before(vec![dkim("sub.void.test")]));
        let passed = run(
            " a@sub.void.test",
            Mode::Rfc9989,
            (WITH_NP, failing),
            signed,
        );
        assert_eq!(
            passed.evaluation.result().unwrap().outcome,
            DmarcOutcome::Pass
        );
        assert!(
            at(&passed, &[5, 2, 4])
                .unwrap()
                .contains(r#""outcome":"undetermined""#)
        );
        assert!(
            at(&passed, &[5, 2, 4, 1])
                .unwrap()
                .contains(r#""outcome":"tempfail""#)
        );
        let none = (&ONE_LABEL, Given::Before(Vec::new()));
        let failed = run(" a@sub.void.test", Mode::Rfc9989, (WITH_NP, failing), none);
        let result = failed.evaluation.result().unwrap();
        assert_eq!(result.outcome, DmarcOutcome::Temperror);
        assert!(
            at(&failed, &[5, 2, 4])
                .unwrap()
                .contains(r#""outcome":"temperror""#)
        );
    }

    /// GEN-005, SAF-004, ADR 0076: an A answer over `answer_size` is a failed question, so it
    /// gives `temperror` that names the limit without an aligned pass, and `pass` with one
    /// (STEP-162, STEP-143).
    #[test]
    fn step_143_162_an_existence_answer_over_a_limit() {
        let none = (&ONE_LABEL, Given::Before(Vec::new()));
        let failed = run(" a@big.void.test", Mode::Rfc9989, (WITH_NP, &[]), none);
        let reason = DmarcReason::TemporaryFailure {
            record_type: QuestionType::A,
            name: b"big.void.test".to_vec(),
            description: None,
            limit: Some(Limit::AnswerSize),
        };
        assert_eq!(failed.evaluation.result().unwrap().reason, reason);
        let signed = (&ONE_LABEL, Given::Before(vec![dkim("big.void.test")]));
        let passed = run(" a@big.void.test", Mode::Rfc9989, (WITH_NP, &[]), signed);
        assert_eq!(
            passed.evaluation.result().unwrap().outcome,
            DmarcOutcome::Pass
        );
        assert!(
            at(&passed, &[5, 2, 4])
                .unwrap()
                .contains(r#""outcome":"undetermined""#)
        );
    }

    /// RFC 9989 §4.10.2, §5.3.6, TRC-004, ADR 0076: with both the A question and an
    /// organizational domain unknown, alignment gives the reason, and at the summary level the
    /// `dmarc.policy` step is off the decided path (STEP-165).
    #[test]
    fn step_165_alignment_unknown_with_a_failed_existence_question() {
        let np = Some("v=DMARC1; p=reject; np=reject");
        let failing: &[&str] = &["sub.void.test", "_dmarc.mail.void.test"];
        let signed = (&ONE_LABEL, Given::Before(vec![dkim("mail.void.test")]));
        let full = run(" a@sub.void.test", Mode::Rfc9989, (np, failing), signed);
        let result = full.evaluation.result().unwrap();
        assert_eq!(result.outcome, DmarcOutcome::Temperror);
        for name in ["sub.void.test", "_dmarc.sub.void.test", "_dmarc.test"] {
            assert!(full.asked.contains(&name.to_owned()), "{name}");
        }
        assert!(full.asked.contains(&"_dmarc.mail.void.test".to_owned()));
        assert!(
            at(&full, &[5, 2, 3, 2])
                .unwrap()
                .contains(r#""outcome":"unknown""#)
        );
        let DmarcReason::TemporaryFailure {
            record_type, name, ..
        } = &result.reason
        else {
            panic!("{result:?}");
        };
        assert_eq!(
            (*record_type, name.as_slice()),
            (QuestionType::Txt, b"_dmarc.mail.void.test".as_slice())
        );
        assert!(
            at(&full, &[5, 2, 4])
                .unwrap()
                .contains(r#""outcome":"undetermined""#)
        );
        let signed = (&ONE_LABEL, Given::Before(vec![dkim("mail.void.test")]));
        let input = (Mode::Rfc9989, np, failing);
        let summary = run_at(Level::Summary, " a@sub.void.test", input, signed);
        assert!(at(&summary, &[5, 2]).is_some());
        assert!(
            at(&summary, &[5, 2, 3])
                .unwrap()
                .contains(r#""outcome":"unknown""#)
        );
        assert_eq!(at(&summary, &[5, 2, 4]), None);
    }

    /// The unfinished result of `source` for `domain`, at the position `path`.
    fn unfinished(source: Source, domain: &str, path: &[u64]) -> Unfinished {
        let path = path.to_vec();
        Unfinished {
            source,
            domain: domain.to_owned(),
            result: Position { path },
        }
    }

    /// DMC-013, REC-032, ADR 0134: an unfinished result that could align is the reason, and with
    /// a failed A question the policy tag is undetermined.
    #[test]
    fn dmr_117_an_unfinished_result_with_a_failed_existence_question() {
        let np = Some("v=DMARC1; p=reject; np=reject");
        let spf = vec![unfinished(Source::Spf, "sub.void.test", &[2])];
        let given = (&ONE_LABEL, Given::Both(Vec::new(), spf));
        let found = run(
            " a@sub.void.test",
            Mode::Rfc9989,
            (np, &["sub.void.test"]),
            given,
        );
        let result = found.evaluation.result().unwrap();
        let position = Position { path: vec![2] };
        let reason = DmarcReason::UnfinishedResult { result: position };
        assert_eq!(
            (result.outcome, &result.reason),
            (DmarcOutcome::Temperror, &reason)
        );
        assert_eq!(result.policy_tag, PolicyTag::Undetermined);
        let expected = r#""reason":"unfinished_result","result":[2]},"cite""#;
        assert!(at(&found, &[5, 2]).unwrap().contains(expected));
        let policy = at(&found, &[5, 2, 4]).unwrap();
        assert!(policy.contains(r#""outcome":"undetermined""#), "{policy}");
    }

    /// DMC-013, RFC 9989 §5.3.6: the steps of three unfinished results next to an identifier, and
    /// the ones that the summary keeps.
    #[test]
    fn step_288_the_steps_of_unfinished_results() {
        let record = (Some("v=DMARC1; p=reject"), &[][..]);
        let mut runs = Vec::new();
        for level in [Level::Full, Level::Summary] {
            let open = vec![
                unfinished(Source::Spf, "x.void.test", &[2]),
                unfinished(Source::Dkim, "other.test", &[3, 2]),
                unfinished(Source::Dkim, "void.example", &[3, 3]),
            ];
            let given = (&ONE_LABEL, Given::Both(vec![dkim("other.test")], open));
            let input = (Mode::Rfc9989, record.0, record.1);
            runs.push(run_at(level, " a@mail.void.test", input, given));
        }
        let expected = [
            (
                &[][..],
                r#""outcome":"unfinished","params":{"aspf":"relaxed","adkim":"relaxed","identifiers":1,"unfinished":3}"#,
                true,
            ),
            (&[1], r#""domain":{"text":"mail.void.test""#, true),
            (&[2], r#""outcome":"not_aligned""#, false),
            (
                &[4],
                r#""code":"dmarc.unfinished","outcome":"could_align","params":{"result":[2],"domain":{"text":"x.void.test","from":["sender"]},"mode":"relaxed"},"cite":["RFC 9989 §5.3.6"]"#,
                true,
            ),
            (
                &[5],
                r#""outcome":"not_aligned","params":{"result":[3,2],"domain":{"text":"other.test","from":["sender"]},"mode":"relaxed","rule":"outside"},"cite":["RFC 9989 §5.3.6","RFC 9989 §4.10.2"]"#,
                false,
            ),
            (&[6], r#""rule":"different_last_label""#, false),
        ];
        for (tail, text, in_summary) in expected {
            let position = [&[5, 2, 3], tail].concat();
            let event = at(&runs[0], &position).unwrap();
            assert!(event.contains(text), "{event}");
            let kept = at(&runs[1], &position).is_some();
            assert_eq!(kept, in_summary, "{position:?}");
        }
        assert_eq!(at(&runs[0], &[5, 2, 3, 7]), None);
    }

    /// DMC-013, ADR 0134, RFC 7489 §6.6.2: the step of a result that alignment can't place, and
    /// no step next to an identifier that aligned.
    #[test]
    fn step_289_an_unknown_place_and_an_aligned_pass() {
        let record = (Some("v=DMARC1; p=reject"), &[][..]);
        let none = SuffixAnswer::Unavailable(None);
        let spf = vec![unfinished(Source::Spf, "x.void.test", &[2])];
        let given = (&none, Given::Both(Vec::new(), spf.clone()));
        let found = run(" a@void.test", Mode::Rfc7489, record, given);
        let expected = r#""code":"dmarc.unfinished","outcome":"unknown","params":{"result":[2],"domain":{"text":"x.void.test","from":["sender"]},"mode":"relaxed","rule":"author_unknown"},"cite":["RFC 7489 §6.6.2","RFC 7489 §3.2"]"#;
        let event = at(&found, &[5, 2, 3, 3]).unwrap();
        assert!(event.contains(expected), "{event}");
        let asked = ["void.test", "_dmarc.void.test", "void.test"];
        assert_eq!(found.asked, asked, "discovery, then alignment");
        let input = (Mode::Rfc7489, record.0, record.1);
        let given = (&none, Given::Both(Vec::new(), spf.clone()));
        let summary = run_at(Level::Summary, " a@void.test", input, given);
        assert!(at(&summary, &[5, 2, 3, 3]).is_some());
        let given = (&none, Given::Both(vec![dkim("void.test")], spf));
        let found = run(" a@void.test", Mode::Rfc7489, record, given);
        assert_eq!(found.asked, asked[..2], "discovery alone");
        let event = at(&found, &[5, 2, 3]).unwrap();
        assert!(event.contains(r#""identifiers":1}"#), "{event}");
        for child in [3, 4] {
            assert_eq!(at(&found, &[5, 2, 3, child]), None);
        }
    }
}
