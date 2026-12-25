//! The DKIM2 evaluation of one message (DK2-013). It reads the DKIM2 fields of the header
//! section and decides the result of draft-12 §14.2. A message whose fields pass goes on to the
//! timestamps of §14.3 and the chain of custody of §14.4, which decide the result when they
//! fail, and then to the later checks. The steps go under the `dkim2` slot.

use std::collections::BTreeMap;

use super::authentic::{FromFailed, combine};
use super::bodies::{Bodies, Reading};
use super::custody::{self, Chain, Envelope, Passed, Walk, awaiting_text, digits};
use super::custody_steps::{CUSTODY, Chained, ENVELOPE, broken_step, record_custody};
use super::digests::instance_hashes;
use super::field_steps::{FIELDS, decided_step, record_fields};
use super::fields::set::{Fields, pick, read};
use super::from_check::{VersionCheck, checked, policy_names, versions};
use super::from_steps::{failed_step as from_step, record_from};
use super::hash_steps::{failed_step, record_hashes};
use super::hashes::combine_instances;
use super::null_recipes::{localpass_text, null_recipes};
use super::policy_steps::Asked;
use super::properties::{header_d, header_i, sender};
use super::questions::{Questions, asked};
use super::result_steps::{Output, RESULT, Verify, record_result, record_verify};
use super::signature_steps::{reason, record_signatures};
use super::signatures::combine_signatures;
use super::timestamp_steps::{failed_stamp, record_timestamps};
use super::timestamps;
use super::verification::{Verified, verify};
use super::{Dkim2NullRecipe, Dkim2Reason, Dkim2Result, Dkim2State, State, section_text};
use crate::address::Domain;
use crate::dkim2::codes::SLOT;
use crate::dns::codes::Lookup;
use crate::header::section::HeaderSection;
use crate::tags::groups::OneOrMore;
use crate::tags::number::Number;
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::{Data, HeaderLimit, Limits, Position, VerificationTime};

/// The string of draft-12 §14.2 for a message with no DKIM2 field, which ADR 0117 gives as both
/// the draft string and the text.
const NONE_TEXT: &str = "NONE: No DKIM2 header fields found";

/// What a check of draft-12 §14 decided: a result without `header.d`, which the whole message
/// gives (ADR 0099), and without its position, which is always `dkim2.result`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decision {
    /// The state.
    pub(crate) state: Dkim2State,
    /// The step that decided it.
    pub(crate) reason: Dkim2Reason,
    /// The string of draft-12 §14, where the draft has one.
    pub(crate) draft_text: Option<String>,
    /// The text of ADR 0117.
    pub(crate) text: Option<String>,
    /// The `header.i` property (ADR 0099).
    pub(crate) header_i: Option<Data>,
}

/// An evaluation whose fields passed draft-12 §14.2, §14.3 and §14.4, while the later checks
/// run.
pub(crate) struct Checking {
    /// The fields, read from the header section that the check lends on each later call
    /// (ADR 0101).
    pub(crate) fields: Fields,
    /// The `header.d` property, which every result carries (ADR 0099).
    header_d: Option<Data>,
    /// The envelope, which the steps of the chain of custody show.
    envelope: Envelope,
    /// The checks of the chain of custody that passed, in the order they ran.
    passed: Vec<Passed>,
    /// The chain that they give.
    chain: Chain,
    /// The key questions and the policy questions, whose answers the check hands over.
    questions: Questions,
    /// Where the signatures, the hashes and the From check stand.
    stage: Stage,
    /// The body of each version.
    body: Body,
    /// The check of each version's From fields that the From check reads, before the answers to
    /// its policy names. `None` when a header recipe goes past the end, where the hashes don't
    /// pass and the From check doesn't run, or when the fields don't come from the header
    /// section, which a `Checking` evaluation never has. The From check doesn't pass without
    /// them.
    from: Option<OneOrMore<VersionCheck>>,
}

/// Where the signatures, the hashes and the From check of an evaluation stand.
enum Stage {
    /// The signatures wait for the check to hand over the answers.
    Asking,
    /// The signatures passed, and the hashes wait for the end of the body.
    Signed,
    /// The signatures and the hashes passed, and the From check waits for the check to hand
    /// over the answers again.
    Hashed,
}

/// The body of each version of an evaluation.
enum Body {
    /// The body arrives.
    Reading(Box<Reading>),
    /// The body ended.
    Ended(Box<Bodies>),
}

/// The DKIM2 evaluation of one message.
pub(crate) enum Evaluation {
    /// The result is decided.
    Decided(Box<Dkim2Result>),
    /// The fields passed draft-12 §14.2, §14.3 and §14.4, and the later checks run.
    Checking(Box<Checking>),
}

impl Evaluation {
    /// Starts the evaluation of `raw`, the header section that `section` splits, with
    /// `header_limit`, the header limit that stopped the splitter, if one did (SAF-002), under
    /// `limits`, at `time`, with time checks on or off, for `party`: the envelope and the domains
    /// that the verifying caller signs as. It records `dkim2.verify`, the steps of draft-12
    /// §14.2 to §14.4 that run, and `dkim2.result` when they decide.
    pub(crate) fn start(
        (raw, section): (&[u8], &HeaderSection),
        header_limit: Option<HeaderLimit>,
        (limits, time, time_checks): (&Limits, VerificationTime, bool),
        party: (Envelope, &[Domain]),
        recorder: &mut Recorder,
    ) -> Evaluation {
        if let Some(limit) = header_limit {
            record_verify(recorder, Verify::Stopped(limit));
            // A header limit stops DKIM2 before any field, so no property can be read.
            let decision = Decision {
                state: Dkim2State::Permerror,
                reason: Dkim2Reason::Limit(limit.limit()),
                draft_text: None,
                text: Some(section_text(limit, limits)),
                header_i: None,
            };
            return decide(recorder, decision, None);
        }
        let read = read(raw, section, limits);
        let fields = match &read {
            Ok(Some(fields)) => Some(Ok(fields)),
            Ok(None) => None,
            Err(invalid) => Some(Err(invalid)),
        };
        if let Some(fields) = fields {
            record_fields(recorder, &[SLOT, FIELDS], (raw, section), limits, fields);
        }
        let picked = pick(raw, section);
        let instances = picked.instances.len();
        let signatures = picked.signatures.len();
        record_verify(
            recorder,
            Verify::Checked {
                instances,
                signatures,
            },
        );
        let header_d = header_d(raw, section, limits);
        let invalid = match read {
            Ok(Some(fields)) => {
                let time = (time, time_checks);
                let read = ((raw, section), fields, header_d);
                return Checking::start(read, time, party, limits, recorder);
            }
            Ok(None) => {
                let none = Some(NONE_TEXT.to_owned());
                let decision = Decision {
                    state: Dkim2State::None,
                    reason: Dkim2Reason::NoFields,
                    draft_text: none.clone(),
                    text: none,
                    header_i: None,
                };
                return decide(recorder, decision, header_d);
            }
            Err(invalid) => invalid,
        };
        let reason = match invalid.limit() {
            Some(limit) => Dkim2Reason::Limit(limit),
            None => Dkim2Reason::Fields {
                step: Position {
                    path: decided_step(raw, section, &invalid),
                },
            },
        };
        let decision = Decision {
            state: Dkim2State::Permerror,
            reason,
            draft_text: invalid.draft_text(raw),
            text: invalid.text(raw, limits),
            header_i: header_i(raw, section, limits, &invalid),
        };
        decide(recorder, decision, header_d)
    }

    /// Takes the next chunk of the body, which an evaluation that is still checking reads into
    /// the body of each version (DK2-006).
    pub(crate) fn body(&mut self, chunk: &[u8]) {
        if let Evaluation::Checking(checking) = self
            && let Body::Reading(reading) = &mut checking.body
        {
            reading.body(chunk);
        }
    }

    /// Ends the body. An evaluation whose signatures passed compares the hashes now (draft-12
    /// §14.7) in `header`, the header section that it started with, and one whose signatures
    /// are still unchecked compares them once they pass. When the hashes pass now, the
    /// evaluation lists its names again for the From check.
    pub(crate) fn end_body(
        self,
        header: (&[u8], &HeaderSection),
        recorder: &mut Recorder,
    ) -> Evaluation {
        match self {
            Evaluation::Checking(checking) => checking.end_body(header, recorder),
            Evaluation::Decided(_) => self,
        }
    }

    /// The key names and policy names, in lookup form, that the evaluation asks about and that
    /// have no answer yet, each once, in the order of the trace (DNS-005, DNS-007). A decided evaluation asks
    /// nothing.
    pub(crate) fn questions(&self) -> Vec<&str> {
        match self {
            Evaluation::Checking(checking) => match checking.stage {
                Stage::Asking => checking.questions.open(),
                Stage::Signed | Stage::Hashed => Vec::new(),
            },
            Evaluation::Decided(_) => Vec::new(),
        }
    }

    /// Notes that the check has the answer to the question `name`, which the check keeps
    /// (DNS-007). A name that the evaluation didn't ask changes nothing.
    pub(crate) fn answered(&mut self, name: &str) {
        if let Evaluation::Checking(checking) = self
            && let Stage::Asking = checking.stage
        {
            checking.questions.answered(name);
        }
    }

    /// Every key name and policy name that the evaluation asked, in lookup form and in the order
    /// it asked them, for the check to hand over their answers in that order: for the
    /// signatures, and again for the From check when the hashes passed at the end of the body.
    /// `None` when the evaluation waits for no hand-over: once decided, and while the hashes
    /// wait for the body.
    pub(crate) fn asked(&self) -> Option<Vec<&str>> {
        match self {
            Evaluation::Checking(checking) => match checking.stage {
                Stage::Asking | Stage::Hashed => Some(checking.questions.names()),
                Stage::Signed => None,
            },
            Evaluation::Decided(_) => None,
        }
    }

    /// Takes `lookups`, the answers to the questions of [`Self::asked`] in that order, which the
    /// check hands over from its question table once each has one, under `limits`. The first
    /// hand-over checks the signatures (draft-12 §14.5, §14.6) and records their steps. Once
    /// they pass and the body ends, the hashes follow (§14.7), and once the hashes pass, the From
    /// check (§14.8): in the same hand-over when the body ended before it, and in the next
    /// otherwise. A check that doesn't pass decides, and so does a From check that passes, the
    /// last check of §14, each with the steps of the chain of custody. A missing answer leaves
    /// the evaluation as it was. Each check reads `header`, the header section that the
    /// evaluation started with.
    pub(crate) fn answers(
        self,
        header: (&[u8], &HeaderSection),
        lookups: &[Lookup<'_>],
        limits: &Limits,
        recorder: &mut Recorder,
    ) -> Evaluation {
        match self {
            Evaluation::Checking(checking) => checking.answers(header, lookups, limits, recorder),
            Evaluation::Decided(_) => self,
        }
    }

    /// The result, once decided.
    pub(crate) fn result(&self) -> Option<&Dkim2Result> {
        match self {
            Evaluation::Decided(result) => Some(result),
            Evaluation::Checking(_) => None,
        }
    }
}

/// The DKIM2 evaluation of a message from its first state, in which it waits for the envelope
/// (ADR 0101).
pub(crate) enum Dkim2 {
    /// The envelope hasn't arrived.
    Envelope,
    /// The envelope arrived, and the header section hasn't ended.
    Header(Box<Envelope>),
    /// The evaluation runs, or has its result.
    Running(Evaluation),
    /// Only while the evaluation moves from one state to the next.
    Moving,
}

impl Dkim2 {
    /// Takes MAIL FROM and RCPT TO, the first path and the rest, as [`Envelope::new`] parses
    /// them under `address_size`.
    pub(crate) fn envelope(
        &mut self,
        mail_from: &[u8],
        rcpt_to: (&[u8], &[Vec<u8>]),
        address_size: usize,
    ) {
        if let Dkim2::Envelope = self {
            let envelope = Envelope::new(mail_from, rcpt_to, address_size);
            *self = Dkim2::Header(Box::new(envelope));
        }
    }

    /// Starts the evaluation once the header section ends, as [`Evaluation::start`] does, with
    /// the envelope and `signs_as`, the domains that the verifying caller signs as.
    pub(crate) fn start(
        &mut self,
        header: (&[u8], &HeaderSection),
        header_limit: Option<HeaderLimit>,
        context: (&Limits, VerificationTime, bool),
        (signs_as, recorder): (&[Domain], &mut Recorder),
    ) {
        if !matches!(self, Dkim2::Header(_)) {
            return;
        }
        let Dkim2::Header(envelope) = core::mem::replace(self, Dkim2::Moving) else {
            return;
        };
        let party = (*envelope, signs_as);
        let evaluation = Evaluation::start(header, header_limit, context, party, recorder);
        *self = Dkim2::Running(evaluation);
    }

    /// Takes the next chunk of the body.
    pub(crate) fn body(&mut self, chunk: &[u8]) {
        if let Dkim2::Running(evaluation) = self {
            evaluation.body(chunk);
        }
    }

    /// Ends the body, as [`Evaluation::end_body`] does, with the header section that the check
    /// lends.
    pub(crate) fn end_body(&mut self, header: (&[u8], &HeaderSection), recorder: &mut Recorder) {
        if !matches!(self, Dkim2::Running(_)) {
            return;
        }
        let Dkim2::Running(evaluation) = core::mem::replace(self, Dkim2::Moving) else {
            return;
        };
        *self = Dkim2::Running(evaluation.end_body(header, recorder));
    }

    /// The names that the evaluation asks about and that have no answer yet, as
    /// [`Evaluation::questions`] gives them.
    pub(crate) fn questions(&self) -> Vec<&str> {
        match self {
            Dkim2::Running(evaluation) => evaluation.questions(),
            Dkim2::Envelope | Dkim2::Header(_) | Dkim2::Moving => Vec::new(),
        }
    }

    /// Notes that the check answered or refused the question `name`, as
    /// [`Evaluation::answered`] does.
    pub(crate) fn answered(&mut self, name: &str) {
        if let Dkim2::Running(evaluation) = self {
            evaluation.answered(name);
        }
    }

    /// The names for a hand-over once none of them is open, as [`Evaluation::asked`] gives
    /// them, and `None` while one is open or when the evaluation waits for no hand-over.
    pub(crate) fn hand_over(&self) -> Option<Vec<&str>> {
        let Dkim2::Running(evaluation) = self else {
            return None;
        };
        if !evaluation.questions().is_empty() {
            return None;
        }
        evaluation.asked()
    }

    /// Takes `lookups`, the answers to the names of [`Dkim2::hand_over`] in that order, as
    /// [`Evaluation::answers`] does, with the header section that the check lends.
    pub(crate) fn answers(
        &mut self,
        header: (&[u8], &HeaderSection),
        lookups: &[Lookup<'_>],
        limits: &Limits,
        recorder: &mut Recorder,
    ) {
        if !matches!(self, Dkim2::Running(_)) {
            return;
        }
        let Dkim2::Running(evaluation) = core::mem::replace(self, Dkim2::Moving) else {
            return;
        };
        *self = Dkim2::Running(evaluation.answers(header, lookups, limits, recorder));
    }

    /// The result, once decided.
    pub(crate) fn result(&self) -> Option<&Dkim2Result> {
        match self {
            Dkim2::Running(evaluation) => evaluation.result(),
            Dkim2::Envelope | Dkim2::Header(_) | Dkim2::Moving => None,
        }
    }
}

impl Checking {
    /// Runs the timestamp checks of draft-12 §14.3 on `fields`, read from the header section
    /// `raw`, which `section` splits, at the time of `time`, with time checks on or off, and
    /// records their steps. A failure decides the result, since no check of §14 runs after it.
    /// Otherwise the chain of custody runs, for the envelope and domains of `party`, under
    /// `limits`.
    fn start(
        ((raw, section), fields, header_d): ((&[u8], &HeaderSection), Fields, Option<Data>),
        time: (VerificationTime, bool),
        party: (Envelope, &[Domain]),
        limits: &Limits,
        recorder: &mut Recorder,
    ) -> Evaluation {
        let (time, on) = time;
        let timestamps = timestamps::check(&fields, time, on);
        record_timestamps(recorder, raw, &fields, &timestamps);
        let Some((failure, path)) = failed_stamp(&timestamps) else {
            let read = ((raw, section), fields, header_d);
            return Checking::custody(read, party, limits, recorder);
        };
        let text = failure.draft_text(raw, &fields);
        let decision = Decision {
            state: Dkim2State::Fail,
            reason: Dkim2Reason::Timestamps {
                step: Position { path },
            },
            draft_text: text.clone(),
            text,
            header_i: named(raw, &fields, failure.at),
        };
        decide(recorder, decision, header_d)
    }

    /// Runs the chain of custody of draft-12 §14.4 on `fields`, read from the header section
    /// `raw`, which `section` splits, against the envelope for a caller that signs as
    /// `signs_as`. A broken rule decides the result, since no check of §14 runs after it, and
    /// its steps are recorded at once. A chain that holds or awaits the caller's signature is
    /// kept for the result, with the key questions and the policy questions of the From check,
    /// which reads its versions under `limits` (DNS-005).
    fn custody(
        ((raw, section), fields, header_d): ((&[u8], &HeaderSection), Fields, Option<Data>),
        (envelope, signs_as): (Envelope, &[Domain]),
        limits: &Limits,
        recorder: &mut Recorder,
    ) -> Evaluation {
        let walk = custody::check(&fields, &envelope.sent(), signs_as);
        let broken = match &walk.chain {
            Ok(chain) => {
                // TRC-010: the facts of the body keep places only for a trace that records.
                let place_count = match recorder.records() {
                    true => usize::try_from(limits.trace_place_count).ok(),
                    false => None,
                };
                let reading = Reading::new(&fields, place_count);
                // Versions that aren't built give no From check: the hash check decides then
                // (ADR 0096).
                let from = versions((raw, section.lines()), &fields, limits).ok();
                let mut questions = asked(raw, &fields);
                if let Some(from) = &from {
                    questions.ask_policies(policy_names(from));
                }
                return Evaluation::Checking(Box::new(Checking {
                    questions,
                    stage: Stage::Asking,
                    body: Body::Reading(Box::new(reading)),
                    from,
                    chain: *chain,
                    passed: walk.passed,
                    fields,
                    header_d,
                    envelope,
                }));
            }
            Err(broken) => broken,
        };
        // No check runs after a broken rule, so none of them passes.
        let chained = Chained::Received {
            sent: &envelope.sent(),
            later_passed: false,
        };
        let source = ((raw, &fields), chained);
        record_custody(recorder, &[SLOT, CUSTODY], source, &walk);
        let text = broken.draft_text(raw, &fields);
        let decision = Decision {
            state: Dkim2State::Fail,
            reason: Dkim2Reason::ChainOfCustody {
                step: Position {
                    path: broken_step(&walk.passed),
                },
            },
            draft_text: text.clone(),
            text,
            header_i: named(raw, &fields, broken.signature()),
        };
        decide(recorder, decision, header_d)
    }

    /// Takes `lookups`, with `header`, as [`Evaluation::answers`] says.
    fn answers(
        self: Box<Self>,
        header: (&[u8], &HeaderSection),
        lookups: &[Lookup<'_>],
        limits: &Limits,
        recorder: &mut Recorder,
    ) -> Evaluation {
        match self.stage {
            Stage::Asking => self.signatures(header, lookups, limits, recorder),
            Stage::Hashed => self.from_check(header, lookups, limits, recorder),
            Stage::Signed => Evaluation::Checking(self),
        }
    }

    /// Checks the signatures in `header` with `lookups`, under `limits`, and records their
    /// steps. Signatures that pass go on to the hashes, with `lookups` for the From check.
    fn signatures(
        mut self: Box<Self>,
        header: (&[u8], &HeaderSection),
        lookups: &[Lookup<'_>],
        limits: &Limits,
        recorder: &mut Recorder,
    ) -> Evaluation {
        let answers = self.questions.answers(lookups);
        let ((raw, _), fields) = (header, &self.fields);
        let Some(verified) = verify(header, fields, &answers, limits) else {
            return Evaluation::Checking(self);
        };
        record_signatures(recorder, (raw, fields), &verified);
        match signature_decision((raw, fields), &verified, limits) {
            None => {
                self.stage = Stage::Signed;
                self.hashes(header, Some((lookups, limits)), recorder)
            }
            Some(decision) => self.end(header, recorder, Some(decision)),
        }
    }

    /// Runs the From check of draft-12 §14.8 with `lookups`, under `limits`, once the hashes
    /// passed, and records its steps on the decided path. A result other than PASS decides at
    /// once, since every check before it passed (§14.1). The evaluation stays as it was without
    /// the checks of the versions or with an answer missing. Its steps and strings read
    /// `header`.
    fn from_check(
        mut self: Box<Self>,
        header: (&[u8], &HeaderSection),
        lookups: &[Lookup<'_>],
        limits: &Limits,
        recorder: &mut Recorder,
    ) -> Evaluation {
        let answers = self.questions.answers(lookups);
        if !answers.complete() {
            return Evaluation::Checking(self);
        }
        // The hashes passed, so the body ended.
        let Body::Ended(bodies) = &self.body else {
            return Evaluation::Checking(self);
        };
        // The answers are complete, and the versions asked every policy name they look up.
        let Some(versions) = self.from.take() else {
            return Evaluation::Checking(self);
        };
        let Some((checks, policies)) = checked(versions, &answers, &bodies.versions) else {
            return Evaluation::Checking(self);
        };
        let combined = combine(&checks);
        let ((raw, _), fields) = (header, &self.fields);
        record_from(
            recorder,
            true,
            (raw, fields),
            (&checks, &combined),
            &policies,
        );
        let Err(failed) = combined else {
            // §14.1: the From check is the last check, so every check passed.
            return self.end(header, recorder, None);
        };
        let decision = from_decision((raw, fields), (&failed, &policies), limits);
        self.end(header, recorder, Some(decision))
    }

    /// Ends the body of each version, then compares the hashes in `header` if the signatures
    /// passed.
    fn end_body(
        mut self: Box<Self>,
        header: (&[u8], &HeaderSection),
        recorder: &mut Recorder,
    ) -> Evaluation {
        let body = self.body;
        self.body = match body {
            Body::Reading(reading) => Body::Ended(Box::new(reading.finish())),
            ended @ Body::Ended(_) => ended,
        };
        self.hashes(header, None, recorder)
    }

    /// Compares the hashes in `header` once the signatures passed and the body ended, whichever
    /// came last, with their steps on the decided path. A result other than PASS decides at once, since
    /// every check before the hashes passed (draft-12 §14.1). Hashes that pass go on to the From
    /// check with the lookups and limits of `handed`, when the check handed them over now.
    fn hashes(
        mut self: Box<Self>,
        header: (&[u8], &HeaderSection),
        handed: Option<(&[Lookup<'_>], &Limits)>,
        recorder: &mut Recorder,
    ) -> Evaluation {
        let (Stage::Signed, Body::Ended(bodies)) = (&self.stage, &self.body) else {
            return Evaluation::Checking(self);
        };
        match hash_decision(recorder, true, (header, &self.fields), bodies) {
            Some(Ok(())) => {
                self.stage = Stage::Hashed;
                match handed {
                    Some((lookups, limits)) => self.from_check(header, lookups, limits, recorder),
                    None => Evaluation::Checking(self),
                }
            }
            Some(Err(decision)) => self.end(header, recorder, Some(decision)),
            // The fields come from the header section, so this keeps an evaluation that can't
            // compare its hashes from PASS.
            None => Evaluation::Checking(self),
        }
    }

    /// Records the steps of the chain of custody, with the PASS of every later check when
    /// `decided` is `None`, and `dkim2.result` for `decided`, the decision of a later check, or
    /// else for an `nd=` that awaits the caller's signature (ADR 0086), or else for LOCALPASS when
    /// the message has a null body recipe (ADR 0120) and PASS when it has none. The steps and
    /// strings read `header`.
    fn end(
        self,
        header: (&[u8], &HeaderSection),
        recorder: &mut Recorder,
        decided: Option<Decision>,
    ) -> Evaluation {
        let (raw, _) = header;
        // Every signature verified when no check decided, so only then a `d=` is proven.
        let recipes = match decided {
            Some(_) => Some(Vec::new()),
            None => null_recipes(&self.fields),
        };
        let Some(recipes) = recipes else {
            return Evaluation::Checking(Box::new(self));
        };
        // The signatures decided after the body ended: the hashes were compared, and their steps
        // stay off the decided path.
        if let (Stage::Asking, Body::Ended(bodies)) = (&self.stage, &self.body) {
            let _ = hash_decision(recorder, false, (header, &self.fields), bodies);
        }
        let walk = Walk {
            passed: self.passed,
            chain: Ok(self.chain),
        };
        let chained = Chained::Received {
            sent: &self.envelope.sent(),
            later_passed: decided.is_none(),
        };
        let source = ((raw, &self.fields), chained);
        record_custody(recorder, &[SLOT, CUSTODY], source, &walk);
        let decision = match (decided, self.chain) {
            (Some(decision), _) => decision,
            (None, Chain::Awaiting { at }) => Decision {
                state: Dkim2State::Fail,
                reason: Dkim2Reason::AwaitingSignature {
                    step: Position {
                        path: ENVELOPE.to_vec(),
                    },
                },
                draft_text: None,
                text: awaiting_text(raw, &self.fields, at),
                header_i: named(raw, &self.fields, at),
            },
            // draft-12 §13, §14.1: with a null body recipe, a message that passes every check is a
            // Correctly Transported DKIM2 Message and not a Fully Verified one.
            (None, Chain::Holds) if !recipes.is_empty() => Decision {
                state: Dkim2State::Localpass,
                reason: Dkim2Reason::NullRecipe {
                    step: Position {
                        path: vec![SLOT, RESULT, 1],
                    },
                },
                draft_text: None,
                text: Some(localpass_text(&recipes)),
                header_i: None,
            },
            // draft-12 §13, §14.1: a message that passes every check is a Fully Verified DKIM2
            // Message, which is PASS.
            (None, Chain::Holds) => Decision {
                state: Dkim2State::Pass,
                reason: Dkim2Reason::Verified,
                draft_text: None,
                text: None,
                header_i: None,
            },
        };
        conclude(recorder, decision, self.header_d, recipes)
    }
}

/// The decision of the signatures `verified`, checked from the header section `raw` with its
/// `fields`, under `limits`, when they don't give PASS: the signature with the lowest `i=` whose
/// state is the combined one decides (ADR 0095), with its string and its `i=` as `header.i`.
fn signature_decision(
    (raw, fields): (&[u8], &Fields),
    verified: &[Verified<'_>],
    limits: &Limits,
) -> Option<Decision> {
    let mut checks = Vec::new();
    for signature in verified {
        checks.push(signature.sets.check());
    }
    let failed = combine_signatures(&checks).err()?;
    Some(Decision {
        state: dkim2_state(failed.failed.state()),
        reason: reason(verified, &failed),
        draft_text: failed.failed.draft_text(raw, fields, failed.at),
        text: failed.failed.text(raw, fields, failed.at, limits),
        header_i: named(raw, fields, failed.at),
    })
}

/// The decision of the From check that `failed` decides, run on `fields`, read from the header
/// section `raw`, with `policies`, the policy question of each version whose `d=` matched the
/// From domain as its subdomain, under `limits`: the reason `Limit` for a refused policy
/// question (ADR 0098), `FromUnchanged` for From fields that had to change with the body (ADR
/// 0124), and otherwise `AuthenticFrom`, each with the step that decided. `header.i` is the `i=`
/// of the signature that the deciding version is checked against, or with `FromUnchanged` the one
/// whose `m=` names the version (ADR 0099).
fn from_decision(
    (raw, fields): (&[u8], &Fields),
    (failed, policies): (&FromFailed, &BTreeMap<usize, Asked<'_>>),
    limits: &Limits,
) -> Decision {
    let path = from_step(failed, policies);
    let step = Position { path };
    let version = Number::Finite(wide(failed.relevant.version));
    let (reason, header_i) = match (failed.why.limit(), failed.unchanged()) {
        (Some(limit), _) => (
            Dkim2Reason::Limit(limit),
            named(raw, fields, failed.relevant.at),
        ),
        (None, true) => (
            Dkim2Reason::FromUnchanged { step },
            instance_named(raw, fields, version),
        ),
        (None, false) => (
            Dkim2Reason::AuthenticFrom { step },
            named(raw, fields, failed.relevant.at),
        ),
    };
    Decision {
        state: dkim2_state(failed.state()),
        reason,
        draft_text: failed.draft_text(raw, fields),
        text: failed.text(raw, fields, limits),
        header_i,
    }
}

/// The DKIM2 state of a check that gives `state`.
fn dkim2_state(state: State) -> Dkim2State {
    match state {
        State::Fail => Dkim2State::Fail,
        State::Temporary => Dkim2State::Temperror,
        State::Permanent => Dkim2State::Permerror,
    }
}

/// Compares the hashes of `fields`, read from the header section `raw`, which `section` splits,
/// with the body of each version that `bodies` holds, and records their steps, on the decided
/// path when `deciding`: PASS, or the decision of the instance that decides (ADR 0096), with the
/// deepest decided step. `None` when `fields` don't come from `raw`.
fn hash_decision(
    recorder: &mut Recorder,
    deciding: bool,
    ((raw, section), fields): ((&[u8], &HeaderSection), &Fields),
    bodies: &Bodies,
) -> Option<Result<(), Decision>> {
    let lines = section.lines();
    let instances = instance_hashes((raw, lines), fields, bodies)?;
    if let Some(facts) = bodies.facts() {
        let compared = (instances.as_slice(), facts, bodies.notes.as_slice());
        record_hashes(recorder, deciding, (raw, lines, fields), compared);
    }
    let mut checks = Vec::with_capacity(instances.len());
    for hashes in &instances {
        let placed = fields.instances.get(hashes.at)?;
        checks.push(hashes.check(raw.get(placed.value.clone())?, &placed.field));
    }
    let Err(failed) = combine_instances(&checks) else {
        return Some(Ok(()));
    };
    let placed = fields.instances.get(failed.at)?;
    let text = failed
        .failed
        .draft_text(raw.get(placed.value.clone())?, &placed.field);
    let state = match failed.failed.fails() {
        true => Dkim2State::Fail,
        false => Dkim2State::Permerror,
    };
    let path = failed_step(fields, &failed);
    Some(Err(Decision {
        state,
        reason: Dkim2Reason::Hashes {
            step: Position { path },
        },
        draft_text: text.clone(),
        text,
        header_i: instance_named(raw, fields, placed.field.number.value),
    }))
}

/// The `header.i` property for a failure of the Message-Instance numbered `number` of `fields`:
/// the `i=` of the one DKIM2-Signature whose `m=` has that value, and none when two or none have
/// it (authres-03 §3.2.2, ADR 0099).
fn instance_named(raw: &[u8], fields: &Fields, number: Number) -> Option<Data> {
    let mut naming = None;
    for (at, placed) in fields.signatures.iter().enumerate() {
        if placed.field.instance.value != number {
            continue;
        }
        if naming.is_some() {
            return None;
        }
        naming = Some(at);
    }
    named(raw, fields, naming?)
}

/// The `header.i` property for the signature at `at` of `fields`: its `i=` digits as the header
/// section `raw` writes them (ADR 0080).
fn named(raw: &[u8], fields: &Fields, at: usize) -> Option<Data> {
    match digits(raw, fields, at) {
        Some(digits) => Some(sender(digits.as_bytes())),
        None => None,
    }
}

/// Records `dkim2.result` for `decision`, with `header_d`, and gives the evaluation that it
/// decides, which names no null body recipe.
fn decide(recorder: &mut Recorder, decision: Decision, header_d: Option<Data>) -> Evaluation {
    conclude(recorder, decision, header_d, Vec::new())
}

/// Records `dkim2.result` for `decision`, with `header_d`, and gives the evaluation that it
/// decides, which names `null_recipes` (ADR 0120). The step has `limit` exactly when the reason is
/// `Limit` (ADR 0098).
fn conclude(
    recorder: &mut Recorder,
    decision: Decision,
    header_d: Option<Data>,
    null_recipes: Vec<Dkim2NullRecipe>,
) -> Evaluation {
    let limit = match &decision.reason {
        Dkim2Reason::Limit(limit) => Some(*limit),
        Dkim2Reason::NoFields
        | Dkim2Reason::Verified
        | Dkim2Reason::NullRecipe { .. }
        | Dkim2Reason::Fields { .. }
        | Dkim2Reason::Timestamps { .. }
        | Dkim2Reason::ChainOfCustody { .. }
        | Dkim2Reason::AwaitingSignature { .. }
        | Dkim2Reason::Keys { .. }
        | Dkim2Reason::Signatures { .. }
        | Dkim2Reason::Hashes { .. }
        | Dkim2Reason::AuthenticFrom { .. }
        | Dkim2Reason::FromUnchanged { .. } => None,
    };
    let draft_text = decision.draft_text.clone();
    let output = match decision.state {
        Dkim2State::None => Output::None,
        Dkim2State::Pass => Output::Pass,
        Dkim2State::Localpass => Output::Localpass,
        Dkim2State::Fail => Output::NotPass {
            state: State::Fail,
            draft_text,
            limit,
        },
        Dkim2State::Permerror => Output::NotPass {
            state: State::Permanent,
            draft_text,
            limit,
        },
        Dkim2State::Temperror => Output::NotPass {
            state: State::Temporary,
            draft_text,
            limit,
        },
    };
    record_result(recorder, &output, &null_recipes);
    Evaluation::Decided(Box::new(Dkim2Result {
        state: decision.state,
        reason: decision.reason,
        draft_text: decision.draft_text,
        text: decision.text,
        null_recipes,
        header_d,
        header_i: decision.header_i,
        position: Position {
            path: vec![SLOT, RESULT],
        },
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Evaluation, NONE_TEXT};
    use crate::address::Domain;
    use crate::crypto::HashAlgorithm;
    use crate::dkim2::custody::Envelope;
    use crate::dkim2::custody::tests::{
        envelope as custody_tags, header as custodied, null, paths,
    };
    use crate::dkim2::field_steps::tests::{Events, at, events, has, holds};
    use crate::dkim2::fields::set::tests::{header, instance, limited, section, signature};
    use crate::dkim2::from_check::tests::{NEWS, PAST, two_versions};
    use crate::dkim2::hashes::tests::hash;
    use crate::dkim2::header_sets::tests::current_input;
    use crate::dkim2::timestamps::tests::header as timestamped;
    use crate::dkim2::verification::tests::{ONE, TWO, answers, field, message, record, signed};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::{Data, Dkim2Reason, Dkim2Result, Dkim2State, HeaderLimit, Level, Limit, Limits};
    use crate::{Parties, Position, VerificationTime, base64};

    /// The verification time of the scenarios.
    const NOW: u64 = 1_700_000_000;

    /// The caller as the only party.
    const CALLER: Parties = Parties {
        caller: true,
        dns: false,
        sender: false,
    };

    /// MAIL FROM, the RCPT TO paths, and the domains that the verifying caller signs as.
    type Smtp<'a> = (&'a str, &'a [&'a str], &'a [&'a str]);

    /// The envelope that the custody tags of `null` record, for a caller that signs as no domain.
    const MATCHED: Smtp<'static> = ("<>", &["<b@void.test>"], &[]);

    /// The state and the reason of a result, then its draft string, text, `header.d` and
    /// `header.i`.
    type Parts = (Dkim2State, Dkim2Reason, [Option<String>; 4]);

    /// The evaluation of a header section with `fields`, started under `limits` with the header
    /// limit `stopped` at `NOW` with time checks on and the SMTP values `MATCHED`, and its steps
    /// at `level`.
    fn started(
        fields: &[String],
        (limits, stopped): (&Limits, Option<HeaderLimit>),
        level: Level,
    ) -> (Evaluation, Events) {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let context = (true, MATCHED);
        let evaluation = begin(&section(fields), (limits, stopped), context, &mut recorder);
        (evaluation, events(&mut recorder))
    }

    /// Starts the evaluation of the header section `raw` under `limits` with the header limit
    /// `stopped` at `NOW`, with time checks on or off and the SMTP values `smtp`, into
    /// `recorder`.
    fn begin(
        raw: &str,
        (limits, stopped): (&Limits, Option<HeaderLimit>),
        (time_checks, smtp): (bool, Smtp<'_>),
        recorder: &mut Recorder,
    ) -> Evaluation {
        let header = (raw.as_bytes(), &split(raw.as_bytes()));
        let time = VerificationTime::from_unix_seconds(NOW).unwrap();
        let (mail_from, rcpt_to, names) = smtp;
        let mut signs_as = Vec::new();
        for name in names {
            signs_as.push(Domain::new(name.as_bytes(), name, CALLER).unwrap());
        }
        let party = (envelope(mail_from, rcpt_to), signs_as.as_slice());
        Evaluation::start(
            header,
            stopped,
            (limits, time, time_checks),
            party,
            recorder,
        )
    }

    /// The envelope of MAIL FROM `mail_from` and RCPT TO `rcpt_to`, which holds one path at
    /// least.
    fn envelope(mail_from: &str, rcpt_to: &[&str]) -> Envelope {
        let (mail_from, rcpt_to) = paths(mail_from, rcpt_to);
        let mut rcpt_to = rcpt_to.into_iter();
        let first = rcpt_to.next().unwrap();
        Envelope {
            mail_from,
            rcpt_to: (first, rcpt_to.collect()),
        }
    }

    /// The parts of the decided result of `fields`, started with no trace, which is at `[4,7]`.
    fn decided(fields: &[String], context: (&Limits, Option<HeaderLimit>)) -> Parts {
        let (evaluation, _) = started(fields, context, Level::Off);
        parts(evaluation.result().unwrap())
    }

    /// The parts of `result`, which is at `[4,7]`.
    fn parts(result: &Dkim2Result) -> Parts {
        let result = result.clone();
        assert_eq!(result.position, Position { path: vec![4, 7] });
        let (header_d, header_i) = (owned(&result.header_d), owned(&result.header_i));
        let strings = [result.draft_text, result.text, header_d, header_i];
        (result.state, result.reason, strings)
    }

    /// The evaluation of the header section `raw`, started at `NOW` with time checks on or off
    /// and the SMTP values of `context`, once later checks that pass, and its steps at `level`.
    fn finished(raw: &str, context: (bool, Smtp<'_>), level: Level) -> (Evaluation, Events) {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let limits = Limits::default();
        let evaluation = begin(raw, (&limits, None), context, &mut recorder);
        let section = split(raw.as_bytes());
        // A stand-in for the checks after the chain of custody that pass, which DV2-063, DV2-066,
        // DV2-069 and DV2-070 check.
        let evaluation = match evaluation {
            Evaluation::Checking(checking) => {
                checking.end((raw.as_bytes(), &section), &mut recorder, None)
            }
            decided @ Evaluation::Decided(_) => decided,
        };
        (evaluation, events(&mut recorder))
    }

    /// The evaluation of the header section `raw`, started with the context of `finished` and
    /// handed the answer that `one._domainkey.void.test` has no records, and its steps at
    /// `level`.
    fn keyless(raw: &str, context: (bool, Smtp<'_>), level: Level) -> (Evaluation, Events) {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let limits = Limits::default();
        let evaluation = begin(raw, (&limits, None), context, &mut recorder);
        let none = [Lookup::Answer(&Answer::NoRecords)];
        let section = split(raw.as_bytes());
        let header = (raw.as_bytes(), &section);
        let evaluation = evaluation.answers(header, &none, &limits, &mut recorder);
        (evaluation, events(&mut recorder))
    }

    /// The evaluation of the header section `raw`, started at `NOW` with time checks on or off
    /// and the SMTP values of `context`, and its steps at `level`.
    fn begun(raw: &str, context: (bool, Smtp<'_>), level: Level) -> (Evaluation, Events) {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let evaluation = begin(raw, (&Limits::default(), None), context, &mut recorder);
        (evaluation, events(&mut recorder))
    }

    /// The parts of the result of `raw` with the context of `begun`: once the evaluation starts,
    /// when it decides then; once later checks pass; and once the check
    /// hands over the answer of `keyless`.
    fn outcomes(raw: &str, context: (bool, Smtp<'_>)) -> (Option<Parts>, Parts, Parts) {
        let (evaluation, _) = begun(raw, context, Level::Off);
        let start = match evaluation.result() {
            Some(result) => Some(parts(result)),
            None => None,
        };
        let (passed, _) = finished(raw, context, Level::Off);
        let (failed, _) = keyless(raw, context, Level::Off);
        let finish = (
            parts(passed.result().unwrap()),
            parts(failed.result().unwrap()),
        );
        (start, finish.0, finish.1)
    }

    /// The parts of the result that the answer of `keyless` decides, draft-12 §14.5: the key of
    /// the signature `i=1` that the DNS doesn't hold, and of PASS, each with `header.d`
    /// `void.test`.
    fn keyless_and_pass() -> (Parts, Parts) {
        let step = Position {
            path: vec![4, 4, 1, 1, 1],
        };
        let draft = some("PERMERROR: DKIM2-Signature i=1 public key one does not exist");
        let domain = some("void.test");
        let strings = [draft.clone(), draft, domain.clone(), some("1")];
        let keyless = (Dkim2State::Permerror, Dkim2Reason::Keys { step }, strings);
        let pass = (
            Dkim2State::Pass,
            Dkim2Reason::Verified,
            [None, None, domain, None],
        );
        (keyless, pass)
    }

    /// A header section with DKIM2-Signature fields of `void.test` with the `i=` and custody tags
    /// of `signatures`, from the top, and `t=` at `NOW`.
    fn chain(signatures: &[(&str, String)]) -> String {
        let mut fields = Vec::new();
        for (sequence, custody) in signatures {
            fields.push((*sequence, "void.test", custody.clone()));
        }
        custodied(&fields)
    }

    /// The parts of a FAIL of the chain of custody at `path`, with `text` as both strings,
    /// `header.d` `void.test` and `header.i` `sequence`.
    fn broke(path: &[u64], text: &str, sequence: &str) -> Parts {
        let reason = Dkim2Reason::ChainOfCustody {
            step: Position {
                path: path.to_vec(),
            },
        };
        let strings = [some(text), some(text), some("void.test"), some(sequence)];
        (Dkim2State::Fail, reason, strings)
    }

    /// The text of `data`, which the sender controls.
    fn owned(data: &Option<Data>) -> Option<String> {
        let data = data.as_ref()?;
        assert!(data.from.sender);
        Some(String::from_utf8(data.bytes.clone()).unwrap())
    }

    /// `text` as an owned string.
    fn some(text: &str) -> Option<String> {
        Some(text.to_owned())
    }

    /// The parameters of `dkim2.verify` with `checked`.
    fn counts(instances: u64, signatures: u64) -> String {
        format!(r#"{{"instances":{instances},"signatures":{signatures}}}"#)
    }

    /// A DKIM2-Signature `i=2` with `m=2` whose `rt=` path breaks its rule, below Message-Instance
    /// fields `m=2` and `m=1` and a DKIM2-Signature `i=1` with `m=1`.
    fn broken() -> Vec<String> {
        let path = "rt=PGJAdm9pZC50ZXN0Pg==";
        let broken = signature("2", "2").replace(path, &format!("{path},!"));
        vec![instance("2"), instance("1"), signature("1", "1"), broken]
    }

    /// DV2-058, DK2-013, AR-004, ADR 0117, ADR 0098, ADR 0099, draft-12 §14.1, §14.2: the result
    /// that the DKIM2 fields decide.
    #[test]
    fn dv2_058_the_result_of_the_fields() {
        let (limits, permerror) = (Limits::default(), Dkim2State::Permerror);
        let (one, domain) = (header(&["1"], &[("1", "1")]), some("void.test"));
        let field_count = limited(Limit::HeaderFieldCount, 2);
        let stopped = (&field_count, Some(HeaderLimit::HeaderFieldCount));
        let limit = Dkim2Reason::Limit(Limit::HeaderFieldCount);
        let text = some("PERMERROR: header section has more than 2 fields and malformed lines");
        let expected = (permerror, limit, [None, text, None, None]);
        assert_eq!(decided(&one, stopped), expected);
        let none = some(NONE_TEXT);
        let expected = (
            Dkim2State::None,
            Dkim2Reason::NoFields,
            [none.clone(), none, None, None],
        );
        assert_eq!(decided(&[], (&limits, None)), expected);
        let two = limited(Limit::MessageInstanceCount, 2);
        let over = header(&["3", "2", "1"], &[("1", "3")]);
        let limit = Dkim2Reason::Limit(Limit::MessageInstanceCount);
        let text = some("PERMERROR: more than 2 Message-Instance fields");
        let expected = (permerror, limit, [None, text, domain.clone(), None]);
        assert_eq!(decided(&over, (&two, None)), expected);
        let small = limited(Limit::RecipeSize, 1);
        let recipes = [
            instance("1").replace("BBBB", "BBBB; r=e30="),
            one[1].clone(),
        ];
        let text = some("PERMERROR: Message-Instance m=1 JSON is unacceptably complex");
        let limit = Dkim2Reason::Limit(Limit::RecipeSize);
        let expected = (
            permerror,
            limit,
            [text.clone(), text, domain.clone(), some("1")],
        );
        assert_eq!(decided(&recipes, (&small, None)), expected);
        let missing = header(&["1"], &[("1", "1"), ("2", "2")]);
        let cases = [
            (broken(), vec![4, 1, 4], "DKIM2-Signature i=2 syntax error"),
            (missing, vec![4, 1], "Message-Instance m=2 missing"),
        ];
        for (fields, path, problem) in cases {
            let reason = Dkim2Reason::Fields {
                step: Position { path },
            };
            let text = some(&format!("PERMERROR: {problem}"));
            let expected = (
                permerror,
                reason,
                [text.clone(), text, domain.clone(), some("2")],
            );
            assert_eq!(decided(&fields, (&limits, None)), expected);
        }
        let valid = header(&["2", "1"], &[("2", "2"), ("1", "1")]);
        let (evaluation, _) = started(&valid, (&limits, None), Level::Off);
        let Evaluation::Checking(checking) = evaluation else {
            panic!("the fields decided");
        };
        let fields = &checking.fields;
        assert_eq!((fields.instances.len(), fields.signatures.len()), (2, 2));
    }

    /// STEP-249, TRC-002, DK2-013, draft-12 §14.1, §14.2: the steps of an evaluation that the
    /// DKIM2 fields decide, or that goes on to the later checks.
    #[test]
    fn step_249_the_steps_of_the_fields() {
        let (limits, field_count) = (Limits::default(), limited(Limit::HeaderFieldCount, 2));
        let stopped = (&field_count, Some(HeaderLimit::HeaderFieldCount));
        let (_, events) = started(&header(&["1"], &[("1", "1")]), stopped, Level::Full);
        let limit = r#"{"limit":"header_field_count"}"#;
        has(&events, &[4], ("dkim2.verify", "permerror"), limit);
        has(&events, &[4, 7], ("dkim2.result", "permerror"), limit);
        holds(&events, &[], &[r#""events":2"#], &[]);
        let (_, events) = started(&[], (&limits, None), Level::Full);
        has(&events, &[4], ("dkim2.verify", "checked"), &counts(0, 0));
        has(&events, &[4, 7], ("dkim2.result", "none"), "{}");
        assert!(at(&events, &[4, 1]).is_none(), "{events:?}");
        for level in [Level::Full, Level::Summary] {
            let (_, events) = started(&broken(), (&limits, None), level);
            has(&events, &[4], ("dkim2.verify", "checked"), &counts(2, 2));
            for (position, code) in [
                (
                    &[4, 1][..],
                    r#""code":"dkim2.fields","outcome":"permerror""#,
                ),
                (
                    &[4, 1, 4][..],
                    r#""code":"dkim2.field","outcome":"permerror""#,
                ),
                (
                    &[4, 7][..],
                    r#""code":"dkim2.result","outcome":"permerror""#,
                ),
            ] {
                holds(&events, position, &[code], &[]);
            }
            let other = at(&events, &[4, 1, 3]);
            assert_eq!(other.is_none(), level == Level::Summary, "{events:?}");
        }
        let valid = header(&["2", "1"], &[("2", "2"), ("1", "1")]);
        for level in [Level::Full, Level::Summary] {
            let (_, events) = started(&valid, (&limits, None), level);
            has(&events, &[4], ("dkim2.verify", "checked"), &counts(2, 2));
            let fields = at(&events, &[4, 1]);
            assert_eq!(fields.is_none(), level == Level::Summary, "{events:?}");
            assert!(at(&events, &[4, 7]).is_none(), "{events:?}");
        }
    }

    /// DV2-059, DK2-013, TIM-002, ADR 0099, authres-03 §3.2.2, draft-12 §14.1, §14.3: a timestamp
    /// that fails decides the result once the evaluation starts.
    #[test]
    fn dv2_059_the_timestamps_decide_first() {
        let expired = timestamped(&[("2", "1699827200"), ("1", "1698704000")]);
        let in_bounds = timestamped(&[("2", "1700000000"), ("1", "1700000000")]);
        let ((failed, pass), domain) = (keyless_and_pass(), some("void.test"));
        let reason = Dkim2Reason::Timestamps {
            step: Position {
                path: vec![4, 2, 1],
            },
        };
        let text = some("FAIL: DKIM2-Signature i=1 signature expired");
        let stale = (
            Dkim2State::Fail,
            reason,
            [text.clone(), text, domain, some("1")],
        );
        let stopped = (Some(stale.clone()), stale.clone(), stale);
        let checking = (None, pass, failed);
        for (raw, on, expected) in [
            (&expired, true, &stopped),
            (&expired, false, &checking),
            (&in_bounds, true, &checking),
        ] {
            assert_eq!(&outcomes(raw, (on, MATCHED)), expected, "{raw}");
        }
    }

    /// STEP-250, TRC-002, TIM-004, draft-12 §14.1, §14.3: the timestamp steps and `dkim2.result`
    /// once the evaluation starts, for a timestamp that fails.
    #[test]
    fn step_250_the_steps_of_the_timestamps() {
        let expired = timestamped(&[("2", "1699827200"), ("1", "1698704000")]);
        let (_, events) = begun(&expired, (true, MATCHED), Level::Summary);
        let fail = r#""outcome":"fail""#;
        for (position, code) in [
            (&[4, 2][..], r#""code":"dkim2.timestamps""#),
            (&[4, 2, 1][..], r#""code":"dkim2.timestamp""#),
        ] {
            holds(&events, position, &[code, fail], &[]);
        }
        let text = "FAIL: DKIM2-Signature i=1 signature expired";
        let params = format!(r#"{{"draft_text":{{"text":"{text}","from":["sender"]}}}}"#);
        has(&events, &[4, 7], ("dkim2.result", "fail"), &params);
        assert!(at(&events, &[4, 3]).is_none(), "{events:?}");
        let in_bounds = timestamped(&[("2", "1700000000"), ("1", "1700000000")]);
        let (_, events) = finished(&in_bounds, (true, MATCHED), Level::Summary);
        assert!(at(&events, &[4, 2]).is_none(), "{events:?}");
        has(&events, &[4, 7], ("dkim2.result", "pass"), "{}");
    }

    /// DV2-060, DK2-013, ADR 0085, ADR 0086, ADR 0117, authres-03 §3.2.2, draft-12 §12.3, §14.1,
    /// §14.4: a broken chain of custody decides the result once the evaluation starts, and an
    /// `nd=` that awaits the caller's signature decides it only after later checks that pass.
    #[test]
    fn dv2_060_the_chain_of_custody() {
        let held = chain(&[("2", null()), ("1", null())]);
        let next = chain(&[("2", null()), ("1", "nd=other.test".to_owned())]);
        let awaiting = chain(&[("2", "nd=next.test".to_owned()), ("1", null())]);
        let (failed, pass) = keyless_and_pass();
        let text = "FAIL: DKIM2-Signature i=2 RCPT TO <c@void.test> did not match";
        let unmatched = broke(&[4, 3, 1], text, "2");
        let unmatched = (Some(unmatched.clone()), unmatched.clone(), unmatched);
        let link = broke(
            &[4, 3, 4],
            "FAIL: DKIM2-Signature i=1 nd= does not match",
            "1",
        );
        let link = (Some(link.clone()), link.clone(), link);
        let reason = Dkim2Reason::AwaitingSignature {
            step: Position {
                path: vec![4, 3, 1],
            },
        };
        let text = some("FAIL: DKIM2-Signature i=2 awaits the signature of next.test");
        let strings = [None, text, some("void.test"), some("2")];
        let waits = (None, (Dkim2State::Fail, reason, strings), failed.clone());
        let checking = (None, pass, failed);
        let other: Smtp<'_> = ("<>", &["<c@void.test>"], &[]);
        let signs: Smtp<'_> = ("<>", &["<b@void.test>"], &["next.test"]);
        for (raw, smtp, expected) in [
            (&held, MATCHED, &checking),
            (&held, other, &unmatched),
            (&next, MATCHED, &link),
            (&awaiting, signs, &waits),
        ] {
            assert_eq!(&outcomes(raw, (true, smtp)), expected, "{raw}");
        }
    }

    /// STEP-251, TRC-002, ADR 0086, draft-12 §14.1, §14.4: the steps of the chain of custody,
    /// once the evaluation starts for a broken chain, and once the later checks pass for a chain
    /// that holds or awaits the caller's signature.
    #[test]
    fn step_251_the_steps_of_the_chain_of_custody() {
        let held = chain(&[("2", null()), ("1", null())]);
        let awaiting = chain(&[("2", "nd=next.test".to_owned()), ("1", null())]);
        let other: Smtp<'_> = ("<>", &["<c@void.test>"], &[]);
        let signs = (true, ("<>", &["<b@void.test>"][..], &["next.test"][..]));
        let (fail, waits) = (r#""outcome":"fail""#, r#""outcome":"awaiting""#);
        let (_, events) = begun(&held, (true, other), Level::Summary);
        for (position, code) in [
            (&[4, 3][..], r#""code":"dkim2.custody""#),
            (&[4, 3, 1][..], r#""code":"dkim2.envelope""#),
            (&[4, 7][..], r#""code":"dkim2.result""#),
        ] {
            holds(&events, position, &[code, fail], &[]);
        }
        let (_, events) = begun(&awaiting, signs, Level::Summary);
        assert!(at(&events, &[4, 3]).is_none(), "{events:?}");
        let (_, events) = finished(&awaiting, signs, Level::Summary);
        for (position, outcome) in [
            (&[4, 3][..], waits),
            (&[4, 3, 1][..], waits),
            (&[4, 7][..], fail),
        ] {
            holds(&events, position, &[outcome], &[]);
        }
        let (_, events) = keyless(&awaiting, signs, Level::Summary);
        let (_, passed) = finished(&held, (true, MATCHED), Level::Summary);
        for steps in [&events, &passed] {
            for position in [&[4, 3][..], &[4, 3, 1][..]] {
                assert!(at(steps, position).is_none(), "{steps:?}");
            }
        }
        has(&passed, &[4, 7], ("dkim2.result", "pass"), "{}");
    }

    /// A header section with DKIM2-Signatures of `void.test` with the `i=` and `s=` of
    /// `signatures`, from the top, whose chain of custody holds for `MATCHED`.
    fn selectors(signatures: &[(&str, &str)]) -> String {
        let mut raw = String::from("From: a@void.test\r\n");
        raw.push_str("Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n");
        for (sequence, sets) in signatures {
            let custody = null();
            let tags = format!("i={sequence}; m=1; t={NOW}; s={sets}; d=void.test; {custody}");
            raw.push_str(&format!("DKIM2-Signature: {tags}\r\n"));
        }
        raw
    }

    /// DV2-061, DNS-005, DNS-007, DNS-008, ADS-003, ADR 0089, dns-04 §3, draft-12 §14.5: the key
    /// questions by ascending `i=` and in `s=` order, each key name once, until the check has
    /// their answers.
    #[test]
    fn dv2_061_the_key_questions() {
        let long = format!("{}:rsa-sha256:AAAA", "a".repeat(64));
        let top =
            format!("four:ed25519-sha256:AAAA,ONE:rsa-sha256:AAAA,three:x-unknown:AAAA,{long}");
        let below = "one:rsa-sha256:AAAA,two:ed25519-sha256:AAAA";
        let raw = selectors(&[("2", &top), ("1", below)]);
        let (mut evaluation, _) = begun(&raw, (true, MATCHED), Level::Off);
        let one = "one._domainkey.void.test";
        let (two, four) = ("two._domainkey.void.test", "four._domainkey.void.test");
        assert_eq!(evaluation.questions(), [one, two, four]);
        for (name, open) in [
            (one, &[two, four][..]),
            ("other._domainkey.void.test", &[two, four][..]),
            (two, &[four][..]),
            (four, &[][..]),
        ] {
            evaluation.answered(name);
            assert_eq!(evaluation.questions(), open, "{name}");
        }
        let (decided, _) = started(&broken(), (&Limits::default(), None), Level::Off);
        assert!(decided.questions().is_empty());
    }

    /// DV2-067, DNS-005, DNS-007, DNS-008, ADR 0094, dns-04 §5, draft-12 §11, §14.8: the policy
    /// names after the key names, by ascending version, and none when the From check can't read
    /// the versions.
    #[test]
    fn dv2_067_the_policy_questions() {
        let signing = ("x.news.void.test", "mail.void.test");
        let raw = two_versions("void.test", NEWS, signing);
        let (evaluation, _) = begun(&raw, (true, MATCHED), Level::Off);
        let keys = [
            "one._domainkey.x.news.void.test",
            "two._domainkey.mail.void.test",
        ];
        let policies = ["_domainkey.News.void.test", "_domainkey.void.test"];
        assert_eq!(evaluation.questions(), [keys, policies].concat());
        let Evaluation::Checking(checking) = &evaluation else {
            panic!("the chain of custody holds");
        };
        assert_eq!(checking.from.as_ref().unwrap().rest.len(), 1);
        let raw = two_versions("void.test", PAST, signing);
        let (evaluation, _) = begun(&raw, (true, MATCHED), Level::Off);
        assert_eq!(evaluation.questions(), keys);
        let Evaluation::Checking(checking) = &evaluation else {
            panic!("the chain of custody holds");
        };
        assert!(checking.from.is_none());
    }

    /// The Message-Instance of the signed scenarios.
    const INSTANCE: &str = "Message-Instance: m=1; h=sha256:EEEE:FFFF\r\n";

    /// The evaluation of the header section `raw`, started with `MATCHED` and handed `answers`,
    /// the answers to its questions in their order, into `recorder`.
    fn handed(raw: &str, answers: &[Answer], recorder: &mut Recorder) -> Evaluation {
        let limits = Limits::default();
        let evaluation = begin(raw, (&limits, None), (true, MATCHED), recorder);
        let mut lookups = Vec::new();
        for answer in answers {
            lookups.push(Lookup::Answer(answer));
        }
        let section = split(raw.as_bytes());
        evaluation.answers((raw.as_bytes(), &section), &lookups, &limits, recorder)
    }

    /// The parts of the result that handing `answers` to the evaluation of `raw` decides.
    fn decided_by(raw: &str, answers: &[Answer]) -> Parts {
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        parts(handed(raw, answers, &mut recorder).result().unwrap())
    }

    /// The parts of a failure that `reason` gives with `state`, `text` as both strings,
    /// `header.d` `void.test` and `header.i` `number`.
    fn failure((state, reason): (Dkim2State, Dkim2Reason), text: &str, number: &str) -> Parts {
        let text = some(text);
        (
            state,
            reason,
            [text.clone(), text, some("void.test"), some(number)],
        )
    }

    /// The position of a step.
    fn step(path: &[u64]) -> Position {
        Position {
            path: path.to_vec(),
        }
    }

    /// The header section of DV2-063: the DKIM2-Signatures `i=1` with `one` and `i=2` with
    /// `two`, each signed over its input with its own key.
    pub(crate) fn two_signatures() -> String {
        let both = format!(
            "{INSTANCE}{}{}",
            field("2", "two:ed25519-sha256:S2S2"),
            field("1", "one:ed25519-sha256:S1S1")
        );
        signed(&both, &[("S1S1", 1, ONE, true), ("S2S2", 0, TWO, true)])
    }

    /// DV2-063, DK2-009, DK2-010, ADR 0095, draft-12 §14.1, §14.6: signatures that pass leave the
    /// result to the later checks, and a missing answer leaves the evaluation checking.
    #[test]
    fn dv2_063_the_signatures_pass() {
        let both = two_signatures();
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        let limits = Limits::default();
        let started = begin(&both, (&limits, None), (true, MATCHED), &mut recorder);
        let names = ["one._domainkey.void.test", "two._domainkey.void.test"];
        assert_eq!(started.asked(), Some(names.to_vec()));
        let checking = handed(&both, &[record(ONE), record(TWO)], &mut recorder);
        assert!(checking.result().is_none());
        assert!(checking.questions().is_empty() && checking.asked().is_none());
        let short = handed(&both, &[record(ONE)], &mut recorder);
        assert!(short.result().is_none());
        assert_eq!(short.asked(), Some(names.to_vec()));
    }

    /// DV2-063, DK2-009, DK2-010, DK2-013, ADR 0090, ADR 0117, ADR 0095, ADR 0098, draft-12
    /// §14.1, §14.5, §14.6: a failed signature decides once the check hands over the answers.
    #[test]
    fn dv2_063_the_signatures_decide() {
        let (section, _) = message();
        let signatures = Dkim2Reason::Signatures {
            step: step(&[4, 4, 2]),
        };
        let none = "FAIL: DKIM2-Signature i=2 no group of signatures passed";
        let expected = failure((Dkim2State::Fail, signatures), none, "2");
        assert_eq!(decided_by(&section, &answers()), expected);
        let alone = format!("{INSTANCE}{}", field("1", "one:ed25519-sha256:S1S1"));
        let one = signed(&alone, &[("S1S1", 0, ONE, true)]);
        let other = signed(&alone, &[("S1S1", 0, ONE, false)]);
        let revoked = Answer::Records(vec![Record::Txt(vec![b"k=ed25519; p=".to_vec()])]);
        let key = Dkim2Reason::Keys {
            step: step(&[4, 4, 1, 1, 1]),
        };
        let record_step = Dkim2Reason::Keys {
            step: step(&[4, 4, 1, 1, 1, 2]),
        };
        let prefix = "DKIM2-Signature i=1 public key one";
        let cases = [
            (
                &one,
                Answer::NoRecords,
                (Dkim2State::Permerror, key.clone()),
                format!("PERMERROR: {prefix} does not exist"),
            ),
            (
                &one,
                Answer::TemporaryFailure(None),
                (Dkim2State::Temperror, key),
                format!("TEMPERROR: {prefix} could not be fetched"),
            ),
            (
                &one,
                revoked,
                (Dkim2State::Permerror, record_step),
                format!("PERMERROR: {prefix} has been revoked"),
            ),
            (
                &other,
                record(ONE),
                (
                    Dkim2State::Fail,
                    Dkim2Reason::Signatures {
                        step: step(&[4, 4, 1, 1]),
                    },
                ),
                "FAIL: DKIM2-Signature i=1 selector one incorrect signature".to_owned(),
            ),
        ];
        for (raw, answer, decision, text) in cases {
            assert_eq!(
                decided_by(raw, &[answer]),
                failure(decision, &text, "1"),
                "{text}"
            );
        }
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        let limits = Limits::default();
        let started = begin(&one, (&limits, None), (true, MATCHED), &mut recorder);
        let refused = [Lookup::Limited(Limit::DnsQuestionCount)];
        let section = split(one.as_bytes());
        let header = (one.as_bytes(), &section);
        let decided = started.answers(header, &refused, &limits, &mut recorder);
        let text = concat!(
            "PERMERROR: DKIM2-Signature i=1 public key one not fetched, past the verifier's ",
            "limit of 512 distinct DNS queries for the message"
        );
        let limit = (
            Dkim2State::Permerror,
            Dkim2Reason::Limit(Limit::DnsQuestionCount),
            [None, some(text), some("void.test"), some("1")],
        );
        assert_eq!(parts(decided.result().unwrap()), limit);
    }

    /// The header section of DV2-066: a From field, the Message-Instance `m=1` with the `sha256`
    /// hashes of the header section and of the body `Hi\r\n`, and the DKIM2-Signature `i=1` with
    /// `one`, signed over its input or over other data.
    pub(crate) fn hashed(over_input: bool) -> String {
        hashed_as("void.test", over_input)
    }

    /// The header section of [`hashed`] with `d=<signing>`.
    fn hashed_as(signing: &str, over_input: bool) -> String {
        let signature = field("1", "one:ed25519-sha256:S1S1").replace("void.test", signing);
        whole(&signature, over_input)
    }

    /// The header section of [`hashed`] with `nd=next.test` in place of the custody tags of its
    /// DKIM2-Signature (DV2-070).
    pub(crate) fn hashed_next() -> String {
        let custody = "mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==";
        let next = field("1", "one:ed25519-sha256:S1S1").replace(custody, "nd=next.test");
        whole(&next, true)
    }

    /// The header section of [`hashed`] with the DKIM2-Signature field `signature`.
    fn whole(signature: &str, over_input: bool) -> String {
        let head = "From: a@void.test\r\n";
        let input = current_input(&format!("{head}{signature}"));
        let mut hashes = b"Message-Instance: m=1; h=sha256:".to_vec();
        base64::encode(hash(HashAlgorithm::Sha256, &input).as_bytes(), &mut hashes);
        hashes.push(b':');
        base64::encode(
            hash(HashAlgorithm::Sha256, b"Hi\r\n").as_bytes(),
            &mut hashes,
        );
        let instance = String::from_utf8(hashes).unwrap();
        let raw = format!("{head}{instance}\r\n{signature}");
        signed(&raw, &[("S1S1", 0, ONE, over_input)])
    }

    /// The evaluation of the header section `raw`, started with `MATCHED`, handed `lookups` and
    /// the body `body`, the body first or not, and handed `lookups` again when it lists its names
    /// after the body, and its steps at `level`.
    fn checked(
        raw: &str,
        lookups: &[Lookup<'_>],
        (body, first): (&str, bool),
        level: Level,
    ) -> (Evaluation, Events) {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let limits = Limits::default();
        let mut evaluation = begin(raw, (&limits, None), (true, MATCHED), &mut recorder);
        let section = split(raw.as_bytes());
        let header = (raw.as_bytes(), &section);
        if first {
            evaluation.body(body.as_bytes());
            evaluation = evaluation.end_body(header, &mut recorder);
        }
        evaluation = evaluation.answers(header, lookups, &limits, &mut recorder);
        if !first {
            evaluation.body(body.as_bytes());
            evaluation = evaluation.end_body(header, &mut recorder);
            if evaluation.asked().is_some() {
                evaluation = evaluation.answers(header, lookups, &limits, &mut recorder);
            }
        }
        (evaluation, events(&mut recorder))
    }

    /// DV2-066, DK2-006, DK2-010, DK2-013, ADR 0088, ADR 0096, ADR 0099, draft-12 §14.1, §14.7:
    /// the hashes decide once the signatures passed and the body ended.
    #[test]
    fn dv2_066_the_hashes_decide() {
        let (raw, key) = (hashed(true), record(ONE));
        let answers = [Lookup::Answer(&key)];
        for first in [false, true] {
            let (evaluation, _) = checked(&raw, &answers, ("Hi\r\n", first), Level::Off);
            assert_eq!(evaluation.result().unwrap().state, Dkim2State::Pass);
        }
        let (bye, decided) = checked(&raw, &answers, ("Bye\r\n", false), Level::Summary);
        for path in [&[4, 5][..], &[4, 5, 1], &[4, 5, 1, 3]] {
            assert!(at(&decided, path).is_some(), "{path:?}");
        }
        let hashes = Dkim2Reason::Hashes {
            step: step(&[4, 5, 1, 3]),
        };
        let mismatch = "FAIL: Message-Instance m=1 body hash sha256 mismatch";
        let expected = failure((Dkim2State::Fail, hashes), mismatch, "1");
        assert_eq!(parts(bye.result().unwrap()), expected);
        let other = hashed(false);
        let (failed, events) = checked(&other, &answers, ("Hi\r\n", true), Level::Full);
        let reason = Dkim2Reason::Signatures {
            step: step(&[4, 4, 1, 1]),
        };
        assert_eq!(failed.result().unwrap().reason, reason);
        assert!(at(&events, &[4, 5]).is_some());
        let (_, decided) = checked(&other, &answers, ("Hi\r\n", true), Level::Summary);
        assert!(at(&decided, &[4, 5]).is_none());
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        let limits = Limits::default();
        let started = begin(&raw, (&limits, None), (true, MATCHED), &mut recorder);
        let section = split(raw.as_bytes());
        let header = (raw.as_bytes(), &section);
        let signed = started.answers(header, &answers, &limits, &mut recorder);
        assert!(signed.result().is_none());
    }

    /// The parts of the failure of DV2-069 that `reason` gives with `state`, the draft string
    /// `draft` and the text `text`.
    fn unauthentic(
        (state, reason): (Dkim2State, Dkim2Reason),
        (draft, text): (Option<&str>, &str),
    ) -> Parts {
        let draft = match draft {
            Some(draft) => some(draft),
            None => None,
        };
        let strings = [draft, some(text), some("mail.void.test"), some("1")];
        (state, reason, strings)
    }

    /// DV2-069, DK2-012, DK2-013, REC-054, SAF-002, ADR 0124, ADR 0098, ADR 0099, draft-12 §11.1,
    /// §14.1, §14.8: the From check decides once the hashes pass, with the answers that the
    /// check hands over again when the hashes pass at the end of the body.
    #[test]
    fn dv2_069_the_from_check_decides() {
        let (raw, key) = (hashed_as("mail.void.test", true), record(ONE));
        let absent = Answer::NameNotFound;
        let authorized = [Lookup::Answer(&key), Lookup::Answer(&absent)];
        for first in [false, true] {
            let (evaluation, _) = checked(&raw, &authorized, ("Hi\r\n", first), Level::Off);
            assert_eq!(evaluation.result().unwrap().state, Dkim2State::Pass);
        }
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        let limits = Limits::default();
        let started = begin(&raw, (&limits, None), (true, MATCHED), &mut recorder);
        let section = split(raw.as_bytes());
        let header = (raw.as_bytes(), &section);
        let mut signed = started.answers(header, &authorized, &limits, &mut recorder);
        assert_eq!(signed.asked(), None);
        signed.body(b"Hi\r\n");
        let ended = signed.end_body(header, &mut recorder);
        let names = vec!["one._domainkey.mail.void.test", "_domainkey.void.test"];
        assert_eq!(ended.asked(), Some(names));
        assert!(ended.result().is_none());
        let short = ended.answers(header, &authorized[..1], &limits, &mut recorder);
        assert!(short.asked().is_some() && short.result().is_none());
        let passed = short.answers(header, &authorized, &limits, &mut recorder);
        assert_eq!(passed.result().unwrap().state, Dkim2State::Pass);
        let strict = Answer::Records(vec![Record::Txt(vec![b"v=DKIM1; f=strict".to_vec()])]);
        let forbids = [Lookup::Answer(&key), Lookup::Answer(&strict)];
        let (failed, decided) = checked(&raw, &forbids, ("Hi\r\n", true), Level::Summary);
        for path in [&[4, 6][..], &[4, 6, 1], &[4, 6, 1, 1]] {
            assert!(at(&decided, path).is_some(), "{path:?}");
        }
        let policy = Dkim2Reason::AuthenticFrom {
            step: step(&[4, 6, 1, 1]),
        };
        let text = "FAIL: DKIM2-Signature i=1 From void.test forbids subdomain signing";
        let expected = unauthentic((Dkim2State::Fail, policy), (Some(text), text));
        assert_eq!(parts(failed.result().unwrap()), expected);
        let repeated = Answer::Records(vec![Record::Txt(vec![b"v=DKIM1; f=; f=".to_vec()])]);
        let malformed = [Lookup::Answer(&key), Lookup::Answer(&repeated)];
        let (failed, _) = checked(&raw, &malformed, ("Hi\r\n", false), Level::Off);
        let record = Dkim2Reason::AuthenticFrom {
            step: step(&[4, 6, 1, 1, 2]),
        };
        let text = "PERMERROR: DKIM2-Signature i=1 policy for void.test has a syntax error";
        let expected = unauthentic((Dkim2State::Permerror, record), (None, text));
        assert_eq!(parts(failed.result().unwrap()), expected);
        let refused = [
            Lookup::Answer(&key),
            Lookup::Limited(Limit::DnsQuestionCount),
        ];
        let (failed, _) = checked(&raw, &refused, ("Hi\r\n", true), Level::Off);
        let limit = Dkim2Reason::Limit(Limit::DnsQuestionCount);
        let text = "PERMERROR: DKIM2-Signature i=1 policy for void.test not fetched, past the \
                    verifier's limit of 512 distinct DNS queries for the message";
        let expected = unauthentic((Dkim2State::Permerror, limit), (None, text));
        assert_eq!(parts(failed.result().unwrap()), expected);
        let plain = [Lookup::Answer(&key)];
        let (evaluation, _) = checked(&hashed(true), &plain, ("Hi\r\n", false), Level::Off);
        assert_eq!(evaluation.result().unwrap().state, Dkim2State::Pass);
    }

    /// The parts of the result of the whole message whose header section is `raw` and whose
    /// body is `Hi\r\n`, started with `smtp`: the check hands over the key record of `one`, the
    /// body ends, and the check hands over the answer again, with no result before; and its
    /// steps at `level`.
    fn delivered(raw: &str, smtp: Smtp<'_>, level: Level) -> (Parts, Events) {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let (limits, key) = (Limits::default(), record(ONE));
        let answers = [Lookup::Answer(&key)];
        let mut evaluation = begin(raw, (&limits, None), (true, smtp), &mut recorder);
        let section = split(raw.as_bytes());
        let header = (raw.as_bytes(), &section);
        evaluation = evaluation.answers(header, &answers, &limits, &mut recorder);
        evaluation.body(b"Hi\r\n");
        evaluation = evaluation.end_body(header, &mut recorder);
        assert!(evaluation.result().is_none());
        let decided = evaluation.answers(header, &answers, &limits, &mut recorder);
        (parts(decided.result().unwrap()), events(&mut recorder))
    }

    /// DV2-070, DK2-013, ADR 0085, ADR 0086, draft-12 §12.3, §13, §14.1: whole messages from the
    /// start of the evaluation to its result.
    #[test]
    fn dv2_070_whole_messages() {
        let (passed, _) = delivered(&hashed(true), MATCHED, Level::Off);
        let domain = some("void.test");
        let strings = [None, None, domain.clone(), None];
        assert_eq!(passed, (Dkim2State::Pass, Dkim2Reason::Verified, strings));
        let signs: Smtp<'_> = ("<>", &["<b@void.test>"], &["next.test"]);
        let (waits, _) = delivered(&hashed_next(), signs, Level::Off);
        let reason = Dkim2Reason::AwaitingSignature {
            step: step(&[4, 3, 1]),
        };
        let text = some("FAIL: DKIM2-Signature i=1 awaits the signature of next.test");
        let strings = [None, text, domain, some("1")];
        assert_eq!(waits, (Dkim2State::Fail, reason, strings));
    }

    /// A hash set of `algorithm`, whose hash-name is `name`, for a message with the From field
    /// `from` and the body `body`.
    fn hash_set((name, algorithm): (&str, HashAlgorithm), from: &str, body: &str) -> String {
        let input = current_input(&format!("From: {from}\r\n"));
        let mut set = format!("{name}:").into_bytes();
        base64::encode(hash(algorithm, &input).as_bytes(), &mut set);
        set.push(b':');
        base64::encode(hash(algorithm, body.as_bytes()).as_bytes(), &mut set);
        String::from_utf8(set).unwrap()
    }

    /// The body that `lists.test` sends in DV2-079: the one it got, and a line of its own.
    const LISTED: &str = "Hi\r\nBye\r\n";

    /// The result of the message of DV2-079 that `lists.test` sends with the From field `from`, the
    /// recipes `recipes` in `m=2`, and `hashes` as its `h=`.
    fn listed(from: &str, recipes: &str, hashes: &str) -> Parts {
        let before = hash_set(("sha256", HashAlgorithm::Sha256), "a@void.test", "Hi\r\n");
        let mut encoded = Vec::new();
        base64::encode(recipes.as_bytes(), &mut encoded);
        let recipes = String::from_utf8(encoded).unwrap();
        let (low, high) = (custody_tags("<>", &["<b@lists.test>"]), null());
        let raw = format!(
            "From: {from}\r\nMessage-Instance: m=2; h={hashes}; r={recipes}\r\n\
             Message-Instance: m=1; h={before}\r\n\
             DKIM2-Signature: i=2; m=2; t=1700000000; s=two:ed25519-sha256:S2S2; d=lists.test; {high}\r\n\
             DKIM2-Signature: i=1; m=1; t=1700000000; s=one:ed25519-sha256:S1S1; d=void.test; {low}\r\n"
        );
        let raw = signed(&raw, &[("S1S1", 1, ONE, true), ("S2S2", 0, TWO, true)]);
        let (one, two) = (record(ONE), record(TWO));
        let lookups = [Lookup::Answer(&one), Lookup::Answer(&two)];
        let (decided, _) = checked(&raw, &lookups, (LISTED, false), Level::Off);
        parts(decided.result().unwrap())
    }

    /// DV2-079, DK2-012, DK2-013, draft-12 §9.3, §11.2, §14.7, §14.8, authres-03 §3.2.2, ADR 0124:
    /// a list that changes the body and keeps the From field, also one that hides the change in a
    /// hash set of `h=`.
    #[test]
    fn dv2_079_a_changed_body_under_the_same_from_field() {
        let (author, list) = ("a@void.test", "list@lists.test");
        let sha256 = ("sha256", HashAlgorithm::Sha256);
        let old = hash_set(sha256, author, "Hi\r\n");
        let new = hash_set(("sha512", HashAlgorithm::Sha512), author, LISTED);
        let right = hash_set(sha256, author, LISTED);
        let lines = r#"{"b":[{"c":[1,1]}]}"#;
        let text = some("PERMERROR: Message-Instance m=2 From header field is unchanged");
        let domain = some("void.test");
        for hashes in [&format!("{old}|{new}"), &right] {
            let reason = Dkim2Reason::FromUnchanged {
                step: step(&[4, 6, 2]),
            };
            let strings = [text.clone(), text.clone(), domain.clone(), some("2")];
            let expected = (Dkim2State::Permerror, reason, strings);
            assert_eq!(listed(author, lines, hashes), expected);
        }
        let recipes = r#"{"h":{"from":[{"d":[" a@void.test"]}]},"b":[{"c":[1,1]}]}"#;
        let (state, _, _) = listed(list, recipes, &hash_set(sha256, list, LISTED));
        assert_eq!(state, Dkim2State::Pass);
        let (state, _, _) = listed(author, r#"{"b":null}"#, &right);
        assert_eq!(state, Dkim2State::Localpass);
    }

    /// STEP-254, TRC-002, DK2-013, draft-12 §14.1: the steps of a whole message that passes.
    #[test]
    fn step_254_the_steps_of_a_whole_message() {
        let raw = hashed(true);
        let (_, events) = delivered(&raw, MATCHED, Level::Full);
        has(&events, &[4], ("dkim2.verify", "checked"), &counts(1, 1));
        for (path, code, outcome) in [
            (&[4, 1][..], "dkim2.fields", "valid"),
            (&[4, 2], "dkim2.timestamps", "passed"),
            (&[4, 3], "dkim2.custody", "holds"),
            (&[4, 4], "dkim2.signatures", "passed"),
            (&[4, 5], "dkim2.hashes", "passed"),
            (&[4, 6], "dkim2.from", "passed"),
            (&[4, 7], "dkim2.result", "pass"),
        ] {
            let code = format!(r#""code":"{code}","outcome":"{outcome}""#);
            holds(&events, path, &[&code], &[]);
        }
        let (_, summary) = delivered(&raw, MATCHED, Level::Summary);
        has(&summary, &[4], ("dkim2.verify", "checked"), &counts(1, 1));
        has(&summary, &[4, 7], ("dkim2.result", "pass"), "{}");
        for (path, event) in &summary {
            assert!(matches!(path.as_slice(), [] | [4] | [4, 7]), "{event}");
        }
    }
}
