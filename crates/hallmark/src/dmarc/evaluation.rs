//! The DMARC evaluation of one message (DMC-002): it reads the author domain from the From
//! fields, runs policy discovery, and gives the result with its steps under the `dmarc` slot.
//! A result decided before a record applies ends it there. A record that applies goes on to
//! alignment and the policy, once the authenticated identifiers have come.

use super::alignment::{Alignment, Identifier};
use super::author::Author;
use super::discovery::rfc7489::{self, SuffixLookup};
use super::discovery::{Discovered, TreeWalk};
use super::policy::{Decision, Prepared, policy_steps, prepare};
use super::record::{Mode, Record, record_steps};
use super::result::{
    AfterDiscovery, Applied, FromFields, Settled, evaluated, from_author, from_discovery,
    record_result,
};
use crate::address::header::ListLimits;
use crate::dns::codes::Lookup;
use crate::trace::recorder::Recorder;
use crate::{DmarcResult, Domain, HeaderLimit, Position};

/// The position of the `dmarc` slot under the root.
const SLOT: u64 = 5;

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
}

/// Where the evaluation stands.
enum State {
    /// Policy discovery runs for the author domain, `lookup` in lookup form.
    Discovering {
        domain: Domain,
        lookup: String,
        discovery: Discovery,
    },
    /// Discovery found the record that applies, and the policy tags gave what they could
    /// without alignment. A decided policy waits for the identifiers. A policy that waits for
    /// the existence question waits until the question comes in a later change.
    Found(Applying, Prepared),
    /// Alignment runs, with the policy decided, and the SPF failure for the hint of DMC-009.
    Aligning {
        applying: Applying,
        decision: Decision,
        alignment: Alignment,
        spf_failure: Option<Position>,
    },
    /// The result, with its steps recorded.
    Done(DmarcResult),
    /// Only while the evaluation moves from one state to the next.
    Moving,
}

/// The authenticated identifiers, which come once SPF and DKIM have results (DMC-005).
enum Identifiers {
    Waiting,
    /// The identifiers, the SPF one first, and the SPF result for MAIL FROM when it gave
    /// `fail` or `softfail`, for the hint of DMC-009.
    Given {
        list: Vec<Identifier>,
        spf_failure: Option<Position>,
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
        author.record(recorder, &[SLOT, 1]);
        let state = match from_author(author.found(), &result_position()) {
            FromFields::Result(result) => finish(recorder, mode, *result),
            FromFields::Domain { domain, lookup } => {
                let position = vec![SLOT, 2, 1];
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

    /// Takes the authenticated identifiers, the SPF one first and then the DKIM ones in the
    /// order of their positions, with `spf_failure`, the SPF result for MAIL FROM when it gave
    /// `fail` or `softfail` (DMC-005, DMC-009).
    pub(crate) fn identifiers(
        &mut self,
        list: Vec<Identifier>,
        spf_failure: Option<Position>,
        recorder: &mut Recorder,
    ) {
        if let Identifiers::Waiting = self.identifiers {
            self.identifiers = Identifiers::Given { list, spf_failure };
            self.advance(recorder);
        }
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
            alignment.answer_suffix(domain, lookup);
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
            | State::Moving => None,
        }
    }

    /// Moves on from how discovery ended: to the record that applies, or to the result.
    fn discovered(&mut self, ended: Discovered, recorder: &mut Recorder) {
        if !matches!(self.state, State::Discovering { .. }) {
            return;
        }
        let State::Discovering { domain, lookup, .. } =
            core::mem::replace(&mut self.state, State::Moving)
        else {
            return;
        };
        self.state = match from_discovery(&domain, ended, &result_position()) {
            AfterDiscovery::Result(result) => finish(recorder, self.mode, *result),
            AfterDiscovery::Found { at, text, record } => {
                let at_author = at.eq_ignore_ascii_case(without_dot(&lookup));
                let prepared = prepare(&record, at_author, self.mode);
                let applying = Applying {
                    domain,
                    lookup,
                    text,
                    record,
                };
                State::Found(applying, prepared)
            }
        };
        self.advance(recorder);
    }

    /// Moves the evaluation on as far as what it has lets it.
    fn advance(&mut self, recorder: &mut Recorder) {
        let state = core::mem::replace(&mut self.state, State::Moving);
        self.state = match state {
            State::Found(applying, Prepared::Decided(Decision::NotApplied)) => {
                // DMARC doesn't apply (RFC 9989 §4.10.1): an empty alignment stands in, unread.
                let alignment =
                    Alignment::start(&applying.lookup, Vec::new(), &applying.record, self.mode);
                let applied = applied(&applying, Decision::NotApplied, &alignment);
                match evaluated(&applied, &result_position()) {
                    Some(result) => {
                        self.conclude(&applying, Decision::NotApplied, None, result, recorder)
                    }
                    None => State::Found(applying, Prepared::Decided(Decision::NotApplied)),
                }
            }
            State::Found(applying, Prepared::Decided(decision)) => match &mut self.identifiers {
                Identifiers::Given { list, spf_failure } => {
                    let list = core::mem::take(list);
                    let alignment =
                        Alignment::start(&applying.lookup, list, &applying.record, self.mode);
                    let spf_failure = spf_failure.take();
                    self.aligned(applying, decision, (alignment, spf_failure), recorder)
                }
                Identifiers::Waiting => State::Found(applying, Prepared::Decided(decision)),
            },
            State::Aligning {
                applying,
                decision,
                alignment,
                spf_failure,
            } => self.aligned(applying, decision, (alignment, spf_failure), recorder),
            other => other,
        };
    }

    /// The result once alignment has its outcome, or alignment still running. `spf_failure` is
    /// the SPF result for MAIL FROM when it gave `fail` or `softfail` (DMC-009).
    fn aligned(
        &self,
        applying: Applying,
        decision: Decision,
        (alignment, spf_failure): (Alignment, Option<Position>),
        recorder: &mut Recorder,
    ) -> State {
        let applied = applied(&applying, decision, &alignment);
        let Some(result) = evaluated(&applied, &result_position()) else {
            return State::Aligning {
                applying,
                decision,
                alignment,
                spf_failure,
            };
        };
        let ran = Some((&alignment, spf_failure.as_ref()));
        self.conclude(&applying, decision, ran, result, recorder)
    }

    /// Records the steps of a record that applies and `result`, and ends the evaluation:
    /// `dmarc.record`, `dmarc.alignment` when alignment ran, with the SPF failure for its hint,
    /// and `dmarc.policy` (DMC-005, DMC-006, DMC-009, REC-032).
    fn conclude(
        &self,
        applying: &Applying,
        decision: Decision,
        ran: Option<(&Alignment, Option<&Position>)>,
        result: DmarcResult,
        recorder: &mut Recorder,
    ) -> State {
        let parts = (applying.text.as_slice(), &applying.record);
        record_steps(recorder, &[SLOT, 2, 2], parts, self.mode);
        if let Some((alignment, spf_failure)) = ran {
            alignment.record(recorder, &[SLOT, 2, 3], spf_failure);
        }
        let parts = (applying.text.as_slice(), &applying.record, self.mode);
        policy_steps(
            recorder,
            &[SLOT, 2, 4],
            parts,
            decision,
            (&applying.lookup, None),
        );
        finish(recorder, self.mode, result)
    }
}

/// What `evaluated` needs of a record that applies with `decision`.
fn applied<'a>(
    applying: &'a Applying,
    decision: Decision,
    alignment: &'a Alignment,
) -> Applied<'a> {
    Applied {
        author: &applying.domain,
        text: &applying.text,
        record: &applying.record,
        policy: Settled::Decided(decision),
        alignment,
    }
}

/// `domain` without a final dot.
fn without_dot(domain: &str) -> &str {
    match domain.strip_suffix('.') {
        Some(relative) => relative,
        None => domain,
    }
}

/// The position of `dmarc.result`.
fn result_position() -> Position {
    Position {
        path: vec![SLOT, 2],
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
    use crate::dmarc::alignment::{Identifier, Kind};
    use crate::dmarc::discovery::FROM_SENDER;
    use crate::dmarc::discovery::rfc7489::SuffixLookup;
    use crate::dmarc::record::Mode;
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Data, DmarcOutcome, DmarcReason, Level, NotApplied, Position, SuffixAnswer};

    /// When the identifiers come.
    enum Given {
        Never,
        Before(Vec<Identifier>),
        After(Vec<Identifier>),
    }

    /// What one run of the evaluation gave: the TXT names and suffix domains asked, the
    /// evaluation, and its events by position.
    struct Run {
        asked: Vec<String>,
        evaluation: Evaluation,
        events: Vec<(Vec<u64>, String)>,
    }

    /// Runs the evaluation in `mode` for the From field `value`. The TXT question at
    /// `_dmarc.void.test` finds `record` when there is one, the question at `failing` fails, and
    /// other names have no records. Each public suffix answer is `suffix`.
    fn run(
        value: &str,
        mode: Mode,
        (record, failing): (Option<&str>, Option<&str>),
        (suffix, given): (&SuffixAnswer, Given),
    ) -> Run {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let limits = ListLimits {
            comment_depth: 16,
            mailboxes: 64,
            address_size: 1024,
        };
        let values: [&[u8]; 1] = [value.as_bytes()];
        let mut evaluation = Evaluation::start(&values, None, (&limits, mode), &mut recorder);
        let later = match given {
            Given::Never => None,
            Given::Before(list) => {
                evaluation.identifiers(list, None, &mut recorder);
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
            if names.is_empty() && domains.is_empty() {
                break;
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
            evaluation.identifiers(list, None, &mut recorder);
        }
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

    /// The answer at `name`.
    fn answer_at(name: &str, record: Option<&str>, failing: Option<&str>) -> Answer {
        match (record, failing == Some(name)) {
            (_, true) => Answer::TemporaryFailure(None),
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
            (None, None),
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
            (None, None),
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
            (None, None),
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
        let failing = Some("_dmarc.void.test");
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
            (None, None),
            (&missing, Given::Never),
        );
        let result = unavailable.evaluation.result().unwrap();
        assert_eq!(result.outcome, DmarcOutcome::Temperror);
        assert!(unavailable.asked.contains(&"a.void.test".to_owned()));
        let found = run(
            " a@void.test",
            Mode::Rfc9989,
            (Some("v=DMARC1; p=reject"), None),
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
            (REJECT, None),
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
            (REJECT, None),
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
            (bare, None),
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
            (REJECT, None),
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
            (REJECT, None),
            (&ONE_LABEL, given),
        );
        assert_eq!(
            older.evaluation.result().unwrap().outcome,
            DmarcOutcome::Pass
        );
        assert!(older.asked.contains(&"mail.void.test".to_owned()));
        assert!(older.asked.contains(&"void.test".to_owned()));
    }
}
