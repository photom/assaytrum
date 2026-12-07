//! The DMARC evaluation of one message (DMC-002): it reads the author domain from the From
//! fields, runs policy discovery, and gives the result with its steps under the `dmarc` slot.
//! A result decided before a record applies ends it here. A record that applies goes on to
//! alignment and the policy.

use super::author::Author;
use super::discovery::rfc7489::{self, SuffixLookup};
use super::discovery::{Discovered, FROM_SENDER, TreeWalk};
use super::record::{Mode, Record};
use super::result::{AfterDiscovery, FromFields, from_author, from_discovery, record_result};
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

/// Where the evaluation stands.
enum State {
    /// Policy discovery runs for the author domain.
    Discovering {
        domain: Domain,
        discovery: Discovery,
    },
    /// Discovery found the record that applies to the author domain, at `_dmarc.` `at`. Alignment
    /// and the policy, which come in a later change, take the evaluation on from here to its
    /// result. Until then it asks nothing more and gives no result.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "alignment and the policy read it in a later change"
        )
    )]
    Found {
        domain: Domain,
        at: String,
        text: Vec<u8>,
        record: Record,
    },
    /// The result, with its steps recorded.
    Done(DmarcResult),
}

/// The DMARC evaluation of one message.
pub(crate) struct Evaluation {
    mode: Mode,
    state: State,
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
                    discovery,
                }
            }
        };
        Evaluation { mode, state }
    }

    /// The TXT questions the evaluation waits for.
    pub(crate) fn questions(&self) -> Vec<String> {
        let mut names = Vec::new();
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
            State::Discovering { .. } | State::Found { .. } => None,
        }
    }

    /// Moves on from how discovery ended: to the record that applies, or to the result.
    fn discovered(&mut self, ended: Discovered, recorder: &mut Recorder) {
        let State::Discovering { domain, .. } = &mut self.state else {
            return;
        };
        // The state changes below, so move the domain out instead of copying it.
        let empty = Domain {
            written: crate::Data {
                bytes: Vec::new(),
                from: FROM_SENDER,
            },
            lookup: None,
        };
        let domain = core::mem::replace(domain, empty);
        self.state = match from_discovery(&domain, ended, &result_position()) {
            AfterDiscovery::Result(result) => finish(recorder, self.mode, *result),
            AfterDiscovery::Found { at, text, record } => State::Found {
                domain,
                at,
                text,
                record,
            },
        };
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
    use crate::dmarc::discovery::rfc7489::SuffixLookup;
    use crate::dmarc::record::Mode;
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{DmarcOutcome, DmarcReason, Level, NotApplied, SuffixAnswer};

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
        suffix: &SuffixAnswer,
    ) -> Run {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let limits = ListLimits {
            comment_depth: 16,
            mailboxes: 64,
            address_size: 1024,
        };
        let values: [&[u8]; 1] = [value.as_bytes()];
        let mut evaluation = Evaluation::start(&values, None, (&limits, mode), &mut recorder);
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
            &ONE_LABEL,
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
        let literal = run(" a@[192.0.2.1]", Mode::Rfc7489, (None, None), &ONE_LABEL);
        let reason = DmarcReason::NotApplied(NotApplied::DomainLiteral);
        assert_eq!(literal.evaluation.result().unwrap().reason, reason);
        assert!(literal.asked.is_empty());
    }

    /// RFC 9989 §4.10.1, RFC 7489 §6.6.3, DMC-011, GEN-005: discovery that finds no record, a
    /// failed TXT question, or no public suffix ends the evaluation with `none` or `temperror`,
    /// and a record found waits for the rest (STEP-149, DMR-068).
    #[test]
    fn step_149_dmr_068_results_from_discovery() {
        let none = run(" a@mail.void.test", Mode::Rfc9989, (None, None), &ONE_LABEL);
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
        let tempfail = run(" a@void.test", Mode::Rfc9989, (None, failing), &ONE_LABEL);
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
        let unavailable = run(" a@a.void.test", Mode::Rfc7489, (None, None), &missing);
        let result = unavailable.evaluation.result().unwrap();
        assert_eq!(result.outcome, DmarcOutcome::Temperror);
        assert!(unavailable.asked.contains(&"a.void.test".to_owned()));
        let found = run(
            " a@void.test",
            Mode::Rfc9989,
            (Some("v=DMARC1; p=reject"), None),
            &ONE_LABEL,
        );
        assert_eq!(found.evaluation.result(), None);
        assert!(found.evaluation.questions().is_empty());
        assert_eq!(at(&found, &[5, 2]), None);
    }
}
