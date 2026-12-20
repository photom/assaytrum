//! Policy discovery in RFC 7489 mode (RFC 7489 §6.6.3): the record at the
//! author domain, or else the record at its organizational domain, which the
//! public suffix that the verifying caller gives decides (§3.2, DMC-010,
//! DMC-011). Several records at a name apply no DMARC. The suffix question
//! goes out with the first TXT question (DNS-005). The trace holds the
//! `dmarc.suffix` step at child 1 when discovery needed the organizational
//! domain, and a `dmarc.query` for each name asked.

use super::{
    Cites, Discovered, FROM_SENDER, Queried, Query, WalkSteps, discovery_step, dmarc_records,
    failure, last_labels, note,
};
use crate::dmarc::codes::{DmarcCode, step};
use crate::dmarc::record::Mode;
use crate::dns::Answer;
use crate::dns::codes::Lookup;
use crate::trace::TraceOnly;
use crate::trace::recorder::Recorder;
use crate::{Data, Limit, Parties, SuffixAnswer, Value};

/// The cites of RFC 7489 mode.
const RFC_7489_CITES: Cites = Cites {
    txt: "RFC 7489 §6.3",
    query: "RFC 7489 §6.6.3",
    discovery: "RFC 7489 §6.6.3",
};

/// The parties of what the verifying caller gives (TRC-013).
const FROM_CALLER: Parties = Parties {
    caller: true,
    dns: false,
    sender: false,
};

/// What the check got for the public suffix question.
pub(crate) enum SuffixLookup<'a> {
    /// The verifying caller's answer, which the check has checked (VAL-130 to
    /// VAL-134).
    Answer(&'a SuffixAnswer),
    /// The verifying caller had no suffix, and its description went over this
    /// limit.
    Limited(Limit),
}

/// Policy discovery for one author domain in RFC 7489 mode.
pub(crate) struct Discovery {
    /// The author domain, in lookup form without a final dot.
    author: String,
    /// The organizational domain from the public suffix answer.
    organizational: Organizational,
    stage: Stage,
    /// The position of the `dmarc.discovery` step, fixed for the evaluation, so a check that
    /// doesn't record builds nothing for it (TRC-004).
    position: &'static [u64],
    /// The outcome of the author domain's TXT question, then the organizational domain's,
    /// kept only when the recorder records. Discovery keeps no answer (ADR 0101).
    queries: Vec<Query>,
}

/// What discovery knows of the author domain's organizational domain.
enum Organizational {
    /// The public suffix answer hasn't come yet.
    Pending,
    /// What the public suffix answer gave.
    Answered(Suffix),
}

/// What a public suffix answer gives for a domain.
pub(super) enum Suffix {
    /// The organizational domain (§3.2 step 4), for a suffix of this many
    /// labels from the list with this name, which only the trace reads, so it
    /// is kept only when the recorder records (TRC-004).
    Known {
        domain: String,
        labels: u8,
        list: TraceOnly<Option<String>>,
    },
    /// The verifying caller had no suffix (DMC-011).
    Unavailable(Unavailable),
}

/// How the verifying caller said it had no suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unavailable {
    /// With no description.
    Silent,
    /// With this description.
    Described(Vec<u8>),
    /// With a description that went over this limit.
    Limited(Limit),
}

/// Where discovery stands.
enum Stage {
    /// The TXT question at the author domain.
    Author,
    /// The author domain has no record, and discovery waits for the suffix.
    Suffix,
    /// The TXT question at the organizational domain.
    Organizational(String),
    /// Discovery has ended, after it needed the organizational domain or not.
    Done { needed_suffix: bool },
}

impl Discovery {
    /// Starts policy discovery for `author`, the author domain in lookup form,
    /// with its steps below `position`, the place of `dmarc.discovery`.
    pub(crate) fn start(author: &str, position: &'static [u64]) -> Discovery {
        let author = match author.strip_suffix('.') {
            Some(relative) => relative,
            None => author,
        };
        Discovery {
            author: author.to_owned(),
            organizational: Organizational::Pending,
            stage: Stage::Author,
            position,
            queries: Vec::new(),
        }
    }

    /// The name of the TXT question discovery waits for, `_dmarc.` and a
    /// domain.
    pub(crate) fn question(&self) -> Option<String> {
        match &self.stage {
            Stage::Author => Some(format!("_dmarc.{}", self.author)),
            Stage::Organizational(domain) => Some(format!("_dmarc.{domain}")),
            Stage::Suffix | Stage::Done { .. } => None,
        }
    }

    /// The domain of the public suffix question, while discovery may need
    /// its answer. Alignment asks for the suffixes it needs itself (DMC-010),
    /// and the check shares answers between the questions (DNS-007).
    pub(crate) fn suffix_question(&self) -> Option<&str> {
        match (&self.organizational, &self.stage) {
            (Organizational::Pending, Stage::Author | Stage::Suffix) => Some(&self.author),
            _ => None,
        }
    }

    /// Takes the answer to the TXT question, and gives how discovery ended,
    /// or `None` while it goes on (§6.6.3).
    pub(crate) fn answer(
        &mut self,
        lookup: &Lookup<'_>,
        recorder: &Recorder,
    ) -> Option<Discovered> {
        let domain = match &self.stage {
            Stage::Author => self.author.clone(),
            Stage::Organizational(domain) => domain.clone(),
            Stage::Suffix | Stage::Done { .. } => return None,
        };
        let found = match lookup {
            Lookup::Answer(Answer::Records(records)) => dmarc_records(records, Mode::Rfc7489),
            Lookup::Answer(_) | Lookup::Limited(_) => (0, None),
        };
        let (outcome, ended) = match (failure(lookup), found) {
            (Some(cause), _) => {
                let name = format!("_dmarc.{domain}");
                (Query::Tempfail, Some(Discovered::Tempfail { name, cause }))
            }
            (None, (_, Some((text, record)))) => {
                let found = Discovered::Found {
                    at: domain,
                    text,
                    record,
                };
                (Query::Found(None), Some(found))
            }
            (None, (0, None)) => (Query::Nothing, None),
            (None, (_, None)) => (Query::Several, Some(Discovered::SeveralRecords)),
        };
        note(&mut self.queries, lookup, outcome, recorder);
        match ended {
            Some(ended) => Some(self.end(ended)),
            // No record at the author domain needs the organizational
            // domain (step 3), and none there applies no DMARC (step 5).
            None if matches!(self.stage, Stage::Author) => {
                self.stage = Stage::Suffix;
                self.organizational()
            }
            None => Some(self.end(Discovered::NoRecord)),
        }
    }

    /// Takes the public suffix answer, and gives how discovery ended when it
    /// waited for it (DMC-010, DMC-011).
    pub(crate) fn answer_suffix(
        &mut self,
        lookup: &SuffixLookup<'_>,
        recorder: &Recorder,
    ) -> Option<Discovered> {
        if !matches!(self.organizational, Organizational::Pending) {
            return None;
        }
        let suffix = suffix_of(&self.author, lookup, recorder.records());
        self.organizational = Organizational::Answered(suffix);
        if matches!(self.stage, Stage::Suffix) {
            return self.organizational();
        }
        None
    }

    /// Goes on with the organizational domain once the suffix is known: its
    /// TXT question, or `none` when the author domain is its own (§6.6.3
    /// step 3), or `suffix_unavailable` (DMC-011).
    fn organizational(&mut self) -> Option<Discovered> {
        let ended = match &self.organizational {
            Organizational::Pending => return None,
            Organizational::Answered(Suffix::Known { domain, .. }) if *domain != self.author => {
                self.stage = Stage::Organizational(domain.clone());
                return None;
            }
            Organizational::Answered(Suffix::Known { .. }) => Discovered::NoRecord,
            Organizational::Answered(Suffix::Unavailable(unavailable)) => {
                Discovered::SuffixUnavailable(unavailable.clone())
            }
        };
        Some(self.end(ended))
    }

    /// Ends discovery with `ended`.
    fn end(&mut self, ended: Discovered) -> Discovered {
        let needed_suffix = !matches!(self.stage, Stage::Author);
        self.stage = Stage::Done { needed_suffix };
        ended
    }

    /// The steps of discovery that `ended` so, which wait for the TXT answers that the check
    /// hands over (ADR 0101): the suffix at child 1 when discovery needed the organizational
    /// domain (RFC 7489 §3.2), and each name asked.
    pub(crate) fn steps(self, ended: &Discovered) -> WalkSteps {
        let mut queries = Vec::new();
        for (place, outcome) in self.queries.into_iter().enumerate() {
            let domain = match (place, &self.organizational) {
                (0, _) => self.author.as_str(),
                (_, Organizational::Answered(Suffix::Known { domain, .. })) => domain.as_str(),
                (_, Organizational::Pending | Organizational::Answered(Suffix::Unavailable(_))) => {
                    continue;
                }
            };
            queries.push(Queried::new(domain, outcome, ended));
        }
        let needed_suffix = match self.stage {
            Stage::Done { needed_suffix } => needed_suffix,
            // The evaluation asks for the steps only once discovery has ended.
            Stage::Author | Stage::Suffix | Stage::Organizational(_) => false,
        };
        let suffix = match (needed_suffix, self.organizational) {
            (true, Organizational::Answered(suffix)) => Some((self.author, suffix)),
            // Discovery ended at the author domain, which needs no suffix (§6.6.3 step 3).
            (true, Organizational::Pending) | (false, _) => None,
        };
        WalkSteps {
            position: self.position,
            suffix,
            queries,
            discovery: discovery_step(ended),
            cites: &RFC_7489_CITES,
        }
    }
}

/// What the public suffix answer in `lookup` gives for `domain` (DMC-010,
/// DMC-011).
pub(super) fn suffix_of(domain: &str, lookup: &SuffixLookup<'_>, recording: bool) -> Suffix {
    match lookup {
        SuffixLookup::Answer(SuffixAnswer::Suffix { labels, list }) => Suffix::Known {
            domain: organizational(domain, *labels),
            labels: *labels,
            list: match recording {
                true => TraceOnly::Kept(list.clone()),
                false => TraceOnly::Dropped,
            },
        },
        SuffixLookup::Answer(SuffixAnswer::Unavailable(None)) => {
            Suffix::Unavailable(Unavailable::Silent)
        }
        SuffixLookup::Answer(SuffixAnswer::Unavailable(Some(description))) => {
            Suffix::Unavailable(Unavailable::Described(description.clone()))
        }
        SuffixLookup::Limited(limit) => Suffix::Unavailable(Unavailable::Limited(*limit)),
    }
}

/// Records the `dmarc.suffix` step of `domain` at `position`, with what its
/// public suffix answer gave, on the decided path when `decided` (RFC 7489
/// §3.2).
pub(super) fn record_suffix(
    recorder: &mut Recorder,
    position: &[u64],
    domain: &str,
    suffix: &Suffix,
    decided: bool,
) {
    let mut params = vec![("domain", sender_data(domain))];
    let outcome = match suffix {
        Suffix::Known {
            domain,
            labels,
            list,
        } => {
            params.push(("labels", Value::Count(u64::from(*labels))));
            if let Some(list) = list.kept() {
                let list = Data {
                    bytes: list.as_bytes().to_vec(),
                    from: FROM_CALLER,
                };
                params.push(("list", Value::Data(list)));
            }
            params.push(("organizational", sender_data(domain)));
            "suffix"
        }
        Suffix::Unavailable(how) => {
            match how {
                Unavailable::Silent => {}
                Unavailable::Described(description) => {
                    let description = Data {
                        bytes: description.clone(),
                        from: FROM_CALLER,
                    };
                    params.push(("description", Value::Data(description)));
                }
                Unavailable::Limited(limit) => {
                    params.push(("limit", Value::Keyword(limit.name().to_owned())));
                }
            }
            "unavailable"
        }
    };
    let cite = ["RFC 7489 §3.2"];
    let code = &DmarcCode::Suffix;
    recorder.record(&step(position, code, outcome, &params, &cite, decided));
}

/// `text` as data from the sender.
fn sender_data(text: &str) -> Value {
    Value::Data(Data {
        bytes: text.as_bytes().to_vec(),
        from: FROM_SENDER,
    })
}

/// The organizational domain of `domain` for a public suffix of `labels`
/// labels: its last `labels` + 1 labels, or the domain itself when the suffix
/// is all of it (RFC 7489 §3.2 step 4, DMC-011).
fn organizational(domain: &str, labels: u8) -> String {
    last_labels(domain, usize::from(labels) + 1)
}

#[cfg(test)]
mod tests {
    use super::{Discovery, SuffixLookup, Unavailable};
    use crate::dmarc::discovery::{Discovered, Failure};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::trace::recorder::Recorder;
    use crate::trace::{TraceOnly, event_position, split_records};
    use crate::{Level, Limit, SuffixAnswer};

    /// The events of a trace, by position.
    type Events = Vec<(Vec<u64>, String)>;

    /// Runs discovery for `author` with the suffix lookup `suffix`, answering
    /// each TXT question from `records`, the suffix first or when discovery
    /// waits for it. Gives the TXT questions asked, how discovery ended, and
    /// the events.
    fn run(
        author: &str,
        suffix: &SuffixLookup<'_>,
        records: &[(&str, &str)],
        suffix_first: bool,
    ) -> (Vec<String>, Discovered, Events) {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let mut discovery = Discovery::start(author, &[5, 2, 1]);
        assert_eq!(discovery.suffix_question(), Some(author));
        let mut ended = None;
        if suffix_first {
            ended = discovery.answer_suffix(suffix, &recorder);
        }
        let mut asked = Vec::new();
        let mut answers = Vec::new();
        while let Some(name) = discovery.question() {
            let found = txt_at(records, &name);
            let answer = if found.is_empty() {
                Answer::NoRecords
            } else {
                Answer::Records(found)
            };
            ended = discovery.answer(&Lookup::Answer(&answer), &recorder);
            if ended.is_none() && discovery.question().is_none() {
                ended = discovery.answer_suffix(suffix, &recorder);
            }
            asked.push(name);
            answers.push(answer);
        }
        let ended = ended.unwrap();
        let mut given = Vec::new();
        for (name, answer) in asked.iter().zip(&answers) {
            given.push((name.as_str(), Given::Answer(answer)));
        }
        hand_over(discovery, &ended, &given, &mut recorder);
        (asked, ended, events(&mut recorder))
    }

    /// What the check took for a TXT question, which it hands over again.
    #[derive(Clone, Copy)]
    enum Given<'a> {
        Answer(&'a Answer),
        Limited(Limit),
    }

    /// Records the steps of `discovery`, which ended so, with what the check took for each
    /// TXT question in `given`, by name, as the check hands those over (ADR 0101).
    fn hand_over(
        discovery: Discovery,
        ended: &Discovered,
        given: &[(&str, Given<'_>)],
        recorder: &mut Recorder,
    ) {
        let steps = discovery.steps(ended);
        let mut lookups = Vec::new();
        for (_, name) in steps.questions() {
            lookups.push(match given_at(given, name) {
                Given::Answer(answer) => Lookup::Answer(answer),
                Given::Limited(limit) => Lookup::Limited(limit),
            });
        }
        assert_eq!(lookups.len(), given.len());
        assert!(steps.record(&lookups, recorder).is_empty());
    }

    /// What `given` holds for the question at `name`.
    fn given_at<'a>(given: &[(&str, Given<'a>)], name: &str) -> Given<'a> {
        for (at, found) in given {
            if *at == name {
                return *found;
            }
        }
        panic!("{name} wasn't asked");
    }

    /// The events that `recorder` holds.
    fn events(recorder: &mut Recorder) -> Events {
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, record) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(record, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(record.to_vec()).unwrap()));
        }
        events
    }

    /// The event at `position` below `dmarc.discovery` at `[5,2,1]`.
    fn event<'a>(events: &'a Events, tail: &[u64]) -> Option<&'a str> {
        let position = [&[5, 2, 1], tail].concat();
        for (found, text) in events {
            if *found == position {
                return Some(text);
            }
        }
        None
    }

    /// The TXT records of `records` at `name`.
    fn txt_at(records: &[(&str, &str)], name: &str) -> Vec<Record> {
        let mut found = Vec::new();
        for (at, text) in records {
            if format!("_dmarc.{at}") == name {
                found.push(Record::Txt(vec![text.as_bytes().to_vec()]));
            }
        }
        found
    }

    /// The suffix of `labels` labels from the list `test-1`.
    fn suffix(labels: u8) -> SuffixAnswer {
        let list = Some("test-1".to_owned());
        SuffixAnswer::Suffix { labels, list }
    }

    /// TRC-004: only the trace reads the list's name, so a check that doesn't
    /// record keeps none (part of STEP-003).
    #[test]
    fn step_003_the_list_name_only_when_recording() {
        let answer = suffix(1);
        let lookup = SuffixLookup::Answer(&answer);
        let kept = super::suffix_of("a.void.test", &lookup, true);
        let list = TraceOnly::Kept(Some("test-1".to_owned()));
        assert!(matches!(kept, super::Suffix::Known { list: found, .. } if found == list));
        let dropped = super::suffix_of("a.void.test", &lookup, false);
        let list = TraceOnly::Dropped;
        assert!(matches!(dropped, super::Suffix::Known { list: found, .. } if found == list));
    }

    /// RFC 7489 §6.6.3: several records at the author domain apply no DMARC,
    /// and discovery records no suffix step (DMR-005, STEP-134).
    #[test]
    fn dmr_005_and_step_134_several_records() {
        let records = [
            ("mail.void.test", "v=DMARC1; p=reject"),
            ("mail.void.test", "v=DMARC1; p=none"),
            ("void.test", "v=DMARC1; p=quarantine"),
        ];
        let suffix = suffix(2);
        let lookup = SuffixLookup::Answer(&suffix);
        let (asked, ended, events) = run("mail.void.test", &lookup, &records, true);
        assert_eq!(asked, ["_dmarc.mail.void.test"]);
        assert_eq!(ended, Discovered::SeveralRecords);
        let query = event(&events, &[2]).unwrap();
        assert!(query.contains(r#""outcome":"several""#), "{query}");
        let discovery = event(&events, &[]).unwrap();
        assert!(
            discovery.contains(r#""outcome":"several_records""#),
            "{discovery}"
        );
        assert!(event(&events, &[1]).is_none() && event(&events, &[3]).is_none());
    }

    /// RFC 7489 §3.2 and §6.6.3, DMC-010, DMC-011, TRC-012: the organizational
    /// domain from the suffix gets the second question, whatever order the
    /// answers come in, and the trace records the suffix (DMR-064, STEP-135).
    #[test]
    fn dmr_064_and_step_135_the_organizational_domain() {
        let records = [("void.test", "v=DMARC1; p=reject")];
        let suffix = suffix(1);
        let lookup = SuffixLookup::Answer(&suffix);
        let expected = r#""outcome":"suffix","params":{"domain":{"text":"a.b.void.test","from":["sender"]},"labels":1,"list":{"text":"test-1","from":["caller"]},"organizational":{"text":"void.test","from":["sender"]}}"#;
        for suffix_first in [true, false] {
            let (asked, ended, events) = run("a.b.void.test", &lookup, &records, suffix_first);
            assert_eq!(asked, ["_dmarc.a.b.void.test", "_dmarc.void.test"]);
            let Discovered::Found { at, .. } = ended else {
                panic!("no record: {ended:?}");
            };
            assert_eq!(at, "void.test");
            let step = event(&events, &[1]).unwrap();
            assert!(step.contains(expected), "{step}");
            assert!(
                event(&events, &[2])
                    .unwrap()
                    .contains(r#""outcome":"none""#)
            );
            assert!(
                event(&events, &[3])
                    .unwrap()
                    .contains(r#""outcome":"found""#)
            );
        }
    }

    /// RFC 7489 §6.6.3 step 3, DMC-011: a domain that is its own
    /// organizational domain gets no second question, and no suffix gives
    /// `suffix_unavailable`, also when its description went over a limit
    /// (DMR-066, DMR-068).
    #[test]
    fn dmr_066_and_068_no_second_question() {
        let suffix = suffix(2);
        let lookup = SuffixLookup::Answer(&suffix);
        let (asked, ended, events) = run("void.test", &lookup, &[], false);
        assert_eq!(asked, ["_dmarc.void.test"]);
        assert_eq!(ended, Discovered::NoRecord);
        let step = event(&events, &[1]).unwrap();
        assert!(
            step.contains(r#""organizational":{"text":"void.test""#),
            "{step}"
        );
        // STEP-136: one query, and no second one.
        assert!(
            event(&events, &[2])
                .unwrap()
                .contains(r#""outcome":"none""#)
        );
        let discovery = event(&events, &[]).unwrap();
        assert!(
            discovery.contains(r#""outcome":"no_record""#),
            "{discovery}"
        );
        assert!(event(&events, &[3]).is_none());
        let unavailable = SuffixAnswer::Unavailable(Some(b"no list".to_vec()));
        let lookup = SuffixLookup::Answer(&unavailable);
        let (_, ended, events) = run("a.void.test", &lookup, &[], true);
        let described = Unavailable::Described(b"no list".to_vec());
        assert_eq!(ended, Discovered::SuffixUnavailable(described));
        let step = event(&events, &[1]).unwrap();
        let expected = r#""outcome":"unavailable","params":{"domain":{"text":"a.void.test","from":["sender"]},"description":{"text":"no list","from":["caller"]}}"#;
        assert!(step.contains(expected), "{step}");
        let over = SuffixLookup::Limited(Limit::AnswerSize);
        let (_, ended, events) = run("a.void.test", &over, &[], false);
        let limited = Unavailable::Limited(Limit::AnswerSize);
        assert_eq!(ended, Discovered::SuffixUnavailable(limited));
        let step = event(&events, &[1]).unwrap();
        assert!(step.contains(r#""limit":"answer_size""#), "{step}");
    }

    /// RFC 7489 §6.6.3, GEN-005: a temporary failure or a limit ends
    /// discovery at either name, and at the organizational domain several
    /// records apply no DMARC and none gives `none` (DMR-064).
    #[test]
    fn dmr_064_the_second_name() {
        let suffix = suffix(1);
        let lookup = SuffixLookup::Answer(&suffix);
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let mut discovery = Discovery::start("a.b.void.test", &[5, 2, 1]);
        let failure = Answer::TemporaryFailure(None);
        let ended = discovery.answer(&Lookup::Answer(&failure), &recorder);
        let name = "_dmarc.a.b.void.test".to_owned();
        let cause = Failure::Dns(None);
        let tempfail = Discovered::Tempfail { name, cause };
        assert_eq!(ended.as_ref(), Some(&tempfail));
        let given = [("_dmarc.a.b.void.test", Given::Answer(&failure))];
        hand_over(discovery, &tempfail, &given, &mut recorder);
        let failed = events(&mut recorder);
        assert!(
            event(&failed, &[2])
                .unwrap()
                .contains(r#""outcome":"tempfail""#)
        );
        assert!(
            event(&failed, &[])
                .unwrap()
                .contains(r#""outcome":"tempfail""#)
        );
        let records = [
            ("void.test", "v=DMARC1; p=reject"),
            ("void.test", "v=DMARC1; p=none"),
        ];
        let (_, ended, _) = run("a.b.void.test", &lookup, &records, true);
        assert_eq!(ended, Discovered::SeveralRecords);
        let (asked, ended, _) = run("a.b.void.test", &lookup, &[], true);
        assert_eq!((asked.len(), ended), (2, Discovered::NoRecord));
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let mut discovery = Discovery::start("a.b.void.test", &[5, 2, 1]);
        assert_eq!(discovery.answer_suffix(&lookup, &recorder), None);
        let none = Answer::NoRecords;
        assert_eq!(discovery.answer(&Lookup::Answer(&none), &recorder), None);
        let over = Lookup::Limited(Limit::AnswerSize);
        let ended = discovery.answer(&over, &recorder);
        let name = "_dmarc.void.test".to_owned();
        let cause = Failure::Limited(Limit::AnswerSize);
        let tempfail = Discovered::Tempfail { name, cause };
        assert_eq!(ended.as_ref(), Some(&tempfail));
        let given = [
            ("_dmarc.a.b.void.test", Given::Answer(&none)),
            ("_dmarc.void.test", Given::Limited(Limit::AnswerSize)),
        ];
        hand_over(discovery, &tempfail, &given, &mut recorder);
        let limited = events(&mut recorder);
        let txt = event(&limited, &[3, 1]).unwrap();
        assert!(txt.contains(r#""limit":"answer_size""#), "{txt}");
        assert!(
            event(&limited, &[3])
                .unwrap()
                .contains(r#""outcome":"tempfail""#)
        );
    }
}
