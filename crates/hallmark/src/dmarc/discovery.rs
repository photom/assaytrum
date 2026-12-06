//! Policy discovery in RFC 9989 mode (§4.10, §4.10.1): the author domain's
//! record, or else the DNS tree walk, which goes past any record up to the
//! top-level name, stops early only at `psd=y` or `psd=n`, and applies the
//! organizational domain's record (§4.10.2). The steps are `dmarc.discovery`,
//! a `dmarc.query` for each name asked, with its `dns.txt` and a
//! `dmarc.txt_record` for each TXT record.

pub(crate) mod rfc7489;

use super::codes::DmarcCode;
use super::record::{self, Mode, NotDmarc, Psd, Record};
use crate::dns::codes::{Lookup, dns_data, record_lookup};
use crate::dns::{Answer, QuestionType, Record as DnsRecord};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, EventKind, Limit, Parties, Value};

/// The parties of the author domain and the names built from it (TRC-013).
const FROM_SENDER: Parties = Parties {
    caller: false,
    dns: false,
    sender: true,
};

/// The most names a tree walk asks (RFC 9989 §4.10).
const MOST_NAMES: usize = 8;

/// A tree walk for the policy of one author domain.
pub(crate) struct TreeWalk {
    /// The names to ask, in lookup form without a final dot: the author
    /// domain first, then the names the walk goes up through.
    names: Vec<String>,
    /// The place of the name asked now, past the last name once discovery
    /// has ended.
    next: usize,
    /// The DMARC records found above the author domain, in walk order.
    found: Vec<Found>,
    /// The position of the `dmarc.discovery` step.
    position: Vec<u64>,
    /// Each name asked so far, with its answer and outcome, which the walk
    /// records when it ends, once it knows which record applies.
    queries: Vec<Asked>,
}

/// A name the walk asked.
struct Asked {
    answer: Stored,
    outcome: Query,
}

/// The answer to a TXT question, kept until the walk ends.
enum Stored {
    /// The resolver's answer.
    Answer(Answer),
    /// The answer went over this limit.
    Limited(Limit),
}

/// The outcome of a `dmarc.query` step.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Query {
    /// One DMARC record, with the value of a valid `psd` tag that stopped
    /// the walk.
    Found(Option<&'static str>),
    /// No DMARC record.
    Nothing,
    /// Several DMARC records, which the walk discards.
    Discarded,
    Tempfail,
}

impl Query {
    /// The outcome as the trace records it.
    fn text(self) -> &'static str {
        match self {
            Query::Found(_) => "found",
            Query::Nothing => "none",
            Query::Discarded => "discarded",
            Query::Tempfail => "tempfail",
        }
    }
}

/// The one DMARC record at a name the walk asked.
struct Found {
    /// The domain whose `_dmarc` name holds the record.
    domain: String,
    /// The record with its strings joined, and as it parsed.
    text: Vec<u8>,
    record: Record,
}

/// How policy discovery ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Discovered {
    /// The record that applies, at `_dmarc.` this domain, which may be the
    /// PSD's. Alignment finds organizational domains with walks of its own
    /// (§4.10.2).
    Found {
        at: String,
        text: Vec<u8>,
        record: Record,
    },
    /// No DMARC record applies (RFC 9989 §4.10.1).
    NoRecord,
    /// More than one DMARC record at a name in RFC 7489 mode, which applies
    /// no DMARC (RFC 7489 §6.6.3 step 5).
    SeveralRecords,
    /// No public suffix for the author domain, whose organizational domain
    /// discovery needed (DMC-011).
    SuffixUnavailable,
    /// The TXT question at this name failed.
    Tempfail { name: String, cause: Failure },
}

/// Why a TXT question failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// A temporary DNS failure, with the resolver's description if it gave one.
    Dns(Option<Vec<u8>>),
    /// The answer went over this limit.
    Limited(Limit),
}

impl TreeWalk {
    /// Starts policy discovery for `author`, the author domain in lookup form,
    /// whose final dot, if any, the walk leaves out (RFC 9989 §4.10.1).
    /// Its steps go below `position`, the place of `dmarc.discovery`.
    pub(crate) fn start(author: &str, position: Vec<u64>) -> TreeWalk {
        let author = match author.strip_suffix('.') {
            Some(relative) => relative,
            None => author,
        };
        TreeWalk {
            names: names(author),
            next: 0,
            found: Vec::new(),
            position,
            queries: Vec::new(),
        }
    }

    /// The name the walk asks a TXT question at, `_dmarc.` and a domain.
    pub(crate) fn question(&self) -> Option<String> {
        let name = self.names.get(self.next)?;
        Some(format!("_dmarc.{name}"))
    }

    /// Takes the answer to the question, and gives how discovery ended, or
    /// `None` while the walk goes on. After the end, it asks nothing more.
    pub(crate) fn answer(
        &mut self,
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) -> Option<Discovered> {
        let ended = self.step(lookup)?;
        self.next = self.names.len();
        self.record_end(&ended, recorder);
        Some(ended)
    }

    /// One step of the walk, for the answer at the name asked now.
    fn step(&mut self, lookup: &Lookup<'_>) -> Option<Discovered> {
        let domain = self.names.get(self.next)?.clone();
        let (stored, cause) = match lookup {
            Lookup::Answer(answer) => {
                let cause = match answer {
                    Answer::TemporaryFailure(description) => {
                        Some(Failure::Dns(description.clone()))
                    }
                    Answer::Records(_) | Answer::NameNotFound | Answer::NoRecords => None,
                };
                (Stored::Answer((*answer).clone()), cause)
            }
            Lookup::Limited(limit) => (Stored::Limited(*limit), Some(Failure::Limited(*limit))),
        };
        if let Some(cause) = cause {
            let outcome = Query::Tempfail;
            self.queries.push(Asked {
                answer: stored,
                outcome,
            });
            let name = format!("_dmarc.{domain}");
            return Some(Discovered::Tempfail { name, cause });
        }
        let at_author = self.next == 0;
        self.next += 1;
        let (count, only) = match &stored {
            Stored::Answer(Answer::Records(records)) => dmarc_records(records, Mode::Rfc9989),
            Stored::Answer(_) | Stored::Limited(_) => (0, None),
        };
        if let Some((text, record)) = only {
            // `psd` shows where it can stop the walk, above the author domain.
            let psd = match (at_author, record.psd) {
                (false, Psd::Yes) => Some("y"),
                (false, Psd::No) => Some("n"),
                _ => None,
            };
            let outcome = Query::Found(psd);
            self.queries.push(Asked {
                answer: stored,
                outcome,
            });
            return self.keep(at_author, domain, text, record);
        }
        let outcome = if count > 1 {
            Query::Discarded
        } else {
            Query::Nothing
        };
        self.queries.push(Asked {
            answer: stored,
            outcome,
        });
        if self.next >= self.names.len() {
            return Some(select(core::mem::take(&mut self.found)));
        }
        None
    }

    /// Keeps the one DMARC record at `domain`, and gives how discovery ended
    /// when it ends: a record at the author domain applies (§4.10.1), and
    /// `psd=n` or `psd=y`, or the last name, stops the walk (§4.10 step 6).
    fn keep(
        &mut self,
        at_author: bool,
        domain: String,
        text: Vec<u8>,
        record: Record,
    ) -> Option<Discovered> {
        if at_author {
            return Some(Discovered::Found {
                at: domain,
                text,
                record,
            });
        }
        let psd = record.psd;
        self.found.push(Found {
            domain,
            text,
            record,
        });
        if psd == Psd::Unknown && self.next < self.names.len() {
            return None;
        }
        Some(select(core::mem::take(&mut self.found)))
    }
}

impl TreeWalk {
    /// The position `tail` below the `dmarc.discovery` step.
    fn at(&self, tail: &[u64]) -> Vec<u64> {
        [self.position.as_slice(), tail].concat()
    }

    /// Records the steps of each name asked, now that the walk knows which
    /// record applies: its `dns.txt`, a `dmarc.txt_record` for each TXT
    /// record, and its `dmarc.query`, then the `dmarc.discovery` step. The
    /// steps of the name that holds the record that applies, or that failed,
    /// are on the decided path.
    fn record_end(&self, ended: &Discovered, recorder: &mut Recorder) {
        if !recorder.records() {
            return;
        }
        let (outcome, found_at) = match ended {
            Discovered::Found { at, .. } => ("found", Some(at)),
            Discovered::NoRecord => ("no_record", None),
            Discovered::Tempfail { .. } => ("tempfail", None),
            // RFC 7489 mode alone gives these two.
            Discovered::SeveralRecords => ("several_records", None),
            Discovered::SuffixUnavailable => ("suffix_unavailable", None),
        };
        for (place, asked) in self.queries.iter().enumerate() {
            let Some(domain) = self.names.get(place) else {
                continue;
            };
            let deciding = match asked.outcome {
                Query::Tempfail => true,
                Query::Found(_) => found_at == Some(domain),
                Query::Nothing | Query::Discarded => false,
            };
            let name = Data {
                bytes: format!("_dmarc.{domain}").into_bytes(),
                from: FROM_SENDER,
            };
            let position = self.at(&[2 + crate::trace::wide(place)]);
            let txt = [position.as_slice(), &[1]].concat();
            let lookup = match &asked.answer {
                Stored::Answer(answer) => Lookup::Answer(answer),
                Stored::Limited(limit) => Lookup::Limited(*limit),
            };
            record_lookup(recorder, &txt, QuestionType::Txt, &name, &lookup, deciding);
            if let Stored::Answer(Answer::Records(records)) = &asked.answer {
                record_txt_records(recorder, &position, records, deciding);
            }
            let mut params = vec![("name", Value::Data(name))];
            if let Query::Found(Some(psd)) = asked.outcome {
                params.push(("psd", Value::Keyword(psd.to_owned())));
            }
            let cite = ["RFC 9989 §4.10"];
            let code = &DmarcCode::Query;
            let text = asked.outcome.text();
            recorder.record(&step(&position, code, text, &params, &cite, deciding));
        }
        let mut params = Vec::new();
        if let Some(at) = found_at {
            let domain = Data {
                bytes: at.as_bytes().to_vec(),
                from: FROM_SENDER,
            };
            params.push(("found_at", Value::Data(domain)));
        }
        let cite = ["RFC 9989 §4.10.1"];
        let discovery = step(
            &self.position,
            &DmarcCode::Discovery,
            outcome,
            &params,
            &cite,
            true,
        );
        recorder.record(&discovery);
    }
}

/// A fact step of the `dmarc` area.
fn step<'a>(
    position: &'a [u64],
    code: &'static DmarcCode,
    outcome: &'static str,
    params: &'a [(&'static str, Value)],
    cite: &'a [&'static str],
    decided: bool,
) -> Step<'a> {
    Step {
        position,
        kind: EventKind::Fact,
        code,
        outcome: Some(outcome),
        params,
        cite,
        decided,
    }
}

/// The record of the organizational domain among the records `found` above
/// the author domain, longest name first (RFC 9989 §4.10.1, §4.10.2). Only
/// the last can have `psd=n` or `psd=y`, which stop the walk. A `psd=n`
/// record applies; for `psd=y`, the record one label below applies, or the
/// `psd=y` record when that domain has none or the walk skipped it; with no
/// `psd`, the record with the fewest labels applies.
fn select(mut found: Vec<Found>) -> Discovered {
    let Some(last) = found.pop() else {
        return Discovered::NoRecord;
    };
    let mut chosen = last;
    if chosen.record.psd == Psd::Yes {
        let below = labels(&chosen.domain) + 1;
        for candidate in found {
            if labels(&candidate.domain) == below {
                chosen = candidate;
                break;
            }
        }
    }
    Discovered::Found {
        at: chosen.domain,
        text: chosen.text,
        record: chosen.record,
    }
}

/// The names a walk for `author` asks: the author domain, then the names
/// above it up to the top-level name, at most eight, with an author domain
/// of more than eight labels shortened to seven after the first (RFC 9989
/// §4.10 steps 3 to 7).
fn names(author: &str) -> Vec<String> {
    let mut found = vec![author.to_owned()];
    let count = labels(author);
    let skip = if count > MOST_NAMES {
        count - (MOST_NAMES - 1)
    } else {
        1
    };
    let mut dots = 0;
    for (index, octet) in author.bytes().enumerate() {
        if octet != b'.' {
            continue;
        }
        dots += 1;
        if dots >= skip
            && let Some(rest) = author.get(index + 1..)
        {
            found.push(rest.to_owned());
        }
    }
    found
}

/// The number of labels of `name`.
fn labels(name: &str) -> usize {
    name.split('.').count()
}

/// The number of TXT records of `records` that start with `v=DMARC1`, and
/// that record with its strings joined and as it parsed in `mode`, when there
/// is one (RFC 9989 §4.10 step 2, RFC 7489 §6.6.3 steps 2 and 4). The
/// strings are joined first, since a tag may run across two of them
/// (DNS-006).
pub(super) fn dmarc_records(
    records: &[DnsRecord],
    mode: Mode,
) -> (usize, Option<(Vec<u8>, Record)>) {
    let mut only = None;
    let mut count = 0;
    for record in records {
        let DnsRecord::Txt(strings) = record else {
            continue;
        };
        let text = strings.concat();
        // A record that passes the version check parses.
        if let Ok(parsed) = record::parse(&text, mode) {
            count += 1;
            only = Some((text, parsed));
        }
    }
    if count == 1 {
        (count, only)
    } else {
        (count, None)
    }
}

/// Records a `dmarc.txt_record` step for each TXT record of `records` below
/// the `dmarc.query` step at `query`, which says why a record isn't DMARC
/// (RFC 9989 §4.7). The DMARC record of a deciding query is on the decided
/// path.
fn record_txt_records(
    recorder: &mut Recorder,
    query: &[u64],
    records: &[DnsRecord],
    deciding: bool,
) {
    let mut place = 0;
    for record in records {
        let DnsRecord::Txt(strings) = record else {
            continue;
        };
        place += 1;
        let text = strings.concat();
        let mut params = vec![("record", dns_data(&text))];
        let outcome = match record::pieces(&text) {
            Ok(_) => "dmarc",
            Err(reason) => {
                let keyword = match reason {
                    NotDmarc::VNotFirst => "v_not_first",
                    NotDmarc::Version => "version",
                };
                params.push(("reason", Value::Keyword(keyword.to_owned())));
                "not_dmarc"
            }
        };
        let position = [query, &[1 + place]].concat();
        let cite = ["RFC 9989 §4.7"];
        let decided = deciding && outcome == "dmarc";
        let code = &DmarcCode::TxtRecord;
        recorder.record(&step(&position, code, outcome, &params, &cite, decided));
    }
}

#[cfg(test)]
mod tests {
    use super::{Discovered, Failure, TreeWalk};
    use crate::Level;
    use crate::dmarc::record::{Policy, Request};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};

    /// The position of `dmarc.discovery` for the first author domain.
    const DISCOVERY: [u64; 3] = [5, 2, 1];

    /// The events of a trace, by position.
    type Events = Vec<(Vec<u64>, String)>;

    /// Runs the walk for `author`, answering each question from `records`, a
    /// list of names and TXT records: a name missing from it has none. Gives
    /// the questions asked and how discovery ended.
    fn walk(author: &str, records: &[(&str, &str)]) -> (Vec<String>, Discovered) {
        let (asked, ended, _) = traced(author, records, None);
        (asked, ended)
    }

    /// [`walk`], with `failure` as the answer at the first name when there
    /// is one, and the events of the trace.
    fn traced(
        author: &str,
        records: &[(&str, &str)],
        failure: Option<&Answer>,
    ) -> (Vec<String>, Discovered, Events) {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let mut walk = TreeWalk::start(author, DISCOVERY.to_vec());
        let mut asked = Vec::new();
        let ended = loop {
            let name = walk.question().unwrap();
            let found = txt_at(records, &name);
            asked.push(name);
            let answer = match (failure, found.is_empty()) {
                (Some(failure), _) => failure.clone(),
                (None, true) => Answer::NoRecords,
                (None, false) => Answer::Records(found),
            };
            if let Some(ended) = walk.answer(&Lookup::Answer(&answer), &mut recorder) {
                break ended;
            }
        };
        assert_eq!(walk.question(), None);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, record) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(record, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(record.to_vec()).unwrap()));
        }
        (asked, ended, events)
    }

    /// The event at `position` below `dmarc.discovery`.
    fn event<'a>(events: &'a [(Vec<u64>, String)], tail: &[u64]) -> Option<&'a str> {
        let position = [DISCOVERY.as_slice(), tail].concat();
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

    /// The domain and the policy of the record that applies.
    fn applies(discovered: &Discovered) -> (&str, Policy) {
        match discovered {
            Discovered::Found { at, record, .. } => (at.as_str(), record.policy),
            other => panic!("no record: {other:?}"),
        }
    }

    /// `_dmarc.` and each of `domains`.
    fn names(domains: &[&str]) -> Vec<String> {
        let mut found = Vec::new();
        for domain in domains {
            found.push(format!("_dmarc.{domain}"));
        }
        found
    }

    /// RFC 9989 §4.10.1, REC-030: a record at the author domain applies, and a
    /// record that isn't DMARC leaves the walk to go on (DMR-001, DMR-002).
    #[test]
    fn dmr_001_and_002_the_author_domain() {
        let (asked, found) = walk("void.test", &[("void.test", "v=DMARC1; p=reject")]);
        assert_eq!(asked, names(&["void.test"]));
        let reject = Policy::Valid(Request::Reject);
        assert_eq!(applies(&found), ("void.test", reject));
        let (asked, found) = walk("void.test", &[("void.test", "v=dmarc1; p=reject")]);
        assert_eq!(asked, names(&["void.test", "test"]));
        assert_eq!(found, Discovered::NoRecord);
    }

    /// RFC 9989 §4.10, REC-030: several records at a name are discarded, and
    /// the record with the fewest labels applies (DMR-004, DMR-006).
    #[test]
    fn dmr_004_and_006_the_fewest_labels() {
        let records = [
            ("mail.void.test", "v=DMARC1; p=reject"),
            ("mail.void.test", "v=DMARC1; p=none"),
            ("void.test", "v=DMARC1; p=quarantine"),
        ];
        let quarantine = Policy::Valid(Request::Quarantine);
        let (_, found) = walk("mail.void.test", &records);
        assert_eq!(applies(&found), ("void.test", quarantine));
        let records = [
            ("mail.void.test", "v=DMARC1; p=reject"),
            ("void.test", "v=DMARC1; p=quarantine"),
        ];
        let (asked, found) = walk("a.mail.void.test", &records);
        let expected = ["a.mail.void.test", "mail.void.test", "void.test", "test"];
        assert_eq!(asked, names(&expected));
        assert_eq!(applies(&found), ("void.test", quarantine));
    }

    /// RFC 9989 §4.10: at most eight names, jumping to the last seven labels
    /// (DMR-007).
    #[test]
    fn dmr_007_eight_names_at_most() {
        let author = "a.b.c.d.e.f.g.h.i.j.mail.void.test";
        let (asked, found) = walk(author, &[]);
        let expected = [
            author,
            "g.h.i.j.mail.void.test",
            "h.i.j.mail.void.test",
            "i.j.mail.void.test",
            "j.mail.void.test",
            "mail.void.test",
            "void.test",
            "test",
        ];
        assert_eq!(asked, names(&expected));
        assert_eq!(found, Discovered::NoRecord);
    }

    /// RFC 9989 §4.10 and §4.10.2: `psd=n` stops the walk and names the
    /// organizational domain, and `psd=y` names the domain one label below,
    /// or applies itself when that domain has no record (DMR-008, DMR-009).
    #[test]
    fn dmr_008_and_009_the_psd_tag() {
        let records = [
            ("mail.void.test", "v=DMARC1; p=reject; psd=n"),
            ("void.test", "v=DMARC1; p=none"),
        ];
        let (asked, found) = walk("a.mail.void.test", &records);
        assert_eq!(asked, names(&["a.mail.void.test", "mail.void.test"]));
        assert_eq!(
            applies(&found),
            ("mail.void.test", Policy::Valid(Request::Reject))
        );
        let records = [
            ("void.test", "v=DMARC1; p=reject; psd=y"),
            ("giant.void.test", "v=DMARC1; p=quarantine"),
        ];
        let quarantine = Policy::Valid(Request::Quarantine);
        let (asked, found) = walk("mail.giant.void.test", &records);
        let expected = ["mail.giant.void.test", "giant.void.test", "void.test"];
        assert_eq!(asked, names(&expected));
        assert_eq!(applies(&found), ("giant.void.test", quarantine));
        let reject = Policy::Valid(Request::Reject);
        let (asked, found) = walk("mail.mega.void.test", &records);
        let expected = ["mail.mega.void.test", "mega.void.test", "void.test"];
        assert_eq!(asked, names(&expected));
        assert_eq!(applies(&found), ("void.test", reject));
        // The walk skips the domain one label below a `psd=y` record at the
        // first shortened name, so that record applies.
        let author = "a.b.c.d.e.f.g.h.i.j.mail.void.test";
        let records = [("g.h.i.j.mail.void.test", "v=DMARC1; p=reject; psd=y")];
        let (asked, found) = walk(author, &records);
        assert_eq!(asked.len(), 2);
        assert_eq!(applies(&found), ("g.h.i.j.mail.void.test", reject));
    }

    /// RFC 9989 §4.10.1, GEN-005: a temporary failure ends discovery, and
    /// the trace says where (STEP-149).
    #[test]
    fn step_149_a_temporary_failure() {
        let failure = Answer::TemporaryFailure(None);
        let (_, ended, events) = traced("void.test", &[], Some(&failure));
        let expected = Discovered::Tempfail {
            name: "_dmarc.void.test".to_owned(),
            cause: Failure::Dns(None),
        };
        assert_eq!(ended, expected);
        let query = event(&events, &[2]).unwrap();
        assert!(query.contains(r#""outcome":"tempfail""#), "{query}");
        let txt = event(&events, &[2, 1]).unwrap();
        assert!(
            txt.contains(r#""code":"dns.txt","outcome":"tempfail""#),
            "{txt}"
        );
        let discovery = event(&events, &[]).unwrap();
        assert!(discovery.contains(r#""outcome":"tempfail""#), "{discovery}");
        assert!(event(&events, &[3]).is_none());
    }

    /// RFC 9989 §4.10.1, TRC-008: the steps of a walk that finds a record
    /// above the author domain, and of one that drops a record (STEP-131,
    /// STEP-132).
    #[test]
    fn step_131_and_132_the_steps_of_a_walk() {
        let records = [("void.test", "v=DMARC1; p=reject")];
        let (_, _, events) = traced("mail.void.test", &records, None);
        let first = event(&events, &[2]).unwrap();
        let name = r#""name":{"text":"_dmarc.mail.void.test","from":["sender"]}"#;
        assert!(
            first.contains(r#""outcome":"none""#) && first.contains(name),
            "{first}"
        );
        let nodata = event(&events, &[2, 1]).unwrap();
        assert!(nodata.contains(r#""outcome":"nodata""#), "{nodata}");
        let second = event(&events, &[3]).unwrap();
        assert!(
            second.contains(r#""code":"dmarc.query","outcome":"found""#),
            "{second}"
        );
        let discovery = event(&events, &[]).unwrap();
        let found_at = r#""found_at":{"text":"void.test","from":["sender"]}"#;
        assert!(discovery.contains(found_at), "{discovery}");
        let records = [("void.test", "v=dmarc1; p=reject")];
        let (_, _, events) = traced("void.test", &records, None);
        let dropped = event(&events, &[2, 2]).unwrap();
        let reason = r#""outcome":"not_dmarc","params":{"record":{"text":"v=dmarc1; p=reject","from":["dns"]},"reason":"version"}"#;
        assert!(dropped.contains(reason), "{dropped}");
        assert!(
            event(&events, &[2])
                .unwrap()
                .contains(r#""outcome":"none""#)
        );
        assert!(
            event(&events, &[3])
                .unwrap()
                .contains(r#""text":"_dmarc.test""#)
        );
        let discovery = event(&events, &[]).unwrap();
        assert!(
            discovery.contains(r#""outcome":"no_record""#),
            "{discovery}"
        );
        // At the author domain, `psd` stops nothing, so the step leaves it out.
        let records = [("void.test", "v=DMARC1; p=none; psd=y")];
        let (_, _, events) = traced("void.test", &records, None);
        assert!(!event(&events, &[2]).unwrap().contains("psd"));
    }

    /// RFC 9989 §4.10, REC-030: several DMARC records at one name are
    /// discarded, and the trace lists each (STEP-133).
    #[test]
    fn step_133_discarded_records() {
        let records = [
            ("mail.void.test", "v=DMARC1; p=reject"),
            ("mail.void.test", "v=DMARC1; p=none"),
            ("void.test", "v=DMARC1; p=quarantine"),
        ];
        let (_, _, events) = traced("mail.void.test", &records, None);
        let discarded = event(&events, &[2]).unwrap();
        assert!(
            discarded.contains(r#""outcome":"discarded""#),
            "{discarded}"
        );
        for tail in [[2, 2], [2, 3]] {
            let record = event(&events, &tail).unwrap();
            assert!(record.contains(r#""outcome":"dmarc""#), "{record}");
        }
        assert!(
            event(&events, &[3])
                .unwrap()
                .contains(r#""outcome":"found""#)
        );
    }
}
