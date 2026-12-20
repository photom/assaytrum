//! The organizational domain of a domain that relaxed alignment compares,
//! which the `dmarc.org_domain` step records.
//!
//! In RFC 7489 mode, it comes from the public suffix that the verifying
//! caller gives (§3.2, DMC-010, DMC-011), and the step holds the
//! `dmarc.suffix` at child 1.
//!
//! In RFC 9989 mode (§4.10.2), a tree walk of its own from that domain finds
//! it. The walk stops at `psd=y` or `psd=n` (§4.10 steps 2 and 6). Among the
//! records found, `psd=n` names its domain, `psd=y` above the start names the
//! domain one label below it, and otherwise the record with the fewest labels
//! names its domain. With no record, the domain is its own organizational
//! domain. The step holds a `dmarc.query` for each name asked from child 2.

use super::rfc7489::{Suffix, SuffixLookup, Unavailable, record_suffix, suffix_of};
use super::{
    FROM_SENDER, Failure, QUERY_BASE, Query, RFC_9989_CITES, SUFFIX, dmarc_records, failure,
    labels, last_labels, names, record_query, shows,
};
use crate::dmarc::codes::{DmarcCode, step};
use crate::dmarc::record::{Mode, Psd};
use crate::dns::codes::Lookup;
use crate::dns::{Answer, QuestionType};
use crate::trace::recorder::Recorder;
use crate::{Data, Limit, Value};

/// What finding the organizational domain gave, in either mode. A tree walk
/// gives `Found` or `Unknown`, and a public suffix answer gives `Found` or
/// `SuffixUnavailable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OrgDomain {
    /// The organizational domain, in lookup form without a final dot.
    Found(String),
    /// The TXT question at this name failed, so the organizational domain is
    /// unknown.
    Unknown { name: String, cause: Failure },
    /// In RFC 7489 mode, the verifying caller had no public suffix for this
    /// domain, and said so this way, so the organizational domain is unknown
    /// (DMC-011).
    SuffixUnavailable {
        domain: String,
        unavailable: Unavailable,
    },
}

/// A tree walk for the organizational domain of one domain.
pub(crate) struct OrgWalk {
    /// The domain whose organizational domain the walk finds.
    start: String,
    /// The names to ask, the domain first, as for policy discovery.
    names: Vec<String>,
    /// The place of the name asked now, past the last name once the walk has
    /// ended.
    next: usize,
    /// The place in `names` of each name that holds one DMARC record, its
    /// domain, and that record's `psd`, in walk order.
    found: Vec<(usize, String, Psd)>,
    /// Each name asked so far whose `dmarc.query` step the trace shows, with its outcome, in
    /// walk order, kept only when the recorder records. The walk keeps no answer (ADR 0101).
    queries: Vec<Asked>,
}

/// A name the walk asked, as its `dmarc.query` step shows it.
struct Asked {
    /// `_dmarc.` and the domain.
    name: String,
    outcome: Query,
}

impl OrgWalk {
    /// Starts the walk for `domain`, in lookup form, whose final dot, if any,
    /// the walk leaves out.
    pub(crate) fn start(domain: &str) -> OrgWalk {
        let domain = match domain.strip_suffix('.') {
            Some(relative) => relative,
            None => domain,
        };
        OrgWalk {
            start: domain.to_owned(),
            names: names(domain),
            next: 0,
            found: Vec::new(),
            queries: Vec::new(),
        }
    }

    /// The name the walk asks a TXT question at, `_dmarc.` and a domain.
    pub(crate) fn question(&self) -> Option<String> {
        let name = self.names.get(self.next)?;
        Some(format!("_dmarc.{name}"))
    }

    /// Takes the answer to the question, and gives the organizational domain
    /// once the walk ends, or `None` while it goes on. After the end, it
    /// asks nothing more.
    pub(crate) fn answer(&mut self, lookup: &Lookup<'_>, recorder: &Recorder) -> Option<OrgDomain> {
        let place = self.next;
        let domain = self.names.get(place)?;
        if let Some(cause) = failure(lookup) {
            let name = format!("_dmarc.{domain}");
            if shows(lookup, recorder) {
                let outcome = Query::Tempfail;
                self.queries.push(Asked {
                    name: name.clone(),
                    outcome,
                });
            }
            self.next = self.names.len();
            return Some(OrgDomain::Unknown { name, cause });
        }
        self.next += 1;
        let (count, only) = match lookup {
            Lookup::Answer(Answer::Records(records)) => dmarc_records(records, Mode::Rfc9989),
            Lookup::Answer(_) | Lookup::Limited(_) => (0, None),
        };
        let outcome = match (&only, count) {
            (Some((_, record)), _) => {
                self.found.push((place, domain.clone(), record.psd));
                match record.psd {
                    Psd::Yes => Query::Found(Some("y")),
                    Psd::No => Query::Found(Some("n")),
                    Psd::Unknown => Query::Found(None),
                }
            }
            (None, 0) => Query::Nothing,
            (None, _) => Query::Discarded,
        };
        if shows(lookup, recorder) {
            let name = format!("_dmarc.{domain}");
            self.queries.push(Asked { name, outcome });
        }
        let stops = matches!(outcome, Query::Found(Some(_)));
        if stops || self.next >= self.names.len() {
            self.next = self.names.len();
            return Some(OrgDomain::Found(self.select()));
        }
        None
    }

    /// The organizational domain from the records found, longest name first
    /// (§4.10.2). Only the last can have `psd`, which stops the walk.
    fn select(&self) -> String {
        match self.found.last() {
            None => self.start.clone(),
            Some((1.., domain, Psd::Yes)) => last_labels(&self.start, labels(domain) + 1),
            Some((_, domain, _)) => domain.clone(),
        }
    }

    /// The place in `names` of the name whose record named the
    /// organizational domain, or that ended the walk with a failure.
    fn deciding(&self, ended: &OrgDomain) -> Option<usize> {
        match ended {
            // A refused question has no `dmarc.query` step, so no step decided.
            OrgDomain::Unknown {
                cause: Failure::Limited(Limit::DnsQuestionCount),
                ..
            } => None,
            OrgDomain::Unknown { .. } => self.queries.len().checked_sub(1),
            // Only RFC 7489 mode, which asks for a suffix, ends so.
            OrgDomain::SuffixUnavailable { .. } => None,
            OrgDomain::Found(_) => match self.found.last() {
                Some((place, _, _)) => Some(*place),
                None => None,
            },
        }
    }

    /// Adds to `questions` the TXT question of each name whose `dmarc.query` step the trace
    /// shows, in walk order.
    pub(crate) fn hand_over<'a>(&'a self, questions: &mut Vec<(QuestionType, &'a str)>) {
        for asked in &self.queries {
            questions.push((QuestionType::Txt, asked.name.as_str()));
        }
    }

    /// How many names [`OrgWalk::hand_over`] gives.
    pub(crate) fn shown(&self) -> usize {
        self.queries.len()
    }

    /// Records the `dmarc.org_domain` step of the walk that `ended` so at
    /// `position`, on the decided path when `decided`, with a `dmarc.query`
    /// for each name asked from child 2. `lookups` holds the answers to the
    /// questions of [`OrgWalk::hand_over`] in that order.
    pub(crate) fn record(
        &self,
        recorder: &mut Recorder,
        position: &[u64],
        (ended, decided): (&OrgDomain, bool),
        lookups: &[Lookup<'_>],
    ) {
        if !recorder.records() {
            return;
        }
        let deciding = self.deciding(ended);
        for (place, (asked, lookup)) in self.queries.iter().zip(lookups).enumerate() {
            // The name at `place`, counted from 0, is the j-th asked, with j = place + 1.
            let j = crate::trace::wide(place) + 1;
            let child = [position, &[QUERY_BASE + j]].concat();
            let query = (asked.name.as_str(), lookup, asked.outcome);
            let decides = deciding == Some(place);
            record_query(recorder, &child, query, decides, &RFC_9989_CITES);
        }
        let cite = "RFC 9989 §4.10.2";
        record_org_domain(recorder, position, (&self.start, ended), cite, decided);
    }
}

/// The organizational domain of a domain that relaxed alignment compares, in
/// RFC 7489 mode, from its public suffix answer (§3.1, §3.2).
pub(crate) struct SuffixOrg {
    /// The domain, in lookup form without a final dot.
    domain: String,
    /// What its public suffix answer gave.
    suffix: Suffix,
}

impl SuffixOrg {
    /// The organizational domain of `domain`, in lookup form, from the public
    /// suffix answer in `lookup`, keeping the list's name when `recording`
    /// (DMC-010, DMC-011).
    pub(crate) fn answer(domain: &str, lookup: &SuffixLookup<'_>, recording: bool) -> SuffixOrg {
        let domain = match domain.strip_suffix('.') {
            Some(relative) => relative,
            None => domain,
        };
        SuffixOrg {
            domain: domain.to_owned(),
            suffix: suffix_of(domain, lookup, recording),
        }
    }

    /// What the answer gave for the organizational domain.
    pub(crate) fn org_domain(&self) -> OrgDomain {
        match &self.suffix {
            Suffix::Known { domain, .. } => OrgDomain::Found(domain.clone()),
            Suffix::Unavailable(unavailable) => OrgDomain::SuffixUnavailable {
                domain: self.domain.clone(),
                unavailable: unavailable.clone(),
            },
        }
    }

    /// Records the `dmarc.org_domain` step at `position`, on the decided path
    /// when `decided`, with the `dmarc.suffix` at child 1.
    pub(crate) fn record(&self, recorder: &mut Recorder, position: &[u64], decided: bool) {
        if !recorder.records() {
            return;
        }
        let child = [position, &[SUFFIX]].concat();
        record_suffix(recorder, &child, &self.domain, &self.suffix, decided);
        let ended = self.org_domain();
        let cite = "RFC 7489 §3.2";
        record_org_domain(recorder, position, (&self.domain, &ended), cite, decided);
    }
}

/// Records the `dmarc.org_domain` step of `domain` at `position`, with how
/// finding its organizational domain `ended`, citing `cite`.
fn record_org_domain(
    recorder: &mut Recorder,
    position: &[u64],
    (domain, ended): (&str, &OrgDomain),
    cite: &'static str,
    decided: bool,
) {
    let mut params = vec![("domain", sender_data(domain))];
    let outcome = match ended {
        OrgDomain::Found(organizational) => {
            params.push(("organizational", sender_data(organizational)));
            "found"
        }
        OrgDomain::Unknown {
            cause: Failure::Limited(Limit::DnsQuestionCount),
            ..
        } => {
            params.push((
                "limit",
                Value::Keyword(Limit::DnsQuestionCount.name().to_owned()),
            ));
            "unknown"
        }
        OrgDomain::Unknown { .. } | OrgDomain::SuffixUnavailable { .. } => "unknown",
    };
    let cite = [cite];
    let code = &DmarcCode::OrgDomain;
    recorder.record(&step(position, code, outcome, &params, &cite, decided));
}

/// `text` as data from the sender.
pub(crate) fn sender_data(text: &str) -> Value {
    Value::Data(Data {
        bytes: text.as_bytes().to_vec(),
        from: FROM_SENDER,
    })
}

#[cfg(test)]
mod tests {
    use super::{OrgDomain, OrgWalk, SuffixOrg};
    use crate::dmarc::discovery::Failure;
    use crate::dmarc::discovery::rfc7489::{SuffixLookup, Unavailable};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Level, SuffixAnswer};

    /// The position of the `dmarc.org_domain` step of the author domain.
    const ORG: [u64; 4] = [5, 2, 3, 1];

    /// The events of a trace, by position.
    type Events = Vec<(Vec<u64>, String)>;

    /// Runs the walk for `domain`, answering each question from `records`, a
    /// list of domains and TXT records, with a temporary failure at the
    /// domain `failing`. Gives the names asked, the organizational domain and
    /// the events of the trace.
    fn walk(
        domain: &str,
        records: &[(&str, &str)],
        failing: Option<&str>,
    ) -> (Vec<String>, OrgDomain, Events) {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let mut walk = OrgWalk::start(domain);
        let mut asked = Vec::new();
        let ended = loop {
            let name = walk.question().unwrap();
            let answer = answer_at(records, failing, &name);
            asked.push(name);
            if let Some(ended) = walk.answer(&Lookup::Answer(&answer), &recorder) {
                break ended;
            }
        };
        assert_eq!(walk.question(), None);
        // The check hands over the answer to each name asked, in walk order.
        let mut questions = Vec::new();
        walk.hand_over(&mut questions);
        let (mut handed, mut answers) = (Vec::new(), Vec::new());
        for (_, name) in &questions {
            handed.push((*name).to_owned());
            answers.push(answer_at(records, failing, name));
        }
        assert_eq!(handed, asked);
        let mut lookups = Vec::new();
        for answer in &answers {
            lookups.push(Lookup::Answer(answer));
        }
        walk.record(&mut recorder, &ORG, (&ended, true), &lookups);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        (asked, ended, events)
    }

    /// The answer at `name`: a temporary failure at the domain `failing`, else
    /// the TXT records of `records` there, or none.
    fn answer_at(records: &[(&str, &str)], failing: Option<&str>, name: &str) -> Answer {
        let failed = match failing {
            Some(at) => format!("_dmarc.{at}") == name,
            None => false,
        };
        let found = txt_at(records, name);
        match (failed, found.is_empty()) {
            (true, _) => Answer::TemporaryFailure(None),
            (false, true) => Answer::NoRecords,
            (false, false) => Answer::Records(found),
        }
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

    /// `_dmarc.` and each of `domains`.
    fn names(domains: &[&str]) -> Vec<String> {
        let mut found = Vec::new();
        for domain in domains {
            found.push(format!("_dmarc.{domain}"));
        }
        found
    }

    /// The organizational domain `domain`.
    fn found(domain: &str) -> OrgDomain {
        OrgDomain::Found(domain.to_owned())
    }

    /// RFC 9989 §4.10.2: the record with the fewest labels, `psd=n`, `psd=y`
    /// above the start and at the start, no record, and a failure
    /// (DMR-083 to DMR-088).
    #[test]
    fn dmr_083_to_088_the_organizational_domain() {
        let records = [
            ("mail.void.test", "v=DMARC1; p=reject"),
            ("void.test", "v=DMARC1; p=none"),
        ];
        let (asked, ended, _) = walk("a.mail.void.test", &records, None);
        let all = ["a.mail.void.test", "mail.void.test", "void.test", "test"];
        assert_eq!(asked, names(&all));
        assert_eq!(ended, found("void.test"));
        let records = [
            ("mail.void.test", "v=DMARC1; p=reject; psd=n"),
            ("void.test", "v=DMARC1; p=none"),
        ];
        let (asked, ended, _) = walk("a.mail.void.test", &records, None);
        assert_eq!(asked, names(&["a.mail.void.test", "mail.void.test"]));
        assert_eq!(ended, found("mail.void.test"));
        let records = [("test", "v=DMARC1; p=reject; psd=y")];
        let (_, ended, _) = walk("a.mail.void.test", &records, None);
        assert_eq!(ended, found("void.test"));
        let records = [("void.test", "v=DMARC1; p=none; psd=y")];
        let (asked, ended, _) = walk("void.test", &records, None);
        assert_eq!(asked, names(&["void.test"]));
        assert_eq!(ended, found("void.test"));
        let (asked, ended, _) = walk("mail.void.test.", &[], None);
        assert_eq!(asked, names(&["mail.void.test", "void.test", "test"]));
        assert_eq!(ended, found("mail.void.test"));
        let (asked, ended, _) = walk("mail.void.test", &[], Some("void.test"));
        assert_eq!(asked, names(&["mail.void.test", "void.test"]));
        let name = "_dmarc.void.test".to_owned();
        let cause = Failure::Dns(None);
        assert_eq!(ended, OrgDomain::Unknown { name, cause });
    }

    /// The event at `[5,2,3,1]` and `tail`.
    fn at<'a>(events: &'a Events, tail: &[u64]) -> &'a str {
        let position = [ORG.as_slice(), tail].concat();
        for (found, text) in events {
            if *found == position {
                return text;
            }
        }
        panic!("no event at {position:?} in {events:?}");
    }

    /// The `dmarc.org_domain` part of STEP-138, and the unknown outcome of
    /// DMR-088: the step with its domain and organizational domain, and a
    /// `dmarc.query` for each name from child 2 (TRC-008).
    #[test]
    fn step_138_and_dmr_088_the_org_domain_step() {
        let records = [("void.test", "v=DMARC1; p=reject")];
        let (_, _, events) = walk("mail.void.test", &records, None);
        let expected = r#""code":"dmarc.org_domain","outcome":"found","params":{"domain":{"text":"mail.void.test","from":["sender"]},"organizational":{"text":"void.test","from":["sender"]}},"cite":["RFC 9989 §4.10.2"]"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        let queries = [
            ([2], "_dmarc.mail.void.test", "none"),
            ([3], "_dmarc.void.test", "found"),
            ([4], "_dmarc.test", "none"),
        ];
        for (tail, name, outcome) in queries {
            let query = at(&events, &tail);
            assert!(query.contains(r#""code":"dmarc.query""#), "{query}");
            assert!(
                query.contains(&format!(r#""outcome":"{outcome}""#)),
                "{query}"
            );
            assert!(query.contains(name), "{query}");
        }
        let (_, _, events) = walk("mail.void.test", &[], Some("void.test"));
        let unknown = at(&events, &[]);
        let expected = r#""outcome":"unknown","params":{"domain":{"text":"mail.void.test","from":["sender"]}}"#;
        assert!(unknown.contains(expected), "{unknown}");
        assert!(at(&events, &[3]).contains(r#""outcome":"tempfail""#));
    }

    /// The events of the `dmarc.org_domain` step of `domain` in RFC 7489
    /// mode with the public suffix answer `answer`, and the organizational
    /// domain.
    fn suffix_org(domain: &str, answer: &SuffixAnswer) -> (OrgDomain, Events) {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let org = SuffixOrg::answer(domain, &SuffixLookup::Answer(answer), true);
        org.record(&mut recorder, &ORG, true);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        (org.org_domain(), events)
    }

    /// RFC 7489 §3.2, DMC-010, DMC-011: the organizational domain from the
    /// public suffix, the domain that is its own, and no suffix, with the
    /// `dmarc.suffix` at child 1 as STEP-137 places it (DMR-089 to DMR-091).
    #[test]
    fn dmr_089_to_091_the_organizational_domain_from_a_suffix() {
        let list = Some("test-1".to_owned());
        let answer = SuffixAnswer::Suffix { labels: 1, list };
        let (org, events) = suffix_org("mail.void.test", &answer);
        assert_eq!(org, found("void.test"));
        // The step has the suffix and no TXT question.
        let mut below = 0;
        for (position, _) in &events {
            below += usize::from(position.starts_with(&ORG));
        }
        assert_eq!(below, 2, "{events:?}");
        let expected = r#""code":"dmarc.org_domain","outcome":"found","params":{"domain":{"text":"mail.void.test","from":["sender"]},"organizational":{"text":"void.test","from":["sender"]}},"cite":["RFC 7489 §3.2"]"#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        let suffix = at(&events, &[1]);
        let expected = r#""code":"dmarc.suffix","outcome":"suffix","params":{"domain":{"text":"mail.void.test","from":["sender"]},"labels":1,"list":{"text":"test-1","from":["caller"]},"organizational":{"text":"void.test","from":["sender"]}}"#;
        assert!(suffix.contains(expected), "{suffix}");
        let answer = SuffixAnswer::Suffix {
            labels: 2,
            list: None,
        };
        let (org, events) = suffix_org("void.test", &answer);
        assert_eq!(org, found("void.test"));
        let expected = r#""labels":2,"organizational":{"text":"void.test","from":["sender"]}}"#;
        assert!(at(&events, &[1]).contains(expected), "{events:?}");
        let expected = r#""organizational":{"text":"void.test","from":["sender"]}},"cite""#;
        assert!(at(&events, &[]).contains(expected), "{events:?}");
        let answer = SuffixAnswer::Unavailable(Some(b"no list".to_vec()));
        let (org, events) = suffix_org("mail.void.test", &answer);
        let domain = "mail.void.test".to_owned();
        let unavailable = Unavailable::Described(b"no list".to_vec());
        assert_eq!(
            org,
            OrgDomain::SuffixUnavailable {
                domain,
                unavailable
            }
        );
        assert!(at(&events, &[]).contains(r#""outcome":"unknown""#));
        let suffix = at(&events, &[1]);
        assert!(suffix.contains(r#""outcome":"unavailable""#), "{suffix}");
        assert!(
            suffix.contains(r#""text":"no list","from":["caller"]"#),
            "{suffix}"
        );
    }
}
