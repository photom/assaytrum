//! The organizational domain of a domain that relaxed alignment compares, in
//! RFC 9989 mode (§4.10.2): a tree walk of its own from that domain, which
//! stops at `psd=y` or `psd=n` (§4.10 steps 2 and 6). Among the records
//! found, `psd=n` names its domain, `psd=y` above the start names the domain
//! one label below it, and otherwise the record with the fewest labels names
//! its domain. With no record, the domain is its own organizational domain.
//! The step is `dmarc.org_domain`, with a `dmarc.query` for each name asked
//! from child 2.

use super::{
    Asked, FROM_SENDER, Failure, Query, RFC_9989_CITES, dmarc_records, failure, labels,
    last_labels, names, record_query, remember,
};
use crate::dmarc::codes::{DmarcCode, step};
use crate::dmarc::record::{Mode, Psd};
use crate::dns::Answer;
use crate::dns::codes::Lookup;
use crate::trace::recorder::Recorder;
use crate::{Data, Value};

/// What a walk found out about the organizational domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OrgDomain {
    /// The organizational domain, in lookup form without a final dot.
    Found(String),
    /// The TXT question at this name failed, so the organizational domain is
    /// unknown.
    Unknown { name: String, cause: Failure },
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
    /// Each name asked so far, with its answer and outcome, for the trace.
    queries: Vec<Asked>,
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
            remember(&mut self.queries, lookup, Query::Tempfail, recorder);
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
        remember(&mut self.queries, lookup, outcome, recorder);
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
            OrgDomain::Unknown { .. } => self.queries.len().checked_sub(1),
            OrgDomain::Found(_) => match self.found.last() {
                Some((place, _, _)) => Some(*place),
                None => None,
            },
        }
    }

    /// Records the `dmarc.org_domain` step of the walk that `ended` so at
    /// `position`, on the decided path when `decided`, with a `dmarc.query`
    /// for each name asked from child 2.
    pub(crate) fn record(
        &self,
        recorder: &mut Recorder,
        position: &[u64],
        ended: &OrgDomain,
        decided: bool,
    ) {
        if !recorder.records() {
            return;
        }
        let deciding = self.deciding(ended);
        for (place, asked) in self.queries.iter().enumerate() {
            let Some(domain) = self.names.get(place) else {
                continue;
            };
            let child = [position, &[2 + crate::trace::wide(place)]].concat();
            let query = (domain.as_str(), asked);
            let decides = deciding == Some(place);
            record_query(recorder, &child, query, decides, &RFC_9989_CITES);
        }
        let mut params = vec![("domain", sender_data(&self.start))];
        let outcome = match ended {
            OrgDomain::Found(organizational) => {
                params.push(("organizational", sender_data(organizational)));
                "found"
            }
            OrgDomain::Unknown { .. } => "unknown",
        };
        let cite = ["RFC 9989 §4.10.2"];
        let code = &DmarcCode::OrgDomain;
        recorder.record(&step(position, code, outcome, &params, &cite, decided));
    }
}

/// `text` as data from the sender.
fn sender_data(text: &str) -> Value {
    Value::Data(Data {
        bytes: text.as_bytes().to_vec(),
        from: FROM_SENDER,
    })
}

#[cfg(test)]
mod tests {
    use super::{OrgDomain, OrgWalk};
    use crate::Level;
    use crate::dmarc::discovery::Failure;
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};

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
            let found = txt_at(records, &name);
            let failed = match failing {
                Some(at) => format!("_dmarc.{at}") == name,
                None => false,
            };
            asked.push(name);
            let answer = match (failed, found.is_empty()) {
                (true, _) => Answer::TemporaryFailure(None),
                (false, true) => Answer::NoRecords,
                (false, false) => Answer::Records(found),
            };
            if let Some(ended) = walk.answer(&Lookup::Answer(&answer), &recorder) {
                break ended;
            }
        };
        assert_eq!(walk.question(), None);
        walk.record(&mut recorder, &ORG, &ended, true);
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
}
