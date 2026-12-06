//! Policy discovery in RFC 9989 mode (§4.10, §4.10.1): the author domain's
//! record, or else the DNS tree walk, which goes past any record up to the
//! top-level name, stops early only at `psd=y` or `psd=n`, and applies the
//! organizational domain's record (§4.10.2). The trace steps come next.

use super::record::{self, Mode, Psd, Record};
use crate::Limit;
use crate::dns::codes::Lookup;
use crate::dns::{Answer, Record as DnsRecord};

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
    pub(crate) fn start(author: &str) -> TreeWalk {
        let author = match author.strip_suffix('.') {
            Some(relative) => relative,
            None => author,
        };
        TreeWalk {
            names: names(author),
            next: 0,
            found: Vec::new(),
        }
    }

    /// The name the walk asks a TXT question at, `_dmarc.` and a domain.
    pub(crate) fn question(&self) -> Option<String> {
        let name = self.names.get(self.next)?;
        Some(format!("_dmarc.{name}"))
    }

    /// Takes the answer to the question, and gives how discovery ended, or
    /// `None` while the walk goes on. After the end, it asks nothing more.
    pub(crate) fn answer(&mut self, lookup: &Lookup<'_>) -> Option<Discovered> {
        let ended = self.step(lookup);
        if ended.is_some() {
            self.next = self.names.len();
        }
        ended
    }

    /// One step of the walk, for the answer at the name asked now.
    fn step(&mut self, lookup: &Lookup<'_>) -> Option<Discovered> {
        let domain = self.names.get(self.next)?.clone();
        let records = match lookup {
            Lookup::Answer(Answer::Records(records)) => records.as_slice(),
            Lookup::Answer(Answer::NameNotFound | Answer::NoRecords) => &[],
            Lookup::Answer(Answer::TemporaryFailure(description)) => {
                let cause = Failure::Dns(description.clone());
                let name = format!("_dmarc.{domain}");
                return Some(Discovered::Tempfail { name, cause });
            }
            Lookup::Limited(limit) => {
                let cause = Failure::Limited(*limit);
                let name = format!("_dmarc.{domain}");
                return Some(Discovered::Tempfail { name, cause });
            }
        };
        let at_author = self.next == 0;
        self.next += 1;
        // The record parses: it passed the version check.
        if let Some(text) = only_dmarc_record(records)
            && let Ok(record) = record::parse(&text, Mode::Rfc9989)
        {
            return self.keep(at_author, domain, text, record);
        }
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

/// The one TXT record of `records` that starts with `v=DMARC1`, with its
/// strings joined, or `None` when there is none or more than one (RFC 9989
/// §4.10 step 2). The strings are joined first, since a tag may run across
/// two of them (DNS-006).
fn only_dmarc_record(records: &[DnsRecord]) -> Option<Vec<u8>> {
    let mut only = None;
    let mut count = 0;
    for record in records {
        let DnsRecord::Txt(strings) = record else {
            continue;
        };
        let text = strings.concat();
        if record::pieces(&text).is_ok() {
            count += 1;
            only = Some(text);
        }
    }
    if count == 1 { only } else { None }
}

#[cfg(test)]
mod tests {
    use super::{Discovered, Failure, TreeWalk};
    use crate::dmarc::record::{Policy, Request};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};

    /// Runs the walk for `author`, answering each question from `records`, a
    /// list of names and TXT records: a name missing from it has none. Gives
    /// the questions asked and how discovery ended.
    fn walk(author: &str, records: &[(&str, &str)]) -> (Vec<String>, Discovered) {
        let mut walk = TreeWalk::start(author);
        let mut asked = Vec::new();
        loop {
            let name = walk.question().unwrap();
            let found = txt_at(records, &name);
            asked.push(name);
            let answer = if found.is_empty() {
                Answer::NoRecords
            } else {
                Answer::Records(found)
            };
            if let Some(discovered) = walk.answer(&Lookup::Answer(&answer)) {
                return (asked, discovered);
            }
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

    /// RFC 9989 §4.10.1, GEN-005: a temporary failure ends discovery
    /// (STEP-149).
    #[test]
    fn step_149_a_temporary_failure() {
        let mut walk = TreeWalk::start("void.test");
        let failure = Answer::TemporaryFailure(None);
        let ended = walk.answer(&Lookup::Answer(&failure));
        let expected = Discovered::Tempfail {
            name: "_dmarc.void.test".to_owned(),
            cause: Failure::Dns(None),
        };
        assert_eq!(ended, Some(expected));
        // After the end, the walk asks nothing more.
        assert_eq!(walk.question(), None);
    }
}
