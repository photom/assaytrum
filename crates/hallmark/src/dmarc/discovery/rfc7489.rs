//! Policy discovery in RFC 7489 mode (RFC 7489 §6.6.3): the record at the
//! author domain, or else the record at its organizational domain, which the
//! public suffix that the verifying caller gives decides (§3.2, DMC-010,
//! DMC-011). Several records at a name apply no DMARC. The suffix question
//! goes out with the first TXT question (DNS-005). The trace steps come in
//! the next change.

use super::{Discovered, Failure, dmarc_records};
use crate::dmarc::record::Mode;
use crate::dns::Answer;
use crate::dns::codes::Lookup;
use crate::{Limit, SuffixAnswer};

/// What the check got for the public suffix question.
pub(crate) enum SuffixLookup<'a> {
    /// The verifying caller's answer, which the check has checked (VAL-130 to
    /// VAL-134).
    Answer(&'a SuffixAnswer),
    /// The verifying caller had no suffix, and its description went over this
    /// limit.
    Limited(
        #[cfg_attr(
            test,
            expect(dead_code, reason = "the trace step reads it in the next change")
        )]
        Limit,
    ),
}

/// Policy discovery for one author domain in RFC 7489 mode.
pub(crate) struct Discovery {
    /// The author domain, in lookup form without a final dot.
    author: String,
    /// The organizational domain from the public suffix answer.
    organizational: Organizational,
    stage: Stage,
}

/// What discovery knows of the author domain's organizational domain.
enum Organizational {
    /// The public suffix answer hasn't come yet.
    Pending,
    /// The organizational domain (§3.2 step 4).
    Known(String),
    /// The verifying caller had no suffix (DMC-011).
    Unavailable,
}

/// Where discovery stands.
enum Stage {
    /// The TXT question at the author domain.
    Author,
    /// The author domain has no record, and discovery waits for the suffix.
    Suffix,
    /// The TXT question at the organizational domain.
    Organizational(String),
    /// Discovery has ended.
    Done,
}

impl Discovery {
    /// Starts policy discovery for `author`, the author domain in lookup form.
    pub(crate) fn start(author: &str) -> Discovery {
        let author = match author.strip_suffix('.') {
            Some(relative) => relative,
            None => author,
        };
        Discovery {
            author: author.to_owned(),
            organizational: Organizational::Pending,
            stage: Stage::Author,
        }
    }

    /// The name of the TXT question discovery waits for, `_dmarc.` and a
    /// domain.
    pub(crate) fn question(&self) -> Option<String> {
        match &self.stage {
            Stage::Author => Some(format!("_dmarc.{}", self.author)),
            Stage::Organizational(domain) => Some(format!("_dmarc.{domain}")),
            Stage::Suffix | Stage::Done => None,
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
    pub(crate) fn answer(&mut self, lookup: &Lookup<'_>) -> Option<Discovered> {
        let domain = match &self.stage {
            Stage::Author => self.author.clone(),
            Stage::Organizational(domain) => domain.clone(),
            Stage::Suffix | Stage::Done => return None,
        };
        let records = match lookup {
            Lookup::Answer(Answer::Records(records)) => records.as_slice(),
            Lookup::Answer(Answer::NameNotFound | Answer::NoRecords) => &[],
            Lookup::Answer(Answer::TemporaryFailure(description)) => {
                let cause = Failure::Dns(description.clone());
                let name = format!("_dmarc.{domain}");
                return Some(self.end(Discovered::Tempfail { name, cause }));
            }
            Lookup::Limited(limit) => {
                let cause = Failure::Limited(*limit);
                let name = format!("_dmarc.{domain}");
                return Some(self.end(Discovered::Tempfail { name, cause }));
            }
        };
        let ended = match dmarc_records(records, Mode::Rfc7489) {
            (_, Some((text, record))) => Some(Discovered::Found {
                at: domain,
                text,
                record,
            }),
            (0, None) => None,
            (_, None) => Some(Discovered::SeveralRecords),
        };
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
    pub(crate) fn answer_suffix(&mut self, lookup: &SuffixLookup<'_>) -> Option<Discovered> {
        if !matches!(self.organizational, Organizational::Pending) {
            return None;
        }
        self.organizational = match lookup {
            SuffixLookup::Answer(SuffixAnswer::Suffix { labels, .. }) => {
                Organizational::Known(organizational(&self.author, *labels))
            }
            SuffixLookup::Answer(SuffixAnswer::Unavailable(_)) | SuffixLookup::Limited(_) => {
                Organizational::Unavailable
            }
        };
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
            Organizational::Known(domain) if *domain != self.author => {
                self.stage = Stage::Organizational(domain.clone());
                return None;
            }
            Organizational::Known(_) => Discovered::NoRecord,
            Organizational::Unavailable => Discovered::SuffixUnavailable,
        };
        Some(self.end(ended))
    }

    /// Ends discovery with `ended`.
    fn end(&mut self, ended: Discovered) -> Discovered {
        self.stage = Stage::Done;
        ended
    }
}

/// The organizational domain of `domain` for a public suffix of `labels`
/// labels: its last `labels` + 1 labels, or the domain itself when the suffix
/// is all of it (RFC 7489 §3.2 step 4, DMC-011).
fn organizational(domain: &str, labels: u8) -> String {
    let keep = usize::from(labels) + 1;
    let total = domain.split('.').count();
    if keep >= total {
        return domain.to_owned();
    }
    let mut dots = 0;
    for (index, octet) in domain.bytes().enumerate() {
        if octet != b'.' {
            continue;
        }
        dots += 1;
        if dots == total - keep
            && let Some(rest) = domain.get(index + 1..)
        {
            return rest.to_owned();
        }
    }
    domain.to_owned()
}

#[cfg(test)]
mod tests {
    use super::{Discovery, SuffixLookup};
    use crate::dmarc::discovery::{Discovered, Failure};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::{Limit, SuffixAnswer};

    /// Runs discovery for `author` with the suffix lookup `suffix`, answering
    /// each TXT question from `records`, the suffix first or when discovery
    /// waits for it. Gives the TXT questions asked and how discovery ended.
    fn run(
        author: &str,
        suffix: &SuffixLookup<'_>,
        records: &[(&str, &str)],
        suffix_first: bool,
    ) -> (Vec<String>, Discovered) {
        let mut discovery = Discovery::start(author);
        assert_eq!(discovery.suffix_question(), Some(author));
        let mut ended = None;
        if suffix_first {
            ended = discovery.answer_suffix(suffix);
        }
        let mut asked = Vec::new();
        while let Some(name) = discovery.question() {
            let found = txt_at(records, &name);
            asked.push(name);
            let answer = if found.is_empty() {
                Answer::NoRecords
            } else {
                Answer::Records(found)
            };
            ended = discovery.answer(&Lookup::Answer(&answer));
            if ended.is_none() && discovery.question().is_none() {
                ended = discovery.answer_suffix(suffix);
            }
        }
        (asked, ended.unwrap())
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

    /// RFC 7489 §6.6.3: several records at the author domain apply no DMARC
    /// (DMR-005).
    #[test]
    fn dmr_005_several_records() {
        let records = [
            ("mail.void.test", "v=DMARC1; p=reject"),
            ("mail.void.test", "v=DMARC1; p=none"),
            ("void.test", "v=DMARC1; p=quarantine"),
        ];
        let suffix = suffix(2);
        let lookup = SuffixLookup::Answer(&suffix);
        let (asked, ended) = run("mail.void.test", &lookup, &records, true);
        assert_eq!(asked, ["_dmarc.mail.void.test"]);
        assert_eq!(ended, Discovered::SeveralRecords);
    }

    /// RFC 7489 §3.2 and §6.6.3, DMC-010, DMC-011, TRC-012: the organizational
    /// domain from the suffix gets the second question, whatever order the
    /// answers come in (DMR-064).
    #[test]
    fn dmr_064_the_organizational_domain() {
        let records = [("void.test", "v=DMARC1; p=reject")];
        let suffix = suffix(1);
        let lookup = SuffixLookup::Answer(&suffix);
        for suffix_first in [true, false] {
            let (asked, ended) = run("a.b.void.test", &lookup, &records, suffix_first);
            assert_eq!(asked, ["_dmarc.a.b.void.test", "_dmarc.void.test"]);
            let Discovered::Found { at, .. } = ended else {
                panic!("no record: {ended:?}");
            };
            assert_eq!(at, "void.test");
        }
    }

    /// RFC 7489 §6.6.3 step 3, DMC-011: a domain that is its own
    /// organizational domain gets no second question, and no suffix gives
    /// `suffix_unavailable`, also when its description went over a limit
    /// (DMR-066, DMR-068).
    #[test]
    fn dmr_066_and_068_no_second_question() {
        let suffix = suffix(2);
        let (asked, ended) = run("void.test", &SuffixLookup::Answer(&suffix), &[], false);
        assert_eq!(asked, ["_dmarc.void.test"]);
        assert_eq!(ended, Discovered::NoRecord);
        let unavailable = SuffixAnswer::Unavailable(Some(b"no list".to_vec()));
        let lookup = SuffixLookup::Answer(&unavailable);
        let (_, ended) = run("a.void.test", &lookup, &[], true);
        assert_eq!(ended, Discovered::SuffixUnavailable);
        let over = SuffixLookup::Limited(Limit::AnswerSize);
        let (_, ended) = run("a.void.test", &over, &[], false);
        assert_eq!(ended, Discovered::SuffixUnavailable);
    }

    /// RFC 7489 §6.6.3, GEN-005: a temporary failure or a limit ends
    /// discovery at either name, and at the organizational domain several
    /// records apply no DMARC and none gives `none` (DMR-064).
    #[test]
    fn dmr_064_the_second_name() {
        let suffix = suffix(1);
        let lookup = SuffixLookup::Answer(&suffix);
        let mut discovery = Discovery::start("a.b.void.test");
        let failure = Answer::TemporaryFailure(None);
        let ended = discovery.answer(&Lookup::Answer(&failure));
        let name = "_dmarc.a.b.void.test".to_owned();
        let cause = Failure::Dns(None);
        assert_eq!(ended, Some(Discovered::Tempfail { name, cause }));
        let records = [
            ("void.test", "v=DMARC1; p=reject"),
            ("void.test", "v=DMARC1; p=none"),
        ];
        let (_, ended) = run("a.b.void.test", &lookup, &records, true);
        assert_eq!(ended, Discovered::SeveralRecords);
        let (asked, ended) = run("a.b.void.test", &lookup, &[], true);
        assert_eq!(asked.len(), 2);
        assert_eq!(ended, Discovered::NoRecord);
        let mut discovery = Discovery::start("a.b.void.test");
        assert_eq!(discovery.answer_suffix(&lookup), None);
        let none = Answer::NoRecords;
        assert_eq!(discovery.answer(&Lookup::Answer(&none)), None);
        let ended = discovery.answer(&Lookup::Limited(Limit::AnswerSize));
        let name = "_dmarc.void.test".to_owned();
        let cause = Failure::Limited(Limit::AnswerSize);
        assert_eq!(ended, Some(Discovered::Tempfail { name, cause }));
    }
}
