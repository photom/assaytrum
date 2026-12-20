//! Policy discovery in RFC 9989 mode (§4.10, §4.10.1): the author domain's
//! record, or else the DNS tree walk, which goes past any record up to the
//! top-level name, stops early only at `psd=y` or `psd=n`, and applies the
//! organizational domain's record (§4.10.2). The steps are `dmarc.discovery`,
//! a `dmarc.query` for each name asked, with its `dns.txt` and a
//! `dmarc.txt_record` for each TXT record.

pub(crate) mod organizational;
pub(crate) mod rfc7489;

use self::rfc7489::{Suffix, record_suffix};
use super::codes::{DmarcCode, step};
use super::record::{self, Mode, NotDmarc, Psd, Record};
use crate::dns::codes::{Lookup, dns_data, record_lookup};
use crate::dns::{Answer, QuestionType, Record as DnsRecord};
use crate::trace::recorder::Recorder;
use crate::{Data, Limit, Parties, Value};

/// The parties of the author domain and the names built from it (TRC-013).
pub(super) const FROM_SENDER: Parties = Parties {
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
    /// The position of the `dmarc.discovery` step, fixed for the evaluation, so a check that
    /// doesn't record builds nothing for it (TRC-004).
    position: &'static [u64],
    /// The outcome of each name asked so far, in walk order, kept only when the recorder
    /// records. The walk keeps no answer (ADR 0101).
    queries: Vec<Query>,
}

/// The steps of policy discovery that has ended, in either mode, which the DMARC evaluation
/// records once it has its result, from the TXT answers that the check hands over (DNS-007,
/// ADR 0101): `dmarc.suffix` when RFC 7489 mode needed the organizational domain, a
/// `dmarc.query` for each name asked, with its `dns.txt` and a `dmarc.txt_record` for each TXT
/// record, then `dmarc.discovery`.
pub(crate) struct WalkSteps {
    /// The position of `dmarc.discovery`.
    position: &'static [u64],
    /// The author domain and what its public suffix answer gave, for `dmarc.suffix`.
    suffix: Option<(String, Suffix)>,
    /// Each name asked whose answer the check hands over, in the order asked.
    queries: Vec<Queried>,
    discovery: DiscoveryStep,
    /// The cites of the mode.
    cites: &'static Cites,
}

/// A name that a walk asked, as its `dmarc.query` step shows it.
struct Queried {
    /// `_dmarc.` and the domain.
    name: String,
    outcome: Query,
    /// Whether the name decided how the walk ended, which puts its steps on the decided path.
    deciding: bool,
}

impl Queried {
    /// The name `domain` asked, with `outcome`, in discovery that `ended` so.
    fn new(domain: &str, outcome: Query, ended: &Discovered) -> Queried {
        Queried {
            name: format!("_dmarc.{domain}"),
            outcome,
            deciding: deciding(domain, outcome, ended),
        }
    }
}

/// A name the walk asked.
pub(super) struct Asked {
    pub(super) answer: Stored,
    pub(super) outcome: Query,
}

impl Asked {
    /// The answer, as the check gave it.
    pub(super) fn lookup(&self) -> Lookup<'_> {
        match &self.answer {
            Stored::Answer(answer) => Lookup::Answer(answer),
            Stored::Limited(limit) => Lookup::Limited(*limit),
        }
    }
}

/// The answer to a TXT question, kept until the walk ends.
pub(super) enum Stored {
    /// The resolver's answer.
    Answer(Answer),
    /// The answer went over this limit.
    Limited(Limit),
}

/// The outcome of a `dmarc.query` step.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Query {
    /// One DMARC record, with the value of a valid `psd` tag that stopped
    /// the walk.
    Found(Option<&'static str>),
    /// No DMARC record.
    Nothing,
    /// Several DMARC records, which the walk discards.
    Discarded,
    /// Several DMARC records in RFC 7489 mode, which stop discovery.
    Several,
    Tempfail,
}

impl Query {
    /// The outcome as the trace records it.
    pub(super) fn text(self) -> &'static str {
        match self {
            Query::Found(_) => "found",
            Query::Nothing => "none",
            Query::Discarded => "discarded",
            Query::Several => "several",
            Query::Tempfail => "tempfail",
        }
    }
}

/// The outcome and the parameters of a `dmarc.discovery` step.
pub(super) struct DiscoveryStep {
    outcome: &'static str,
    params: Vec<(&'static str, Value)>,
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
    /// discovery needed (DMC-011), and how the verifying caller said so.
    SuffixUnavailable(rfc7489::Unavailable),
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
    pub(crate) fn start(author: &str, position: &'static [u64]) -> TreeWalk {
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
        recorder: &Recorder,
    ) -> Option<Discovered> {
        let ended = self.step(lookup, recorder)?;
        self.next = self.names.len();
        Some(ended)
    }

    /// The steps of the walk that `ended` so, which wait for the TXT answers that the check
    /// hands over (ADR 0101).
    pub(crate) fn steps(self, ended: &Discovered) -> WalkSteps {
        let mut queries = Vec::new();
        for (domain, outcome) in self.names.iter().zip(self.queries) {
            queries.push(Queried::new(domain, outcome, ended));
        }
        WalkSteps {
            position: self.position,
            suffix: None,
            queries,
            discovery: discovery_step(ended),
            cites: &RFC_9989_CITES,
        }
    }

    /// One step of the walk, for the answer at the name asked now.
    fn step(&mut self, lookup: &Lookup<'_>, recorder: &Recorder) -> Option<Discovered> {
        let domain = self.names.get(self.next)?.clone();
        if let Some(cause) = failure(lookup) {
            note(&mut self.queries, lookup, Query::Tempfail, recorder);
            let name = format!("_dmarc.{domain}");
            return Some(Discovered::Tempfail { name, cause });
        }
        let at_author = self.next == 0;
        self.next += 1;
        let (count, only) = match lookup {
            Lookup::Answer(Answer::Records(records)) => dmarc_records(records, Mode::Rfc9989),
            Lookup::Answer(_) | Lookup::Limited(_) => (0, None),
        };
        if let Some((text, record)) = only {
            // `psd` shows where it can stop the walk, above the author domain.
            let psd = match (at_author, record.psd) {
                (false, Psd::Yes) => Some("y"),
                (false, Psd::No) => Some("n"),
                _ => None,
            };
            note(&mut self.queries, lookup, Query::Found(psd), recorder);
            return self.keep(at_author, domain, text, record);
        }
        let outcome = if count > 1 {
            Query::Discarded
        } else {
            Query::Nothing
        };
        note(&mut self.queries, lookup, outcome, recorder);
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

impl WalkSteps {
    /// The TXT questions whose answers the steps show, in walk order.
    pub(crate) fn questions(&self) -> Vec<(QuestionType, &str)> {
        let mut questions = Vec::new();
        for queried in &self.queries {
            questions.push((QuestionType::Txt, queried.name.as_str()));
        }
        questions
    }

    /// Records the steps with `lookups`, whose first answers are those to the questions of
    /// [`WalkSteps::questions`] in that order, and gives the lookups past them.
    pub(crate) fn record<'a, 'b>(
        &self,
        lookups: &'a [Lookup<'b>],
        recorder: &mut Recorder,
    ) -> &'a [Lookup<'b>] {
        let (own, rest) = match lookups.split_at_checked(self.queries.len()) {
            Some(parts) => parts,
            // The check hands over a lookup for each question, so with fewer, the first
            // questions take them all.
            None => (lookups, &[][..]),
        };
        if let Some((author, suffix)) = &self.suffix {
            let position = [self.position, &[SUFFIX]].concat();
            record_suffix(recorder, &position, author, suffix, true);
        }
        for (place, (queried, lookup)) in self.queries.iter().zip(own).enumerate() {
            // The name at `place`, counted from 0, is the j-th asked, with j = place + 1.
            let j = crate::trace::wide(place) + 1;
            let position = [self.position, &[QUERY_BASE + j]].concat();
            let query = (queried.name.as_str(), lookup, queried.outcome);
            let deciding = queried.deciding;
            record_query(recorder, &position, query, deciding, self.cites);
        }
        let cite = self.cites.discovery;
        record_discovery(recorder, self.position, &self.discovery, cite);
        rest
    }
}

/// The cites of the discovery steps of a mode.
pub(super) struct Cites {
    /// Of `dmarc.txt_record`.
    pub(super) txt: &'static str,
    /// Of `dmarc.query`.
    pub(super) query: &'static str,
    /// Of `dmarc.discovery`.
    pub(super) discovery: &'static str,
}

/// The cites of RFC 9989 mode.
const RFC_9989_CITES: Cites = Cites {
    txt: "RFC 9989 §4.7",
    query: "RFC 9989 §4.10",
    discovery: "RFC 9989 §4.10.1",
};

/// The failure in `lookup`, when the TXT question failed.
pub(super) fn failure(lookup: &Lookup<'_>) -> Option<Failure> {
    match lookup {
        Lookup::Answer(Answer::TemporaryFailure(description)) => {
            Some(Failure::Dns(description.clone()))
        }
        Lookup::Answer(_) => None,
        Lookup::Limited(limit) => Some(Failure::Limited(*limit)),
    }
}

/// Keeps `outcome`, of the name asked now, in `queries` for its `dmarc.query` step when the
/// recorder records, so that a check without a trace keeps nothing (TRC-004). A question that
/// the check refused has no step (SAF-002).
pub(super) fn note(
    queries: &mut Vec<Query>,
    lookup: &Lookup<'_>,
    outcome: Query,
    recorder: &Recorder,
) {
    let refused = matches!(lookup, Lookup::Limited(Limit::DnsQuestionCount));
    if recorder.records() && !refused {
        queries.push(outcome);
    }
}

/// Keeps `lookup` and `outcome` in `queries` for the trace, when the recorder
/// records, so that a check without a trace copies no answer.
pub(super) fn remember(
    queries: &mut Vec<Asked>,
    lookup: &Lookup<'_>,
    outcome: Query,
    recorder: &Recorder,
) {
    if !recorder.records() {
        return;
    }
    let answer = match lookup {
        Lookup::Answer(answer) => Stored::Answer((*answer).clone()),
        // The check refused the question, so it has no `dmarc.query` step (SAF-002).
        Lookup::Limited(Limit::DnsQuestionCount) => return,
        Lookup::Limited(limit) => Stored::Limited(*limit),
    };
    queries.push(Asked { answer, outcome });
}

/// Whether the name `domain` asked, with `outcome`, decided how discovery
/// `ended`: it holds the record that applies, or it ended discovery.
pub(super) fn deciding(domain: &str, outcome: Query, ended: &Discovered) -> bool {
    match (outcome, ended) {
        (Query::Tempfail | Query::Several, _) => true,
        (Query::Found(_), Discovered::Found { at, .. }) => at == domain,
        _ => false,
    }
}

/// `dmarc.suffix`, child 1 of `dmarc.discovery` and of `dmarc.org_domain`, in RFC 7489 mode,
/// when the step needed the organizational domain ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
pub(super) const SUFFIX: u64 = 1;

/// The base of `dmarc.query`, child 1 + j of `dmarc.discovery` and of `dmarc.org_domain` for the
/// j-th name asked, counted from 1 ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
pub(super) const QUERY_BASE: u64 = 1;

/// `dns.txt`, child 1 of `dmarc.query` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const QUERY_LOOKUP: u64 = 1;

/// The base of `dmarc.txt_record`, child 1 + i of `dmarc.query` for the i-th TXT record, counted
/// from 1 in the order of the answer ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const TXT_RECORD_BASE: u64 = 1;

/// Records the steps of the name asked, `_dmarc.` and a domain, with its
/// answer in `lookup` and its outcome, at `position`: its `dns.txt`, a
/// `dmarc.txt_record` for each TXT record, and its `dmarc.query`, on the
/// decided path when `deciding`.
pub(super) fn record_query(
    recorder: &mut Recorder,
    position: &[u64],
    (name, lookup, outcome): (&str, &Lookup<'_>, Query),
    deciding: bool,
    cites: &Cites,
) {
    let name = Data {
        bytes: name.as_bytes().to_vec(),
        from: FROM_SENDER,
    };
    let txt = (QuestionType::Txt, name.bytes.as_slice(), FROM_SENDER);
    record_lookup(recorder, (position, QUERY_LOOKUP), txt, lookup, deciding);
    if let Lookup::Answer(Answer::Records(records)) = lookup {
        record_txt_records(recorder, position, records, deciding, cites.txt);
    }
    let mut params = vec![("name", Value::Data(name))];
    if let Query::Found(Some(psd)) = outcome {
        params.push(("psd", Value::Keyword(psd.to_owned())));
    }
    let cite = [cites.query];
    let text = outcome.text();
    recorder.record(&step(
        position,
        &DmarcCode::Query,
        text,
        &params,
        &cite,
        deciding,
    ));
}

/// The `dmarc.discovery` step for how discovery `ended`.
pub(super) fn discovery_step(ended: &Discovered) -> DiscoveryStep {
    let mut params = Vec::new();
    let outcome = match ended {
        Discovered::Found { at, .. } => {
            let domain = Data {
                bytes: at.as_bytes().to_vec(),
                from: FROM_SENDER,
            };
            params.push(("found_at", Value::Data(domain)));
            "found"
        }
        Discovered::NoRecord => "no_record",
        // The check refused a question, past `dns_question_count` (SAF-002).
        Discovered::Tempfail {
            cause: Failure::Limited(Limit::DnsQuestionCount),
            ..
        } => {
            params.push((
                "limit",
                Value::Keyword(Limit::DnsQuestionCount.name().to_owned()),
            ));
            "limit"
        }
        Discovered::Tempfail { .. } => "tempfail",
        // RFC 7489 mode alone gives these two.
        Discovered::SeveralRecords => "several_records",
        Discovered::SuffixUnavailable(_) => "suffix_unavailable",
    };
    DiscoveryStep { outcome, params }
}

/// Records `discovery`, the `dmarc.discovery` step, at `position`.
pub(super) fn record_discovery(
    recorder: &mut Recorder,
    position: &[u64],
    discovery: &DiscoveryStep,
    cite: &'static str,
) {
    let cite = [cite];
    recorder.record(&step(
        position,
        &DmarcCode::Discovery,
        discovery.outcome,
        &discovery.params,
        &cite,
        true,
    ));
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

/// The last `keep` labels of `domain`, or the whole domain when it has no
/// more than that.
fn last_labels(domain: &str, keep: usize) -> String {
    let total = labels(domain);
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
/// (RFC 9989 §4.7, RFC 7489 §6.3, which `cite` names). The DMARC record of a
/// deciding query is on the decided path.
pub(super) fn record_txt_records(
    recorder: &mut Recorder,
    query: &[u64],
    records: &[DnsRecord],
    deciding: bool,
    cite: &'static str,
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
        let position = [query, &[TXT_RECORD_BASE + place]].concat();
        let cite = [cite];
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
    use crate::dns::{Answer, QuestionType, Record};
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
        let mut walk = TreeWalk::start(author, &DISCOVERY);
        let mut asked = Vec::new();
        let mut answers = Vec::new();
        let ended = loop {
            let name = walk.question().unwrap();
            let found = txt_at(records, &name);
            let answer = match (failure, found.is_empty()) {
                (Some(failure), _) => failure.clone(),
                (None, true) => Answer::NoRecords,
                (None, false) => Answer::Records(found),
            };
            let ended = walk.answer(&Lookup::Answer(&answer), &recorder);
            asked.push(name);
            answers.push(answer);
            if let Some(ended) = ended {
                break ended;
            }
        };
        assert_eq!(walk.question(), None);
        // The check hands over the answer to each question that the steps list.
        let steps = walk.steps(&ended);
        let mut lookups = Vec::new();
        for (record_type, name) in steps.questions() {
            assert_eq!(record_type, QuestionType::Txt);
            lookups.push(Lookup::Answer(answer_to(&asked, &answers, name)));
        }
        assert_eq!(lookups.len(), asked.len());
        assert!(steps.record(&lookups, &mut recorder).is_empty());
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

    /// The answer among `answers` to the question at `name`, of the questions `asked`.
    fn answer_to<'a>(asked: &[String], answers: &'a [Answer], name: &str) -> &'a Answer {
        for (at, answer) in asked.iter().zip(answers) {
            if at == name {
                return answer;
            }
        }
        panic!("{name} wasn't asked");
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
