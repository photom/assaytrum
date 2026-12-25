//! Snapshots of DNS answers, their resolver, and pasted records.

use crate::idna::lookup::lookup_form;
use crate::json::{self, Json};
use crate::parse::write_parse_error;
use crate::sort_trace;
use crate::trace::{LF, RS, VERSIONED, count, counts, json_text, member, split_records, wide};
use crate::{
    Answer, Data, DocumentLimits, Limit, LimitsError, ParseError, Question, QuestionType, Record,
    Resolver, SuffixAnswer, SuffixQuestion, SuffixSource, TraceError,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

mod case;
mod pasted;
#[cfg(doc)]
use crate::drive_check;
pub use case::{DemoCase, LineEndings};

/// The key of an answer: its name in ASCII lowercase and its type keyword, in VAL-907's order.
type AnswerKey = (Vec<u8>, &'static str);

/// The description of the temporary failure that a question the snapshot lacks gets (DNS-004,
/// DNS-009).
const NO_ANSWER: &[u8] = b"the snapshot holds no answer to this question";

/// The description of the unavailable suffix that a public suffix question the snapshot lacks
/// gets (DNS-004, DMC-011).
const NO_SUFFIX: &[u8] = b"the snapshot holds no public suffix answer for this domain";

/// The DNS questions of a check, each with its answer, and whether it answers
/// as complete zone data (DNS-004, DNS-010).
///
/// A snapshot comes from a full-level trace ([`Snapshot::from_trace`]), from
/// snapshot bytes ([`Snapshot::parse`]) or from pasted records
/// ([`PastedRecords::parse`]). [`SnapshotResolver`] answers from it, and
/// [`Snapshot::to_bytes`] writes it out.
/// [Trace format](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-format.md#snapshots)
/// defines a snapshot's bytes
/// ([ADR 0035](https://github.com/photom/assaytrum/blob/main/docs/adr/0035-dns-snapshots-and-demo-cases-are-documents-in-the-trace-formats-conventions.md)).
/// The guide
/// [Run a check again from its trace](https://github.com/photom/assaytrum/blob/main/docs/how-to/run-a-check-again.md)
/// uses one for a replay.
/// A [`DemoCase`] holds one beside the message and the options of a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// The answers, in the order of VAL-907.
    answers: Vec<SnapshotAnswer>,
    /// The public suffix answers, in the order of VAL-907.
    suffixes: Vec<SnapshotSuffix>,
    /// Whether the snapshot answers as complete zone data, which also means that every answer
    /// holds records (ADR 0070).
    zone: bool,
}

/// One answer of a snapshot: the question's type and name, and the result, each data value
/// with the parties it was written with, so the snapshot writes it back as it read it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotAnswer {
    record_type: QuestionType,
    name: Data,
    result: StoredResult,
}

/// The result of a snapshot answer (DNS-002).
#[derive(Debug, Clone, PartialEq, Eq)]
enum StoredResult {
    Records(Vec<StoredRecord>),
    NameNotFound,
    NoRecords,
    TemporaryFailure(Option<Data>),
}

/// A record of a snapshot answer, in the shape of its type (DNS-006).
#[derive(Debug, Clone, PartialEq, Eq)]
enum StoredRecord {
    Txt(Vec<Data>),
    #[expect(
        clippy::min_ident_chars,
        reason = "RFC 1035 §3.2.2 names the record type A"
    )]
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Mx {
        preference: u16,
        exchange: Data,
    },
    Ptr(Data),
}

/// One public suffix answer of a snapshot (DMC-010, DMC-011).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotSuffix {
    name: Data,
    result: StoredSuffix,
}

/// The result of a public suffix answer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StoredSuffix {
    Suffix { labels: u8, list: Option<String> },
    Unavailable(Option<Data>),
}

impl Snapshot {
    /// Reads one snapshot document.
    ///
    /// # Parameters
    ///
    /// - `bytes`: one snapshot document in the form of
    ///   [Trace format](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-format.md#snapshots).
    /// - `limits`: the size and depth limits of
    ///   [Limits](https://github.com/photom/assaytrum/blob/main/docs/reference/design/limits.md#limits-outside-a-check-or-a-signing).
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-900 | `limits` | Each limit within its range, as [`DocumentLimits::validate`](crate::DocumentLimits::validate) checks them | [`document.limits_invalid`](DocumentError::LimitsInvalid), which carries the [`LimitsError`](crate::LimitsError) | PAR-004 | API-900 |
    /// | VAL-901 | `bytes` | At most `document_size` octets | [`document.too_large`](DocumentError::TooLarge) | SAF-004 | API-901 |
    /// | VAL-902 | `bytes` | One I-JSON text (RFC 7493) holding one object | [`document.syntax`](DocumentError::Syntax), with the offset | DNS-004, PAR-001 | API-902 |
    /// | VAL-903 | `bytes` | Nested at most `document_depth` levels | [`document.too_deep`](DocumentError::TooDeep) | PAR-005 | API-903 |
    /// | VAL-904 | `v` | Names major version 1 | [`document.version_unknown`](DocumentError::VersionUnknown), with the major version | TRC-007 | RES-027 |
    /// | VAL-913 | `v`, `type` | `v` a list of two counts, and `type` a keyword | [`document.member_invalid`](DocumentError::MemberInvalid), with the member | TRC-007, DNS-004 | API-904 |
    /// | VAL-905 | `type` | `snapshot` | [`document.type_mismatch`](DocumentError::TypeMismatch) | DNS-004 | API-905 |
    /// | VAL-906 | Each answer and suffix answer | Has the members and shapes of [Trace format](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-format.md#snapshots), each TXT string at most 255 octets, and a `labels` from 1 to the labels of its name | [`document.member_invalid`](DocumentError::MemberInvalid), with the member | DNS-004, DNS-006, DMC-011 | API-906 |
    /// | VAL-915 | `zone` | A boolean, and when true, every answer has the result `records` | [`document.member_invalid`](DocumentError::MemberInvalid), with the member | DNS-010 | API-915 |
    /// | VAL-907 | `answers`, `suffixes` | In ascending order of the name in ASCII lowercase, then of the type, with no type and name twice | [`document.order`](DocumentError::Order) | DNS-004 | API-907 |
    /// | VAL-908 | Each name | A domain name in lookup form | [`document.member_invalid`](DocumentError::MemberInvalid), with the member | DNS-008 | API-908 |
    ///
    /// Requirements: DNS-004.
    pub fn parse(bytes: &[u8], limits: &DocumentLimits) -> Result<Snapshot, DocumentError> {
        let members = read_document(bytes, limits, "snapshot")?;
        Snapshot::read(&members)
    }

    /// Reads the snapshot that `members` hold, whose `v` and `type` the caller has checked
    /// (VAL-906 to VAL-908, VAL-915).
    fn read(members: &[(String, Json)]) -> Result<Snapshot, DocumentError> {
        let mut answers = Vec::new();
        for item in list(members, "answers")? {
            answers.push(read_answer(item)?);
        }
        let mut suffixes = Vec::new();
        for item in list(members, "suffixes")? {
            suffixes.push(read_suffix(item)?);
        }
        // ADR 0070: `false` means the same as no member.
        let zone = match member(members, "zone") {
            None | Some(Json::Bool(false)) => false,
            Some(Json::Bool(true)) => true,
            Some(_) => return Err(invalid("zone")),
        };
        for answer in &answers {
            if zone && !matches!(answer.result, StoredResult::Records(_)) {
                return Err(invalid("result"));
            }
        }
        let mut previous: Option<(Vec<u8>, &str)> = None;
        for answer in &answers {
            let key = (
                answer.name.bytes.to_ascii_lowercase(),
                keyword_of(answer.record_type),
            );
            if let Some(earlier) = &previous
                && *earlier >= key
            {
                return Err(DocumentError::Order);
            }
            previous = Some(key);
        }
        let mut previous: Option<Vec<u8>> = None;
        for suffix in &suffixes {
            let key = suffix.name.bytes.to_ascii_lowercase();
            if let Some(earlier) = &previous
                && *earlier >= key
            {
                return Err(DocumentError::Order);
            }
            previous = Some(key);
        }
        for answer in &answers {
            if !in_lookup_form(&answer.name) {
                return Err(invalid("name"));
            }
        }
        for suffix in &suffixes {
            if !in_lookup_form(&suffix.name) {
                return Err(invalid("name"));
            }
        }
        Ok(Snapshot {
            answers,
            suffixes,
            zone,
        })
    }

    /// Makes the snapshot of the answers that a trace records.
    ///
    /// # Parameters
    ///
    /// - `trace`: the bytes of one whole trace at the full level, its events
    ///   sorted or not.
    /// - `limits`: the size and depth limits of
    ///   [Limits](https://github.com/photom/assaytrum/blob/main/docs/reference/design/limits.md#limits-outside-a-check-or-a-signing).
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-909 | `limits` | Each limit within its range, as [`DocumentLimits::validate`](crate::DocumentLimits::validate) checks them | [`document.limits_invalid`](DocumentError::LimitsInvalid), which carries the [`LimitsError`](crate::LimitsError) | PAR-004 | API-909 |
    /// | VAL-910 | `trace` | The rules of [`sort_trace`], VAL-501 to VAL-506 | [`document.trace_invalid`](DocumentError::TraceInvalid), which carries the [`TraceError`] | TRC-007 | API-910 |
    /// | VAL-911 | `trace` | The root event at `[]` says the level is `full` and the trace wasn't cut short, the trace holds as many other events as the root counts, and no step that records an answer reached a limit, so the trace holds each answer that a step read | [`document.trace_incomplete`](DocumentError::TraceIncomplete) | TRC-008, TRC-005 | API-911, RES-045 |
    /// | VAL-914 | Each `dns.*` and `dmarc.suffix` step | Its outcome and parameters have the shapes of its code, and its values keep the rules of VAL-906 and VAL-908 | [`document.trace_invalid`](DocumentError::TraceInvalid), which carries [`trace.event_malformed`](TraceError::EventMalformed) with the step's offset | DNS-006, TRC-008 | RES-044 |
    /// | VAL-912 | `trace` | Every step that read the same question records the same answer | [`document.trace_inconsistent`](DocumentError::TraceInconsistent) | DNS-007, TRC-008 | RES-024, RES-044 |
    ///
    /// Requirements: TRC-008.
    pub fn from_trace(trace: &[u8], limits: &DocumentLimits) -> Result<Snapshot, DocumentError> {
        if let Err(error) = limits.validate() {
            return Err(DocumentError::LimitsInvalid(error));
        }
        if let Err(error) = sort_trace(trace, limits) {
            return Err(DocumentError::TraceInvalid(error));
        }
        let records = match split_records(trace) {
            Ok(records) => records,
            Err(error) => return Err(DocumentError::TraceInvalid(error)),
        };
        let mut extraction = Extraction {
            others: wide(records.len().saturating_sub(1)),
            complete: false,
            limited: false,
            consistent: true,
            answers: BTreeMap::new(),
            suffixes: BTreeMap::new(),
        };
        // The order of the validation table: completeness comes before the shapes of the steps.
        let mut malformed = None;
        for (offset, record) in records {
            let added = match read_step(record, limits.document_depth) {
                Some(step) => extraction.add(&step),
                None => Err(invalid("event")),
            };
            if added.is_err() && malformed.is_none() {
                malformed = Some(offset);
            }
        }
        if !extraction.complete || extraction.limited {
            return Err(DocumentError::TraceIncomplete);
        }
        if let Some(offset) = malformed {
            let error = TraceError::EventMalformed { offset };
            return Err(DocumentError::TraceInvalid(error));
        }
        if !extraction.consistent {
            return Err(DocumentError::TraceInconsistent);
        }
        let mut answers = Vec::with_capacity(extraction.answers.len());
        for (_, answer) in extraction.answers.into_values() {
            answers.push(answer);
        }
        let mut suffixes = Vec::with_capacity(extraction.suffixes.len());
        for (_, suffix) in extraction.suffixes.into_values() {
            suffixes.push(suffix);
        }
        Ok(Snapshot {
            answers,
            suffixes,
            zone: false,
        })
    }

    /// Writes the snapshot in the fixed form of bytes.
    ///
    /// The method takes no input, so it has no rule to check (RES-021, RES-029).
    ///
    /// Requirements: DNS-004, TRC-007.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(VERSIONED);
        out.extend_from_slice(br#","type":"snapshot""#);
        if self.zone {
            out.extend_from_slice(br#","zone":true"#);
        }
        // Trace format, Bytes: a member with no value is left out.
        if !self.answers.is_empty() {
            out.extend_from_slice(br#","answers":["#);
            write_answers(&self.answers, &mut out);
            out.push(b']');
        }
        if !self.suffixes.is_empty() {
            out.extend_from_slice(br#","suffixes":["#);
            write_suffixes(&self.suffixes, &mut out);
            out.push(b']');
        }
        out.push(b'}');
        out
    }
}

/// A resolver that answers from one snapshot, read only after creation
/// (DNS-004).
///
/// It answers through its own methods, for a verifying caller's own loop, or
/// through [`Resolver`] and [`SuffixSource`] for [`drive_check`]. Every question
/// gets an answer, so its methods have no rule to check (RES-022, RES-041).
///
/// | Rule | Requirements |
/// |---|---|
/// | The resolver matches a question by type and name, without regard to ASCII case | DNS-004, RFC 4343 §2 |
/// | A question the snapshot lacks gets a temporary failure that says so, unless the snapshot's `zone` is true. A public suffix question it lacks gets [`SuffixAnswer::Unavailable`] with a description that says so | DNS-004, DNS-009 |
/// | A snapshot whose `zone` is true, as one from [`PastedRecords::parse`] is, answers a question it lacks as complete zone data. A name with no records and none below it doesn't exist. A name with records of other types, or with records below it, has no records of the asked type | DNS-010, RFC 8020 §2, [ADR 0070](https://github.com/photom/assaytrum/blob/main/docs/adr/0070-a-snapshot-says-when-it-answers-as-complete-zone-data.md) |
#[derive(Debug)]
pub struct SnapshotResolver {
    /// The answer to each question type and name, the name in ASCII lowercase.
    answers: BTreeMap<AnswerKey, Answer>,
    /// The answer to each public suffix question, the domain in ASCII lowercase.
    suffixes: BTreeMap<Vec<u8>, SuffixAnswer>,
    /// How the resolver answers a DNS question that the snapshot lacks.
    lacking: Lacking,
}

/// How a [`SnapshotResolver`] answers a DNS question that its snapshot lacks.
#[derive(Debug)]
enum Lacking {
    /// A temporary failure that says so (DNS-004, DNS-009).
    TemporaryFailure,
    /// As complete zone data, from each name that holds records and each name above one, in
    /// ASCII lowercase (DNS-010, ADR 0070).
    Zone(BTreeSet<Vec<u8>>),
}

impl SnapshotResolver {
    /// Makes a resolver that answers from `snapshot`.
    ///
    /// A `Snapshot` is valid once built, so this function has no rule to check
    /// (RES-021).
    ///
    /// # Parameters
    ///
    /// - `snapshot`: the snapshot to answer from.
    ///
    /// Requirements: DNS-004.
    pub fn new(snapshot: Snapshot) -> SnapshotResolver {
        // Every way to build a Snapshot keeps each type and lowercase name once, as VAL-907
        // does for parse, so no answer replaces another here.
        let mut answers = BTreeMap::new();
        // ADR 0070: every answer of a snapshot whose `zone` is true holds records.
        let mut names = BTreeSet::new();
        for answer in snapshot.answers {
            let name = answer.name.bytes.to_ascii_lowercase();
            if snapshot.zone {
                add_with_ancestors(&mut names, &name);
            }
            let key = (name, keyword_of(answer.record_type));
            answers.insert(key, public_answer(answer.result));
        }
        let mut suffixes = BTreeMap::new();
        for suffix in snapshot.suffixes {
            suffixes.insert(
                suffix.name.bytes.to_ascii_lowercase(),
                public_suffix(suffix.result),
            );
        }
        let lacking = if snapshot.zone {
            Lacking::Zone(names)
        } else {
            Lacking::TemporaryFailure
        };
        SnapshotResolver {
            answers,
            suffixes,
            lacking,
        }
    }

    /// The answer the snapshot holds for a DNS question.
    ///
    /// # Parameters
    ///
    /// - `question`: a DNS question from a check.
    ///
    /// Requirements: DNS-004.
    pub fn answer(&self, question: &Question) -> Answer {
        // RFC 4343 §2: names match without regard to ASCII case.
        let key = (
            question.name.to_ascii_lowercase(),
            keyword_of(question.record_type),
        );
        if let Some(answer) = self.answers.get(&key) {
            return answer.clone();
        }
        match &self.lacking {
            Lacking::TemporaryFailure => Answer::TemporaryFailure(Some(NO_ANSWER.to_vec())),
            // DNS-010: a name that holds records of another type, or that has a name below it
            // that holds records, exists. RFC 8020 §2: no name below a name that doesn't
            // exist exists.
            Lacking::Zone(names) if names.contains(&key.0) => Answer::NoRecords,
            Lacking::Zone(_) => Answer::NameNotFound,
        }
    }

    /// The answer the snapshot holds for a public suffix question.
    ///
    /// # Parameters
    ///
    /// - `question`: a public suffix question from a check.
    ///
    /// Requirements: DNS-004.
    pub fn answer_suffix(&self, question: &SuffixQuestion) -> SuffixAnswer {
        match self.suffixes.get(&question.domain.to_ascii_lowercase()) {
            Some(answer) => answer.clone(),
            None => SuffixAnswer::Unavailable(Some(NO_SUFFIX.to_vec())),
        }
    }
}

/// Adds `name` and each name above it, label by label, to `names`.
fn add_with_ancestors(names: &mut BTreeSet<Vec<u8>>, name: &[u8]) {
    names.insert(name.to_vec());
    for (at, octet) in name.iter().enumerate() {
        if *octet == b'.'
            && let Some(above) = name.get(at + 1..)
        {
            names.insert(above.to_vec());
        }
    }
}

impl Resolver for SnapshotResolver {
    /// Gives the answer of [`SnapshotResolver::answer`] at once.
    async fn resolve(&self, question: Question) -> Answer {
        self.answer(&question)
    }
}

impl SuffixSource for SnapshotResolver {
    /// Gives the answer of [`SnapshotResolver::answer_suffix`] at once.
    async fn suffix(&self, question: SuffixQuestion) -> SuffixAnswer {
        self.answer_suffix(&question)
    }
}

/// Reads DNS records pasted in the presentation format of RFC 1035 §5.1
/// (DNS-010).
///
/// The type has no value: it holds [`PastedRecords::parse`].
#[derive(Debug)]
pub enum PastedRecords {}

impl PastedRecords {
    /// Reads pasted records into a snapshot that answers as complete zone data:
    /// its `zone` is true
    /// ([ADR 0070](https://github.com/photom/assaytrum/blob/main/docs/adr/0070-a-snapshot-says-when-it-answers-as-complete-zone-data.md)).
    ///
    /// A line of blanks, with or without a comment, holds no record, and a
    /// comment may end any line (RFC 1035 §5.1). Class and type mnemonics
    /// match without regard to ASCII case. Each answer keeps its name as its
    /// first line wrote it, without the final dot, and its records in the
    /// order of their lines. A record equal to one the answer holds, its
    /// names compared without regard to ASCII case, adds nothing (RFC 2181
    /// §5, RFC 4343 §2). Every data value comes from `dns`, the party that
    /// publishes the records the text stands for.
    ///
    /// # Parameters
    ///
    /// - `text`: records, one per line, in the presentation format of RFC 1035
    ///   §5.1.
    /// - `limits`: the size and depth limits of
    ///   [Limits](https://github.com/photom/assaytrum/blob/main/docs/reference/design/limits.md#limits-outside-a-check-or-a-signing).
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-919 | `limits` | Each limit within its range, as [`DocumentLimits::validate`](crate::DocumentLimits::validate) checks them | [`document.limits_invalid`](DocumentError::LimitsInvalid), which carries the [`LimitsError`](crate::LimitsError) | PAR-004 | API-919 |
    /// | VAL-920 | `text` | At most `pasted_records_size` octets | [`document.too_large`](DocumentError::TooLarge) | DNS-010 | API-920 |
    /// | VAL-921 | Each line | One record in the presentation format of RFC 1035 §5.1, on one line: an absolute owner name in lookup form whose first label isn't the wildcard `*` (RFC 1034 §4.3.3), an optional TTL of at most 2147483647 (RFC 2181 §8) and an optional class in either order, the type and the data. Names in the data are absolute too, or `.` for the root, an MX preference is at most 65535 (RFC 1035 §3.3.9), and an address is a dotted quad without leading zeros or an IPv6 address in the form of RFC 4291 §2.2 | [`document.line_invalid`](DocumentError::LineInvalid), with the line and the offset | DNS-010, PAR-001 | RES-034, RES-039 |
    /// | VAL-922 | Each line | The class, when given, is `IN`, and the type is `A`, `AAAA`, `MX`, `PTR` or `TXT` | [`document.line_invalid`](DocumentError::LineInvalid), with the line and the offset | DNS-001, DNS-010 | API-922 |
    /// | VAL-923 | Each TXT line | Each character-string holds at most 255 octets after its escapes | [`document.line_invalid`](DocumentError::LineInvalid), with the line and the offset | DNS-010, RFC 1035 §5.1 | API-923 |
    ///
    /// Requirements: DNS-010.
    pub fn parse(text: &str, limits: &DocumentLimits) -> Result<Snapshot, DocumentError> {
        pasted::parse(text, limits)
    }
}

/// The error of [`Snapshot::parse`], [`Snapshot::from_trace`] and
/// [`PastedRecords::parse`] (DNS-004, DNS-010).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `document.limits_invalid` | [`LimitsInvalid`](Self::LimitsInvalid) | [`Snapshot::parse`], [`Snapshot::from_trace`], [`PastedRecords::parse`], [`DemoCase::parse`] | VAL-900, VAL-909, VAL-919, VAL-924 | PAR-004 |
/// | `document.too_large` | [`TooLarge`](Self::TooLarge) | [`Snapshot::parse`], [`PastedRecords::parse`], [`DemoCase::parse`] | VAL-901, VAL-920, VAL-924 | SAF-004 |
/// | `document.syntax` | [`Syntax`](Self::Syntax) | [`Snapshot::parse`], [`DemoCase::parse`] | VAL-902, VAL-924 | PAR-001 |
/// | `document.too_deep` | [`TooDeep`](Self::TooDeep) | [`Snapshot::parse`], [`DemoCase::parse`] | VAL-903, VAL-924 | PAR-005 |
/// | `document.version_unknown` | [`VersionUnknown`](Self::VersionUnknown) | [`Snapshot::parse`], [`DemoCase::parse`] | VAL-904, VAL-924, VAL-929 | TRC-007 |
/// | `document.type_mismatch` | [`TypeMismatch`](Self::TypeMismatch) | [`Snapshot::parse`], [`DemoCase::parse`] | VAL-905, VAL-925, VAL-929 | DNS-004 |
/// | `document.member_invalid` | [`MemberInvalid`](Self::MemberInvalid) | [`Snapshot::parse`], [`DemoCase::parse`] | VAL-906, VAL-908, VAL-913, VAL-924, VAL-926, VAL-927, VAL-929 | DNS-004 |
/// | `document.order` | [`Order`](Self::Order) | [`Snapshot::parse`], [`DemoCase::parse`] | VAL-907, VAL-929 | DNS-004 |
/// | `document.trace_invalid` | [`TraceInvalid`](Self::TraceInvalid) | [`Snapshot::from_trace`] | VAL-910, VAL-914 | TRC-007, DNS-006 |
/// | `document.trace_incomplete` | [`TraceIncomplete`](Self::TraceIncomplete) | [`Snapshot::from_trace`] | VAL-911 | TRC-008 |
/// | `document.trace_inconsistent` | [`TraceInconsistent`](Self::TraceInconsistent) | [`Snapshot::from_trace`] | VAL-912 | DNS-007 |
/// | `document.line_invalid` | [`LineInvalid`](Self::LineInvalid) | [`PastedRecords::parse`] | VAL-921 to VAL-923 | DNS-010 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DocumentError {
    /// `document.limits_invalid`: limits that break a rule of their `validate` method.
    LimitsInvalid(LimitsError),
    /// `document.too_large`: a document or pasted text over its limit.
    TooLarge {
        /// The limit the input went over.
        limit: Limit,
    },
    /// `document.syntax`: bytes that aren't one I-JSON object.
    Syntax(ParseError),
    /// `document.too_deep`: a document nested deeper than `document_depth`.
    TooDeep,
    /// `document.version_unknown`: a document of a major version other than
    /// 1.
    VersionUnknown {
        /// The major version that the document named.
        major: u64,
    },
    /// `document.type_mismatch`: a `type` other than `snapshot`.
    TypeMismatch,
    /// `document.member_invalid`: a member missing, of the wrong shape or out
    /// of range.
    MemberInvalid {
        /// The member's name.
        member: String,
    },
    /// `document.order`: answers out of order, or one type and name twice.
    Order,
    /// `document.trace_invalid`: a trace that breaks a rule of [`sort_trace`], or a step that
    /// breaks the shapes of its code.
    TraceInvalid(TraceError),
    /// `document.trace_incomplete`: a trace below the full level, cut short,
    /// or without every event or answer.
    TraceIncomplete,
    /// `document.trace_inconsistent`: two steps record different answers to
    /// one question.
    TraceInconsistent,
    /// `document.line_invalid`: a pasted line that isn't a record of RFC 1035
    /// §5.1 that assaytrum reads.
    LineInvalid {
        /// The line, counted from 1.
        line: u64,
        /// The parse error, with the offset in the line.
        error: ParseError,
    },
}

impl DocumentError {
    /// The error's code, such as `document.syntax` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            DocumentError::LimitsInvalid(_) => "document.limits_invalid",
            DocumentError::TooLarge { .. } => "document.too_large",
            DocumentError::Syntax(_) => "document.syntax",
            DocumentError::TooDeep => "document.too_deep",
            DocumentError::VersionUnknown { .. } => "document.version_unknown",
            DocumentError::TypeMismatch => "document.type_mismatch",
            DocumentError::MemberInvalid { .. } => "document.member_invalid",
            DocumentError::Order => "document.order",
            DocumentError::TraceInvalid(_) => "document.trace_invalid",
            DocumentError::TraceIncomplete => "document.trace_incomplete",
            DocumentError::TraceInconsistent => "document.trace_inconsistent",
            DocumentError::LineInvalid { .. } => "document.line_invalid",
        }
    }
}

impl core::fmt::Display for DocumentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let code = self.code();
        match self {
            DocumentError::LimitsInvalid(error) => write!(f, "{code}: {error}"),
            DocumentError::TooLarge { limit } => {
                write!(f, "{code}: the input is over {}", limit.name())
            }
            DocumentError::Syntax(error) => {
                write!(f, "{code}: ")?;
                write_parse_error(f, error)
            }
            DocumentError::TooDeep => write!(
                f,
                "{code}: the document is nested deeper than document_depth"
            ),
            DocumentError::VersionUnknown { major } => {
                write!(
                    f,
                    "{code}: the document has major version {major}; this library reads 1"
                )
            }
            DocumentError::TypeMismatch => {
                write!(
                    f,
                    "{code}: the document's type names another kind of document"
                )
            }
            DocumentError::MemberInvalid { member } => {
                write!(
                    f,
                    "{code}: the member {member} is missing, of the wrong shape or out of range"
                )
            }
            DocumentError::Order => {
                write!(
                    f,
                    "{code}: the answers are out of order, or one type and name comes twice"
                )
            }
            DocumentError::TraceInvalid(error) => write!(f, "{code}: {error}"),
            DocumentError::TraceIncomplete => {
                write!(
                    f,
                    "{code}: the trace is below the full level, or was cut short"
                )
            }
            DocumentError::TraceInconsistent => {
                write!(
                    f,
                    "{code}: two steps record different answers to one question"
                )
            }
            DocumentError::LineInvalid { line, error } => {
                write!(f, "{code}: line {line}: ")?;
                write_parse_error(f, error)
            }
        }
    }
}

impl std::error::Error for DocumentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DocumentError::LimitsInvalid(error) => Some(error),
            DocumentError::TraceInvalid(error) => Some(error),
            DocumentError::TooLarge { .. }
            | DocumentError::Syntax(_)
            | DocumentError::TooDeep
            | DocumentError::VersionUnknown { .. }
            | DocumentError::TypeMismatch
            | DocumentError::MemberInvalid { .. }
            | DocumentError::Order
            | DocumentError::TraceIncomplete
            | DocumentError::TraceInconsistent
            | DocumentError::LineInvalid { .. } => None,
        }
    }
}

/// Reads the bytes of a document that follows the conventions of the trace format, such as a
/// snapshot, and gives the members of its object (ADR 0035): the limits first (VAL-900), then
/// the size (VAL-901), one I-JSON object (VAL-902) within `document_depth` (VAL-903), major
/// version 1 (VAL-904), `v` and `type` of their shapes (VAL-913) and the `type` keyword `kind`
/// (VAL-905).
pub(crate) fn read_document(
    bytes: &[u8],
    limits: &DocumentLimits,
    kind: &str,
) -> Result<Vec<(String, Json)>, DocumentError> {
    if let Err(error) = limits.validate() {
        return Err(DocumentError::LimitsInvalid(error));
    }
    let within = match u32::try_from(bytes.len()) {
        Ok(size) => size <= limits.document_size,
        Err(_) => false,
    };
    if !within {
        let limit = Limit::DocumentSize;
        return Err(DocumentError::TooLarge { limit });
    }
    let members = match json::read(bytes, limits.document_depth) {
        Ok(Json::Object(members)) => members,
        // RFC 8259 §2: a JSON-text is one value; the trace format asks for one object.
        Ok(_) => return Err(syntax("object", value_start(bytes), kind)),
        Err(json::JsonError::Malformed { offset }) => {
            return Err(syntax("JSON-text", offset, kind));
        }
        Err(json::JsonError::TooDeep { .. }) => return Err(DocumentError::TooDeep),
    };
    check_head(&members, kind)?;
    Ok(members)
}

/// Checks the first two members of a document: major version 1 (VAL-904), `v` and `type` of their
/// shapes (VAL-913) and the `type` keyword `kind` (VAL-905).
fn check_head(members: &[(String, Json)], kind: &str) -> Result<(), DocumentError> {
    // Trace format, Versions: the major version alone decides whether this version of the
    // library reads the document.
    let Some(Json::Array(version)) = member(members, "v") else {
        return Err(invalid("v"));
    };
    // A later major version may change the rest of `v`, so the major comes first.
    let Some(major) = version.first() else {
        return Err(invalid("v"));
    };
    match count(major) {
        Some(1) => {}
        Some(major) => return Err(DocumentError::VersionUnknown { major }),
        None => return Err(invalid("v")),
    }
    let [_, minor] = version.as_slice() else {
        return Err(invalid("v"));
    };
    if count(minor).is_none() {
        return Err(invalid("v"));
    }
    match member(members, "type") {
        Some(Json::String(name)) if name == kind => Ok(()),
        Some(Json::String(_)) => Err(DocumentError::TypeMismatch),
        _ => Err(invalid("type")),
    }
}

/// A syntax error of the rule `rule` at `offset` in the document of the kind `kind`.
fn syntax(rule: &str, offset: usize, kind: &str) -> DocumentError {
    DocumentError::Syntax(ParseError {
        rule: rule.to_owned(),
        offset: wide(offset),
        input: kind.to_owned(),
        limit: None,
    })
}

/// The items of the list member `name`, or none when the member is left out.
fn list<'a>(members: &'a [(String, Json)], name: &str) -> Result<&'a [Json], DocumentError> {
    match member(members, name) {
        None => Ok(&[]),
        Some(Json::Array(items)) => Ok(items),
        Some(_) => Err(invalid(name)),
    }
}

/// The keyword that the member `name` holds.
fn keyword<'a>(members: &'a [(String, Json)], name: &str) -> Result<&'a str, DocumentError> {
    match member(members, name) {
        Some(Json::String(text)) => Ok(text),
        _ => Err(invalid(name)),
    }
}

/// The data value that the member `name` holds.
fn data(members: &[(String, Json)], name: &str) -> Result<Data, DocumentError> {
    match member(members, name) {
        Some(value) => data_value(value, name),
        None => Err(invalid(name)),
    }
}

/// `value` as a data value, or an error that names the member `name` that holds it.
fn data_value(value: &Json, name: &str) -> Result<Data, DocumentError> {
    match Data::from_json(value) {
        Some(data) => Ok(data),
        None => Err(invalid(name)),
    }
}

/// The data value of the optional member `name`.
fn optional_data(members: &[(String, Json)], name: &str) -> Result<Option<Data>, DocumentError> {
    match member(members, name) {
        Some(value) => Ok(Some(data_value(value, name)?)),
        None => Ok(None),
    }
}

/// An error unless the member `name` is left out, as the trace format asks of a member that
/// the result doesn't call for.
fn absent(members: &[(String, Json)], name: &str) -> Result<(), DocumentError> {
    match member(members, name) {
        Some(_) => Err(invalid(name)),
        None => Ok(()),
    }
}

/// Reads one answer of a snapshot (Trace format, Snapshots; VAL-906). The `type` and `result`
/// keywords name the question types of DNS-001 and the answers of DNS-002, which the public
/// `QuestionType` and the exhaustive `Answer` hold for major version 1, so an unknown one makes
/// the snapshot unreadable rather than being ignored.
fn read_answer(item: &Json) -> Result<SnapshotAnswer, DocumentError> {
    let Json::Object(members) = item else {
        return Err(invalid("answers"));
    };
    let Some(record_type) = question_type(keyword(members, "type")?) else {
        return Err(invalid("type"));
    };
    let name = data(members, "name")?;
    let result = match keyword(members, "result")? {
        "records" => {
            absent(members, "description")?;
            let records = read_records(record_type, list(members, "records")?)?;
            StoredResult::Records(records)
        }
        "nxdomain" => {
            absent(members, "records")?;
            absent(members, "description")?;
            StoredResult::NameNotFound
        }
        "nodata" => {
            absent(members, "records")?;
            absent(members, "description")?;
            StoredResult::NoRecords
        }
        "tempfail" => {
            absent(members, "records")?;
            StoredResult::TemporaryFailure(optional_data(members, "description")?)
        }
        _ => return Err(invalid("result")),
    };
    Ok(SnapshotAnswer {
        record_type,
        name,
        result,
    })
}

/// Reads the records of an answer of `record_type`, at least one, each in the shape of its type
/// (DNS-006).
fn read_records(
    record_type: QuestionType,
    items: &[Json],
) -> Result<Vec<StoredRecord>, DocumentError> {
    if items.is_empty() {
        return Err(invalid("records"));
    }
    let mut records = Vec::with_capacity(items.len());
    for item in items {
        let record = match (record_type, item) {
            (QuestionType::Txt, Json::Array(strings)) => StoredRecord::Txt(read_txt(strings)?),
            (QuestionType::A, Json::String(text)) => match text.parse() {
                Ok(address) => StoredRecord::A(address),
                Err(_) => return Err(invalid("records")),
            },
            (QuestionType::Aaaa, Json::String(text)) => match text.parse() {
                Ok(address) => StoredRecord::Aaaa(address),
                Err(_) => return Err(invalid("records")),
            },
            (QuestionType::Mx, Json::Object(members)) => read_mx(members)?,
            (QuestionType::Ptr, value) => StoredRecord::Ptr(data_value(value, "records")?),
            _ => return Err(invalid("records")),
        };
        records.push(record);
    }
    Ok(records)
}

/// Reads the strings of a TXT record, each of at most 255 octets (RFC 1035 §3.3). A record with no
/// strings is one that a resolver can hand over, although §3.3.14 asks for one or more (RES-055).
fn read_txt(strings: &[Json]) -> Result<Vec<Data>, DocumentError> {
    let mut values = Vec::with_capacity(strings.len());
    for string in strings {
        let value = data_value(string, "records")?;
        if value.bytes.len() > 255 {
            return Err(invalid("records"));
        }
        values.push(value);
    }
    Ok(values)
}

/// Reads an MX record: a preference of 16 bits and an exchange (RFC 1035 §3.3.9).
fn read_mx(members: &[(String, Json)]) -> Result<StoredRecord, DocumentError> {
    let Some(value) = member(members, "preference") else {
        return Err(invalid("preference"));
    };
    let preference = match count(value) {
        Some(preference) => u16::try_from(preference),
        None => return Err(invalid("preference")),
    };
    let Ok(preference) = preference else {
        return Err(invalid("preference"));
    };
    let exchange = data(members, "exchange")?;
    Ok(StoredRecord::Mx {
        preference,
        exchange,
    })
}

/// Reads one public suffix answer of a snapshot (Trace format, Snapshots; VAL-906, DMC-011).
fn read_suffix(item: &Json) -> Result<SnapshotSuffix, DocumentError> {
    let Json::Object(members) = item else {
        return Err(invalid("suffixes"));
    };
    let name = data(members, "name")?;
    let result = match keyword(members, "result")? {
        "suffix" => {
            absent(members, "description")?;
            let list = match member(members, "list") {
                None => None,
                Some(Json::String(list)) => Some(list.clone()),
                Some(_) => return Err(invalid("list")),
            };
            let labels = suffix_labels(members, &name)?;
            StoredSuffix::Suffix { labels, list }
        }
        "unavailable" => {
            absent(members, "labels")?;
            absent(members, "list")?;
            StoredSuffix::Unavailable(optional_data(members, "description")?)
        }
        _ => return Err(invalid("result")),
    };
    Ok(SnapshotSuffix { name, result })
}

/// The `labels` of a suffix answer: from 1 to the labels of its name (RFC 7489 §3.2, VAL-906).
fn suffix_labels(members: &[(String, Json)], name: &Data) -> Result<u8, DocumentError> {
    let Some(labels) = member(members, "labels") else {
        return Err(invalid("labels"));
    };
    let mut in_name = 1;
    for octet in &name.bytes {
        if *octet == b'.' {
            in_name += 1;
        }
    }
    match count(labels) {
        Some(labels) if labels >= 1 && labels <= in_name => match u8::try_from(labels) {
            Ok(labels) => Ok(labels),
            Err(_) => Err(invalid("labels")),
        },
        _ => Err(invalid("labels")),
    }
}

/// The question type that a keyword of the trace format names (DNS-001).
fn question_type(keyword: &str) -> Option<QuestionType> {
    match keyword {
        "A" => Some(QuestionType::A),
        "AAAA" => Some(QuestionType::Aaaa),
        "MX" => Some(QuestionType::Mx),
        "PTR" => Some(QuestionType::Ptr),
        "TXT" => Some(QuestionType::Txt),
        _ => None,
    }
}

/// The keyword of a question type, whose ASCII order is the order of answers (VAL-907).
fn keyword_of(record_type: QuestionType) -> &'static str {
    match record_type {
        QuestionType::A => "A",
        QuestionType::Aaaa => "AAAA",
        QuestionType::Mx => "MX",
        QuestionType::Ptr => "PTR",
        QuestionType::Txt => "TXT",
    }
}

/// Whether `name` is a domain name in lookup form, as a check asks it: UTF-8 that is its own
/// lookup form, without regard to ASCII case, and without a final dot (DNS-008, VAL-908).
fn in_lookup_form(name: &Data) -> bool {
    let Ok(text) = std::str::from_utf8(&name.bytes) else {
        return false;
    };
    if text.ends_with('.') {
        return false;
    }
    match lookup_form(text) {
        Ok(form) => form.eq_ignore_ascii_case(text),
        Err(_) => false,
    }
}

/// One step of a trace as the extraction reads it (Trace format, Events).
struct Step {
    position: Vec<u64>,
    /// Whether the event's kind is `fact`, as every step that records an answer is.
    fact: bool,
    code: String,
    outcome: Option<String>,
    params: Vec<(String, Json)>,
}

/// The step that `record`, from RS to LF, holds, or `None` for a record that isn't an event
/// object.
fn read_step(record: &[u8], depth: u32) -> Option<Step> {
    let [RS, text @ .., LF] = record else {
        return None;
    };
    let Ok(Json::Object(members)) = json::read(text, depth) else {
        return None;
    };
    let position = counts(member(&members, "pos"))?;
    // A minor version may add codes, outcomes and parameters (Trace format, Versions), so only
    // the events that the extraction reads must have the shapes it reads.
    let code = match member(&members, "code") {
        Some(Json::String(code)) if is_read(code) => code.clone(),
        _ => String::new(),
    };
    let outcome = match member(&members, "outcome") {
        Some(Json::String(outcome)) => Some(outcome.clone()),
        Some(_) if !code.is_empty() => return None,
        _ => None,
    };
    let params = match member(&members, "params") {
        Some(Json::Object(params)) => params.clone(),
        Some(_) if !code.is_empty() => return None,
        _ => Vec::new(),
    };
    let fact = member(&members, "kind") == Some(&Json::String("fact".to_owned()));
    Some(Step {
        position,
        fact,
        code,
        outcome,
        params,
    })
}

/// Whether the extraction reads events of `code`: the root event and the steps that record an
/// answer.
fn is_read(code: &str) -> bool {
    matches!(
        code,
        "trace" | "dmarc.suffix" | "dns.txt" | "dns.a" | "dns.aaaa" | "dns.mx" | "dns.ptr"
    )
}

/// What the extraction of a snapshot has read so far (TRC-008).
struct Extraction {
    /// The number of events other than the root event.
    others: u64,
    /// Whether the root event says the level is `full`, the trace wasn't cut short, and the
    /// trace holds as many other events as the root counts (Trace format, The root event).
    complete: bool,
    /// Whether a step reached a limit, so the trace lacks what the resolver gave.
    limited: bool,
    /// Whether every step that read a question recorded the same answer (DNS-007).
    consistent: bool,
    /// Each answer with the position of its step. The first step in the tree gives it, so the
    /// snapshot doesn't depend on the order in which the events went out (TRC-008).
    answers: BTreeMap<AnswerKey, (Vec<u64>, SnapshotAnswer)>,
    suffixes: BTreeMap<Vec<u8>, (Vec<u64>, SnapshotSuffix)>,
}

impl Extraction {
    /// Reads one step: the root event, a step that records a DNS or public suffix answer, or
    /// any other step, which gives nothing (Trace codes, `dns.*` and `dmarc.suffix`).
    fn add(&mut self, step: &Step) -> Result<(), DocumentError> {
        let record_type = match step.code.as_str() {
            "trace" if step.position.is_empty() => {
                // Trace format, The root event: a root that doesn't say it is whole isn't.
                let whole = member(&step.params, "cut_short") == Some(&Json::Bool(false));
                let events = match member(&step.params, "events") {
                    Some(events) => count(events),
                    None => None,
                };
                let all = events == Some(self.others);
                self.complete = keyword(&step.params, "level")? == "full" && whole && all;
                return Ok(());
            }
            "dmarc.suffix" if step.fact => {
                // Completeness comes before shapes, so a limit counts before the step is checked.
                self.limited |= member(&step.params, "limit").is_some();
                let suffix = suffix_step(step.outcome.as_deref(), &step.params)?;
                let key = suffix.name.bytes.to_ascii_lowercase();
                let earlier = match self.suffixes.get(&key) {
                    Some((position, held)) => {
                        self.consistent &= held.result == suffix.result;
                        *position <= step.position
                    }
                    None => false,
                };
                if !earlier {
                    self.suffixes.insert(key, (step.position.clone(), suffix));
                }
                return Ok(());
            }
            "dns.txt" => QuestionType::Txt,
            "dns.a" => QuestionType::A,
            "dns.aaaa" => QuestionType::Aaaa,
            "dns.mx" => QuestionType::Mx,
            "dns.ptr" => QuestionType::Ptr,
            "dmarc.suffix" => return Err(invalid("kind")),
            _ => return Ok(()),
        };
        if !step.fact {
            return Err(invalid("kind"));
        }
        self.limited |= member(&step.params, "limit").is_some();
        let answer = answer_step(record_type, step.outcome.as_deref(), &step.params)?;
        let key = (
            answer.name.bytes.to_ascii_lowercase(),
            keyword_of(record_type),
        );
        let earlier = match self.answers.get(&key) {
            Some((position, held)) => {
                self.consistent &= held.result == answer.result;
                *position <= step.position
            }
            None => false,
        };
        if !earlier {
            self.answers.insert(key, (step.position.clone(), answer));
        }
        Ok(())
    }
}

/// The answer that a `dns.*` step records: `name`, the outcome, and the records, description
/// or nothing that the outcome calls for (Trace codes, DNS steps).
fn answer_step(
    record_type: QuestionType,
    outcome: Option<&str>,
    params: &[(String, Json)],
) -> Result<SnapshotAnswer, DocumentError> {
    let name = data(params, "name")?;
    if !in_lookup_form(&name) {
        return Err(invalid("name"));
    }
    // A parameter that the outcome doesn't call for makes the step malformed, as in parse.
    if outcome != Some("tempfail") {
        absent(params, "description")?;
    }
    if outcome != Some("records") || record_type == QuestionType::Mx {
        absent(params, "records")?;
    }
    if outcome != Some("records") || record_type != QuestionType::Mx {
        absent(params, "preferences")?;
        absent(params, "exchanges")?;
    }
    // Trace codes, DNS steps: `limit` is a keyword, only with `tempfail`, which then has no
    // description that went over the limit.
    match (member(params, "limit"), outcome) {
        (None, _) => {}
        (Some(Json::String(_)), Some("tempfail")) => absent(params, "description")?,
        _ => return Err(invalid("limit")),
    }
    let result = match (outcome, record_type) {
        (Some("records"), QuestionType::Mx) => StoredResult::Records(mx_step(params)?),
        (Some("records"), _) => {
            StoredResult::Records(read_records(record_type, list(params, "records")?)?)
        }
        (Some("nxdomain"), _) => StoredResult::NameNotFound,
        (Some("nodata"), _) => StoredResult::NoRecords,
        (Some("tempfail"), _) => {
            StoredResult::TemporaryFailure(optional_data(params, "description")?)
        }
        _ => return Err(invalid("outcome")),
    };
    Ok(SnapshotAnswer {
        record_type,
        name,
        result,
    })
}

/// The records of a `dns.mx` step: the n-th preference and the n-th exchange form the n-th
/// record (Trace codes, `dns.mx`).
fn mx_step(params: &[(String, Json)]) -> Result<Vec<StoredRecord>, DocumentError> {
    let preferences = list(params, "preferences")?;
    let exchanges = list(params, "exchanges")?;
    if preferences.is_empty() || preferences.len() != exchanges.len() {
        return Err(invalid("exchanges"));
    }
    let mut records = Vec::with_capacity(exchanges.len());
    for (preference, exchange) in preferences.iter().zip(exchanges) {
        let Some(preference) = count(preference) else {
            return Err(invalid("preferences"));
        };
        let Ok(preference) = u16::try_from(preference) else {
            return Err(invalid("preferences"));
        };
        let exchange = data_value(exchange, "exchanges")?;
        records.push(StoredRecord::Mx {
            preference,
            exchange,
        });
    }
    Ok(records)
}

/// The suffix answer that a `dmarc.suffix` step records: `domain`, the outcome, and `labels`
/// and `list` or `description` (Trace codes, `dmarc.suffix`). The list is a data value in the
/// step and a string in a snapshot, so it must be text that I-JSON can hold.
fn suffix_step(
    outcome: Option<&str>,
    params: &[(String, Json)],
) -> Result<SnapshotSuffix, DocumentError> {
    let name = data(params, "domain")?;
    if !in_lookup_form(&name) {
        return Err(invalid("domain"));
    }
    let result = match outcome {
        Some("suffix") => {
            absent(params, "description")?;
            absent(params, "limit")?;
            let labels = suffix_labels(params, &name)?;
            let organizational = data(params, "organizational")?;
            if !organizational_of(&name.bytes, labels).eq_ignore_ascii_case(&organizational.bytes) {
                return Err(invalid("organizational"));
            }
            let list = match optional_data(params, "list")? {
                Some(list) => match json_text(&list.bytes) {
                    Some(text) => Some(text.to_owned()),
                    None => return Err(invalid("list")),
                },
                None => None,
            };
            StoredSuffix::Suffix { labels, list }
        }
        Some("unavailable") => {
            absent(params, "labels")?;
            absent(params, "list")?;
            absent(params, "organizational")?;
            // `limit` says the description was left out, so the two don't go together.
            if member(params, "limit").is_some() {
                absent(params, "description")?;
            }
            StoredSuffix::Unavailable(optional_data(params, "description")?)
        }
        _ => return Err(invalid("outcome")),
    };
    Ok(SnapshotSuffix { name, result })
}

/// The organizational domain of `domain` when its public suffix has `labels` labels: its last
/// `labels` + 1 labels, or the whole domain when it has no more labels (RFC 7489 §3.2).
fn organizational_of(domain: &[u8], labels: u8) -> &[u8] {
    let mut kept = 0;
    let mut start = domain.len();
    while start > 0 {
        if domain.get(start - 1) == Some(&b'.') {
            kept += 1;
            if kept > labels {
                break;
            }
        }
        start -= 1;
    }
    match domain.get(start..) {
        Some(tail) => tail,
        None => domain,
    }
}

/// The answer that a resolver gives for a stored result: the bytes of each data value, without
/// the parties, which the check records itself (DNS-002, DNS-006).
fn public_answer(result: StoredResult) -> Answer {
    match result {
        StoredResult::Records(records) => {
            let mut answer = Vec::with_capacity(records.len());
            for record in records {
                answer.push(public_record(record));
            }
            Answer::Records(answer)
        }
        StoredResult::NameNotFound => Answer::NameNotFound,
        StoredResult::NoRecords => Answer::NoRecords,
        StoredResult::TemporaryFailure(description) => {
            Answer::TemporaryFailure(bytes_of(description))
        }
    }
}

/// The record that a resolver gives for a stored record.
fn public_record(record: StoredRecord) -> Record {
    match record {
        StoredRecord::Txt(strings) => {
            let mut bytes = Vec::with_capacity(strings.len());
            for string in strings {
                bytes.push(string.bytes);
            }
            Record::Txt(bytes)
        }
        StoredRecord::A(address) => Record::A(address),
        StoredRecord::Aaaa(address) => Record::Aaaa(address),
        StoredRecord::Mx {
            preference,
            exchange,
        } => Record::Mx {
            preference,
            exchange: exchange.bytes,
        },
        StoredRecord::Ptr(name) => Record::Ptr(name.bytes),
    }
}

/// The suffix answer that a resolver gives for a stored one (DMC-010, DMC-011).
fn public_suffix(result: StoredSuffix) -> SuffixAnswer {
    match result {
        StoredSuffix::Suffix { labels, list } => SuffixAnswer::Suffix { labels, list },
        StoredSuffix::Unavailable(description) => SuffixAnswer::Unavailable(bytes_of(description)),
    }
}

/// The bytes of a description, if there is one.
fn bytes_of(description: Option<Data>) -> Option<Vec<u8>> {
    match description {
        Some(description) => Some(description.bytes),
        None => None,
    }
}

/// Appends the answers to `out`, separated by commas, each with its members in the order of
/// Trace format, Snapshots.
fn write_answers(answers: &[SnapshotAnswer], out: &mut Vec<u8>) {
    for (index, answer) in answers.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"type":""#);
        out.extend_from_slice(keyword_of(answer.record_type).as_bytes());
        out.extend_from_slice(br#"","name":"#);
        answer.name.write_json(out);
        match &answer.result {
            StoredResult::Records(records) => {
                out.extend_from_slice(br#","result":"records","records":["#);
                write_records(records, out);
                out.push(b']');
            }
            StoredResult::NameNotFound => out.extend_from_slice(br#","result":"nxdomain""#),
            StoredResult::NoRecords => out.extend_from_slice(br#","result":"nodata""#),
            StoredResult::TemporaryFailure(description) => {
                out.extend_from_slice(br#","result":"tempfail""#);
                write_description(description.as_ref(), out);
            }
        }
        out.push(b'}');
    }
}

/// Appends the records of an answer to `out`, separated by commas, each in the shape of its
/// type (DNS-006).
fn write_records(records: &[StoredRecord], out: &mut Vec<u8>) {
    for (index, record) in records.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        match record {
            StoredRecord::Txt(strings) => write_txt(strings, out),
            // Trace format, Values: a dotted quad, or the text form of RFC 5952 §4, which the
            // Display of Ipv6Addr writes.
            StoredRecord::A(address) => json::write_string(&address.to_string(), out),
            StoredRecord::Aaaa(address) => json::write_string(&address.to_string(), out),
            StoredRecord::Mx {
                preference,
                exchange,
            } => {
                out.extend_from_slice(br#"{"preference":"#);
                out.extend_from_slice(preference.to_string().as_bytes());
                out.extend_from_slice(br#","exchange":"#);
                exchange.write_json(out);
                out.push(b'}');
            }
            StoredRecord::Ptr(name) => name.write_json(out),
        }
    }
}

/// Appends the strings of a TXT record to `out` as a list of data values, not joined (DNS-006).
fn write_txt(strings: &[Data], out: &mut Vec<u8>) {
    out.push(b'[');
    for (index, string) in strings.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        string.write_json(out);
    }
    out.push(b']');
}

/// Appends the suffix answers to `out`, separated by commas, each with its members in the order
/// of Trace format, Snapshots.
fn write_suffixes(suffixes: &[SnapshotSuffix], out: &mut Vec<u8>) {
    for (index, suffix) in suffixes.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"name":"#);
        suffix.name.write_json(out);
        match &suffix.result {
            StoredSuffix::Suffix { labels, list } => {
                out.extend_from_slice(br#","result":"suffix","labels":"#);
                out.extend_from_slice(labels.to_string().as_bytes());
                if let Some(list) = list {
                    out.extend_from_slice(br#","list":"#);
                    json::write_string(list, out);
                }
            }
            StoredSuffix::Unavailable(description) => {
                out.extend_from_slice(br#","result":"unavailable""#);
                write_description(description.as_ref(), out);
            }
        }
        out.push(b'}');
    }
}

/// Appends the member `description` to `out` when there is one.
fn write_description(description: Option<&Data>, out: &mut Vec<u8>) {
    if let Some(description) = description {
        out.extend_from_slice(br#","description":"#);
        description.write_json(out);
    }
}

/// The offset of the value of a JSON text: the first octet after the white space of RFC 8259
/// §2.
fn value_start(bytes: &[u8]) -> usize {
    let mut index = 0;
    while let Some(b' ' | b'\t' | b'\n' | b'\r') = bytes.get(index) {
        index += 1;
    }
    index
}

/// A member that is missing or of the wrong shape.
fn invalid(member: &str) -> DocumentError {
    let member = member.to_owned();
    DocumentError::MemberInvalid { member }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::SnapshotResolver;
    use super::{
        DocumentError, Snapshot, SnapshotAnswer, SnapshotSuffix, StoredRecord, StoredResult,
        StoredSuffix, read_document,
    };
    use crate::{
        Answer, Data, DocumentLimits, Limit, LimitsError, ParseError, Parties, Question,
        QuestionId, QuestionType, Record, SuffixAnswer, SuffixQuestion, TraceError,
    };

    /// A snapshot with one TXT answer, nested six levels deep.
    const ONE_TXT: &[u8] = br#"{"v":[1,0],"type":"snapshot","answers":[{"type":"TXT","name":{"text":"void.test","from":["dns"]},"result":"records","records":[[{"text":"v=spf1","from":["dns"]}]]}]}"#;

    /// Reads `bytes` as a snapshot with the default document limits.
    fn read(bytes: &[u8]) -> Result<Vec<(String, crate::json::Json)>, DocumentError> {
        read_document(bytes, &DocumentLimits::default(), "snapshot")
    }

    /// PAR-004: the limits are checked before the bytes (API-900).
    #[test]
    fn api_900_limits_are_checked_first() {
        let limits = DocumentLimits {
            document_size: 0,
            ..DocumentLimits::default()
        };
        let out_of_range = LimitsError::OutOfRange {
            limit: Limit::DocumentSize,
        };
        let error = DocumentError::LimitsInvalid(out_of_range);
        assert_eq!(
            read_document(b"{}", &limits, "snapshot"),
            Err(error.clone())
        );
        assert_eq!(error.code(), "document.limits_invalid");
    }

    /// SAF-004: a document over `document_size` (API-901).
    #[test]
    fn api_901_a_document_over_document_size_is_refused() {
        let limits = DocumentLimits {
            document_size: 100,
            ..DocumentLimits::default()
        };
        let mut bytes = br#"{"v":[1,0],"type":"snapshot"}"#.to_vec();
        bytes.resize(200, b' ');
        let error = DocumentError::TooLarge {
            limit: Limit::DocumentSize,
        };
        assert_eq!(read_document(&bytes, &limits, "snapshot"), Err(error));
    }

    /// RFC 8259 §2 and PAR-001: bytes that aren't one JSON text (API-902).
    #[test]
    fn api_902_syntax_errors_name_the_rule_and_offset() {
        let error = DocumentError::Syntax(ParseError {
            rule: "JSON-text".to_owned(),
            offset: 11,
            input: "snapshot".to_owned(),
            limit: None,
        });
        assert_eq!(read(br#"{"v":[1,0],"#), Err(error.clone()));
        assert_eq!(error.code(), "document.syntax");
        let text = error.to_string();
        assert!(text.starts_with("document.syntax"));
        assert!(text.contains("JSON-text") && text.contains("11"));
    }

    /// PAR-005: a document nested deeper than `document_depth` (API-903).
    #[test]
    fn api_903_a_document_deeper_than_document_depth_is_refused() {
        let limits = DocumentLimits {
            document_depth: 3,
            ..DocumentLimits::default()
        };
        assert_eq!(
            read_document(ONE_TXT, &limits, "snapshot"),
            Err(DocumentError::TooDeep)
        );
        assert!(read(ONE_TXT).is_ok());
    }

    /// TRC-007: a major version other than 1 (RES-027).
    #[test]
    fn res_027_a_major_version_other_than_1_is_refused() {
        let error = DocumentError::VersionUnknown { major: 2 };
        assert_eq!(
            read(br#"{"v":[2,0],"type":"snapshot"}"#),
            Err(error.clone())
        );
        assert_eq!(read(br#"{"v":[2],"type":"snapshot"}"#), Err(error.clone()));
        assert!(error.to_string().contains("major version 2"));
    }

    /// DNS-004 and TRC-007: a document that isn't an object, and `v` or `type` missing or of the
    /// wrong shape (API-904).
    #[test]
    fn api_904_the_object_and_its_v_and_type_are_checked() {
        let not_object = DocumentError::Syntax(ParseError {
            rule: "object".to_owned(),
            offset: 1,
            input: "snapshot".to_owned(),
            limit: None,
        });
        assert_eq!(read(b" []"), Err(not_object));
        let version = DocumentError::MemberInvalid {
            member: "v".to_owned(),
        };
        assert_eq!(read(br#"{"type":"snapshot"}"#), Err(version.clone()));
        assert_eq!(read(br#"{"v":[1],"type":"snapshot"}"#), Err(version));
        let kind = DocumentError::MemberInvalid {
            member: "type".to_owned(),
        };
        assert_eq!(read(br#"{"v":[1,0]}"#), Err(kind));
    }

    /// DNS-004: a document of another type (API-905).
    #[test]
    fn api_905_a_document_of_another_type_is_refused() {
        let error = read(br#"{"v":[1,0],"type":"case"}"#);
        assert_eq!(error, Err(DocumentError::TypeMismatch));
    }

    /// A data value of `text` from DNS, as JSON.
    fn json(text: &str) -> String {
        format!(r#"{{"text":"{text}","from":["dns"]}}"#)
    }

    /// A data value of `text` from DNS.
    fn dns(text: &str) -> Data {
        let from = Parties {
            caller: false,
            dns: true,
            sender: false,
        };
        let bytes = text.as_bytes().to_vec();
        Data { bytes, from }
    }

    /// The snapshot of `answers` and `suffixes`, each a list of JSON objects.
    fn snapshot(answers: &str, suffixes: &str) -> Result<Snapshot, DocumentError> {
        let text = format!(
            r#"{{"v":[1,0],"type":"snapshot","answers":[{answers}],"suffixes":[{suffixes}]}}"#
        );
        Snapshot::parse(text.as_bytes(), &DocumentLimits::default())
    }

    /// An answer of `kind` for `name` with the members that follow its name.
    fn answer(kind: &str, name: &str, rest: &str) -> String {
        format!(r#"{{"type":"{kind}","name":{},{rest}}}"#, json(name))
    }

    /// A `document.member_invalid` naming `member`.
    fn invalid(member: &str) -> DocumentError {
        let member = member.to_owned();
        DocumentError::MemberInvalid { member }
    }

    /// DNS-004, DNS-006 and DMC-011: every type and result of an answer, both results of a
    /// suffix answer, and an unknown member (API-912).
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one snapshot with every shape, and its checks"
    )]
    fn api_912_every_shape_of_answer_is_read() {
        let txt = format!(
            r#""result":"records","records":[[{}],[{},{}]]"#,
            json("a"),
            json("b"),
            json("c")
        );
        let answers = [
            answer(
                "PTR",
                "3.2.0.192.in-addr.arpa",
                &format!(r#""result":"records","records":[{}]"#, json("mx.void.test")),
            ),
            answer(
                "A",
                "a.void.test",
                r#""result":"records","records":["192.0.2.1"]"#,
            ),
            answer(
                "AAAA",
                "a.void.test",
                r#""result":"records","records":["2001:db8::1"]"#,
            ),
            answer(
                "MX",
                "a.void.test",
                &format!(
                    r#""result":"records","records":[{{"preference":10,"exchange":{}}}]"#,
                    json("mx.void.test")
                ),
            ),
            answer("TXT", "a.void.test", &txt),
            answer("TXT", "b.void.test", r#""result":"nxdomain""#),
            answer("TXT", "c.void.test", r#""result":"nodata","note":1"#),
            answer(
                "TXT",
                "d.void.test",
                &format!(r#""result":"tempfail","description":{}"#, json("timeout")),
            ),
        ];
        let suffixes = [
            format!(
                r#"{{"name":{},"result":"suffix","labels":2,"list":"test-1"}}"#,
                json("a.b.void.test")
            ),
            format!(
                r#"{{"name":{},"result":"unavailable","description":{}}}"#,
                json("c.void.test"),
                json("no list")
            ),
        ];
        let parsed = snapshot(&answers.join(","), &suffixes.join(",")).unwrap();
        assert_eq!(parsed.answers.len(), 8);
        let ptr = StoredResult::Records(vec![StoredRecord::Ptr(dns("mx.void.test"))]);
        assert_eq!(parsed.answers[0].name, dns("3.2.0.192.in-addr.arpa"));
        assert_eq!(
            (parsed.answers[0].record_type, &parsed.answers[0].result),
            (QuestionType::Ptr, &ptr)
        );
        let a_records = StoredResult::Records(vec![StoredRecord::A("192.0.2.1".parse().unwrap())]);
        assert_eq!(
            (parsed.answers[1].record_type, &parsed.answers[1].result),
            (QuestionType::A, &a_records)
        );
        let aaaa = StoredResult::Records(vec![StoredRecord::Aaaa("2001:db8::1".parse().unwrap())]);
        assert_eq!(
            (parsed.answers[2].record_type, &parsed.answers[2].result),
            (QuestionType::Aaaa, &aaaa)
        );
        assert_eq!(parsed.answers[5].result, StoredResult::NameNotFound);
        assert_eq!(parsed.answers[6].result, StoredResult::NoRecords);
        let txt = SnapshotAnswer {
            record_type: QuestionType::Txt,
            name: dns("a.void.test"),
            result: StoredResult::Records(vec![
                StoredRecord::Txt(vec![dns("a")]),
                StoredRecord::Txt(vec![dns("b"), dns("c")]),
            ]),
        };
        assert_eq!(parsed.answers[4], txt);
        let mx = StoredRecord::Mx {
            preference: 10,
            exchange: dns("mx.void.test"),
        };
        assert_eq!(parsed.answers[3].result, StoredResult::Records(vec![mx]));
        let failure = StoredResult::TemporaryFailure(Some(dns("timeout")));
        assert_eq!(parsed.answers[7].result, failure);
        let suffix = SnapshotSuffix {
            name: dns("a.b.void.test"),
            result: StoredSuffix::Suffix {
                labels: 2,
                list: Some("test-1".to_owned()),
            },
        };
        assert_eq!(
            parsed.suffixes,
            [
                suffix,
                SnapshotSuffix {
                    name: dns("c.void.test"),
                    result: StoredSuffix::Unavailable(Some(dns("no list"))),
                }
            ]
        );
    }

    /// DMC-011 and DNS-006: a suffix of 0 labels, and a TXT string of 256 octets (API-906).
    #[test]
    fn api_906_members_out_of_range_are_refused() {
        for labels in [0, 3] {
            let name = json("void.test");
            let suffix = format!(r#"{{"name":{name},"result":"suffix","labels":{labels}}}"#);
            assert_eq!(snapshot("", &suffix), Err(invalid("labels")));
        }
        let long = "a".repeat(256);
        let rest = format!(r#""result":"records","records":[[{}]]"#, json(&long));
        assert_eq!(
            snapshot(&answer("TXT", "void.test", &rest), ""),
            Err(invalid("records"))
        );
    }

    /// DNS-004: answers and suffix answers out of order, and one type and name twice, also when
    /// only the case of a letter differs (API-907).
    #[test]
    fn api_907_answers_in_order_once_each() {
        let b_answer = answer("TXT", "b.void.test", r#""result":"nodata""#);
        let a_answer = answer("TXT", "a.void.test", r#""result":"nodata""#);
        assert_eq!(
            snapshot(&format!("{b_answer},{a_answer}"), ""),
            Err(DocumentError::Order)
        );
        assert_eq!(
            snapshot(&format!("{a_answer},{a_answer}"), ""),
            Err(DocumentError::Order)
        );
        let b_answer = format!(
            r#"{{"name":{},"result":"unavailable"}}"#,
            json("b.void.test")
        );
        let a_answer = format!(
            r#"{{"name":{},"result":"unavailable"}}"#,
            json("a.void.test")
        );
        let upper = format!(
            r#"{{"name":{},"result":"unavailable"}}"#,
            json("A.void.test")
        );
        assert_eq!(
            snapshot("", &format!("{b_answer},{a_answer}")),
            Err(DocumentError::Order)
        );
        assert_eq!(
            snapshot("", &format!("{upper},{a_answer}")),
            Err(DocumentError::Order)
        );
    }

    /// DNS-008 and RFC 1035 §2.3.4: a name with a label of 64 octets (API-908).
    #[test]
    fn api_908_names_are_in_lookup_form() {
        let name = format!("{}.void.test", "a".repeat(64));
        let rest = r#""result":"nodata""#;
        assert_eq!(
            snapshot(&answer("TXT", &name, rest), ""),
            Err(invalid("name"))
        );
    }

    /// A snapshot in the fixed form of Trace format, Bytes, with every shape of answer, the TXT
    /// record of RES-025, and both results of a suffix answer.
    pub(crate) const FIXED: &str = concat!(
        r#"{"v":[1,1],"type":"snapshot","answers":["#,
        r#"{"type":"PTR","name":{"text":"3.2.0.192.in-addr.arpa","from":["sender"]},"result":"records","records":[{"text":"mx.void.test","from":["dns"]}]},"#,
        r#"{"type":"A","name":{"text":"a.void.test","from":["dns"]},"result":"records","records":["192.0.2.1"]},"#,
        r#"{"type":"AAAA","name":{"text":"a.void.test","from":["dns"]},"result":"records","records":["2001:db8::1"]},"#,
        r#"{"type":"MX","name":{"text":"a.void.test","from":["dns"]},"result":"records","records":[{"preference":10,"exchange":{"text":"mx.void.test","from":["dns"]}}]},"#,
        r#"{"type":"TXT","name":{"text":"a.void.test","from":["caller","sender"]},"result":"records","records":[[{"text":"v=DKIM1; k=ed25519;","from":["dns"]},{"base64url":"-_8","from":["dns"]}]]},"#,
        r#"{"type":"TXT","name":{"text":"b.void.test","from":["dns"]},"result":"nxdomain"},"#,
        r#"{"type":"TXT","name":{"text":"c.void.test","from":["dns"]},"result":"nodata"},"#,
        r#"{"type":"TXT","name":{"text":"d.void.test","from":["dns"]},"result":"tempfail","description":{"text":"timeout","from":["dns"]}}"#,
        r#"],"suffixes":["#,
        r#"{"name":{"text":"a.b.void.test","from":["sender"]},"result":"suffix","labels":2,"list":"test-1"},"#,
        r#"{"name":{"text":"c.void.test","from":["sender"]},"result":"unavailable","description":{"text":"no list","from":["caller"]}}"#,
        r#"]}"#,
    );

    /// The bytes that the snapshot of `text` writes.
    fn written(text: &str) -> String {
        let parsed = Snapshot::parse(text.as_bytes(), &DocumentLimits::default()).unwrap();
        String::from_utf8(parsed.to_bytes()).unwrap()
    }

    /// DNS-006: the strings of a TXT record stay apart, and the bytes FB FF, which aren't text,
    /// go into the snapshot as base64url (RES-025). This is the snapshot half of that scenario.
    #[test]
    fn res_025_txt_strings_are_written_apart() {
        let strings = vec![
            dns("v=DKIM1; k=ed25519;"),
            Data {
                bytes: vec![0xFB, 0xFF],
                ..dns("")
            },
        ];
        let snapshot = Snapshot {
            answers: vec![SnapshotAnswer {
                record_type: QuestionType::Txt,
                name: dns("void.test"),
                result: StoredResult::Records(vec![StoredRecord::Txt(strings)]),
            }],
            suffixes: Vec::new(),
            zone: false,
        };
        let record = r#""records":[[{"text":"v=DKIM1; k=ed25519;","from":["dns"]},{"base64url":"-_8","from":["dns"]}]]"#;
        let written = String::from_utf8(snapshot.to_bytes()).unwrap();
        assert!(written.contains(record), "{written}");
    }

    /// DNS-004 and TRC-007: a snapshot writes back in the fixed form, whatever form it was read
    /// in (RES-029).
    #[test]
    fn res_029_snapshots_write_the_fixed_form() {
        assert_eq!(written(FIXED), FIXED);
        let loose = FIXED
            .replacen(
                r#"{"type":"A","name":{"text":"a.void.test","from":["dns"]},"#,
                r#"{ "name" : {"from":["dns"], "base64url":"YS52b2lkLnRlc3Q"}, "type":"A","#,
                1,
            )
            .replacen(
                r#""from":["caller","sender"]"#,
                r#""from":["sender","caller"]"#,
                1,
            )
            .replacen(r#""suffixes":["#, "\n  \"suffixes\" : [ ", 1);
        assert_ne!(loose, FIXED);
        assert_eq!(written(&loose), FIXED);
        let again = Snapshot::parse(FIXED.as_bytes(), &DocumentLimits::default()).unwrap();
        assert_eq!(
            Snapshot::parse(&again.to_bytes(), &DocumentLimits::default()),
            Ok(again)
        );
    }

    /// The resolver of the snapshot `FIXED`.
    fn resolver() -> SnapshotResolver {
        let snapshot = Snapshot::parse(FIXED.as_bytes(), &DocumentLimits::default()).unwrap();
        SnapshotResolver::new(snapshot)
    }

    /// The answer of `resolver` to the question of `record_type` for `name`.
    fn ask(resolver: &SnapshotResolver, record_type: QuestionType, name: &str) -> Answer {
        let question = Question {
            id: QuestionId::of(1),
            record_type,
            name: name.as_bytes().to_vec(),
        };
        resolver.answer(&question)
    }

    /// The answer of `resolver` to the public suffix question for `domain`.
    fn ask_suffix(resolver: &SnapshotResolver, domain: &str) -> SuffixAnswer {
        let question = SuffixQuestion {
            id: QuestionId::of(2),
            domain: domain.as_bytes().to_vec(),
        };
        resolver.answer_suffix(&question)
    }

    /// DNS-004, DNS-006, DNS-009, DMC-011 and RFC 4343 §2: the resolver gives the answers that
    /// the snapshot holds, matches names without regard to case, and says when it holds none
    /// (RES-042; the resolver halves of RES-022, RES-023 and RES-041).
    #[test]
    fn res_042_the_resolver_answers_from_the_snapshot() {
        let resolver = resolver();
        let ptr = Answer::Records(vec![Record::Ptr(b"mx.void.test".to_vec())]);
        assert_eq!(
            ask(&resolver, QuestionType::Ptr, "3.2.0.192.in-addr.arpa"),
            ptr
        );
        let a_records = Answer::Records(vec![Record::A("192.0.2.1".parse().unwrap())]);
        assert_eq!(ask(&resolver, QuestionType::A, "A.VOID.TEST"), a_records);
        let aaaa = Answer::Records(vec![Record::Aaaa("2001:db8::1".parse().unwrap())]);
        assert_eq!(ask(&resolver, QuestionType::Aaaa, "a.void.test"), aaaa);
        let mx = Answer::Records(vec![Record::Mx {
            preference: 10,
            exchange: b"mx.void.test".to_vec(),
        }]);
        assert_eq!(ask(&resolver, QuestionType::Mx, "a.void.test"), mx);
        let strings = vec![b"v=DKIM1; k=ed25519;".to_vec(), vec![0xFB, 0xFF]];
        let txt = Answer::Records(vec![Record::Txt(strings)]);
        assert_eq!(ask(&resolver, QuestionType::Txt, "a.void.test"), txt);
        assert_eq!(
            ask(&resolver, QuestionType::Txt, "b.void.test"),
            Answer::NameNotFound
        );
        assert_eq!(
            ask(&resolver, QuestionType::Txt, "c.void.test"),
            Answer::NoRecords
        );
        let timeout = Answer::TemporaryFailure(Some(b"timeout".to_vec()));
        assert_eq!(ask(&resolver, QuestionType::Txt, "d.void.test"), timeout);
        let lacked = b"the snapshot holds no answer to this question".to_vec();
        let missing = Answer::TemporaryFailure(Some(lacked));
        assert_eq!(ask(&resolver, QuestionType::Txt, "e.void.test"), missing);
        let suffix = SuffixAnswer::Suffix {
            labels: 2,
            list: Some("test-1".to_owned()),
        };
        assert_eq!(ask_suffix(&resolver, "A.B.VOID.TEST"), suffix);
        let held = SuffixAnswer::Unavailable(Some(b"no list".to_vec()));
        assert_eq!(ask_suffix(&resolver, "c.void.test"), held);
        let lacked = b"the snapshot holds no public suffix answer for this domain".to_vec();
        let missing = SuffixAnswer::Unavailable(Some(lacked));
        assert_eq!(ask_suffix(&resolver, "e.void.test"), missing);
    }

    /// A snapshot whose `zone` is true, with one TXT record for `sel._domainkey.void.test`.
    const ZONE: &str = r#"{"v":[1,1],"type":"snapshot","zone":true,"answers":[{"type":"TXT","name":{"text":"sel._domainkey.void.test","from":["dns"]},"result":"records","records":[[{"text":"v=DKIM1","from":["dns"]}]]}]}"#;

    /// ADR 0070: `zone` is a boolean, and a snapshot whose `zone` is true holds only answers
    /// with records (API-915).
    #[test]
    fn api_915_a_zone_snapshot_holds_only_records() {
        let limits = DocumentLimits::default();
        let yes = ZONE.replacen(r#""zone":true"#, r#""zone":"yes""#, 1);
        assert_eq!(
            Snapshot::parse(yes.as_bytes(), &limits),
            Err(invalid("zone"))
        );
        let gone = answer("TXT", "void.test", r#""result":"nxdomain""#);
        let text = format!(r#"{{"v":[1,1],"type":"snapshot","zone":true,"answers":[{gone}]}}"#);
        assert_eq!(
            Snapshot::parse(text.as_bytes(), &limits),
            Err(invalid("result"))
        );
    }

    /// DNS-010, RFC 8020 §2, RFC 4343 §2 and ADR 0070: a snapshot whose `zone` is true answers
    /// a question it lacks as complete zone data (RES-046).
    #[test]
    fn res_046_a_zone_snapshot_answers_as_complete_zone_data() {
        let snapshot = Snapshot::parse(ZONE.as_bytes(), &DocumentLimits::default()).unwrap();
        let resolver = SnapshotResolver::new(snapshot);
        let key = Answer::Records(vec![Record::Txt(vec![b"v=DKIM1".to_vec()])]);
        let selector = "sel._domainkey.void.test";
        assert_eq!(ask(&resolver, QuestionType::Txt, selector), key);
        assert_eq!(ask(&resolver, QuestionType::A, selector), Answer::NoRecords);
        for name in ["_DomainKey.void.test", "void.test"] {
            let answer = ask(&resolver, QuestionType::Txt, name);
            assert_eq!(answer, Answer::NoRecords, "{name}");
        }
        for name in [
            "other.void.test",
            "domainkey.void.test",
            "x.sel._domainkey.void.test",
        ] {
            let answer = ask(&resolver, QuestionType::Txt, name);
            assert_eq!(answer, Answer::NameNotFound, "{name}");
        }
        let lacked = b"the snapshot holds no public suffix answer for this domain".to_vec();
        assert_eq!(
            ask_suffix(&resolver, "void.test"),
            SuffixAnswer::Unavailable(Some(lacked))
        );
    }

    /// DNS-004, TRC-007 and ADR 0070: `zone` writes back right after `type` and only when it is
    /// true (RES-047).
    #[test]
    fn res_047_zone_writes_back_after_type_and_only_when_true() {
        let limits = DocumentLimits::default();
        let without = ZONE.replacen(r#""zone":true,"#, "", 1);
        let late = format!(r#"{},"zone":true}}"#, without.strip_suffix('}').unwrap());
        assert_eq!(written(&late), ZONE);
        let zone = Snapshot::parse(ZONE.as_bytes(), &limits).unwrap();
        assert_eq!(Snapshot::parse(&zone.to_bytes(), &limits), Ok(zone));
        let off = ZONE.replacen(r#""zone":true"#, r#""zone":false"#, 1);
        assert_eq!(written(&off), without);
        let snapshot = Snapshot::parse(off.as_bytes(), &limits).unwrap();
        let resolver = SnapshotResolver::new(snapshot);
        let lacked = b"the snapshot holds no answer to this question".to_vec();
        assert_eq!(
            ask(&resolver, QuestionType::Txt, "other.void.test"),
            Answer::TemporaryFailure(Some(lacked))
        );
    }

    /// One event of a trace at `pos`, with `code`, and `rest` after the code, as one record.
    fn event(pos: &str, code: &str, rest: &str) -> String {
        format!("\x1e{{\"v\":[1,1],\"pos\":[{pos}],\"kind\":\"fact\",\"code\":\"{code}\"{rest}}}\n")
    }

    /// The root event of a trace at `level`, cut short or not, that counts `events` other events.
    pub(crate) fn root(level: &str, cut_short: bool, events: usize) -> String {
        let params =
            format!(r#","params":{{"level":"{level}","events":{events},"cut_short":{cut_short}}}"#);
        event("", "trace", &params)
    }

    /// The events whose steps record the answers of `FIXED`, each with its own position.
    pub(crate) fn answer_events() -> Vec<String> {
        let steps = [
            (
                "dns.ptr",
                r#","outcome":"records","params":{"name":{"text":"3.2.0.192.in-addr.arpa","from":["sender"]},"records":[{"text":"mx.void.test","from":["dns"]}]}"#,
            ),
            (
                "dns.a",
                r#","outcome":"records","params":{"name":{"text":"a.void.test","from":["dns"]},"records":["192.0.2.1"]}"#,
            ),
            (
                "dns.aaaa",
                r#","outcome":"records","params":{"name":{"text":"a.void.test","from":["dns"]},"records":["2001:db8::1"]}"#,
            ),
            (
                "dns.mx",
                r#","outcome":"records","params":{"name":{"text":"a.void.test","from":["dns"]},"preferences":[10],"exchanges":[{"text":"mx.void.test","from":["dns"]}]}"#,
            ),
            (
                "dns.txt",
                r#","outcome":"records","params":{"name":{"text":"a.void.test","from":["caller","sender"]},"records":[[{"text":"v=DKIM1; k=ed25519;","from":["dns"]},{"base64url":"-_8","from":["dns"]}]]}"#,
            ),
            (
                "dns.txt",
                r#","outcome":"nxdomain","params":{"name":{"text":"b.void.test","from":["dns"]}}"#,
            ),
            (
                "dns.txt",
                r#","outcome":"nodata","params":{"name":{"text":"c.void.test","from":["dns"]}}"#,
            ),
            (
                "dns.txt",
                r#","outcome":"tempfail","params":{"name":{"text":"d.void.test","from":["dns"]},"description":{"text":"timeout","from":["dns"]}}"#,
            ),
            (
                "dns.a",
                r#","outcome":"records","params":{"name":{"text":"A.VOID.TEST","from":["dns"]},"records":["192.0.2.1"]}"#,
            ),
            (
                "dmarc.suffix",
                r#","outcome":"suffix","params":{"domain":{"text":"a.b.void.test","from":["sender"]},"labels":2,"list":{"text":"test-1","from":["caller"]},"organizational":{"text":"b.void.test","from":["sender"]}}"#,
            ),
            (
                "dmarc.suffix",
                r#","outcome":"unavailable","params":{"domain":{"text":"c.void.test","from":["sender"]},"description":{"text":"no list","from":["caller"]}}"#,
            ),
        ];
        let mut events = Vec::new();
        for (index, (code, rest)) in steps.iter().enumerate() {
            events.push(event(&(index + 1).to_string(), code, rest));
        }
        events
    }

    /// The snapshot that `from_trace` extracts from `trace` with the default limits.
    fn extract(trace: &str) -> Result<Snapshot, DocumentError> {
        Snapshot::from_trace(trace.as_bytes(), &DocumentLimits::default())
    }

    /// DNS-004, TRC-008 and DMC-010: every step that records an answer, a second step that read
    /// the same answer, and the events in either order (RES-043; the extraction half of RES-024
    /// and RES-040).
    #[test]
    fn res_043_a_snapshot_comes_from_the_answer_steps() {
        let mut events = answer_events();
        let forward = format!("{}{}", root("full", false, 11), events.concat());
        let snapshot = extract(&forward).unwrap();
        assert_eq!(String::from_utf8(snapshot.to_bytes()).unwrap(), FIXED);
        events.reverse();
        let backward = format!("{}{}", events.concat(), root("full", false, 11));
        assert_eq!(extract(&backward), Ok(snapshot));
    }

    /// DNS-007 and TRC-008: two steps that record different answers to one question, and a step
    /// whose parameters don't have their shapes (RES-044).
    #[test]
    fn res_044_inconsistent_and_malformed_steps_are_refused() {
        let one = event(
            "1",
            "dns.txt",
            r#","outcome":"records","params":{"name":{"text":"a.void.test","from":["dns"]},"records":[[{"text":"x","from":["dns"]}]]}"#,
        );
        let two = event(
            "2",
            "dns.txt",
            r#","outcome":"records","params":{"name":{"text":"a.void.test","from":["dns"]},"records":[[{"text":"y","from":["dns"]}]]}"#,
        );
        let trace = format!("{}{one}{two}", root("full", false, 2));
        assert_eq!(extract(&trace), Err(DocumentError::TraceInconsistent));
        let mx = event(
            "1",
            "dns.mx",
            r#","outcome":"records","params":{"name":{"text":"a.void.test","from":["dns"]},"preferences":[10],"exchanges":[]}"#,
        );
        let head = root("full", false, 1);
        let offset = u64::try_from(head.len()).unwrap();
        let error = DocumentError::TraceInvalid(TraceError::EventMalformed { offset });
        assert_eq!(extract(&format!("{head}{mx}")), Err(error.clone()));
        let steps = [
            event(
                "1",
                "dns.txt",
                r#","outcome":"records","params":{"name":{"text":"a.void.test","from":["dns"]},"records":[[{"text":"x","from":["dns"]}]],"preferences":[1]}"#,
            ),
            event(
                "1",
                "dmarc.suffix",
                r#","outcome":"suffix","params":{"domain":{"text":"a.b.void.test","from":["sender"]},"labels":1,"organizational":{"text":"a.b.void.test","from":["sender"]}}"#,
            ),
            event(
                "1",
                "dns.a",
                r#","outcome":"nodata","params":{"name":{"text":"a.void.test","from":["dns"]}}"#,
            )
            .replace("fact", "hint"),
        ];
        for step in steps {
            assert_eq!(
                extract(&format!("{head}{step}")),
                Err(error.clone()),
                "{step}"
            );
        }
    }

    /// PAR-004 and TRC-007: the limits come first, then the rules of `sort_trace` (API-909,
    /// API-910).
    #[test]
    fn api_909_910_limits_and_the_trace_rules_come_first() {
        let limits = DocumentLimits {
            document_depth: 65,
            ..DocumentLimits::default()
        };
        let limit = Limit::DocumentDepth;
        let error = DocumentError::LimitsInvalid(LimitsError::OutOfRange { limit });
        let first = root("full", false, 1);
        assert_eq!(Snapshot::from_trace(first.as_bytes(), &limits), Err(error));
        let second = event("1", "dns.txt", r#","outcome":"nodata""#);
        let trace = format!("{first}{}", second.trim_start_matches('\x1e'));
        let offset = u64::try_from(first.len()).unwrap();
        let error = DocumentError::TraceInvalid(TraceError::RecordMalformed { offset });
        assert_eq!(extract(&trace), Err(error));
    }

    /// TRC-008 and TRC-005: a trace at the summary level, and one that was cut short (API-911).
    #[test]
    fn api_911_only_a_whole_full_trace_gives_a_snapshot() {
        let events = answer_events().concat();
        let summary = format!("{}{events}", root("summary", false, 11));
        assert_eq!(extract(&summary), Err(DocumentError::TraceIncomplete));
        let cut = format!("{}{events}", root("full", true, 11));
        assert_eq!(extract(&cut), Err(DocumentError::TraceIncomplete));
    }

    /// TRC-005, TRC-008 and SAF-004: a root that counts more events than the trace holds, a step
    /// that reached a limit, an event at another position with the code `trace`, and a malformed
    /// step in a summary trace (RES-045).
    #[test]
    fn res_045_only_a_whole_trace_with_every_answer_gives_a_snapshot() {
        let events = answer_events().concat();
        let short = format!("{}{events}", root("full", false, 12));
        assert_eq!(extract(&short), Err(DocumentError::TraceIncomplete));
        let limited = event(
            "12",
            "dns.txt",
            r#","outcome":"tempfail","params":{"name":{"text":"e.void.test","from":["dns"]},"limit":"answer_size"}"#,
        );
        let with_limit = format!("{}{events}{limited}", root("full", false, 12));
        assert_eq!(extract(&with_limit), Err(DocumentError::TraceIncomplete));
        let full = event(
            "12",
            "trace",
            r#","params":{"level":"full","events":12,"cut_short":false}"#,
        );
        let summary_root = format!("{}{events}{full}", root("summary", false, 12));
        assert_eq!(extract(&summary_root), Err(DocumentError::TraceIncomplete));
        let summary = event(
            "12",
            "trace",
            r#","params":{"level":"summary","events":12,"cut_short":false}"#,
        );
        let full_root = format!("{}{events}{summary}", root("full", false, 12));
        let written = String::from_utf8(extract(&full_root).unwrap().to_bytes()).unwrap();
        assert_eq!(written, FIXED);
        let later = event("12", "x.new", r#","outcome":{"k":1}"#);
        let with_later = format!("{}{events}{later}", root("full", false, 12));
        let written = String::from_utf8(extract(&with_later).unwrap().to_bytes()).unwrap();
        assert_eq!(written, FIXED);
        let mx = event(
            "1",
            "dns.mx",
            r#","outcome":"records","params":{"name":{"text":"a.void.test","from":["dns"]},"preferences":[10],"exchanges":[]}"#,
        );
        let malformed = format!("{}{mx}", root("summary", false, 1));
        assert_eq!(extract(&malformed), Err(DocumentError::TraceIncomplete));
    }
}
