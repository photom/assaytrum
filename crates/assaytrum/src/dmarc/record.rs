//! The DMARC Policy Record (RFC 9989 §4.7 and §4.8, RFC 7489 §6.3 and §6.4):
//! the version check and the pieces of the record. Tag names keep their
//! case, and white space around a value isn't part of it (ADR 0024). White
//! space may come before the first tag, and a piece between semicolons that
//! is no tag is skipped (ADR 0073). Then the tags of the mode in use and
//! their values, with the defaults of REC-032, and every copy of a repeated
//! tag invalid (ADR 0024).

use super::codes::{DmarcCode, step};
use super::uri::{self, Entry};
use crate::dns::codes::dns_data;
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{EventKind, Value};
use core::ops::Range;

/// The DMARC specification that the record is read under, as the verifying
/// caller's DMARC mode chooses it (DMC-001, DMC-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// RFC 9989, the default.
    Rfc9989,
    /// RFC 7489.
    Rfc7489,
}

/// A value of `p`, `sp` or `np` (`dmarc-request`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Request {
    None,
    Quarantine,
    Reject,
}

/// A policy tag as the record gives it, which RFC 9989 §4.10.1 reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Policy {
    /// The record has no such tag.
    Absent,
    /// The tag has this value.
    Valid(Request),
    /// The tag is invalid or repeated.
    Invalid,
}

/// A value of `psd` (RFC 9989 §4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Psd {
    Yes,
    No,
    /// The default, also for an invalid value.
    Unknown,
}

/// The tag that asks for test mode (DMC-007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestMode {
    /// `t=y`, in RFC 9989 mode.
    #[expect(clippy::min_ident_chars, reason = "the tag's name")]
    T,
    /// `pct=0`, in RFC 7489 mode.
    Pct,
}

/// What assaytrum made of a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Valid,
    Invalid,
    /// A tag that the mode doesn't read.
    Unknown,
    /// A copy of a tag that appears more than once.
    Repeated,
    /// A `v` tag after the first.
    Ignored,
}

/// A piece of the record after `v`, as assaytrum read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Read {
    /// A tag: its name, its value, and what assaytrum made of it.
    Tag {
        name: Range<usize>,
        value: Range<usize>,
        outcome: Outcome,
    },
    /// A piece that is no tag (ADR 0073).
    Malformed(Range<usize>),
}

/// A DMARC Policy Record, with the values of the mode in use and the
/// defaults of REC-032.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// The value of the leading `v`, `DMARC1`.
    pub(crate) version: Range<usize>,
    /// The pieces after `v` that hold text, in record order.
    pub(crate) pieces: Vec<Read>,
    /// `p`.
    pub(crate) policy: Policy,
    /// `sp`.
    pub(crate) subdomain_policy: Policy,
    /// `np`, always absent in RFC 7489 mode, which has no `np`.
    pub(crate) nonexistent_policy: Policy,
    /// `adkim=s`; relaxed by default.
    pub(crate) adkim_strict: bool,
    /// `aspf=s`; relaxed by default.
    pub(crate) aspf_strict: bool,
    /// The tag that asks for test mode: `t=y` in RFC 9989 mode, or `pct=0` in
    /// RFC 7489 mode (DMC-007).
    pub(crate) test_mode: Option<TestMode>,
    pub(crate) psd: Psd,
    /// The entries of `rua`, with their ranges in the record, when at least
    /// one is valid (REC-033).
    pub(crate) rua: Vec<Entry>,
}

/// The tags that each mode reads (RFC 9989 §4.7, RFC 7489 §6.3).
const RFC_9989_TAGS: [&[u8]; 11] = [
    b"adkim", b"aspf", b"fo", b"np", b"p", b"psd", b"rua", b"ruf", b"sp", b"t", b"v",
];
const RFC_7489_TAGS: [&[u8]; 11] = [
    b"adkim", b"aspf", b"fo", b"p", b"pct", b"rf", b"ri", b"rua", b"ruf", b"sp", b"v",
];

/// Parses `text`, a TXT record with its strings joined, in `mode`.
pub(crate) fn parse(text: &[u8], mode: Mode) -> Result<Record, NotDmarc> {
    let Pieces {
        version,
        rest: found,
    } = pieces(text)?;
    let mut record = Record {
        version,
        pieces: Vec::new(),
        policy: Policy::Absent,
        subdomain_policy: Policy::Absent,
        nonexistent_policy: Policy::Absent,
        adkim_strict: false,
        aspf_strict: false,
        test_mode: None,
        psd: Psd::Unknown,
        rua: Vec::new(),
    };
    let known = match mode {
        Mode::Rfc9989 => &RFC_9989_TAGS,
        Mode::Rfc7489 => &RFC_7489_TAGS,
    };
    // How often each tag of the mode appears, in one pass (SAF-001).
    let mut copies = [0_usize; 11];
    for piece in &found {
        if let Form::Tag { name } = &piece.form
            && let Some(place) = place_of(known, text.get(name.clone()))
            && let Some(count) = copies.get_mut(place)
        {
            *count += 1;
        }
    }
    for piece in &found {
        let read = match &piece.form {
            Form::Tag { name } => {
                let tag = (name, &piece.value);
                let outcome = read_tag(text, known, &copies, tag, mode, &mut record);
                Read::Tag {
                    name: name.clone(),
                    value: piece.value.clone(),
                    outcome,
                }
            }
            Form::Malformed => Read::Malformed(piece.value.clone()),
        };
        record.pieces.push(read);
    }
    Ok(record)
}

/// The place of `name` among the tags `known`.
fn place_of(known: &[&[u8]; 11], name: Option<&[u8]>) -> Option<usize> {
    let name = name?;
    for (place, tag) in known.iter().enumerate() {
        if *tag == name {
            return Some(place);
        }
    }
    None
}

/// What assaytrum makes of the tag `name=value`, with `copies` of each tag of
/// `known`, which it applies to `record` when the mode reads it and it
/// appears once.
fn read_tag(
    text: &[u8],
    known: &[&[u8]; 11],
    copies: &[usize; 11],
    (name_range, value_range): (&Range<usize>, &Range<usize>),
    mode: Mode,
    record: &mut Record,
) -> Outcome {
    let (Some(name), Some(value)) = (text.get(name_range.clone()), text.get(value_range.clone()))
    else {
        return Outcome::Invalid;
    };
    if name == b"v" {
        return Outcome::Ignored;
    }
    let Some(place) = place_of(known, Some(name)) else {
        return Outcome::Unknown;
    };
    let copies = match copies.get(place) {
        Some(count) => *count,
        None => 0,
    };
    let valid = copies == 1 && apply(name, value, value_range.start, mode, record);
    // A repeated or invalid policy tag stays invalid for §4.10.1 (ADR 0023).
    if !valid {
        match name {
            b"p" => record.policy = Policy::Invalid,
            b"sp" => record.subdomain_policy = Policy::Invalid,
            b"np" => record.nonexistent_policy = Policy::Invalid,
            _ => {}
        }
    }
    match (copies > 1, valid) {
        (true, _) => Outcome::Repeated,
        (false, true) => Outcome::Valid,
        (false, false) => Outcome::Invalid,
    }
}

/// Applies the tag `name=value`, whose value starts at `start` in the record
/// and which appears once, to `record` in `mode`, and returns whether its
/// value is valid (RFC 9989 §4.8, RFC 7489 §6.4).
fn apply(name: &[u8], value: &[u8], start: usize, mode: Mode, record: &mut Record) -> bool {
    match name {
        b"p" | b"sp" | b"np" => {
            let Some(request) = request(value) else {
                return false;
            };
            let policy = Policy::Valid(request);
            match name {
                b"p" => record.policy = policy,
                b"sp" => record.subdomain_policy = policy,
                _ => record.nonexistent_policy = policy,
            }
            true
        }
        b"adkim" | b"aspf" => {
            let strict = keyword(value, b"s");
            if name == b"adkim" {
                record.adkim_strict = strict;
            } else {
                record.aspf_strict = strict;
            }
            strict || keyword(value, b"r")
        }
        b"t" => {
            let yes = keyword(value, b"y");
            record.test_mode = if yes { Some(TestMode::T) } else { None };
            yes || keyword(value, b"n")
        }
        b"psd" => {
            record.psd = if keyword(value, b"y") {
                Psd::Yes
            } else if keyword(value, b"n") {
                Psd::No
            } else {
                Psd::Unknown
            };
            record.psd != Psd::Unknown || keyword(value, b"u")
        }
        b"rua" | b"ruf" => {
            let mut entries = uri::entries(value);
            let mut any = false;
            // The entries' ranges become ranges in the record (PAR-002).
            for entry in &mut entries {
                any |= entry.valid;
                entry.range = entry.range.start + start..entry.range.end + start;
            }
            if any && name == b"rua" {
                record.rua = entries;
            }
            any
        }
        b"fo" => match mode {
            Mode::Rfc9989 => fo_rfc_9989(value),
            Mode::Rfc7489 => fo_rfc_7489(value),
        },
        // Any other `pct` reads as 100: assaytrum supports only 0 and 100
        // (DMC-007).
        b"pct" => {
            let Some(percent) = number(value, 3) else {
                return false;
            };
            record.test_mode = if percent == 0 {
                Some(TestMode::Pct)
            } else {
                None
            };
            percent <= 100
        }
        b"ri" => fits_in_32_bits(value),
        b"rf" => formats(value),
        _ => false,
    }
}

/// The value of 1 to `most` digits.
fn number(value: &[u8], most: usize) -> Option<u64> {
    if value.is_empty() || value.len() > most {
        return None;
    }
    let mut total: u64 = 0;
    for octet in value {
        if !octet.is_ascii_digit() {
            return None;
        }
        total = total * 10 + u64::from(octet - b'0');
    }
    Some(total)
}

/// Whether `value` is digits whose value fits a 32-bit unsigned integer,
/// leading zeros included (RFC 7489 §6.3, §6.4).
fn fits_in_32_bits(value: &[u8]) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut total: u64 = 0;
    for octet in value {
        if !octet.is_ascii_digit() {
            return false;
        }
        total = total * 10 + u64::from(octet - b'0');
        if u32::try_from(total).is_err() {
            return false;
        }
    }
    true
}

/// The part of `value` from `at` to the next colon, and where the part after
/// that colon starts, if there is one.
fn next_part(value: &[u8], at: usize) -> (&[u8], Option<usize>) {
    let mut end = at;
    while end < value.len() && value.get(end) != Some(&b':') {
        end += 1;
    }
    let next = if end < value.len() {
        Some(end + 1)
    } else {
        None
    };
    match value.get(at..end) {
        Some(part) => (part, next),
        None => (&[], None),
    }
}

/// `dmarc-fo` of RFC 9989 §4.8: one to three of `0`, `1`, `d` and `s`
/// between colons, at most one digit, and no letter twice.
fn fo_rfc_9989(value: &[u8]) -> bool {
    let (mut digits, mut dkim, mut spf, mut count) = (0, 0, 0, 0);
    let mut at = Some(0);
    while let Some(start) = at {
        let (option, next) = next_part(value, start);
        count += 1;
        match option {
            b"0" | b"1" => digits += 1,
            b"d" | b"D" => dkim += 1,
            b"s" | b"S" => spf += 1,
            _ => return false,
        }
        at = next;
    }
    count <= 3 && digits <= 1 && dkim <= 1 && spf <= 1
}

/// `dmarc-fo` of RFC 7489 §6.4: `0`, `1`, `d` and `s`, with colons and
/// white space around them.
fn fo_rfc_7489(value: &[u8]) -> bool {
    let mut at = Some(0);
    while let Some(start) = at {
        let (option, next) = next_part(value, start);
        let range = trim(option, 0..option.len());
        if !matches!(
            option.get(range),
            Some(b"0" | b"1" | b"d" | b"D" | b"s" | b"S")
        ) {
            return false;
        }
        at = next;
    }
    true
}

/// `rf` of RFC 7489 §6.3 and §6.4: formats between colons, with white space
/// allowed before each colon, each of them `afrf`, the only format of the
/// registry of §11, without regard to ASCII case.
fn formats(value: &[u8]) -> bool {
    let mut at = Some(0);
    while let Some(start) = at {
        let (format, next) = next_part(value, start);
        // White space may come before a colon, but not after one.
        let range = trim(format, 0..format.len());
        if range.start != 0 {
            return false;
        }
        let Some(format) = format.get(range) else {
            return false;
        };
        if !keyword(format, b"afrf") {
            return false;
        }
        at = next;
    }
    true
}

/// Whether `value` is `keyword`, without regard to ASCII case (ADR 0024).
fn keyword(value: &[u8], keyword: &[u8]) -> bool {
    value.eq_ignore_ascii_case(keyword)
}

/// `dmarc-request`, without regard to ASCII case.
fn request(value: &[u8]) -> Option<Request> {
    if keyword(value, b"none") {
        Some(Request::None)
    } else if keyword(value, b"quarantine") {
        Some(Request::Quarantine)
    } else if keyword(value, b"reject") {
        Some(Request::Reject)
    } else {
        None
    }
}

/// Why a TXT record is no DMARC Policy Record (RFC 9989 §4.7, REC-030).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotDmarc {
    /// The first tag isn't `v`.
    VNotFirst,
    /// The value of `v` isn't exactly `DMARC1`.
    Version,
}

/// One piece of the record after the `v` tag, between semicolons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Piece {
    /// What the piece is.
    pub(crate) form: Form,
    /// The value without the white space at either end, or, for a piece that
    /// is no tag, the whole piece without the white space at either end
    /// (PAR-002).
    pub(crate) value: Range<usize>,
}

/// The pieces of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pieces {
    /// The value of the leading `v`, `DMARC1`.
    pub(crate) version: Range<usize>,
    /// The pieces after `v` that hold text, in record order.
    pub(crate) rest: Vec<Piece>,
}

/// The form of a piece.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Form {
    /// A tag with this name.
    Tag { name: Range<usize> },
    /// No `=`, or a name that isn't `1*ALPHA` (ADR 0073).
    Malformed,
}

/// The value of the first tag `v=DMARC1` of `text`, a TXT record with its
/// strings joined, and the pieces after it, in record order and without empty
/// ones (RFC 9989 §4.7, §4.8).
pub(crate) fn pieces(text: &[u8]) -> Result<Pieces, NotDmarc> {
    let mut ranges = split(text).into_iter();
    // The first piece must be `v=DMARC1`, after any white space (ADR 0073).
    let Some(first) = ranges.next() else {
        return Err(NotDmarc::VNotFirst);
    };
    let version = match tag_of(text, first) {
        Some((name, value)) if text.get(name.clone()) == Some(b"v".as_slice()) => {
            if text.get(value.clone()) != Some(b"DMARC1".as_slice()) {
                return Err(NotDmarc::Version);
            }
            value
        }
        _ => return Err(NotDmarc::VNotFirst),
    };
    let mut found = Vec::new();
    for range in ranges {
        let trimmed = trim(text, range);
        if trimmed.is_empty() {
            continue;
        }
        let piece = match tag_of(text, trimmed.clone()) {
            Some((name, value)) => Piece {
                form: Form::Tag { name },
                value,
            },
            None => Piece {
                form: Form::Malformed,
                value: trimmed,
            },
        };
        found.push(piece);
    }
    Ok(Pieces {
        version,
        rest: found,
    })
}

/// The ranges of the pieces of `text` between semicolons.
fn split(text: &[u8]) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while let Some(&octet) = text.get(index) {
        if octet == b';' {
            found.push(start..index);
            start = index + 1;
        }
        index += 1;
    }
    found.push(start..text.len());
    found
}

/// Whether `octet` is WSP: a space or a tab (RFC 5234 Appendix B.1).
fn wsp(octet: Option<&u8>) -> bool {
    matches!(octet, Some(b' ' | b'\t'))
}

/// `range` of `text` without WSP at either end.
fn trim(text: &[u8], range: Range<usize>) -> Range<usize> {
    let (mut start, mut end) = (range.start, range.end);
    while start < end && wsp(text.get(start)) {
        start += 1;
    }
    while end > start && wsp(text.get(end - 1)) {
        end -= 1;
    }
    start..end
}

/// The name and value of the piece at `range`, without the white space
/// around them, when it has an `=` and a name of `1*ALPHA` (RFC 9989 §4.8,
/// ADR 0073).
fn tag_of(text: &[u8], range: Range<usize>) -> Option<(Range<usize>, Range<usize>)> {
    let mut equals = range.start;
    while equals < range.end && text.get(equals) != Some(&b'=') {
        equals += 1;
    }
    if equals >= range.end {
        return None;
    }
    let name = trim(text, range.start..equals);
    let value = trim(text, equals + 1..range.end);
    let written = text.get(name.clone())?;
    if written.is_empty() {
        return None;
    }
    for octet in written {
        if !octet.is_ascii_alphabetic() {
            return None;
        }
    }
    Some((name, value))
}

/// The first `dmarc.tag` under `dmarc.record`, one for each tag in the order of the record, `v`
/// first: the tag at index i, counted from 0, is at this child plus i ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const FIRST_TAG: u64 = 1;

/// Records the `dmarc.record` step of `record`, read from `text` in `mode`,
/// at `position`, and a `dmarc.tag` step for the leading `v` and for each
/// piece after it that holds text (REC-031 to REC-033, PAR-002).
pub(crate) fn record_steps(
    recorder: &mut Recorder,
    position: &[u64],
    (text, record): (&[u8], &Record),
    mode: Mode,
) {
    if !recorder.records() {
        return;
    }
    let (record_cites, tag_cite) = match mode {
        Mode::Rfc9989 => (["RFC 9989 §4.7", "RFC 9989 §4.8"], "RFC 9989 §4.8"),
        Mode::Rfc7489 => (["RFC 7489 §6.3", "RFC 7489 §6.4"], "RFC 7489 §6.4"),
    };
    let params = [("record", dns_data(text))];
    recorder.record(&Step {
        position,
        kind: EventKind::Fact,
        code: &DmarcCode::Record,
        outcome: None,
        params: &params,
        cite: &record_cites,
        decided: true,
    });
    let cite = [tag_cite];
    // The leading `v` is child 1, and the pieces after it follow.
    let version = (Some(b"v".as_slice()), &record.version, "valid");
    if let Some(params) = tag_params(text, version, mode) {
        let child = [position, &[FIRST_TAG]].concat();
        let tag = step(&child, &DmarcCode::Tag, "valid", &params, &cite, false);
        recorder.record(&tag);
    }
    for (index, read) in record.pieces.iter().enumerate() {
        let (name, value, outcome) = match read {
            Read::Tag {
                name,
                value,
                outcome,
            } => (text.get(name.clone()), value, outcome_text(*outcome)),
            Read::Malformed(value) => (None, value, "malformed"),
        };
        if let Some(params) = tag_params(text, (name, value, outcome), mode) {
            // The tags after `v`, at index + 1 among all the tags.
            let child = [position, &[FIRST_TAG + 1 + crate::trace::wide(index)]].concat();
            let tag = step(&child, &DmarcCode::Tag, outcome, &params, &cite, false);
            recorder.record(&tag);
        }
    }
}

/// The parameters of the `dmarc.tag` step of a piece of `text` with the name
/// `name`, absent for a piece that is no tag, the value at `value` and the
/// outcome `outcome`: its byte range, the default an invalid or repeated tag
/// takes in `mode`, and the entries of `rua` or `ruf` that aren't valid URIs.
fn tag_params(
    text: &[u8],
    (name, value, outcome): (Option<&[u8]>, &Range<usize>, &str),
    mode: Mode,
) -> Option<Vec<(&'static str, Value)>> {
    let written = text.get(value.clone())?;
    let mut params = Vec::new();
    if let Some(name) = name {
        params.push(("name", dns_data(name)));
    }
    params.push(("value", dns_data(written)));
    params.push(("start", Value::Count(crate::trace::wide(value.start))));
    params.push(("end", Value::Count(crate::trace::wide(value.end))));
    if let (Some(name), "invalid" | "repeated") = (name, outcome)
        && let Some(default) = default_of(name, mode)
    {
        params.push(("default", Value::Keyword(default.to_owned())));
    }
    if matches!(name, Some(b"rua" | b"ruf")) {
        let invalid = invalid_uris(written);
        if !invalid.is_empty() {
            params.push(("invalid_uris", Value::List(invalid)));
        }
    }
    Some(params)
}

/// The value of the valid tag `name` of `record`, read from `text`. A
/// repeated tag has no valid copy (ADR 0024).
pub(super) fn valid_value<'a>(text: &'a [u8], record: &Record, name: &[u8]) -> Option<&'a [u8]> {
    for read in &record.pieces {
        if let Read::Tag {
            name: range,
            value,
            outcome: Outcome::Valid,
        } = read
            && text.get(range.clone()) == Some(name)
        {
            return text.get(value.clone());
        }
    }
    None
}

/// The values of the tag `name` of `record` as published, read from `text`: every copy, valid
/// or not, in the order of the record, when the mode reads it (REC-032, ADR 0024).
pub(super) fn published_values<'a>(text: &'a [u8], record: &Record, name: &[u8]) -> Vec<&'a [u8]> {
    let mut values = Vec::new();
    for read in &record.pieces {
        if let Read::Tag {
            name: range,
            value,
            outcome: Outcome::Valid | Outcome::Invalid | Outcome::Repeated,
        } = read
            && text.get(range.clone()) == Some(name)
            && let Some(written) = text.get(value.clone())
        {
            values.push(written);
        }
    }
    values
}

/// The value of a valid `pct` other than 0 and 100, which reads as if `pct`
/// were absent, since assaytrum supports only 0 and 100 (DMC-007). Only RFC
/// 7489 mode reads `pct`, so in RFC 9989 mode it's never valid.
pub(super) fn ignored_pct<'a>(text: &'a [u8], record: &Record) -> Option<&'a [u8]> {
    let value = valid_value(text, record, b"pct")?;
    match number(value, 3) {
        Some(0 | 100) | None => None,
        Some(_) => Some(value),
    }
}

/// An outcome as the trace records it.
fn outcome_text(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Valid => "valid",
        Outcome::Invalid => "invalid",
        Outcome::Unknown => "unknown",
        Outcome::Repeated => "repeated",
        Outcome::Ignored => "ignored",
    }
}

/// The default of the tag `name` in `mode`, which an invalid or repeated
/// copy takes (REC-032, RFC 9989 §4.7, RFC 7489 §6.3).
fn default_of(name: &[u8], mode: Mode) -> Option<&'static str> {
    match (name, mode) {
        (b"adkim" | b"aspf", _) => Some("r"),
        (b"fo", _) => Some("0"),
        (b"t", Mode::Rfc9989) => Some("n"),
        (b"psd", Mode::Rfc9989) => Some("u"),
        (b"pct", Mode::Rfc7489) => Some("100"),
        (b"rf", Mode::Rfc7489) => Some("afrf"),
        (b"ri", Mode::Rfc7489) => Some("86400"),
        _ => None,
    }
}

/// The places of the entries of `value` that aren't valid URIs, from 1
/// (REC-033).
fn invalid_uris(value: &[u8]) -> Vec<Value> {
    let mut found = Vec::new();
    for (index, entry) in uri::entries(value).iter().enumerate() {
        if !entry.valid {
            found.push(Value::Count(crate::trace::wide(index + 1)));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{
        Form, Mode, NotDmarc, Outcome, Policy, Psd, Read, Record, Request, TestMode, parse, pieces,
        record_steps,
    };
    use crate::Level;
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};

    /// Each piece of `text` as its name, or `-` for one that is no tag, and
    /// its value.
    fn found(text: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        for piece in pieces(text.as_bytes()).unwrap().rest {
            let name = match &piece.form {
                Form::Tag { name } => text.get(name.clone()).unwrap().to_owned(),
                Form::Malformed => "-".to_owned(),
            };
            found.push((name, text.get(piece.value).unwrap().to_owned()));
        }
        found
    }

    /// `name` and `value` as owned strings.
    fn pair(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    /// RFC 9989 §4.7, REC-030, ADR 0073: the version check, with white space
    /// before `v` (DMR-001, DMR-002, DMR-003, DMR-021).
    #[test]
    fn dmr_001_to_003_and_021_the_version() {
        assert_eq!(found("v=DMARC1; p=reject"), [pair("p", "reject")]);
        assert_eq!(pieces(b"v=dmarc1; p=reject"), Err(NotDmarc::Version));
        assert_eq!(pieces(b"p=reject; v=DMARC1"), Err(NotDmarc::VNotFirst));
        assert_eq!(pieces(b"v; p=reject"), Err(NotDmarc::VNotFirst));
        for text in [" v=DMARC1; p=reject", "\tv=DMARC1; p=reject"] {
            assert_eq!(found(text), [pair("p", "reject")], "{text}");
        }
    }

    /// RFC 9989 §4.8, ADR 0024: white space around `;` and `=`, at the end of
    /// a value, and the case of names and values (DMR-010 to DMR-014).
    #[test]
    fn dmr_010_to_014_separators_and_white_space() {
        for text in [
            "v=DMARC1;p=reject",
            "v = DMARC1 ; p = reject",
            "v=DMARC1; p=reject ",
            "v=DMARC1; p=reject\t",
        ] {
            assert_eq!(found(text), [pair("p", "reject")], "{text}");
        }
        assert_eq!(found("v=DMARC1; P=reject"), [pair("P", "reject")]);
        assert_eq!(found("v=DMARC1; p=REJECT"), [pair("p", "REJECT")]);
        assert_eq!(found("v=DMARC1; p="), [pair("p", "")]);
    }

    /// ADR 0073: a piece that is no tag keeps its range, and an empty piece
    /// leaves nothing (DMR-020).
    #[test]
    fn dmr_020_pieces_that_are_no_tags() {
        let expected = [
            pair("p", "reject"),
            pair("-", "junk"),
            pair("-", "1x=y"),
            pair("adkim", "s"),
        ];
        assert_eq!(found("v=DMARC1; p=reject; junk; 1x=y;; adkim=s"), expected);
    }

    /// The record `text`, parsed in RFC 9989 mode.
    fn bis(text: &str) -> Record {
        parse(text.as_bytes(), Mode::Rfc9989).unwrap()
    }

    /// The record `text`, parsed in RFC 7489 mode.
    fn old(text: &str) -> Record {
        parse(text.as_bytes(), Mode::Rfc7489).unwrap()
    }

    /// What assaytrum made of each tag of `record`, in record order, without
    /// the pieces that are no tags.
    fn outcomes(record: &Record) -> Vec<Outcome> {
        let mut found = Vec::new();
        for read in &record.pieces {
            if let Read::Tag { outcome, .. } = read {
                found.push(*outcome);
            }
        }
        found
    }

    /// The policy `reject`.
    const REJECT: Policy = Policy::Valid(Request::Reject);

    /// RFC 9989 §4.7 and §4.8, ADR 0024, ADR 0073: the policy of records that
    /// vary in their syntax (DMR-001, DMR-010, DMR-012, DMR-013, DMR-020,
    /// DMR-021).
    #[test]
    fn dmr_001_010_012_013_020_and_021_policies() {
        for text in [
            "v=DMARC1; p=reject",
            "v=DMARC1;p=reject",
            "v = DMARC1 ; p = reject",
            "v=DMARC1; p=REJECT",
            "v=DMARC1; p=reject ",
            "v=DMARC1; p=reject\t",
            " v=DMARC1; p=reject",
        ] {
            assert_eq!(bis(text).policy, REJECT, "{text}");
        }
        let skipped = bis("v=DMARC1; p=reject; junk; 1x=y;; adkim=s");
        assert_eq!((skipped.policy, skipped.adkim_strict), (REJECT, true));
        assert_eq!(skipped.pieces.len(), 4);
    }

    /// REC-031, ADR 0024: names keep their case, an empty value is invalid,
    /// every copy of a repeated tag is invalid, a later `v` is ignored, and
    /// unknown tags stay (DMR-011, DMR-014 to DMR-019).
    #[test]
    fn dmr_011_and_014_to_019_tags() {
        let text = "v=DMARC1; P=reject; rua=mailto:dmarc@void.test";
        let upper = bis(text);
        assert_eq!(upper.policy, Policy::Absent);
        assert_eq!(outcomes(&upper), [Outcome::Unknown, Outcome::Valid]);
        // The entry's range is a range in the record (PAR-002).
        let entry = upper.rua[0].range.clone();
        assert_eq!(text.get(entry), Some("mailto:dmarc@void.test"));
        assert_eq!(
            outcomes(&bis("v=DMARC1; p=none; fo=")),
            [Outcome::Valid, Outcome::Invalid]
        );
        assert_eq!(bis("v=DMARC1; p=").policy, Policy::Invalid);
        let twice = bis("v=DMARC1; p=reject; p=none; rua=mailto:dmarc@void.test");
        assert_eq!(twice.policy, Policy::Invalid);
        let repeated = [Outcome::Repeated, Outcome::Repeated, Outcome::Valid];
        assert_eq!(outcomes(&twice), repeated);
        assert!(!bis("v=DMARC1; p=reject; adkim=s; adkim=r").adkim_strict);
        let second = bis("v=DMARC1; p=reject; v=DMARC2");
        assert_eq!(
            (second.policy, outcomes(&second)[1]),
            (REJECT, Outcome::Ignored)
        );
        let unknown = bis("v=DMARC1; p=reject; foo=bar; pct=50; rf=afrf; ri=3600");
        assert_eq!(unknown.test_mode, None);
        assert_eq!(outcomes(&unknown)[1..], [Outcome::Unknown; 4]);
    }

    /// REC-032, ADR 0023: invalid values take their defaults, and invalid
    /// policy tags stay invalid for RFC 9989 §4.10.1 (DMR-030 to DMR-040).
    #[test]
    fn dmr_030_to_040_invalid_values() {
        let bare = bis("v=DMARC1");
        assert_eq!((bare.policy, bare.rua.len()), (Policy::Absent, 0));
        assert_eq!(
            bis("v=DMARC1; p=reject; sp=bogus").subdomain_policy,
            Policy::Invalid
        );
        assert_eq!(
            bis("v=DMARC1; p=reject; np=bogus").nonexistent_policy,
            Policy::Invalid
        );
        let alignment = bis("v=DMARC1; p=reject; adkim=x; aspf=s");
        assert_eq!(
            (alignment.adkim_strict, alignment.aspf_strict),
            (false, true)
        );
        assert_eq!(bis("v=DMARC1; p=quarantine; t=maybe").test_mode, None);
        assert_eq!(bis("v=DMARC1; p=reject; psd=x").psd, Psd::Unknown);
        assert_eq!(bis("v=DMARC1; p=reject; psd=y").psd, Psd::Yes);
        let kept = bis("v=DMARC1; p=bogus; adkim=s; t=y; rua=mailto:dmarc@void.test");
        assert_eq!(kept.policy, Policy::Invalid);
        assert!(kept.adkim_strict);
        assert_eq!(kept.test_mode, Some(TestMode::T));
        let no_uri = bis("v=DMARC1; p=bogus; rua=not a uri");
        assert!(no_uri.rua.is_empty());
        assert_eq!(outcomes(&no_uri)[1], Outcome::Invalid);
    }

    /// RFC 7489 §6.3 and §6.4: `p` anywhere after `v`, and `t` and `np`
    /// unknown (DMR-060, DMR-063).
    #[test]
    fn dmr_060_and_063_rfc_7489_mode() {
        let late = old("v=DMARC1; rua=mailto:dmarc@void.test; p=reject");
        assert_eq!(late.policy, REJECT);
        let test = old("v=DMARC1; p=reject; t=y; np=none");
        assert_eq!(test.test_mode, None);
        assert_eq!(test.nonexistent_policy, Policy::Absent);
        assert_eq!(outcomes(&test)[1..], [Outcome::Unknown; 2]);
    }

    /// The outcome of the second tag of `v=DMARC1; p=none; {tag}` in `mode`.
    fn second(tag: &str, mode: Mode) -> Outcome {
        let text = format!("v=DMARC1; p=none; {tag}");
        outcomes(&parse(text.as_bytes(), mode).unwrap())[1]
    }

    /// RFC 9989 §4.8, RFC 7489 §6.3 and §6.4, DMC-007: the values of `fo`,
    /// `pct`, `rf` and `ri`, and test mode from `pct=0` (DMR-022, DMR-062).
    #[test]
    fn dmr_022_and_062_reporting_values() {
        let newer = Mode::Rfc9989;
        let older = Mode::Rfc7489;
        let cases = [
            ("fo=0:d:s", newer, Outcome::Valid),
            ("fo=D", newer, Outcome::Valid),
            ("fo=1:0", newer, Outcome::Invalid),
            ("fo=d:d", newer, Outcome::Invalid),
            ("fo=0 : d", newer, Outcome::Invalid),
            ("fo=0 : d", older, Outcome::Valid),
            ("pct=50", older, Outcome::Valid),
            ("pct=100", older, Outcome::Valid),
            ("pct=101", older, Outcome::Invalid),
            ("pct=1000", older, Outcome::Invalid),
            ("ri=3600", older, Outcome::Valid),
            ("ri=00000086400", older, Outcome::Valid),
            ("ri=4294967296", older, Outcome::Invalid),
            ("rf=afrf", older, Outcome::Valid),
            ("rf=AFRF :afrf", older, Outcome::Valid),
            ("rf=afrf:iodef", older, Outcome::Invalid),
            ("rf=afrf: afrf", older, Outcome::Invalid),
        ];
        for (tag, mode, expected) in cases {
            assert_eq!(second(tag, mode), expected, "{tag} {mode:?}");
        }
        assert_eq!(
            old("v=DMARC1; p=none; pct=0").test_mode,
            Some(TestMode::Pct)
        );
        assert_eq!(old("v=DMARC1; p=none; pct=50").test_mode, None);
        let both = old("v=DMARC1; p=reject; rf=afrf; ri=3600");
        assert_eq!(both.policy, REJECT);
        assert_eq!(outcomes(&both), [Outcome::Valid; 3]);
    }

    /// The events of the steps of `text` parsed in `mode`, below `[5,2,2]`.
    fn steps(text: &str, mode: Mode) -> Vec<(Vec<u64>, String)> {
        let record = parse(text.as_bytes(), mode).unwrap();
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        record_steps(&mut recorder, &[5, 2, 2], (text.as_bytes(), &record), mode);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        events
    }

    /// The event at `[5,2,2]` and `tail`.
    fn at<'a>(events: &'a [(Vec<u64>, String)], tail: &[u64]) -> &'a str {
        let position = [&[5, 2, 2], tail].concat();
        for (found, text) in events {
            if *found == position {
                return text;
            }
        }
        panic!("no event at {position:?}");
    }

    /// REC-031 to REC-033, PAR-002, ADR 0024, ADR 0073: the record step, the
    /// leading `v` at child 1 and a tag step for each piece after it, with its
    /// range, its default and its invalid URIs (DMR-011, DMR-015, DMR-016,
    /// DMR-020, DMR-052).
    #[test]
    fn dmr_011_015_016_020_and_052_the_record_steps() {
        let bis = Mode::Rfc9989;
        let events = steps("v=DMARC1; P=reject; rua=mailto:dmarc@void.test", bis);
        let record = at(&events, &[]);
        let expected = r#""code":"dmarc.record","params":{"record":{"text":"v=DMARC1; P=reject; rua=mailto:dmarc@void.test","from":["dns"]}}"#;
        assert!(record.contains(expected), "{record}");
        let version = at(&events, &[1]);
        let expected = r#""outcome":"valid","params":{"name":{"text":"v","from":["dns"]},"value":{"text":"DMARC1","from":["dns"]},"start":2,"end":8}"#;
        assert!(version.contains(expected), "{version}");
        let upper = at(&events, &[2]);
        let expected = r#""outcome":"unknown","params":{"name":{"text":"P","from":["dns"]},"value":{"text":"reject","from":["dns"]},"start":12,"end":18}"#;
        assert!(upper.contains(expected), "{upper}");
        assert!(at(&events, &[3]).contains(r#""outcome":"valid""#));
        let events = steps(
            "v=DMARC1; p=reject; p=none; rua=mailto:dmarc@void.test",
            bis,
        );
        assert!(at(&events, &[2]).contains(r#""outcome":"repeated""#));
        assert!(at(&events, &[3]).contains(r#""outcome":"repeated""#));
        assert!(!at(&events, &[3]).contains("default"));
        let events = steps("v=DMARC1; p=reject; adkim=s; adkim=r", bis);
        assert!(at(&events, &[3]).contains(r#""end":27,"default":"r"}"#));
        assert!(at(&events, &[4]).contains(r#""end":36,"default":"r"}"#));
        let events = steps("v=DMARC1; p=reject; junk; 1x=y;; adkim=s", bis);
        let junk = at(&events, &[3]);
        let expected = r#""outcome":"malformed","params":{"value":{"text":"junk","from":["dns"]},"start":20,"end":24}"#;
        assert!(junk.contains(expected), "{junk}");
        let other = at(&events, &[4]);
        let expected = r#""outcome":"malformed","params":{"value":{"text":"1x=y","from":["dns"]},"start":26,"end":30}"#;
        assert!(other.contains(expected), "{other}");
        // The empty piece between `;;` gets no step, so `adkim` is child 5.
        assert!(at(&events, &[5]).contains(r#""text":"adkim""#));
        let mut below = 0;
        for (position, _) in &events {
            below += usize::from(position.starts_with(&[5, 2, 2]));
        }
        assert_eq!(below, 6, "{events:?}");
        let events = steps(
            "v=DMARC1; p=bogus; rua=not a uri, mailto:dmarc@void.test",
            bis,
        );
        assert!(at(&events, &[3]).contains(r#""invalid_uris":[1]}"#));
    }
}
