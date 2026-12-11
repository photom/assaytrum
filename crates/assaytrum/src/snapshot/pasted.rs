//! Records pasted in the presentation format of RFC 1035 §5.1, read into a snapshot that answers
//! as complete zone data (DNS-010, ADR 0070).

use super::{
    AnswerKey, DocumentError, Snapshot, SnapshotAnswer, StoredRecord, StoredResult, in_lookup_form,
    keyword_of,
};
use crate::ip::{self, Grammar};
use crate::trace::wide;
use crate::{Data, DocumentLimits, Limit, ParseError, Parties, QuestionType};
use std::collections::{BTreeMap, BTreeSet};

/// The input that a parse error names (PAR-001).
const INPUT: &str = "pasted records";

/// The rule of a TXT string (RFC 1035 §5.1).
const STRING: &str = "character-string";

/// The largest TTL (RFC 2181 §8).
const TTL_MAX: u64 = 2_147_483_647;

/// The class mnemonics (RFC 1035 §3.2.4).
const CLASSES: [&[u8]; 4] = [b"IN", b"CS", b"CH", b"HS"];

/// The type mnemonics of the questions that assaytrum asks (DNS-001).
const TYPES: [(&[u8], QuestionType); 5] = [
    (b"TXT", QuestionType::Txt),
    (b"A", QuestionType::A),
    (b"AAAA", QuestionType::Aaaa),
    (b"MX", QuestionType::Mx),
    (b"PTR", QuestionType::Ptr),
];

/// The most octets a character-string holds (RFC 1035 §3.3).
const STRING_MAX: usize = 255;

/// A rule of RFC 1035 §5.1 that a line broke, and the offset in the line where.
struct Broken {
    rule: &'static str,
    at: usize,
}

/// One line, without its line end, and the offset of the next octet to read.
struct Line<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Line<'a> {
    /// The octet at the offset, if the line holds one there.
    fn octet(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// Skips the blanks, any mix of spaces and tabs, at the offset (RFC 1035 §5.1).
    fn blanks(&mut self) {
        while let Some(b' ' | b'\t') = self.octet() {
            self.at += 1;
        }
    }

    /// Whether the record ends at the offset: at the end of the line or at a comment.
    fn ended(&self) -> bool {
        matches!(self.octet(), None | Some(b';'))
    }

    /// Skips the blanks and reads the next field, up to a blank, a comment or the end of the
    /// line. Gives the field's offset and octets.
    fn field(&mut self) -> (usize, &'a [u8]) {
        self.blanks();
        let start = self.at;
        while let Some(octet) = self.octet() {
            if matches!(octet, b' ' | b'\t' | b';') {
                break;
            }
            self.at += 1;
        }
        match self.bytes.get(start..self.at) {
            Some(field) => (start, field),
            None => (start, &[]),
        }
    }
}

/// Reads `text` into a snapshot whose `zone` is true, checking VAL-919 to VAL-923 in order.
pub(super) fn parse(text: &str, limits: &DocumentLimits) -> Result<Snapshot, DocumentError> {
    if let Err(error) = limits.validate() {
        return Err(DocumentError::LimitsInvalid(error));
    }
    let within = match u32::try_from(text.len()) {
        Ok(size) => size <= limits.pasted_records_size,
        Err(_) => false,
    };
    if !within {
        let limit = Limit::PastedRecordsSize;
        return Err(DocumentError::TooLarge { limit });
    }
    let bytes = text.as_bytes();
    let mut answers = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut start = 0;
    let mut number: u64 = 0;
    loop {
        let end = line_end(bytes, start);
        number += 1;
        let Some(mut octets) = bytes.get(start..end) else {
            break;
        };
        // A CR before the LF belongs to the line end.
        if let Some(rest) = octets.strip_suffix(b"\r") {
            octets = rest;
        }
        let mut line = Line {
            bytes: octets,
            at: 0,
        };
        match read_line(&mut line) {
            Ok(Some((record_type, owner, record))) => {
                let record = (record_type, owner, record);
                add(&mut answers, &mut seen, record);
            }
            Ok(None) => {}
            Err(broken) => return Err(line_invalid(number, &broken)),
        }
        if end >= bytes.len() {
            break;
        }
        start = end + 1;
    }
    let mut list = Vec::with_capacity(answers.len());
    for answer in answers.into_values() {
        list.push(answer);
    }
    Ok(Snapshot {
        answers: list,
        suffixes: Vec::new(),
        zone: true,
    })
}

/// The offset of the first LF at or after `start`, or the end of `bytes`.
fn line_end(bytes: &[u8], start: usize) -> usize {
    let mut at = start;
    while let Some(octet) = bytes.get(at) {
        if *octet == b'\n' {
            break;
        }
        at += 1;
    }
    at
}

/// The record that `line` holds, or `None` for a line of blanks and perhaps a comment.
fn read_line(line: &mut Line) -> Result<Option<(QuestionType, Data, StoredRecord)>, Broken> {
    line.blanks();
    if line.ended() {
        return Ok(None);
    }
    // DNS-010: a record starts with its owner name, never with a blank that would stand for
    // the owner of the line before.
    if line.at != 0 {
        return Err(broken("domain-name", 0));
    }
    let owner = owner(line)?;
    let record_type = type_field(line)?;
    let record = match record_type {
        QuestionType::Txt => txt(line)?,
        QuestionType::A | QuestionType::Aaaa => address(line, record_type)?,
        QuestionType::Mx => {
            let (start, field) = line.field();
            let preference = match digits(field) {
                Some(value) => u16::try_from(value).ok(),
                None => None,
            };
            // RFC 1035 §3.3.9: PREFERENCE is a 16-bit integer.
            let Some(preference) = preference else {
                return Err(broken("preference", start));
            };
            let exchange = target(line)?;
            StoredRecord::Mx {
                preference,
                exchange,
            }
        }
        QuestionType::Ptr => StoredRecord::Ptr(target(line)?),
    };
    line.blanks();
    if !line.ended() {
        return Err(broken("RDATA", line.at));
    }
    Ok(Some((record_type, owner, record)))
}

/// Reads the owner name. A wildcard, an owner whose first label is `*`, stands for the names
/// that a server makes up records for (RFC 1034 §4.3.3). A snapshot answers only the names it
/// holds, so the wildcard breaks the rule.
fn owner(line: &mut Line) -> Result<Data, Broken> {
    let (start, field) = line.field();
    if field.starts_with(b"*.") {
        return Err(broken("domain-name", start));
    }
    absolute(start, field)
}

/// Reads a name in the data of a record: an absolute name, or `.`, the root (RFC 1035 §5.1),
/// which a record writes as no labels.
fn target(line: &mut Line) -> Result<Data, Broken> {
    let (start, field) = line.field();
    if field == b"." {
        return Ok(dns(Vec::new()));
    }
    absolute(start, field)
}

/// The absolute domain name in lookup form that `field`, at `start`, writes, without its final
/// dot.
fn absolute(start: usize, field: &[u8]) -> Result<Data, Broken> {
    // RFC 1035 §5.1: an absolute name ends in a dot, and DNS-010 takes no other.
    let Some(written) = field.strip_suffix(b".") else {
        return Err(broken("domain-name", start));
    };
    let name = dns(written.to_vec());
    // A backslash quotes a character of a label (RFC 1035 §5.1), which no name in lookup
    // form holds.
    if written.contains(&b'\\') || !in_lookup_form(&name) {
        return Err(broken("domain-name", start));
    }
    Ok(name)
}

/// Reads the TTL and the class, each optional and in either order, and then the type (RFC 1035
/// §5.1). The class is `IN` and the type one that assaytrum asks for (DNS-001).
fn type_field(line: &mut Line) -> Result<QuestionType, Broken> {
    let mut ttl = false;
    let mut class = false;
    loop {
        let (start, field) = line.field();
        if !ttl && let Some(value) = digits(field) {
            if value > TTL_MAX {
                return Err(broken("TTL", start));
            }
            ttl = true;
        } else if !class && is_class(field) {
            if !field.eq_ignore_ascii_case(b"IN") {
                return Err(broken("class", start));
            }
            class = true;
        } else {
            return match type_of(field) {
                Some(record_type) => Ok(record_type),
                None => Err(broken("type", start)),
            };
        }
    }
}

/// Whether `field` is the mnemonic of a class (RFC 1035 §3.2.4).
fn is_class(field: &[u8]) -> bool {
    let mut found = false;
    for class in CLASSES {
        found |= field.eq_ignore_ascii_case(class);
    }
    found
}

/// The type of the mnemonic `field`, if assaytrum asks for that type (DNS-001).
fn type_of(field: &[u8]) -> Option<QuestionType> {
    for (mnemonic, record_type) in TYPES {
        if field.eq_ignore_ascii_case(mnemonic) {
            return Some(record_type);
        }
    }
    None
}

/// The value of `field` if it is one or more decimal digits, as large as `u64` holds.
fn digits(field: &[u8]) -> Option<u64> {
    if field.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for octet in field {
        if !octet.is_ascii_digit() {
            return None;
        }
        value = value
            .saturating_mul(10)
            .saturating_add(u64::from(octet - b'0'));
    }
    Some(value)
}

/// Reads the address of an A or AAAA record. RFC 1035 §5.1 gives the A record no text form,
/// so assaytrum reads a dotted quad without leading zeros, and the AAAA record in the form of
/// RFC 4291 §2.2: the SPF grammar of the `ip` module.
fn address(line: &mut Line, record_type: QuestionType) -> Result<StoredRecord, Broken> {
    let (start, field) = line.field();
    let read = if record_type == QuestionType::A {
        match ip::ipv4(field, Grammar::Spf) {
            Ok(address) => Ok(StoredRecord::A(address)),
            Err(error) => Err(error),
        }
    } else {
        match ip::ipv6(field, Grammar::Spf) {
            Ok(address) => Ok(StoredRecord::Aaaa(address)),
            Err(error) => Err(error),
        }
    };
    match read {
        Ok(record) => Ok(record),
        Err(error) => Err(broken("address", start + error.at)),
    }
}

/// Reads the character-strings of a TXT record, at least one (RFC 1035 §3.3.14).
fn txt(line: &mut Line) -> Result<StoredRecord, Broken> {
    let mut strings = Vec::new();
    loop {
        line.blanks();
        if line.ended() {
            break;
        }
        strings.push(dns(character_string(line)?));
    }
    if strings.is_empty() {
        return Err(broken(STRING, line.at));
    }
    Ok(StoredRecord::Txt(strings))
}

/// Reads one character-string, quoted or not, with its escapes, which holds at most 255 octets
/// (RFC 1035 §3.3 and §5.1). DNS-010 keeps a record on one line, so a string has no line end,
/// and an unquoted parenthesis, which would continue the record on the next line, breaks the
/// rule.
fn character_string(line: &mut Line) -> Result<Vec<u8>, Broken> {
    let start = line.at;
    let quoted = line.octet() == Some(b'"');
    if quoted {
        line.at += 1;
    }
    let mut octets = Vec::new();
    loop {
        match (line.octet(), quoted) {
            (None, true) | (Some(b'"' | b'(' | b')'), false) => {
                return Err(broken(STRING, line.at));
            }
            (None | Some(b' ' | b'\t' | b';'), false) => break,
            (Some(b'"'), true) => {
                line.at += 1;
                break;
            }
            (Some(b'\\'), _) => octets.push(escape(line)?),
            (Some(octet), _) => {
                octets.push(octet);
                line.at += 1;
            }
        }
    }
    if !matches!(line.octet(), None | Some(b' ' | b'\t' | b';')) {
        return Err(broken(STRING, line.at));
    }
    if octets.len() > STRING_MAX {
        return Err(broken(STRING, start));
    }
    Ok(octets)
}

/// Reads the escape that starts at the backslash at the offset: `\DDD`, the octet of a decimal
/// number up to 255, or `\X`, the character X without its special meaning (RFC 1035 §5.1).
fn escape(line: &mut Line) -> Result<u8, Broken> {
    let start = line.at;
    let Some(first) = line.bytes.get(start + 1).copied() else {
        return Err(broken(STRING, start));
    };
    if !first.is_ascii_digit() {
        line.at = start + 2;
        return Ok(first);
    }
    let value = match line.bytes.get(start + 1..start + 4) {
        Some(number) => digits(number),
        None => None,
    };
    let octet = match value {
        Some(number) => u8::try_from(number).ok(),
        None => None,
    };
    let Some(octet) = octet else {
        return Err(broken(STRING, start));
    };
    line.at = start + 4;
    Ok(octet)
}

/// Adds a record, with its type and owner, to the answer of that type and owner. The answer
/// keeps the owner as its first line wrote it, and its records in the order of their lines. A
/// record equal to one the answer holds adds nothing, because servers suppress such duplicates
/// (RFC 2181 §5). `seen` holds each record added so far, by its answer's key and its data in
/// comparable form, so each check takes one set lookup.
fn add(
    answers: &mut BTreeMap<AnswerKey, SnapshotAnswer>,
    seen: &mut BTreeSet<(AnswerKey, Vec<u8>)>,
    (record_type, owner, record): (QuestionType, Data, StoredRecord),
) {
    let key = (owner.bytes.to_ascii_lowercase(), keyword_of(record_type));
    if !seen.insert((key.clone(), comparable(&record))) {
        return;
    }
    if let Some(answer) = answers.get_mut(&key) {
        if let StoredResult::Records(records) = &mut answer.result {
            records.push(record);
        }
        return;
    }
    let result = StoredResult::Records(vec![record]);
    let answer = SnapshotAnswer {
        record_type,
        name: owner,
        result,
    };
    answers.insert(key, answer);
}

/// The data of `record` in a form where two records are equal when DNS takes them as equal: each
/// TXT string after its length, addresses as their octets, and names in ASCII lowercase (RFC 4343
/// §2).
fn comparable(record: &StoredRecord) -> Vec<u8> {
    let mut out = Vec::new();
    match record {
        StoredRecord::Txt(strings) => {
            for string in strings {
                out.extend_from_slice(&wide(string.bytes.len()).to_be_bytes());
                out.extend_from_slice(&string.bytes);
            }
        }
        StoredRecord::A(address) => out.extend_from_slice(&address.octets()),
        StoredRecord::Aaaa(address) => out.extend_from_slice(&address.octets()),
        StoredRecord::Mx {
            preference,
            exchange,
        } => {
            out.extend_from_slice(&preference.to_be_bytes());
            out.extend_from_slice(&exchange.bytes.to_ascii_lowercase());
        }
        StoredRecord::Ptr(name) => out.extend_from_slice(&name.bytes.to_ascii_lowercase()),
    }
    out
}

/// A data value of `bytes`, which stand for records that whoever publishes the zone controls
/// (TRC-013).
fn dns(bytes: Vec<u8>) -> Data {
    let from = Parties {
        caller: false,
        dns: true,
        sender: false,
    };
    Data { bytes, from }
}

/// The rule `rule`, broken at `at`.
fn broken(rule: &'static str, at: usize) -> Broken {
    Broken { rule, at }
}

/// The `document.line_invalid` of line `line` (PAR-001).
fn line_invalid(line: u64, broken: &Broken) -> DocumentError {
    let error = ParseError {
        rule: broken.rule.to_owned(),
        offset: wide(broken.at),
        input: INPUT.to_owned(),
        limit: None,
    };
    DocumentError::LineInvalid { line, error }
}

#[cfg(test)]
mod tests {
    use crate::{
        Answer, DocumentError, DocumentLimits, Limit, LimitsError, ParseError, PastedRecords,
        Question, QuestionId, QuestionType, Record, Snapshot, SnapshotResolver,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// The answer to the question of `record_type` for `name` from the records of `text`.
    fn ask(text: &str, record_type: QuestionType, name: &str) -> Answer {
        let snapshot = PastedRecords::parse(text, &DocumentLimits::default()).unwrap();
        let question = Question {
            id: QuestionId::of(1),
            record_type,
            name: name.as_bytes().to_vec(),
        };
        SnapshotResolver::new(snapshot).answer(&question)
    }

    /// The error of the records of `text`.
    fn error(text: &str) -> DocumentError {
        PastedRecords::parse(text, &DocumentLimits::default()).unwrap_err()
    }

    /// A `document.line_invalid` with `line`, `rule` and `offset`.
    fn invalid(line: u64, rule: &str, offset: u64) -> DocumentError {
        let error = ParseError {
            rule: rule.to_owned(),
            offset,
            input: "pasted records".to_owned(),
            limit: None,
        };
        DocumentError::LineInvalid { line, error }
    }

    /// The TXT answer of one record with `strings`.
    fn txt(strings: &[&[u8]]) -> Answer {
        let mut record = Vec::new();
        for string in strings {
            record.push(string.to_vec());
        }
        Answer::Records(vec![Record::Txt(record)])
    }

    /// DNS-010, DNS-006 and RFC 1035 §5.1: a TXT record of two quoted strings (RES-030).
    #[test]
    fn res_030_a_txt_record_keeps_its_strings() {
        let text = r#"sel._domainkey.void.test. 300 IN TXT "v=DKIM1; k=ed25519; " "p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=""#;
        let key: &[u8] = b"p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
        assert_eq!(
            ask(text, QuestionType::Txt, "sel._domainkey.void.test"),
            txt(&[b"v=DKIM1; k=ed25519; ", key])
        );
    }

    /// DNS-010 and RFC 8020 §2: pasted records answer as complete zone data (RES-031,
    /// RES-032, RES-033).
    #[test]
    fn res_031_032_033_pasted_records_are_the_whole_zone() {
        let text = "void.test. TXT \"a\"\nvoid.test. TXT \"b\"\n";
        let two = Answer::Records(vec![
            Record::Txt(vec![b"a".to_vec()]),
            Record::Txt(vec![b"b".to_vec()]),
        ]);
        assert_eq!(ask(text, QuestionType::Txt, "void.test"), two);
        assert_eq!(ask(text, QuestionType::A, "void.test"), Answer::NoRecords);
        assert_eq!(
            ask(text, QuestionType::Txt, "other.void.test"),
            Answer::NameNotFound
        );
        let key = "sel._domainkey.void.test. TXT \"x\"";
        assert_eq!(
            ask(key, QuestionType::Txt, "_domainkey.void.test"),
            Answer::NoRecords
        );
    }

    /// DNS-010, PAR-001 and RFC 1035 §5.1: an owner name without its final dot (RES-034).
    #[test]
    fn res_034_the_owner_name_is_absolute() {
        let text = r#"sel._domainkey.void.test IN TXT "x""#;
        assert_eq!(error(text), invalid(1, "domain-name", 0));
    }

    /// RFC 1035 §5.1: `\034` is the decimal escape of a quote (RES-035).
    #[test]
    fn res_035_a_decimal_escape_is_one_octet() {
        let text = r#"void.test. IN TXT "a\034b""#;
        assert_eq!(ask(text, QuestionType::Txt, "void.test"), txt(&[b"a\"b"]));
    }

    /// DNS-010 and DNS-006: an MX record (RES-036).
    #[test]
    fn res_036_an_mx_record() {
        let mx = Answer::Records(vec![Record::Mx {
            preference: 10,
            exchange: b"mx.void.test".to_vec(),
        }]);
        let text = "void.test. IN MX 10 mx.void.test.";
        assert_eq!(ask(text, QuestionType::Mx, "void.test"), mx);
    }

    /// DNS-010, RFC 1035 §5.1 and RFC 2181 §8: comments, blank lines, the TTL and the class in
    /// either order, and the A, AAAA, TXT and PTR types (RES-038).
    #[test]
    fn res_038_lines_with_comments_ttls_and_classes() {
        let text = "; the zone\r\n\r\nvoid.test. 300 IN A 192.0.2.1\r\nvoid.test. IN 300 AAAA 2001:db8::1 ; v6\r\nvoid.test. AAAA 2001:db8::1\r\nvoid.test. MX 0 .\r\nVOID.test. TXT v=spf1 -all\r\n1.2.0.192.in-addr.arpa. PTR void.test.\r\n1.2.0.192.in-addr.arpa. PTR VOID.test.\r\n";
        let a_records = Answer::Records(vec![Record::A(Ipv4Addr::new(192, 0, 2, 1))]);
        assert_eq!(ask(text, QuestionType::A, "void.test"), a_records);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let aaaa = Answer::Records(vec![Record::Aaaa(v6)]);
        assert_eq!(ask(text, QuestionType::Aaaa, "void.test"), aaaa);
        let null = Answer::Records(vec![Record::Mx {
            preference: 0,
            exchange: Vec::new(),
        }]);
        assert_eq!(ask(text, QuestionType::Mx, "void.test"), null);
        let spf = txt(&[b"v=spf1", b"-all"]);
        assert_eq!(ask(text, QuestionType::Txt, "void.test"), spf);
        let ptr = Answer::Records(vec![Record::Ptr(b"void.test".to_vec())]);
        let reverse = "1.2.0.192.in-addr.arpa";
        assert_eq!(ask(text, QuestionType::Ptr, reverse), ptr);
        let snapshot = PastedRecords::parse(text, &DocumentLimits::default()).unwrap();
        let bytes = snapshot.to_bytes();
        let again = Snapshot::parse(&bytes, &DocumentLimits::default());
        assert_eq!(again.as_ref(), Ok(&snapshot));
        let written = String::from_utf8(bytes).unwrap();
        let named = r#""zone":true,"answers":[{"type":"PTR""#;
        let kept = r#"{"type":"TXT","name":{"text":"VOID.test","#;
        assert!(
            written.contains(named) && written.contains(kept),
            "{written}"
        );
    }

    /// DNS-010, PAR-001, RFC 1035 §3.3.9 and §5.1, and RFC 2181 §8: the rule and the offset of
    /// the field that breaks the format, on line 2 (RES-039).
    #[test]
    fn res_039_a_broken_line_names_its_rule_and_offset() {
        let cases: [(&str, &str, u64); 13] = [
            (r#" IN TXT "x""#, "domain-name", 0),
            (r#"*.void.test. TXT "x""#, "domain-name", 0),
            ("$ORIGIN void.test.", "domain-name", 0),
            (r#"@ IN TXT "x""#, "domain-name", 0),
            (r#"void.test. 2147483648 TXT "x""#, "TTL", 11),
            (r#"void.test. IN 300 IN TXT "x""#, "type", 18),
            ("void.test. A 192.0.2.01", "address", 21),
            ("void.test. A 192.0.2.1 x", "RDATA", 23),
            ("void.test. MX 65536 mx.void.test.", "preference", 14),
            ("void.test. MX 10 mx.void.test", "domain-name", 17),
            (r#"void.test. TXT "a\256""#, "character-string", 17),
            (r#"void.test. TXT ( "a" )"#, "character-string", 15),
            ("void.test. TXT", "character-string", 14),
        ];
        for (line, rule, offset) in cases {
            let text = format!("void.test. TXT \"ok\"\n{line}");
            assert_eq!(error(&text), invalid(2, rule, offset), "{line}");
        }
    }

    /// PAR-001 and RFC 1035 §5.1: a quoted string without its closing quote (PRS-001).
    #[test]
    fn prs_001_an_open_string_ends_at_the_line_end() {
        let text = r#"void.test. IN TXT "v=spf1 -all"#;
        assert_eq!(error(text), invalid(1, "character-string", 30));
    }

    /// PAR-004: the limits come first (API-919).
    #[test]
    fn api_919_limits_are_checked_first() {
        let limits = DocumentLimits {
            pasted_records_size: 0,
            ..DocumentLimits::default()
        };
        let limit = Limit::PastedRecordsSize;
        let error = DocumentError::LimitsInvalid(LimitsError::OutOfRange { limit });
        assert_eq!(PastedRecords::parse("", &limits), Err(error));
    }

    /// DNS-010: text over `pasted_records_size` (API-920).
    #[test]
    fn api_920_text_over_its_limit_is_refused() {
        let limits = DocumentLimits {
            pasted_records_size: 64,
            ..DocumentLimits::default()
        };
        let text = format!("void.test. TXT \"{}\"", "a".repeat(83));
        assert_eq!(text.len(), 100);
        let limit = Limit::PastedRecordsSize;
        let error = DocumentError::TooLarge { limit };
        assert_eq!(PastedRecords::parse(&text, &limits), Err(error));
    }

    /// DNS-001 and DNS-010: a type and a class that assaytrum doesn't read (API-922).
    #[test]
    fn api_922_only_in_and_five_types_are_read() {
        let cname = "void.test. IN CNAME other.void.test.";
        assert_eq!(error(cname), invalid(1, "type", 14));
        assert_eq!(error(r#"void.test. CH TXT "x""#), invalid(1, "class", 11));
    }

    /// RFC 1035 §5.1: a character-string of 256 octets (API-923).
    #[test]
    fn api_923_a_string_holds_at_most_255_octets() {
        let text = format!("void.test. TXT \"{}\"", "a".repeat(256));
        assert_eq!(error(&text), invalid(1, "character-string", 15));
        let fits = format!("void.test. TXT \"{}\"", "a".repeat(255));
        assert!(PastedRecords::parse(&fits, &DocumentLimits::default()).is_ok());
    }
}
