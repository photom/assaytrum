//! Entry points for the fuzz targets in `fuzz/` (SAF-003, ADR 0069). The `fuzzing` feature builds
//! this module for those targets alone: it isn't part of the API, and any release can change it.
//! Each entry point runs the parsers of one area on its input and returns whether every result
//! keeps the promises of those parsers. It never panics (ADR 0004). The fuzz target asserts what
//! it returns, and a panic, an overflow or a loop that never ends shows in the target itself.

mod addresses;
mod body;
#[cfg(feature = "unstable-dkim2")]
mod body_versions;
mod cases;
#[cfg(feature = "unstable-dkim2")]
mod compared_messages;
mod header;
#[cfg(feature = "unstable-dkim2")]
mod header_versions;
mod json_text;
mod key_records;
mod snapshots;
mod traces;

use core::ops::Range;

use crate::base64::{self, Base64Error};
use crate::crypto::rsa::{KeyData, KeyForm, PublicKey};
use crate::dmarc::evaluation::SLOT;
use crate::dmarc::record::{self, Form, Mode, Read};
use crate::dmarc::result::{RECORD, RESULT};
use crate::dmarc::uri;
use crate::ip::{self, Grammar as IpGrammar};
use crate::spf::record::{Mechanism, Record};
use crate::tags::canon::{self, Algorithm, CanonError, Canonicalization};
use crate::tags::fields::{self, CopiedField, FieldsError};
use crate::tags::flags::{self, FlagsError};
use crate::tags::groups::{self, GroupsError, HashValues, SignatureValue};
use crate::tags::number::{self, Digits, Number, NumberError};
use crate::tags::qp::{self, QpError};
use crate::tags::recipe::{self, RecipeError};
use crate::tags::{Grammar, TagList, TagListError};
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::{AuthResError, AuthenticationResults, AuthservId, FieldForm, Limit, Limits};
use crate::{DocumentError, DocumentLimits, Level, LineBreak, PastedRecords, Snapshot};

pub use addresses::{domain_name, envelope_addresses, header_addresses};
pub use body::body;
#[cfg(feature = "unstable-dkim2")]
pub use body_versions::body_versions;
pub use cases::demo_case;
#[cfg(feature = "unstable-dkim2")]
pub use compared_messages::compared_messages;
pub use header::header_section;
#[cfg(feature = "unstable-dkim2")]
pub use header_versions::header_versions;
pub use json_text::json_text;
pub use key_records::key_record;
pub use snapshots::snapshot;
pub use traces::trace;

/// The grammars of a tag list (HDR-006).
const GRAMMARS: [Grammar; 3] = [Grammar::Dkim, Grammar::DkimUtf8, Grammar::Dkim2];

/// The rules of the numeric tags (HDR-013).
const DIGITS: [Digits; 3] = [Digits::DkimTime, Digits::DkimLength, Digits::Dkim2];

/// Runs the tag=value list parser under each grammar, and every value decoder, on `input`
/// (TAG-060). Returns whether each error offset and each range lies within `input`, and whether
/// each decoded value is no longer than `input`.
pub fn tags(input: &[u8]) -> bool {
    let mut kept = true;
    for grammar in GRAMMARS {
        kept &= tag_list(input, grammar);
        kept &= quoted_printable(input, grammar);
        kept &= copies(input, grammar);
    }
    for digits in DIGITS {
        kept &= decimal(input, digits);
    }
    kept &= base64_value(input);
    kept &= names(input);
    kept &= canonicalization(input);
    kept &= hashes(input);
    kept &= signatures(input);
    kept &= flags(input);
    kept &= recipes(input, &Limits::default());
    // Small limits, so that short inputs reach the size and depth errors too.
    let small = Limits {
        recipe_size: 64,
        recipe_depth: 2,
        ..Limits::default()
    };
    kept &= recipes(input, &small);
    kept
}

/// Runs the pasted records parser on `input` with the default limits, when `input` is UTF-8
/// (RES-037). Returns whether each error names a line of `input` and an offset within that
/// line, and whether each snapshot reads back from its own bytes.
pub fn pasted_records(input: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(input) else {
        return true;
    };
    let limits = DocumentLimits::default();
    match PastedRecords::parse(text, &limits) {
        Ok(snapshot) => Snapshot::parse(&snapshot.to_bytes(), &limits) == Ok(snapshot),
        Err(DocumentError::LineInvalid { line, error }) => {
            offset_in_line(input, line, error.offset)
        }
        // Text over `pasted_records_size` is refused before any line is read.
        Err(DocumentError::TooLarge { .. }) => true,
        Err(_) => false,
    }
}

/// The version and the space that start every record that [`spf_record`] parses.
const SPF_START: &[u8] = b"v=spf1 ";

/// Runs the SPF record parser on `v=spf1 ` followed by `input` (SPR-100, SPR-101). Returns
/// whether an error's offset lies within `input` or at its end, and whether each range of a
/// record that parses lies within `input`, inside its term where it belongs to one.
pub fn spf_record(input: &[u8]) -> bool {
    let record = [SPF_START, input].concat();
    match Record::parse(&record) {
        Ok(parsed) => record_ranges(&parsed, &record),
        Err(error) => SPF_START.len() <= error.at && error.at <= record.len(),
    }
}

/// The start of a DMARC record that hands the rest to the parser of its pieces.
const DMARC_START: &[u8] = b"v=DMARC1;";

/// Runs the DMARC record parser on `v=DMARC1;` followed by `input`, for its pieces and for the tags
/// of each mode, whose trace steps it records (DMR-080, DMR-081). Returns whether the value of the
/// leading `v` lies within the start, each piece lies within the record in record order, after the
/// start, with a name of letters before its value, a piece that is no tag not empty, and no white
/// space at either end of a name or a value, and whether each name and value that each mode reads
/// lies after the start and within the record.
pub fn dmarc_record(input: &[u8]) -> bool {
    let record = [DMARC_START, input].concat();
    let Ok(pieces) = record::pieces(&record) else {
        return false;
    };
    let mut kept = pieces.version.end < DMARC_START.len();
    let mut end = DMARC_START.len();
    for piece in pieces.rest {
        let start = match &piece.form {
            Form::Tag { name } => {
                kept &= match record.get(name.clone()) {
                    Some(written) => !written.is_empty() && letters(written),
                    None => false,
                };
                kept &= name.end <= piece.value.start;
                name.start
            }
            Form::Malformed => {
                kept &= !piece.value.is_empty();
                piece.value.start
            }
        };
        kept &= match record.get(piece.value.clone()) {
            Some(value) => {
                !matches!(value.first(), Some(b' ' | b'\t'))
                    && !matches!(value.last(), Some(b' ' | b'\t'))
            }
            None => false,
        };
        kept &= end <= start;
        end = piece.value.end;
    }
    for mode in [Mode::Rfc9989, Mode::Rfc7489] {
        let Ok(parsed) = record::parse(&record, mode) else {
            return false;
        };
        // The steps of the record go to a recorder with room for 1 MiB, so the
        // tag steps of a long record still run after its record step.
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let position = [SLOT, RESULT, RECORD];
        record::record_steps(&mut recorder, &position, (&record, &parsed), mode);
        for read in parsed.pieces {
            let range = match read {
                Read::Tag { name, value, .. } => {
                    kept &= DMARC_START.len() <= name.start && name.end <= value.start;
                    value
                }
                Read::Malformed(value) => value,
            };
            kept &= DMARC_START.len() <= range.start && range.end <= record.len();
        }
    }
    kept
}

/// Whether `written` holds only ASCII letters.
fn letters(written: &[u8]) -> bool {
    for octet in written {
        if !octet.is_ascii_alphabetic() {
            return false;
        }
    }
    true
}

/// Runs the parser of DMARC reporting URIs on `input` (DMR-082). Returns whether the entries lie
/// within `input` in order, each without white space at either end, with one comma and white
/// space alone between two of them.
pub fn dmarc_uris(input: &[u8]) -> bool {
    let mut kept = true;
    let mut previous = None;
    for entry in uri::entries(input) {
        let Some(text) = input.get(entry.range.clone()) else {
            return false;
        };
        kept &= !matches!(text.first(), Some(b' ' | b'\t'));
        kept &= !matches!(text.last(), Some(b' ' | b'\t'));
        if let Some(end) = previous {
            kept &= match input.get(end..entry.range.start) {
                Some(between) => separator(between),
                None => false,
            };
        }
        previous = Some(entry.range.end);
    }
    kept
}

/// Whether `between` is one comma with space and tab around it.
fn separator(between: &[u8]) -> bool {
    let mut commas = 0;
    for octet in between {
        match octet {
            b',' => commas += 1,
            b' ' | b'\t' => {}
            _ => return false,
        }
    }
    commas == 1
}

/// Runs the IPv6 address parser on `input` under both grammars (SPR-102). Returns whether each
/// address it accepts, written in the form of RFC 5952 §4 or §5, parses back to the same
/// address.
pub fn ipv6_address(input: &[u8]) -> bool {
    let mut kept = true;
    for grammar in [IpGrammar::Smtp, IpGrammar::Spf] {
        if let Ok(address) = ip::ipv6(input, grammar) {
            // `Display` writes the form of RFC 5952 §4, and the mixed notation of §5 for an
            // IPv4-mapped address.
            let text = address.to_string();
            kept &= ip::ipv6(text.as_bytes(), grammar) == Ok(address);
        }
    }
    kept
}

/// Runs the parser of Authentication-Results fields and the reader of their version on `input`, as
/// the value of a field with folds of CRLF, then of LF, and as an authserv-id (ARH-009). Returns
/// whether each error names a rule and an offset within `input`, whether the parts of a field that
/// parses are no longer than `input` together, whether the reader gives the version of such a field,
/// and whether a field with each authserv-id that `AuthservId::new` accepts parses and carries it.
pub fn authentication_results(input: &[u8]) -> bool {
    let limits = Limits::default();
    let mut kept = true;
    let mut form = FieldForm::default();
    for folds in [LineBreak::Crlf, LineBreak::Lf] {
        form.folds = folds;
        let version = AuthenticationResults::parse_version(input, form, &limits);
        kept &= match AuthenticationResults::parse(input, form, &limits) {
            Ok(read) => size_of_parts(&read) <= input.len() && version == Ok(read.version),
            Err(error) => within(&error, input),
        };
        if let Err(error) = &version {
            kept &= within(error, input);
        }
    }
    if let Ok(id) = AuthservId::new(input) {
        let mut field = id.as_bytes().to_vec();
        field.extend_from_slice(b"; none");
        let form = FieldForm::default();
        let carries = AuthenticationResults::carries_authserv_id(&field, form, &id, &limits);
        kept &= match AuthenticationResults::parse(&field, form, &limits) {
            Ok(read) => read.results.is_empty() && carries == Ok(true),
            // The six octets more can pass the limit.
            Err(AuthResError::Syntax(error)) => error.limit == Some(Limit::HeaderFieldSize),
            Err(_) => false,
        };
    }
    kept
}

/// Whether `error` names a rule and an offset within `input`.
fn within(error: &AuthResError, input: &[u8]) -> bool {
    match error {
        AuthResError::Syntax(error) => !error.rule.is_empty() && error.offset <= wide(input.len()),
        _ => false,
    }
}

/// The octets of all parts of `read` together.
fn size_of_parts(read: &AuthenticationResults) -> usize {
    let mut size = read.authserv_id.len();
    if let Some(version) = &read.version {
        size += version.len();
    }
    for result in &read.results {
        size += result.method.len() + result.result.len();
        if let Some(version) = &result.method_version {
            size += version.len();
        }
        if let Some(reason) = &result.reason {
            size += reason.len();
        }
        for property in &result.properties {
            size += property.ptype.len() + property.property.len() + property.value.len();
        }
    }
    size
}

/// Whether every range that `parsed` holds lies within the input after `v=spf1 `, with a
/// `domain-spec` and a modifier name that aren't empty, and each `domain-spec` of a mechanism
/// inside its term.
fn record_ranges(parsed: &Record, record: &[u8]) -> bool {
    let mut kept = true;
    for directive in &parsed.directives {
        let term = &directive.term;
        kept &= spf_range(term, record, false);
        let domain = match &directive.mechanism {
            Mechanism::Include(range) | Mechanism::Exists(range) => Some(range),
            Mechanism::A { domain, .. } | Mechanism::Mx { domain, .. } | Mechanism::Ptr(domain) => {
                domain.as_ref()
            }
            Mechanism::All | Mechanism::Ip4(..) | Mechanism::Ip6(..) => None,
        };
        if let Some(range) = domain {
            kept &= spf_range(range, record, false) && term.start < range.start;
            kept &= range.end <= term.end;
        }
    }
    if let Some(range) = &parsed.redirect {
        kept &= spf_range(range, record, false);
    }
    if let Some(range) = &parsed.exp {
        kept &= spf_range(range, record, false);
    }
    for unknown in &parsed.unknown {
        kept &= spf_range(&unknown.name, record, false);
        kept &= spf_range(&unknown.value, record, true) && unknown.name.end < unknown.value.start;
    }
    kept
}

/// Whether `range` lies within `record` after `v=spf1 `, and isn't empty unless `empty` allows
/// it.
fn spf_range(range: &Range<usize>, record: &[u8], empty: bool) -> bool {
    let size = if empty {
        range.start <= range.end
    } else {
        range.start < range.end
    };
    size && SPF_START.len() <= range.start && range_within(range, record)
}

/// Runs the reader of RSA key data on `input` (KEY-091). Returns whether each key data it
/// accepts keeps the promises of its type, with a modulus that fits in `input`, a
/// SubjectPublicKeyInfo that names `rsaEncryption`, and whether a key of up to 8,192 bits
/// builds from it.
pub fn rsa_key_data(input: &[u8]) -> bool {
    let Ok(data) = KeyData::decode(input) else {
        return true;
    };
    let modulus = data.modulus_bits();
    let exponent = data.exponent_bits();
    let mut kept = data.keeps_its_promises();
    kept &= modulus <= wide(input.len()).saturating_mul(8);
    if data.form() == KeyForm::SubjectPublicKeyInfo {
        kept &= holds(input, &RSA_ENCRYPTION);
    }
    if data.exponent_is_65537() {
        kept &= exponent == 17;
    }
    if modulus > 8192 {
        return kept;
    }
    let Some(key) = PublicKey::new(&data) else {
        return false;
    };
    if modulus <= 2048 {
        // A signature of zeros gives an encoded message of zeros, which no padding matches
        // (RFC 8017 §9.2). Larger keys are left out to keep each run short.
        let zeros = [0; 256];
        let Ok(octets) = usize::try_from(modulus.div_ceil(8)) else {
            return false;
        };
        let Some(signature) = zeros.get(..octets) else {
            return false;
        };
        kept &= !key.verify_sha256(&[0; 32], signature);
    }
    kept
}

/// The DER of the OID rsaEncryption, 1.2.840.113549.1.1.1 (RFC 8017 Appendix C).
const RSA_ENCRYPTION: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
];

/// Whether `part` occurs in `input`.
fn holds(input: &[u8], part: &[u8]) -> bool {
    for window in input.windows(part.len()) {
        if window == part {
            return true;
        }
    }
    false
}

/// Whether `input` has a line `line`, counted from 1, and `offset` lies within that line or at
/// its end. A CR before the LF belongs to the line end, as the parser takes it.
fn offset_in_line(input: &[u8], line: u64, offset: u64) -> bool {
    let mut number = 1;
    let mut start = 0;
    for (at, octet) in input.iter().enumerate() {
        if number == line {
            break;
        }
        if *octet == b'\n' {
            number += 1;
            start = at + 1;
        }
    }
    if number != line {
        return false;
    }
    let mut end = start;
    while let Some(octet) = input.get(end) {
        if *octet == b'\n' {
            break;
        }
        end += 1;
    }
    if end > start && input.get(end - 1) == Some(&b'\r') && input.get(end) == Some(&b'\n') {
        end -= 1;
    }
    offset <= wide(end - start)
}

/// Whether `range` runs forward and ends within `input`.
fn range_within(range: &Range<usize>, input: &[u8]) -> bool {
    range.start <= range.end && range.end <= input.len()
}

/// The tag-list parser (HDR-006).
fn tag_list(input: &[u8], grammar: Grammar) -> bool {
    match TagList::parse(input, grammar) {
        Ok(list) => {
            for tag in list.tags() {
                if !(range_within(&tag.name, input) && range_within(&tag.value, input)) {
                    return false;
                }
            }
            true
        }
        Err(TagListError::Syntax(_rule, offset)) => offset <= input.len(),
        Err(TagListError::Duplicate(name)) => range_within(&name, input),
    }
}

/// The offset of a base64 error.
fn base64_offset(error: Base64Error) -> usize {
    match error {
        Base64Error::Syntax(at) | Base64Error::Padding(at) | Base64Error::PadBits(at) => at,
    }
}

/// The offset of a dkim-quoted-printable error.
fn qp_offset(error: QpError) -> usize {
    match error {
        QpError::HexOctet(at) | QpError::Char(at) => at,
    }
}

/// The offset of an `h=` or `z=` error.
fn fields_offset(error: FieldsError) -> usize {
    match error {
        FieldsError::Name(at) | FieldsError::Separator(at) | FieldsError::Colon(at) => at,
        FieldsError::Value(error) => qp_offset(error),
    }
}

/// The base64 decoder (ADR 0066).
fn base64_value(input: &[u8]) -> bool {
    match base64::decode(input) {
        Ok(octets) => octets.len() <= input.len(),
        Err(error) => base64_offset(error) <= input.len(),
    }
}

/// The dkim-quoted-printable decoder (RFC 6376 §2.11).
fn quoted_printable(input: &[u8], grammar: Grammar) -> bool {
    match qp::decode(input, grammar) {
        Ok(value) => value.len() <= input.len(),
        Err(error) => qp_offset(error) <= input.len(),
    }
}

/// The names of DKIM `h=` (RFC 6376 §3.5).
fn names(input: &[u8]) -> bool {
    match fields::names(input) {
        Ok(names) => {
            for name in &names {
                if !range_within(name, input) {
                    return false;
                }
            }
            true
        }
        Err(error) => fields_offset(error) <= input.len(),
    }
}

/// The copies of DKIM `z=` (RFC 6376 §3.5).
fn copies(input: &[u8], grammar: Grammar) -> bool {
    match fields::copies(input, grammar) {
        Ok(copies) => {
            for CopiedField { name, value } in copies {
                if !range_within(&name, input) || value.len() > input.len() {
                    return false;
                }
            }
            true
        }
        Err(error) => fields_offset(error) <= input.len(),
    }
}

/// The DKIM `c=` decoder, which gives `simple/simple` with no value (RFC 6376 §3.5).
fn canonicalization(input: &[u8]) -> bool {
    let default = Canonicalization {
        header: Algorithm::Simple,
        body: Algorithm::Simple,
    };
    if canon::canonicalization(None) != Ok(default) {
        return false;
    }
    match canon::canonicalization(Some(input)) {
        Ok(Canonicalization {
            header: _header,
            body: _body,
        }) => true,
        Err(CanonError::Syntax(at)) => at <= input.len(),
        Err(CanonError::Unrecognized(name)) => range_within(&name, input),
    }
}

/// The decimal decoder under the rule `digits` (HDR-013).
fn decimal(input: &[u8], digits: Digits) -> bool {
    match number::decimal(input, digits) {
        Ok(Number::Finite(_value)) => true,
        Ok(Number::Infinite) => true,
        Err(NumberError(at)) => at <= input.len(),
    }
}

/// Whether a hash set of DKIM2 `h=` lies within `input`.
fn hash_set_within(set: HashValues, input: &[u8]) -> bool {
    let HashValues {
        algorithm,
        header,
        body,
    } = set;
    range_within(&algorithm, input) && header.len() <= input.len() && body.len() <= input.len()
}

/// Whether a signature set of DKIM2 `s=` lies within `input`.
fn signature_set_within(set: SignatureValue, input: &[u8]) -> bool {
    let SignatureValue {
        selector,
        algorithm,
        written,
        signature,
    } = set;
    let names = range_within(&selector, input) && range_within(&algorithm, input);
    names && range_within(&written, input) && signature.len() <= input.len()
}

/// Whether a DKIM2 group error lies within `input`.
fn groups_error_within(error: GroupsError, input: &[u8]) -> bool {
    match error {
        GroupsError::Algorithm(at)
        | GroupsError::Selector(at)
        | GroupsError::Colon(at)
        | GroupsError::Separator(at) => at <= input.len(),
        GroupsError::Value(error) => base64_offset(error) <= input.len(),
        GroupsError::Repeat(name) => range_within(&name, input),
    }
}

/// The groups of DKIM2 `h=` (draft-12 §9.3).
fn hashes(input: &[u8]) -> bool {
    match groups::hashes(input) {
        Ok(groups) => {
            for set in groups.into_iter().flatten() {
                if !hash_set_within(set, input) {
                    return false;
                }
            }
            true
        }
        Err(error) => groups_error_within(error, input),
    }
}

/// The groups of DKIM2 `s=` (draft-12 §10.9).
fn signatures(input: &[u8]) -> bool {
    match groups::signatures(input) {
        Ok(groups) => {
            for set in groups.into_iter().flatten() {
                if !signature_set_within(set, input) {
                    return false;
                }
            }
            true
        }
        Err(error) => groups_error_within(error, input),
    }
}

/// The flags of DKIM2 `f=` (draft-12 §10.10).
fn flags(input: &[u8]) -> bool {
    match flags::flags(input) {
        Ok(read) => {
            for flag in read {
                if !range_within(&flag, input) {
                    return false;
                }
            }
            true
        }
        Err(FlagsError::Flag(at) | FlagsError::Separator(at)) => at <= input.len(),
    }
}

/// The recipes of DKIM2 `r=` within `limits` (draft-12 §9.2). The decoded JSON is shorter than
/// `input`, so each offset into it and its size must lie within the length of `input`.
fn recipes(input: &[u8], limits: &Limits) -> bool {
    match recipe::recipes(input, limits) {
        Ok(members) => members.len() <= input.len(),
        Err(RecipeError::Value(error)) => base64_offset(error) <= input.len(),
        Err(RecipeError::Size(size)) => size <= input.len(),
        Err(RecipeError::Json(at) | RecipeError::Depth(at) | RecipeError::Object(at)) => {
            at <= input.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DMARC_START, dmarc_record, dmarc_uris, ipv6_address, offset_in_line, pasted_records,
        rsa_key_data, spf_record, tags,
    };
    use crate::base64;
    use crate::crypto::rsa::KeyData;
    use crate::crypto::rsa::tests::{RFC_6376, RFC_8463, SPKI_HEAD};

    #[test]
    fn tag_060_every_decoder_keeps_its_results_within_the_input() {
        let cases: [&[u8]; 8] = [
            b"",
            b"v=1; a=rsa-sha256",
            b"a=\r\n \r\n ;",
            b"sha256:AAAA:BBBB|x:CCCC:DDDD",
            b"one:rsa-sha256:AAAA,two:x:BBBB",
            b"eyJiIjpbW11dfQ==",
            b"Subject:a=2\r\n 0|=",
            b"\xff\xfe=\r\n\r\n;;||::",
        ];
        for input in cases {
            assert!(tags(input));
        }
    }

    /// SAF-003, DNS-010 and PAR-001: the pasted records parser keeps its errors within their
    /// line, and its snapshots read back (RES-037).
    #[test]
    fn res_037_pasted_record_errors_name_a_line_and_an_offset_inside_it() {
        let cases: [&[u8]; 8] = [
            b"",
            b"void.test. TXT \"x\"\n",
            b"void.test. TXT \"x\r\n",
            b"void.test. MX 0 .\r\nvoid.test. A 192.0.2.1 ; c",
            b"\n\n void.test. TXT x",
            b"void.test. TXT \"a\\25",
            b"*.void.test. A ::1",
            b"\xff\xfe void.test.",
        ];
        for input in cases {
            assert!(pasted_records(input));
        }
        let text = b"ab\r\ncde\n";
        assert!(offset_in_line(text, 1, 2) && offset_in_line(text, 2, 3));
        assert!(offset_in_line(text, 3, 0));
        assert!(!offset_in_line(text, 1, 3) && !offset_in_line(text, 2, 4));
        assert!(!offset_in_line(text, 0, 0) && !offset_in_line(text, 4, 0));
    }

    #[test]
    fn key_091_rsa_key_data_has_a_modulus_and_an_exponent() {
        let mut cases = vec![
            Vec::new(),
            b"0".to_vec(),
            vec![0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03],
            vec![0x30, 0x06, 0x02, 0x01, 0x04, 0x02, 0x01, 0x03],
            vec![0x30, 0x80, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03, 0x00, 0x00],
        ];
        for text in [RFC_6376, RFC_8463] {
            let der = base64::decode(text.as_bytes()).unwrap();
            cases.push(der[SPKI_HEAD..].to_vec());
            cases.push(der);
        }
        // Odd moduli of 4,096 bits, which builds but isn't verified, and of 8,200 bits, which
        // doesn't build, each with the exponent 3.
        for octets in [512_usize, 1025] {
            let mut content = vec![0x02, 0x82];
            content.extend_from_slice(&u16::try_from(octets + 1).unwrap().to_be_bytes());
            content.push(0);
            content.extend_from_slice(&vec![0xff; octets]);
            content.extend_from_slice(&[0x02, 0x01, 0x03]);
            let mut der = vec![0x30, 0x82];
            der.extend_from_slice(&u16::try_from(content.len()).unwrap().to_be_bytes());
            der.extend_from_slice(&content);
            assert!(KeyData::decode(&der).is_ok());
            cases.push(der);
        }
        for input in &cases {
            assert!(rsa_key_data(input), "{input:x?}");
        }
    }

    /// SAF-001, SAF-003, REC-010, PAR-001, RFC 7208 §3.1 and §4.6: the SPF record parser keeps
    /// its errors and ranges within the record, for chosen inputs and for inputs from a seeded
    /// generator of up to 64 KiB (SPR-100, SPR-101).
    #[test]
    fn spr_100_101_spf_record_results_stay_within_the_record() {
        let cases: [&[u8]; 9] = [
            b"",
            b"-all",
            b"include:_spf.void.test a mx:m.void.test/24//64 ptr ip4:192.0.2.0/24 -all",
            b"redirect=%{d}. exp=x.void.test foo=%{l}",
            b"ip6:2001:db8::/129",
            b"a:caf\xc3\xa9.void.test",
            b"exists:%{i99999999999999999999r}.void.test include",
            b"\t\x00%{",
            b"     ",
        ];
        for input in cases {
            assert!(spf_record(input));
        }
        // A record of exactly 64 KiB, with `v=spf1 ` before the input.
        let mut large = Vec::new();
        while large.len() < 64 * 1024 {
            large.extend_from_slice(b"a:%{d2r}.void.test ");
        }
        large.truncate(64 * 1024 - 7);
        assert!(spf_record(&large));
        // Inputs from a seeded generator: pieces of SPF syntax and any octet, of lengths up to
        // 64 KiB, the same on every run.
        let mut state: u64 = 0x5350_5231_3030;
        for round in 0..200_usize {
            let length = if round == 199 {
                64 * 1024 - 7
            } else {
                round % 40 * 9
            };
            let input = generated(&mut state, length);
            assert!(spf_record(&input), "round {round}");
        }
    }

    /// `length` octets of pieces of SPF syntax and single octets, from the generator `state`.
    fn generated(state: &mut u64, length: usize) -> Vec<u8> {
        let pieces: [&[u8]; 12] = [
            b" ",
            b"-all",
            b"a",
            b":",
            b"/",
            b"//",
            b"%{d2r}",
            b"ip4:192.0.2.0",
            b"=",
            b".void.test",
            b"%",
            b"\xff",
        ];
        let mut input = Vec::new();
        while input.len() < length {
            // A linear congruential step, with the constants of Knuth's MMIX.
            *state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let pick = usize::try_from(*state >> 33).unwrap();
            if pick % 4 == 0 {
                input.push(u8::try_from(pick >> 8 & 0xff).unwrap());
            } else {
                input.extend_from_slice(pieces[pick % pieces.len()]);
            }
        }
        input.truncate(length);
        input
    }

    /// SAF-001, SAF-003, REC-031 and PAR-002: the pieces of a DMARC record lie within it in
    /// order, for chosen inputs and for inputs from the seeded generator of up to 64 KiB
    /// (DMR-080, DMR-081).
    #[test]
    fn dmr_080_081_dmarc_records_stay_within_the_record() {
        let cases: [&[u8]; 6] = [
            b"",
            b" p=reject; sp=none ;",
            b";;;=;a=;=b;1x=y; junk",
            b"rua=mailto:a@void.test, x; v=DMARC2",
            b"\t\x00\xff=;p=\xc3\xa9",
            b"     ",
        ];
        for input in cases {
            assert!(dmarc_record(input));
        }
        let mut state: u64 = 0x444d_5230_3830;
        for round in 0..200_usize {
            let length = if round == 199 {
                64 * 1024 - DMARC_START.len()
            } else {
                round % 40 * 9
            };
            let input = generated(&mut state, length);
            assert!(dmarc_record(&input), "round {round}");
        }
    }

    /// SAF-003 and REC-033: the entries of a list of reporting URIs lie within it, in order and
    /// trimmed (DMR-082).
    #[test]
    fn dmr_082_reporting_uris_stay_within_their_input() {
        let cases: [&[u8]; 6] = [
            b"",
            b",",
            b" , ,mailto:a@void.test ,",
            b"mailto:a@void.test!10m, http://[::1]:8/x",
            b"\t\t",
            b"\xff,%,!",
        ];
        for input in cases {
            assert!(dmarc_uris(input));
        }
    }

    /// SAF-003, REC-012 and RFC 5952 §4: each IPv6 address the parser accepts reads back from
    /// its text form (SPR-102).
    #[test]
    fn spr_102_ipv6_addresses_read_back_from_their_text() {
        let cases: [&[u8]; 8] = [
            b"::",
            b"::1",
            b"2001:db8::cb01",
            b"2001:DB8:0:0:1:0:0:1",
            b"::ffff:192.0.2.1",
            b"2001:db8:0:1:1:1:1:1",
            b"fe80::1%eth0",
            b"1:2:3:4:5:6:7:8:9",
        ];
        for input in cases {
            assert!(ipv6_address(input));
        }
    }
}
