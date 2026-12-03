//! Entry points for the fuzz targets in `fuzz/` (SAF-003, ADR 0069). The `fuzzing` feature builds
//! this module for those targets alone: it isn't part of the API, and any release can change it.
//! Each entry point runs the parsers of one area on its input and returns whether every result
//! keeps the promises of those parsers. It never panics (ADR 0004). The fuzz target asserts what
//! it returns, and a panic, an overflow or a loop that never ends shows in the target itself.

use core::ops::Range;

use crate::base64::{self, Base64Error};
use crate::crypto::rsa::{KeyData, KeyForm, PublicKey};
use crate::tags::canon::{self, Algorithm, CanonError, Canonicalization};
use crate::tags::fields::{self, CopiedField, FieldsError};
use crate::tags::groups::{self, GroupsError, HashValues, SignatureValue};
use crate::tags::number::{self, Digits, Number, NumberError};
use crate::tags::qp::{self, QpError};
use crate::tags::recipe::{self, RecipeError};
use crate::tags::{Grammar, TagList, TagListError};
use crate::trace::wide;
use crate::{DocumentError, DocumentLimits, Limits, PastedRecords, Snapshot};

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

/// The groups of DKIM2 `h=` (draft-09 §9.3).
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

/// The groups of DKIM2 `s=` (draft-09 §10.9).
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

/// The recipes of DKIM2 `r=` within `limits` (draft-09 §9.2). The decoded JSON is shorter than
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
    use super::{offset_in_line, pasted_records, rsa_key_data, tags};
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
}
