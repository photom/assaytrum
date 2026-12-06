//! The DMARC Policy Record (RFC 9989 §4.7 and §4.8, RFC 7489 §6.3 and §6.4):
//! the version check and the pieces of the record. Tag names keep their
//! case, and white space around a value isn't part of it (ADR 0024). White
//! space may come before the first tag, and a piece between semicolons that
//! is no tag is skipped (ADR 0073). The tags of each mode and their values
//! come in the next change.

use core::ops::Range;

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

/// The form of a piece.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Form {
    /// A tag with this name.
    Tag { name: Range<usize> },
    /// No `=`, or a name that isn't `1*ALPHA` (ADR 0073).
    Malformed,
}

/// The pieces of `text`, a TXT record with its strings joined, after its
/// first tag `v=DMARC1`, in record order and without empty ones (RFC 9989
/// §4.7, §4.8).
pub(crate) fn pieces(text: &[u8]) -> Result<Vec<Piece>, NotDmarc> {
    let mut ranges = split(text).into_iter();
    // The first piece must be `v=DMARC1`, after any white space (ADR 0073).
    let Some(first) = ranges.next() else {
        return Err(NotDmarc::VNotFirst);
    };
    match tag_of(text, first) {
        Some((name, value)) if text.get(name.clone()) == Some(b"v".as_slice()) => {
            if text.get(value) != Some(b"DMARC1".as_slice()) {
                return Err(NotDmarc::Version);
            }
        }
        _ => return Err(NotDmarc::VNotFirst),
    }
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
    Ok(found)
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

#[cfg(test)]
mod tests {
    use super::{Form, NotDmarc, pieces};

    /// Each piece of `text` as its name, or `-` for one that is no tag, and
    /// its value.
    fn found(text: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        for piece in pieces(text.as_bytes()).unwrap() {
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
}
