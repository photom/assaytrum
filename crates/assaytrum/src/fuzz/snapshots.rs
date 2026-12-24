//! The fuzz entry point of the reader of snapshots.

use core::net::IpAddr;

use crate::json::{self, Json};
use crate::trace::{member, wide};
use crate::{DocumentError, DocumentLimits, Snapshot};

/// Reads `input` as a snapshot (RES-049). Returns whether an error has an offset within `input`,
/// or a major version other than 1, and whether a snapshot writes values that `input` holds and
/// reads back from its bytes.
pub fn snapshot(input: &[u8]) -> bool {
    let limits = DocumentLimits::default();
    match Snapshot::parse(input, &limits) {
        Ok(snapshot) => {
            let given = json::read(input, limits.document_depth);
            let written = json::read(&snapshot.to_bytes(), limits.document_depth);
            let (Ok(Json::Object(given)), Ok(Json::Object(written))) = (given, written) else {
                return false;
            };
            // A member that has no value in the snapshot had none in the document.
            for name in ["answers", "suffixes", "zone"] {
                match (member(&written, name), member(&given, name)) {
                    (Some(_), _) | (None, None | Some(Json::Bool(false))) => {}
                    (None, Some(Json::Array(items))) if items.is_empty() => {}
                    (None, Some(_)) => return false,
                }
            }
            contained(&Json::Object(written), &Json::Object(given))
                && reads_back(&snapshot, &limits)
        }
        Err(error) => explained(&error, input),
    }
}

/// Whether `error` is one that a reader of documents gives for `input`: an offset lies within
/// `input`, and an unknown major version is other than 1.
pub(super) fn explained(error: &DocumentError, input: &[u8]) -> bool {
    match error {
        DocumentError::Syntax(error) => error.offset <= wide(input.len()),
        DocumentError::VersionUnknown { major } => *major != 1,
        DocumentError::TooLarge { .. }
        | DocumentError::TooDeep
        | DocumentError::TypeMismatch
        | DocumentError::MemberInvalid { .. }
        | DocumentError::Order => true,
        _ => false,
    }
}

/// Whether `snapshot` reads back from its bytes, and writes the same bytes again.
pub(super) fn reads_back(snapshot: &Snapshot, limits: &DocumentLimits) -> bool {
    match Snapshot::parse(&snapshot.to_bytes(), limits) {
        Ok(again) => again == *snapshot && again.to_bytes() == snapshot.to_bytes(),
        Err(_) => false,
    }
}

/// Whether `given` holds each value of `written`. The two may differ in the version, in the order
/// of the parties of a value, in the notation of an address, and in the encoding of text, which
/// `given` may hold as base64url.
pub(super) fn contained(written: &Json, given: &Json) -> bool {
    let mut kept = true;
    match (written, given) {
        (Json::Object(written), Json::Object(given)) => {
            for (name, value) in written {
                kept &= match (name.as_str(), member(given, name)) {
                    ("v", Some(_)) => true,
                    ("from", Some(parties)) => same_parties(value, parties),
                    ("text", None) => member(given, "base64url").is_some(),
                    (_, Some(given)) => contained(value, given),
                    (_, None) => false,
                };
            }
            kept
        }
        (Json::Array(written), Json::Array(given)) => {
            for (value, given) in written.iter().zip(given) {
                kept &= contained(value, given);
            }
            kept && written.len() == given.len()
        }
        (Json::String(written), Json::String(given)) => {
            match (written.parse::<IpAddr>(), given.parse::<IpAddr>()) {
                (Ok(written), Ok(given)) => written == given,
                _ => written == given,
            }
        }
        _ => written == given,
    }
}

/// Whether two lists hold the same parties, each once.
fn same_parties(written: &Json, given: &Json) -> bool {
    let (Json::Array(written), Json::Array(given)) = (written, given) else {
        return false;
    };
    let mut kept = written.len() == given.len();
    for party in written {
        kept &= given.contains(party);
    }
    kept
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::BTreeSet;

    use super::snapshot;
    use crate::random::Random;
    use crate::snapshot::tests::FIXED;
    use crate::{DocumentLimits, Snapshot};

    /// Changes of a document: a part, and what takes its place.
    const CHANGES: [(&str, &str); 25] = [
        ("[1,0]", "[1,9]"),
        ("[1,0]", "[2,0]"),
        ("[1,0]", "[1]"),
        ("\"type\":\"snapshot\"", "\"type\":\"trace\""),
        (
            "\"type\":\"snapshot\"",
            "\"type\":\"snapshot\",\"zone\":false",
        ),
        ("[\"caller\",\"sender\"]", "[\"sender\",\"caller\"]"),
        ("\"text\":\"timeout\"", "\"base64url\":\"dGltZW91dA\""),
        ("2001:db8::1", "2001:DB8:0::1"),
        ("nxdomain", "nodata"),
        ("nodata", "servfail"),
        ("nodata", "tempfail"),
        ("\"labels\":2", "\"labels\":9"),
        ("\"labels\":2", "\"labels\":1"),
        ("a.b.void.test", "é.b.void.test"),
        ("a.void.test", "b.void.test"),
        ("d.void.test", "z.void.test."),
        ("192.0.2.1", "192.0.2.2"),
        (",\"", " , \""),
        ("{\"text\"", "{\"later\":[null,{}],\"text\""),
        ("\"pos\":[3]", "\"pos\":[3,1]"),
        ("\"pos\":[4]", "\"pos\":[2]"),
        ("\"pos\":[5]", "\"pos\":[0]"),
        ("\"kind\":\"fact\"", "\"kind\":\"hint\""),
        ("[[{", "[[[[[[[[[[[[[[[[[[{"),
        ("}\n", "}\n\u{1e}{}\n"),
    ];

    /// `text` with up to two of `CHANGES`, and for one text in four with up to two octets
    /// changed, added or cut off with the rest.
    pub(crate) fn changed(random: &mut Random, mut text: String) -> Vec<u8> {
        for _ in 0..random.below(3) {
            let (from, to) = CHANGES[random.below(CHANGES.len())];
            text = text.replacen(from, to, 1);
        }
        let mut input = text.into_bytes();
        let edits = match random.below(4) {
            0 => random.below(3),
            _ => 0,
        };
        for _ in 0..edits {
            let at = random.below(input.len());
            let octet = b"\"[]{},:0 a\\\x1e\n\xff"[random.below(14)];
            match random.below(3) {
                0 => input[at] = octet,
                1 => input.insert(at, octet),
                _ => input.truncate(at + 1),
            }
        }
        input
    }

    /// DNS-004, PAR-001, TRC-007.
    #[test]
    fn res_049_any_snapshot() {
        let mut random = Random::new(0x9b05_688c_2b3e_6c1f);
        let mut outcomes = BTreeSet::new();
        for _ in 0..1_000 {
            let input = changed(&mut random, FIXED.to_owned());
            assert!(snapshot(&input), "{}", input.escape_ascii());
            outcomes.insert(match Snapshot::parse(&input, &DocumentLimits::default()) {
                Ok(_) => "read",
                Err(error) => error.code(),
            });
        }
        assert_eq!(outcomes.len(), 7, "{outcomes:?}");
    }
}
