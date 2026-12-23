//! The fuzz entry point of the header section parser and the header canonicalizers.

#[cfg(feature = "unstable-dkim2")]
use std::collections::BTreeMap;

#[cfg(feature = "unstable-dkim2")]
use crate::Limits;
use crate::canonical::header::{HeaderMode, write_field};
#[cfg(feature = "unstable-dkim2")]
use crate::dkim2::{
    fields::set::read, header_hash::rule_for, header_sets::HeaderSet, signing_input,
};
#[cfg(feature = "unstable-dkim2")]
use crate::header::section::HeaderSection;
use crate::header::section::{HeaderLine, LineKind, split};

/// Runs the header section parser and the header canonicalizers on `input` (FLD-081, CAN-284).
/// Returns whether the raw lines join to the header section (FLD-080), whether each form of each
/// field keeps its properties (CAN-280, CAN-281), whether a malformed line has no form, whether
/// the DKIM2 header hash takes the fields in its own order (CAN-282), and whether each DKIM2
/// signature of valid fields has a signing input without WSP (CAN-283).
pub fn header_section(input: &[u8]) -> bool {
    let section = split(input);
    let mut end = 0;
    let mut kept = true;
    for line in section.lines() {
        kept &= line.raw.start == end;
        end = line.raw.end;
        kept &= match line.kind {
            LineKind::Field { .. } => {
                simple(input, line) && relaxed(input, line) && signing(input, line)
            }
            LineKind::Malformed(..) => form(input, line, HeaderMode::Simple).is_empty(),
        };
    }
    kept &= match input.get(end..) {
        Some(rest) => rest.is_empty() || rest.starts_with(b"\r\n"),
        None => false,
    };
    #[cfg(feature = "unstable-dkim2")]
    let kept = kept && hashed(input, &section) && signed(input, &section);
    kept
}

/// The form `mode` of the line `line` of `input`, which is empty for a malformed line.
fn form(input: &[u8], line: &HeaderLine, mode: HeaderMode) -> Vec<u8> {
    let mut output = Vec::new();
    write_field(input, line, mode, &mut output);
    output
}

/// The name and the value of the field `line` of `input`, or `None` for a malformed line.
fn parts<'i>(input: &'i [u8], line: &HeaderLine) -> Option<(&'i [u8], &'i [u8])> {
    let LineKind::Field { name, value } = &line.kind else {
        return None;
    };
    Some((input.get(name.clone())?, input.get(value.clone())?))
}

/// Whether the `simple` form of `line` is its raw bytes, and a CRLF after a last line that has
/// none (CAN-281, HCN-008).
fn simple(input: &[u8], line: &HeaderLine) -> bool {
    let form = form(input, line, HeaderMode::Simple);
    match input.get(line.raw.clone()) {
        Some(raw) if raw.ends_with(b"\r\n") => form == raw,
        Some(raw) => form == [raw, b"\r\n"].concat(),
        None => false,
    }
}

/// Whether the `relaxed` form of `line` is its lowercase name, a colon, the words of its value
/// with one SP between them and a CRLF, and is its own `relaxed` form (CAN-280).
fn relaxed(input: &[u8], line: &HeaderLine) -> bool {
    let Some((name, value)) = parts(input, line) else {
        return false;
    };
    let value = words(value).join(&b' ');
    let form = form(input, line, HeaderMode::Relaxed);
    let section = split(&form);
    let [again] = section.lines() else {
        return false;
    };
    form == [&name.to_ascii_lowercase()[..], b":", &value, b"\r\n"].concat()
        && self::form(&form, again, HeaderMode::Relaxed) == form
}

/// Whether the form of `line` in the DKIM2 signing input is its lowercase name, a colon, the words
/// of its value with nothing between them, and a CRLF (CAN-283).
fn signing(input: &[u8], line: &HeaderLine) -> bool {
    let Some((name, value)) = parts(input, line) else {
        return false;
    };
    let value = words(value).concat();
    form(input, line, HeaderMode::Dkim2Signing)
        == [&name.to_ascii_lowercase()[..], b":", &value, b"\r\n"].concat()
}

/// The runs of octets of `value` without WSP in them, once its folds are gone.
fn words(value: &[u8]) -> Vec<Vec<u8>> {
    let mut words = Vec::new();
    let mut word = Vec::new();
    let mut rest = value;
    while let Some((octet, after)) = rest.split_first() {
        if let Some(unfolded) = rest.strip_prefix(b"\r\n") {
            rest = unfolded;
            continue;
        }
        rest = after;
        if !matches!(octet, b' ' | b'\t') {
            word.push(*octet);
        } else if !word.is_empty() {
            words.push(word);
            word = Vec::new();
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Whether the DKIM2 header hash of `section`, which splits `input`, takes the `relaxed` forms in
/// ascending order of their names, those of one name from the bottom up. That order doesn't depend
/// on where fields of different names stand (CAN-282).
#[cfg(feature = "unstable-dkim2")]
fn hashed(input: &[u8], section: &HeaderSection) -> bool {
    let mut names: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for line in section.lines().iter().rev() {
        let Some((name, _)) = parts(input, line) else {
            continue;
        };
        if rule_for(name).is_none() {
            let forms = names.entry(name.to_ascii_lowercase()).or_default();
            forms.extend_from_slice(&form(input, line, HeaderMode::Relaxed));
        }
    }
    let mut expected = Vec::new();
    for forms in names.values() {
        expected.extend_from_slice(forms);
    }
    let Some(set) = HeaderSet::current(input, section.lines()) else {
        return false;
    };
    let mut hashed = Vec::new();
    set.hash_input(input, section.lines(), &mut hashed) && hashed == expected
}

/// Whether each signature has its signing input when the DKIM2 fields of `section` are valid. The
/// input holds no WSP and ends in a CRLF (CAN-283).
#[cfg(feature = "unstable-dkim2")]
fn signed(input: &[u8], section: &HeaderSection) -> bool {
    let Ok(Some(fields)) = read(input, section, &Limits::default()) else {
        return true;
    };
    for at in 0..fields.signatures.len() {
        let Some(signed) = signing_input::signature_input(input, section.lines(), &fields, at)
        else {
            return false;
        };
        if signed.contains(&b' ') || signed.contains(&b'\t') || !signed.ends_with(b"\r\n") {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::header_section;
    use crate::random::Random;

    /// SAF-001, SAF-003, HCN-001, HCN-002, HCN-005, HCN-007, RFC 6376 §3.4.1, §3.4.2, draft-09
    /// §6.2, §12.8: header sections of random fields, then of random parts of fields.
    #[test]
    fn fld_081_can_280_to_284_any_header_section() {
        let names = [
            "Subject: ",
            "SUBJECT:",
            "To:\t",
            "X-A: ",
            "Content-Type: ",
            "Content:",
        ];
        let values = ["a", "B", "é", ":", " ", "\t", "\r\n ", "\r\n\t"];
        let parts = [
            "Subject", "a", ":", " ", "\t", "\r\n ", "\r\n", "\r", "\n", "é",
        ];
        let fields = "Message-Instance: m=1; h=sha256:AAAA:BBBB\r\nDKIM2-Signature: i=1; m=1;\r\n \
                      d=void.test; t=1; s=a:ed25519-sha256:CCCC; mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n";
        let mut random = Random::new(0x6a09_e667_f3bc_c908);
        for _ in 0..2_000 {
            let mut section = random.text(&["", fields], 1);
            for _ in 0..random.below(8) {
                section.push_str(&random.text(&names, 1));
                let count = random.below(40);
                section.push_str(&random.text(&values, count));
                section.push_str("\r\n");
            }
            assert!(header_section(section.as_bytes()), "{section:?}");
            let count = random.below(40);
            let wild = random.text(&parts, count);
            assert!(header_section(wild.as_bytes()), "{wild:?}");
        }
    }
}
