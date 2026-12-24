//! The fuzz entry point of the comparison of two messages.

use core::ops::Range;

use crate::canonical::header::write_relaxed;
use crate::dkim2::header_hash::rule_for;
use crate::header::section::{LineKind, split};
use crate::{Algorithm, Dkim2Signer, Dkim2Signing, SignerStatement, Signing, SigningOptions};
use crate::{BodyRevision, EarlierBody, EarlierLines, Revision, RevisionError, VerificationTime};
use crate::{FieldForm, LeadingSpace, LineBreak};

/// Compares two messages (SIGN-122). The first octet of `input` gives the form of the earlier
/// values and what the result says about a changed body. The rest up to the first NUL is the
/// message as it arrived, and what follows the NUL is the edited one. Returns whether a revision
/// has an entry for each name whose fields differ, gives the earlier fields and lines back, and is
/// one that signing accepts, and whether an error names a changed field or an earlier line with a
/// bare CR or LF.
pub fn compared_messages(input: &[u8]) -> bool {
    let Some((choice, messages)) = input.split_first() else {
        return true;
    };
    let mut end = 0;
    while let Some(1..) = messages.get(end) {
        end += 1;
    }
    let (original, edited) = match messages.split_at_checked(end) {
        Some((original, [_, edited @ ..])) => (original, edited),
        _ => (messages, messages),
    };
    let earlier_body = match choice & 1 {
        0 => EarlierBody::Lines,
        _ => EarlierBody::Null,
    };
    let form = FieldForm {
        folds: match choice & 2 {
            0 => LineBreak::Crlf,
            _ => LineBreak::Lf,
        },
        leading_space: match choice & 4 {
            0 => LeadingSpace::Kept,
            _ => LeadingSpace::Removed,
        },
    };
    let result = Revision::between(original, edited, earlier_body, form);
    let (original, edited) = (Message::new(original), Message::new(edited));
    match result {
        Ok(revision) => {
            fields_kept(&revision, &original, &edited, form)
                && body_kept(&revision, &original, &edited, earlier_body)
                && accepted(revision, form)
        }
        Err(RevisionError::HeaderFieldBreak { name }) => {
            let mut broken = false;
            for value in original.values(name.as_bytes()) {
                broken |= has_bare_break(value);
            }
            broken && original.relaxed(name.as_bytes()) != edited.relaxed(name.as_bytes())
        }
        Err(RevisionError::BodyLineBreak { line }) => {
            let line = match usize::try_from(line) {
                Ok(line) => original.lines.get(line.wrapping_sub(1)),
                Err(_) => None,
            };
            let broken = match line {
                Some(line) => line.contains(&b'\r') || line.contains(&b'\n'),
                None => false,
            };
            broken && earlier_body == EarlierBody::Lines && original.lines != edited.lines
        }
    }
}

/// What DKIM2 signs of a message.
struct Message<'m> {
    /// The name, lowercase, and the raw value of each signed field, from the bottom up.
    fields: Vec<(Vec<u8>, &'m [u8])>,
    /// The lines of the body, without the empty ones at its end.
    lines: Vec<&'m [u8]>,
}

impl<'m> Message<'m> {
    /// Reads the message `raw`, whose first empty line ends the header section.
    fn new(raw: &'m [u8]) -> Message<'m> {
        let mut header = raw;
        let mut in_body = false;
        let mut lines = Vec::new();
        for line in line_places(raw) {
            if in_body {
                lines.extend(raw.get(line));
            } else if line.is_empty()
                && let Some(section) = raw.get(..line.start)
            {
                in_body = true;
                header = section;
            }
        }
        while let Some([]) = lines.last() {
            lines.pop();
        }
        let mut fields = Vec::new();
        for line in split(header).lines().iter().rev() {
            let LineKind::Field { name, value } = &line.kind else {
                continue;
            };
            if let (Some(name), Some(value)) = (header.get(name.clone()), header.get(value.clone()))
                && rule_for(name).is_none()
            {
                fields.push((name.to_ascii_lowercase(), value));
            }
        }
        Message { fields, lines }
    }

    /// The values of the fields `name`, from the bottom up.
    fn values(&self, name: &[u8]) -> Vec<&'m [u8]> {
        let mut values = Vec::new();
        for (field, value) in &self.fields {
            if field == name {
                values.push(*value);
            }
        }
        values
    }

    /// The fields `name` in the form of draft-12 §6.2.
    fn relaxed(&self, name: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        for value in self.values(name) {
            write_relaxed(name, value, &mut output);
        }
        output
    }
}

/// The places of the lines of `octets`, each without its CRLF.
fn line_places(octets: &[u8]) -> Vec<Range<usize>> {
    let mut lines = Vec::new();
    let (mut start, mut end) = (0, 0);
    while end < octets.len() {
        if octets.get(end..end + 2) == Some(b"\r\n") {
            lines.push(start..end);
            end += 2;
            start = end;
        } else {
            end += 1;
        }
    }
    lines.push(start..end);
    lines
}

/// Whether `value`, whose every CRLF is a fold, holds another CR or LF.
fn has_bare_break(value: &[u8]) -> bool {
    let mut breaks = 0;
    for octet in value {
        breaks += usize::from(matches!(octet, b'\r' | b'\n'));
    }
    breaks != 2 * (line_places(value).len() - 1)
}

/// Whether `revision` has an entry for exactly the names whose fields differ, each with the values
/// of the original in the form `form`.
fn fields_kept(
    revision: &Revision,
    original: &Message<'_>,
    edited: &Message<'_>,
    form: FieldForm,
) -> bool {
    let mut kept = true;
    for field in &revision.header_fields {
        let name = field.name.as_bytes();
        kept &= !original.values(name).is_empty() || !edited.values(name).is_empty();
    }
    for (name, _) in original.fields.iter().chain(&edited.fields) {
        let mut earlier = None;
        for field in &revision.header_fields {
            if field.name.as_bytes() == name {
                earlier = Some(&field.earlier_values);
            }
        }
        let differ = original.relaxed(name) != edited.relaxed(name);
        kept &= match earlier {
            Some(values) => {
                let mut expected = Vec::new();
                for value in original.values(name) {
                    expected.push(in_form(value, form));
                }
                differ && *values == expected
            }
            None => !differ,
        };
    }
    kept
}

/// The raw value `value` in the form `form`.
fn in_form(value: &[u8], form: FieldForm) -> Vec<u8> {
    let mut output = Vec::new();
    for (at, line) in line_places(value).into_iter().enumerate() {
        if at > 0 {
            output.extend_from_slice(match form.folds {
                LineBreak::Crlf => b"\r\n",
                LineBreak::Lf => b"\n",
            });
        }
        if let Some(line) = value.get(line) {
            output.extend_from_slice(line);
        }
    }
    if form.leading_space == LeadingSpace::Removed && output.first() == Some(&b' ') {
        output.remove(0);
    }
    output
}

/// Whether `revision` says that the body changed when it did, and says it as `earlier_body` asks:
/// with a null body recipe, or with runs that give the lines of the original back.
fn body_kept(
    revision: &Revision,
    original: &Message<'_>,
    edited: &Message<'_>,
    earlier_body: EarlierBody,
) -> bool {
    let differ = original.lines != edited.lines;
    let runs = match &revision.body {
        None => return !differ,
        Some(BodyRevision::NullRecipe) => return differ && earlier_body == EarlierBody::Null,
        Some(BodyRevision::Earlier(runs)) => runs,
    };
    let mut lines: Vec<&[u8]> = Vec::new();
    for run in runs {
        match run {
            EarlierLines::Unchanged { first, last } => {
                let (Ok(first), Ok(last)) = (usize::try_from(*first), usize::try_from(*last))
                else {
                    return false;
                };
                match edited.lines.get(first.wrapping_sub(1)..last) {
                    Some(copied) => lines.extend_from_slice(copied),
                    None => return false,
                }
            }
            EarlierLines::Replaced(replaced) => {
                for line in replaced {
                    lines.push(line);
                }
            }
        }
    }
    differ && earlier_body == EarlierBody::Lines && lines == original.lines
}

/// Whether a signing takes `revision`, whose values have the form `form`.
fn accepted(revision: Revision, form: FieldForm) -> bool {
    let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
    let signer = Dkim2Signer::new(b"s".to_vec(), statement);
    let mut signing = Dkim2Signing::new("void.test".to_owned(), vec![vec![signer]]);
    signing.next_domain = Some("next.test".to_owned());
    signing.revision = Some(revision);
    let Ok(time) = VerificationTime::from_unix_seconds(0) else {
        return false;
    };
    let mut options = SigningOptions::new(time);
    options.dkim2 = Some(signing);
    options.field_form = form;
    Signing::new(options).is_ok()
}

#[cfg(test)]
mod tests {
    use super::compared_messages;
    use crate::random::Random;

    /// The parts of the header sections.
    const HEADER: [&str; 11] = [
        "Subject:",
        "subject:",
        "To:",
        "Received:",
        " ",
        "a",
        "b",
        "\r",
        "\n",
        "\r\n",
        "\r\n ",
    ];

    /// The parts of the bodies.
    const BODY: [&str; 9] = [
        "a\r\n", "b\r\n", "c\r\n", "d\r\n", "\r\n", "a", "\r", "\n", "e\r\n",
    ];

    /// SIGN-122, DK2-014, ADR 0126, draft-12 §5.1, §5.2, §6.1 and §6.2.
    #[test]
    fn sign_122_any_two_messages() {
        let mut random = Random::new(0x510e_527f_ade6_82d1);
        for _ in 0..20_000 {
            let mut input = vec![u8::try_from(random.below(8)).unwrap()];
            for end in ["\0", ""] {
                let count = random.below(8);
                input.extend_from_slice(random.text(&HEADER, count).as_bytes());
                input.extend_from_slice(b"\r\n\r\n");
                let count = random.below(8);
                input.extend_from_slice(random.text(&BODY, count).as_bytes());
                input.extend_from_slice(end.as_bytes());
            }
            assert!(
                compared_messages(&input),
                "{:?}",
                input.escape_ascii().to_string()
            );
        }
    }
}
