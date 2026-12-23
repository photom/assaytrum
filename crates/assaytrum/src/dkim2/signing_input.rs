//! The DKIM2 signing input (draft-12 §12.8 and §14.6): the Message-Instance fields, then the
//! earlier DKIM2-Signature fields, then the signature's own field with each signature value in
//! its `s=` tag emptied, each field with its name lowercased, its folds removed and all its WSP
//! deleted (HCN-007).

use super::fields::set::Fields;
use crate::canonical::header::{HeaderMode, write_field};
use crate::header::section::{HeaderLine, LineKind, split};
use crate::tags::Tag;
use crate::tags::groups;
use crate::tags::number::Number;

/// Appends the signing input to `output` and gives `true`. `instances` are the lines of the
/// Message-Instance fields with `m=` up to that of the own field, in ascending `m=` order, and
/// `signatures` the lines of the DKIM2-Signature fields with `i=` below that of the own field,
/// in ascending `i=` order (§14.6). The caller picks these lines, so the step checks only that
/// each is a header field. `lines` come from splitting `input`.
///
/// `own` is the raw own field, from its name to the CRLF that ends it, if one does, with its
/// `s=` tag as ranges into the value of this same field, from the tag-list parser (HDR-006).
/// The form adds a missing CRLF (HCN-008).
///
/// Gives `false` and appends nothing when a line or the own field isn't a header field, when a
/// line lies outside `input`, or when the `s=` tag doesn't fit the own field or doesn't decode,
/// which makes the field invalid (§14.2).
fn signing_input(
    input: &[u8],
    lines: &[HeaderLine],
    instances: &[usize],
    signatures: &[usize],
    (raw, s_tag): (&[u8], &Tag),
    output: &mut Vec<u8>,
) -> bool {
    // A failure cuts `output` back to this length, so it appends nothing.
    let start = output.len();
    for index in instances.iter().chain(signatures) {
        let written = match lines.get(*index) {
            Some(line) => write_field(input, line, HeaderMode::Dkim2Signing, output),
            None => false,
        };
        if !written {
            output.truncate(start);
            return false;
        }
    }
    let written = match emptied_field(raw, s_tag) {
        Some(emptied) => write_own(&emptied, output),
        None => false,
    };
    if !written {
        output.truncate(start);
    }
    written
}

/// The signing input of the DKIM2-Signature at `at` of `fields`, which were read from the header
/// section `raw` that `lines` split (HCN-007, §14.6 steps 1 and 2): the Message-Instance fields
/// up to its `m=` and the DKIM2-Signature fields below its `i=`, each from its line, wherever it
/// stands, then its own field with its signature values emptied. `None` when `fields` don't come
/// from `lines`.
pub(crate) fn signature_input(
    raw: &[u8],
    lines: &[HeaderLine],
    fields: &Fields,
    at: usize,
) -> Option<Vec<u8>> {
    let own = fields.signatures.get(at)?;
    let mut instances = Vec::new();
    for place in fields
        .instance_order
        .get(..count(own.field.instance.value)?)?
    {
        instances.push(fields.instances.get(*place)?.line);
    }
    let below = count(own.field.sequence.value)?.checked_sub(1)?;
    let mut signatures = Vec::new();
    for place in fields.signature_order.get(..below)? {
        signatures.push(fields.signatures.get(*place)?.line);
    }
    let field = raw.get(lines.get(own.line)?.raw.clone())?;
    let own = (field, &own.field.s_tag);
    let mut input = Vec::new();
    signing_input(raw, lines, &instances, &signatures, own, &mut input).then_some(input)
}

/// The count that `number`, an `i=` or `m=` of valid fields, gives: valid fields number each kind
/// from 1, so the first `number` fields in ascending order run up to it (§14.2).
fn count(number: Number) -> Option<usize> {
    match number {
        Number::Finite(number) => usize::try_from(number).ok(),
        Number::Infinite => None,
    }
}

/// Appends the field `raw` in the form of the signing input, which ends in CRLF (§12.8).
fn write_own(raw: &[u8], output: &mut Vec<u8>) -> bool {
    match split(raw).lines().first() {
        Some(line) => write_field(raw, line, HeaderMode::Dkim2Signing, output),
        None => false,
    }
}

/// The raw bytes of the field `raw` with each message-sig of its `s=` tag deleted. The
/// selectors, the algorithm names and the `:`, `,` and `|` between them stay (§12.8, §14.6).
/// The WSP around a deleted value goes with the other WSP when the field is put in form.
fn emptied_field(raw: &[u8], s_tag: &Tag) -> Option<Vec<u8>> {
    let section = split(raw);
    let lines = section.lines();
    let LineKind::Field { value, .. } = &lines.first()?.kind else {
        return None;
    };
    let field_value = raw.get(value.clone())?;
    // The ranges come from parsing this value, folds included, so the name reads `s`.
    if field_value.get(s_tag.name.clone())? != b"s" {
        return None;
    }
    let sets = groups::signatures(field_value.get(s_tag.value.clone())?).ok()?;
    let offset = value.start + s_tag.value.start;
    let mut emptied = Vec::with_capacity(raw.len());
    let mut kept = 0;
    for group in &sets {
        for set in group {
            emptied.extend_from_slice(raw.get(kept..offset + set.written.start)?);
            kept = offset + set.written.end;
        }
    }
    emptied.extend_from_slice(raw.get(kept..)?);
    Some(emptied)
}

#[cfg(test)]
mod tests {
    use super::{signature_input, signing_input};
    use crate::Limits;
    use crate::dkim2::fields::set::read;
    use crate::header::section::{LineKind, split};
    use crate::random::Random;
    use crate::tags::{Grammar, Tag, TagList};

    /// The header section of the section on the DKIM2 signing input, top to bottom.
    const SECTION: &str = concat!(
        "DKIM2-Signature: i=2; m=2; d=void.test;\r\n s=sel2:ed25519-sha256:DDDD\r\n",
        "Message-Instance: m=2; h=sha256:EE\r\n EE:FFFF\r\n",
        "DKIM2-Signature: i=1; m=1; d=void.test; s=sel1:ed25519-sha256:CCCC\r\n",
        "Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n",
        "From: a@void.test\r\n",
    );

    /// The `s=` tag of the DKIM2-Signature field `own`, as ranges into its field value.
    fn s_tag(own: &[u8]) -> Tag {
        let own_section = split(own);
        let own_lines = own_section.lines();
        let LineKind::Field { value, .. } = &own_lines[0].kind else {
            panic!("the own field is malformed");
        };
        let field = &own[value.clone()];
        let list = TagList::parse(field, Grammar::Dkim2).unwrap();
        for tag in list.tags() {
            if let b"s" = &field[tag.name.clone()] {
                return tag.clone();
            }
        }
        panic!("the own field has no s= tag");
    }

    /// Builds the signing input of `own` after the `picked` lines of [`SECTION`], the
    /// Message-Instance lines and then the DKIM2-Signature lines, into `output`.
    fn build(picked: [&[usize]; 2], own: (&[u8], &Tag), output: &mut Vec<u8>) -> bool {
        let input = SECTION.as_bytes();
        let section = split(input);
        let lines = section.lines();
        let [instances, signatures] = picked;
        signing_input(input, lines, instances, signatures, own, output)
    }

    /// The signing input of the field `own` after the given lines of [`SECTION`], as
    /// text.
    fn text(instances: &[usize], signatures: &[usize], own: &[u8]) -> String {
        let mut output = Vec::new();
        let own = (own, &s_tag(own));
        assert!(build([instances, signatures], own, &mut output));
        String::from_utf8(output).unwrap()
    }

    /// The raw bytes of line `index` of `section`.
    fn line(section: &str, index: usize) -> &[u8] {
        let split_section = split(section.as_bytes());
        let lines = split_section.lines();
        &section.as_bytes()[lines[index].raw.clone()]
    }

    /// Draft-12 §12.8 and §14.6.
    #[test]
    fn can_240_the_input_of_i_1_leaves_out_later_fields() {
        let expected = concat!(
            "message-instance:m=1;h=sha256:AAAA:BBBB\r\n",
            "dkim2-signature:i=1;m=1;d=void.test;s=sel1:ed25519-sha256:\r\n",
        );
        assert_eq!(text(&[3], &[], line(SECTION, 2)), expected);
    }

    /// Draft-12 §12.8 and §14.6.
    #[test]
    fn can_241_the_input_of_i_2_orders_the_fields_and_deletes_the_wsp() {
        let expected = concat!(
            "message-instance:m=1;h=sha256:AAAA:BBBB\r\n",
            "message-instance:m=2;h=sha256:EEEE:FFFF\r\n",
            "dkim2-signature:i=1;m=1;d=void.test;s=sel1:ed25519-sha256:CCCC\r\n",
            "dkim2-signature:i=2;m=2;d=void.test;s=sel2:ed25519-sha256:\r\n",
        );
        assert_eq!(text(&[3, 1], &[2], line(SECTION, 0)), expected);
    }

    /// Draft-12 §10.9 and §14.6.
    #[test]
    fn can_242_selectors_algorithms_and_punctuation_stay() {
        let own = concat!(
            "DKIM2-Signature: i=1; m=1; d=void.test;\r\n",
            " s=a:ed25519-sha256:AAAA, b:mldsa44:BBBB |\r\n c:rsa-sha256:CCCC\r\n",
        );
        let input = text(&[3], &[], own.as_bytes());
        let end = "s=a:ed25519-sha256:,b:mldsa44:|c:rsa-sha256:\r\n";
        assert!(input.ends_with(end), "{input}");
    }

    /// Draft-12 §12.8 and ADR 0004. A line past the end gives `false`, and the output keeps
    /// what it held.
    #[test]
    fn can_247_a_line_past_the_end_gives_nothing() {
        let raw = line(SECTION, 2);
        let mut output = b"kept".to_vec();
        assert!(!build([&[3, 9], &[]], (raw, &s_tag(raw)), &mut output));
        assert_eq!(output, b"kept");
    }

    /// Draft-12 §10.9 and §14.2, and ADR 0004. A field whose `s=` doesn't decode gives
    /// `false`, and the output keeps what it held.
    #[test]
    fn can_248_an_s_value_that_does_not_decode_gives_nothing() {
        let raw = b"DKIM2-Signature: i=1; m=1; d=void.test; s=sel1:ed25519-sha256:C!CC\r\n";
        let mut output = b"kept".to_vec();
        assert!(!build([&[3], &[]], (raw, &s_tag(raw)), &mut output));
        assert_eq!(output, b"kept");
    }

    /// Draft-12 §10.9 and §14.6. The whole message-sig goes, the fold inside it included.
    #[test]
    fn can_249_a_folded_signature_value_goes_whole() {
        let own = b"DKIM2-Signature: i=1; m=1; d=void.test; s=sel1:ed25519-sha256:CC\r\n CC\r\n";
        let input = text(&[3], &[], own);
        let end = "s=sel1:ed25519-sha256:\r\n";
        assert!(input.ends_with(end), "{input}");
    }

    /// The tags of a DKIM2-Signature of `void.test` with `i=`, `m=` and `s=` set to `numbers`
    /// and `sets`, and with `t=`, `mf=<>` and `rt=<b@void.test>`.
    fn tags((sequence, instance): (&str, &str), sets: &str) -> String {
        let custody = "mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==";
        format!("i={sequence}; m={instance}; t=1700000000; s={sets}; d=void.test; {custody}")
    }

    /// The DKIM2-Signature of [`tags`] in the form of the signing input.
    fn formed(numbers: (&str, &str), sets: &str) -> String {
        let tags = tags(numbers, sets).replace(' ', "");
        format!("dkim2-signature:{tags}\r\n")
    }

    /// `section` with an FWS of `random`, or nothing, for each SP and before each `;`.
    fn folded(section: &str, random: &mut Random) -> String {
        let spaces = ["", " ", "\t ", "\r\n ", " \r\n\t", "\t\r\n  "];
        let mut folded = String::new();
        for letter in section.chars() {
            if matches!(letter, ' ' | ';') {
                folded.push_str(&random.text(&spaces, 1));
            }
            if letter != ' ' {
                folded.push(letter);
            }
        }
        folded
    }

    /// HCN-007, draft-12 §12.8 and §14.6: a verifier builds the signing input of each signature
    /// from the fields read, each from its line, by ascending `m=` and `i=`. No white space in
    /// the fields changes it.
    #[test]
    fn can_250_can_283_a_verifier_takes_the_fields_of_each_signature() {
        let (one, two) = (("1", "1"), ("2", "1"));
        let three = ("3", "2");
        let section = format!(
            "DKIM2-Signature: {}\r\nMessage-Instance: m=2; h=sha256:EEEE:FFFF\r\n\
             DKIM2-Signature: {}\r\nDKIM2-Signature: {}\r\n\
             Message-Instance: m=1; h=sha256:AAAA:BBBB\r\nFrom: a@void.test\r\n",
            tags(three, "sel3:ed25519-sha256:DD DD"),
            tags(one, "sel1:ed25519-sha256:BBBB"),
            tags(two, "sel2:ed25519-sha256:CC CC"),
        );
        let first = "message-instance:m=1;h=sha256:AAAA:BBBB\r\n";
        let second = "message-instance:m=2;h=sha256:EEEE:FFFF\r\n";
        let signed = formed(one, "sel1:ed25519-sha256:BBBB");
        let cases = [
            (1, format!("{first}{}", formed(one, "sel1:ed25519-sha256:"))),
            (
                2,
                format!("{first}{signed}{}", formed(two, "sel2:ed25519-sha256:")),
            ),
            (0, {
                let below = formed(two, "sel2:ed25519-sha256:CCCC");
                let own = formed(three, "sel3:ed25519-sha256:");
                format!("{first}{second}{signed}{below}{own}")
            }),
        ];
        let mut random = Random::new(0x3c6e_f372_fe94_f82b);
        for _ in 0..200 {
            let folded = folded(&section, &mut random);
            let raw = folded.as_bytes();
            let section = split(raw);
            let fields = read(raw, &section, &Limits::default()).unwrap().unwrap();
            for (at, expected) in &cases {
                let input = signature_input(raw, section.lines(), &fields, *at).unwrap();
                assert_eq!(String::from_utf8(input).unwrap(), *expected, "{folded:?}");
            }
        }
    }
}
