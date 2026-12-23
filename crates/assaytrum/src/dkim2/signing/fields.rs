//! The Message-Instance field that DKIM2 signing writes: its tags in a fixed order, folded at 78
//! characters where draft-09 allows FWS
//! ([ADR 0110](https://github.com/photom/assaytrum/blob/main/docs/adr/0110-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-or-the-from-field-break-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md)).

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "DKIM2 signing writes its fields in a later change"
    )
)]

use crate::FieldForm;
use crate::base64::encode;
use crate::header::lines::Lines;

/// The values of the tags of a Message-Instance field to write.
#[derive(Debug)]
pub(crate) struct InstanceTags<'a> {
    /// `m=`.
    pub(crate) number: u64,
    /// The header hash of `h=`, whose one hash set is `sha256`.
    pub(crate) header_hash: &'a [u8; 32],
    /// The body hash of `h=`.
    pub(crate) body_hash: &'a [u8; 32],
    /// The JSON object of `r=`, when the message has an earlier version.
    pub(crate) recipes: Option<&'a [u8]>,
}

/// The value of the Message-Instance field that `tags` give, in `form`, without the line break
/// that ends the field.
pub(crate) fn write_instance(tags: &InstanceTags<'_>, form: FieldForm) -> Vec<u8> {
    let mut lines = Lines::new("Message-Instance", form);
    lines.push(format!("m={};", tags.number).as_bytes());
    let mut hashes = Vec::new();
    encode(tags.header_hash, &mut hashes);
    hashes.push(b':');
    encode(tags.body_hash, &mut hashes);
    if tags.recipes.is_some() {
        hashes.push(b';');
    }
    write_tag(b"h=sha256:", &hashes, &mut lines);
    if let Some(recipes) = tags.recipes {
        let mut json = Vec::new();
        encode(recipes, &mut json);
        write_tag(b"r=", &json, &mut lines);
    }
    lines.into_value()
}

/// Appends the tag that starts with `start` and goes on with `values`, as [`write_values`] takes
/// them: after one space when all of it fits on the current line, and after a fold otherwise.
fn write_tag(start: &[u8], values: &[u8], lines: &mut Lines) {
    lines.start(start.len().saturating_add(values.len()));
    write_values(start, values, lines);
}

/// Appends `start` and `values`, base64 values with what separates them and what follows them. A
/// line ends only between two characters of one value, where a base64string takes FWS (draft-09
/// §2.14).
fn write_values(start: &[u8], values: &[u8], lines: &mut Lines) {
    let mut whole = start.to_vec();
    for (index, octet) in values.iter().enumerate() {
        whole.push(*octet);
        let next = values.get(index + 1);
        if in_base64(Some(octet)) && in_base64(next) {
            write_whole(&whole, lines);
            whole.clear();
        }
    }
    write_whole(&whole, lines);
}

/// Appends `text`, which never breaks, on a new line when it doesn't fit on the current one.
fn write_whole(text: &[u8], lines: &mut Lines) {
    lines.fold_before(text.len());
    lines.push(text);
}

/// Whether `octet` is a character of a base64 value (draft-09 §2.14).
fn in_base64(octet: Option<&u8>) -> bool {
    matches!(
        octet,
        Some(b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=')
    )
}

#[cfg(test)]
mod tests {
    use super::{InstanceTags, write_instance};
    use crate::base64::decode;
    use crate::dkim2::fields::instance::read;
    use crate::{FieldForm, Limits};

    /// SIGN-088, draft-09 §9 and §2.14: `h=` breaks inside a hash and never beside a `:`, the
    /// last tag has no `;`, and the reader takes both fields.
    #[test]
    fn sign_088_a_message_instance() {
        let body_hash = format!("{}+/8=", "+/".repeat(20));
        let body_hash = decode(body_hash.as_bytes()).unwrap().try_into().unwrap();
        let mut tags = InstanceTags {
            number: 1,
            header_hash: &[0; 32],
            body_hash: &body_hash,
            recipes: None,
        };
        let hashes = concat!(
            "\r\n\th=sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:+/+/+/+/+/+/+/+/+/+/+/+",
            "\r\n\t/+/+/+/+/+/+/+/+/+/8=",
        );
        let value = write_instance(&tags, FieldForm::default());
        let expected = format!(" m=1;{hashes}");
        assert_eq!(String::from_utf8(value).unwrap(), expected);
        tags.number = 2;
        tags.recipes = Some(br#"{"h":{"subject":[{"d":[" Old text"]}],"to":[]},"b":null}"#);
        let value = write_instance(&tags, FieldForm::default());
        let recipes = concat!(
            "\r\n\tr=eyJoIjp7InN1YmplY3QiOlt7ImQiOlsiIE9sZCB0ZXh0Il19XSwidG8iOltdfSwiYiI6",
            "bnVsbH0\r\n\t=",
        );
        assert!(read(expected.as_bytes(), &Limits::default()).is_ok());
        let expected = format!(" m=2;{hashes};{recipes}");
        assert_eq!(String::from_utf8(value).unwrap(), expected);
        assert!(read(expected.as_bytes(), &Limits::default()).is_ok());
    }
}
