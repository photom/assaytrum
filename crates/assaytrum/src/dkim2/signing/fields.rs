//! The Message-Instance and DKIM2-Signature fields that DKIM2 signing writes: their tags in a
//! fixed order, folded at 78 characters where draft-09 allows FWS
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
use crate::dkim2::key::Algorithm;
use crate::header::lines::Lines;
use crate::sign::dkim2_signing::Dkim2Flags;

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

/// The numbers of a DKIM2-Signature field to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Numbers {
    /// `i=`.
    pub(crate) sequence: u64,
    /// `m=`.
    pub(crate) instance: u64,
}

/// The values of the tags that the options fix for the DKIM2-Signature field. Domains are in
/// lookup form, because the field holds ASCII alone (draft-09 §18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OptionTags {
    /// `t=`, in seconds.
    pub(crate) timestamp: u64,
    /// `d=`.
    pub(crate) domain: String,
    /// `mf=` and `rt=`, or `nd=`.
    pub(crate) custody: CustodyTags,
    /// `n=`, when the signing caller gave one.
    pub(crate) nonce: Option<String>,
    /// The flags of `f=`, which stays out when none is set.
    pub(crate) flags: Dkim2Flags,
}

/// The chain of custody tags of a field: `nd=`, or both `mf=` and `rt=` (draft-09 §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CustodyTags {
    /// `mf=` and `rt=`: each path as the field records it, before base64.
    Envelope {
        /// `mf=`.
        mail_from: Vec<u8>,
        /// `rt=`.
        recipients: Vec<Vec<u8>>,
    },
    /// `nd=`.
    Next(String),
}

/// One signature of `s=`.
#[derive(Debug)]
pub(crate) struct SignatureSet<'a> {
    /// The selector, in lookup form as the domains are.
    pub(crate) selector: &'a str,
    /// The algorithm.
    pub(crate) algorithm: Algorithm,
    /// The signature, empty in the field that the signing input takes (draft-09 §12.8).
    pub(crate) signature: &'a [u8],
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

/// The value of the DKIM2-Signature field with `numbers`, `tags`, and `groups`, the signatures of
/// each group of `s=`, in `form`, without the line break that ends the field.
pub(crate) fn write_signature(
    numbers: Numbers,
    tags: &OptionTags,
    groups: &[Vec<SignatureSet<'_>>],
    form: FieldForm,
) -> Vec<u8> {
    let mut lines = Lines::new("DKIM2-Signature", form);
    lines.push(format!("i={};", numbers.sequence).as_bytes());
    lines.tag(&[format!("m={};", numbers.instance).as_bytes()]);
    lines.tag(&[format!("t={};", tags.timestamp).as_bytes()]);
    lines.tag(&[b"d=", tags.domain.as_bytes(), b";"]);
    match &tags.custody {
        CustodyTags::Envelope {
            mail_from,
            recipients,
        } => write_envelope(mail_from, recipients, &mut lines),
        CustodyTags::Next(domain) => lines.tag(&[b"nd=", domain.as_bytes(), b";"]),
    }
    if let Some(nonce) = &tags.nonce {
        lines.tag(&[b"n=", nonce.as_bytes(), b";"]);
    }
    write_flags(tags.flags, &mut lines);
    write_groups(groups, &mut lines);
    lines.into_value()
}

/// Appends `mf=` with `mail_from` and `rt=` with `recipients`, each path its own base64 value
/// (draft-09 §10.5, §10.6).
fn write_envelope(mail_from: &[u8], recipients: &[Vec<u8>], lines: &mut Lines) {
    let mut value = Vec::new();
    encode(mail_from, &mut value);
    value.push(b';');
    write_tag(b"mf=", &value, lines);
    value.clear();
    for (index, path) in recipients.iter().enumerate() {
        if index > 0 {
            value.push(b',');
        }
        encode(path, &mut value);
    }
    value.push(b';');
    write_tag(b"rt=", &value, lines);
}

/// Appends `f=` with the flags set in `flags`, or nothing when none is (draft-09 §10.10).
fn write_flags(flags: Dkim2Flags, lines: &mut Lines) {
    let mut names = Vec::new();
    for (set, name) in [
        (flags.feedback, "feedback"),
        (flags.feedhere, "feedhere"),
        (flags.exploded, "exploded"),
    ] {
        if set {
            names.push(name);
        }
    }
    if !names.is_empty() {
        lines.tag(&[b"f=", names.join(",").as_bytes(), b";"]);
    }
}

/// Appends `s=` with `groups` (draft-09 §10.9), on a line of its own: the shortest signature,
/// of Ed25519, has 88 characters of base64, so the tag never fits on a line with another.
/// Besides the folds inside a signature, a fold stands only before a selector or an algorithm.
fn write_groups(groups: &[Vec<SignatureSet<'_>>], lines: &mut Lines) {
    lines.fold();
    let mut start = b"s=".to_vec();
    for (place, group) in groups.iter().enumerate() {
        for (index, set) in group.iter().enumerate() {
            start.extend_from_slice(set.selector.as_bytes());
            start.push(b':');
            write_whole(&start, lines);
            start.clear();
            let mut value = Vec::new();
            encode(set.signature, &mut value);
            if index + 1 < group.len() {
                value.push(b',');
            } else if place + 1 < groups.len() {
                value.push(b'|');
            }
            let algorithm = format!("{}:", set.algorithm.name());
            write_values(algorithm.as_bytes(), &value, lines);
        }
    }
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
    use super::{
        CustodyTags, InstanceTags, Numbers, OptionTags, SignatureSet, write_instance,
        write_signature,
    };
    use crate::base64::decode;
    use crate::dkim2::fields::instance;
    use crate::dkim2::fields::signature::{Custody, read};
    use crate::dkim2::key::Algorithm;
    use crate::dkim2::signatures::algorithm;
    use crate::sign::dkim2_signing::Dkim2Flags;
    use crate::{FieldForm, LeadingSpace, Limits, LineBreak};

    /// The numbers of the scenarios.
    const NUMBERS: Numbers = Numbers {
        sequence: 2,
        instance: 1,
    };

    /// The tags of the scenarios, with `custody`, no nonce and no flag.
    fn tags(custody: CustodyTags) -> OptionTags {
        OptionTags {
            timestamp: 1_798_000_000,
            domain: "void.test".to_owned(),
            custody,
            nonce: None,
            flags: Dkim2Flags::default(),
        }
    }

    /// `nd=next.test`.
    fn next() -> CustodyTags {
        CustodyTags::Next("next.test".to_owned())
    }

    /// One signature of `s=`.
    fn set<'a>(selector: &'a str, algorithm: Algorithm, signature: &'a [u8]) -> SignatureSet<'a> {
        SignatureSet {
            selector,
            algorithm,
            signature,
        }
    }

    /// The value written with the numbers of the scenarios in the default form, as text.
    fn written(tags: &OptionTags, groups: &[Vec<SignatureSet<'_>>]) -> String {
        let value = write_signature(NUMBERS, tags, groups, FieldForm::default());
        String::from_utf8(value).unwrap()
    }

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
        assert!(instance::read(expected.as_bytes(), &Limits::default()).is_ok());
        let expected = format!(" m=2;{hashes};{recipes}");
        assert_eq!(String::from_utf8(value).unwrap(), expected);
        assert!(instance::read(expected.as_bytes(), &Limits::default()).is_ok());
    }

    /// SIGN-089, draft-09 §10 and STR-009: the order of the tags, the folds before and inside
    /// them, and the form.
    #[test]
    fn sign_089_a_signature_with_an_envelope() {
        let mut paths = Vec::new();
        for path in ["<b@next.test>", "<c@next.test>", "<d@next.test>"] {
            paths.push(path.as_bytes().to_vec());
        }
        let signature: Vec<u8> = (0..64).collect();
        let groups = [vec![set("sel", Algorithm::Ed25519Sha256, &signature)]];
        let mut tags = tags(CustodyTags::Envelope {
            mail_from: b"<a@void.test>".to_vec(),
            recipients: paths,
        });
        tags.nonce = Some("id42".to_owned());
        tags.flags.feedback = true;
        tags.flags.exploded = true;
        let expected = concat!(
            " i=2; m=1; t=1798000000; d=void.test; mf=PGFAdm9pZC50ZXN0Pg==;\r\n",
            "\trt=PGJAbmV4dC50ZXN0Pg==,PGNAbmV4dC50ZXN0Pg==,PGRAbmV4dC50ZXN0Pg==; n=id42;\r\n",
            "\tf=feedback,exploded;\r\n",
            "\ts=sel:ed25519-sha256:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygp\r\n",
            "\tKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==",
        );
        assert_eq!(written(&tags, &groups), expected);
        let form = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let value = write_signature(NUMBERS, &tags, &groups, form);
        let expected = expected.strip_prefix(' ').unwrap().replace("\r\n", "\n");
        assert_eq!(String::from_utf8(value).unwrap(), expected);
        tags.flags.feedhere = true;
        assert!(written(&tags, &groups).contains("\tf=feedback,feedhere,exploded;\r\n"));
        // One character more, so `mf=` passes the end of the first line.
        let numbers = Numbers {
            sequence: 10,
            ..NUMBERS
        };
        let start = " i=10; m=1; t=1798000000; d=void.test;\r\n\tmf=PGFAdm9pZC50ZXN0Pg==;\r\n\trt=";
        let value = write_signature(numbers, &tags, &groups, FieldForm::default());
        assert!(value.starts_with(start.as_bytes()));
    }

    /// SIGN-090, draft-09 §10.9 and §12.8: the groups of `s=`, a selector longer than a line,
    /// and the field with empty signature values.
    #[test]
    fn sign_090_the_groups_of_signatures() {
        let long = format!("{}.{}", "s".repeat(45), "s".repeat(44));
        let signature: Vec<u8> = (0..128).collect();
        let start = " i=2; m=1; t=1798000000; d=void.test; nd=next.test;\r\n\ts=one:rsa-sha256:";
        let full = concat!(
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKiss\r\n",
            "\tLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZ\r\n",
            "\tmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8=,two:ed25519-sha256:AAECAwQFBgcICQoLDA0ODx\r\n",
            "\tAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==|\r\n",
        );
        let last = concat!(
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS\r\n",
            "\t4vMDEyMzQ1Njc4OTo7PD0+Pw==",
        );
        let full = format!("{start}{full}\t{long}:\r\n\ted25519-sha256:{last}");
        let empty = format!("{start},two:ed25519-sha256:|\r\n\t{long}:\r\n\ted25519-sha256:");
        for (rsa, ed25519, expected) in [(128, 64, full), (0, 0, empty)] {
            let ed25519 = &signature[..ed25519];
            let one = set("one", Algorithm::RsaSha256, &signature[..rsa]);
            let two = set("two", Algorithm::Ed25519Sha256, ed25519);
            let three = set(&long, Algorithm::Ed25519Sha256, ed25519);
            let groups = [vec![one, two], vec![three]];
            assert_eq!(written(&tags(next()), &groups), expected);
        }
        let groups = [vec![set(&long, Algorithm::Ed25519Sha256, &[])]];
        let value = written(&tags(next()), &groups);
        assert!(value.ends_with(&format!(";\r\n\ts={long}:\r\n\ted25519-sha256:")));
    }

    /// SIGN-091, draft-09 §2.14 and §10.6: the reader gets back what was written wherever a line
    /// ends, so no fold stands beside the `,` of `rt=`.
    #[test]
    fn sign_091_the_reader_reads_every_fold() {
        let signature = [0xFB; 2420];
        let groups = [vec![set("sel", Algorithm::MlDsa44, &signature)]];
        for length in 1..=80 {
            let path = format!("<{}@next.test>", "b".repeat(length)).into_bytes();
            let paths = vec![path; 4];
            let custody = CustodyTags::Envelope {
                mail_from: b"<>".to_vec(),
                recipients: paths.clone(),
            };
            let value = written(&tags(custody), &groups);
            for line in format!("DKIM2-Signature:{value}").split("\r\n") {
                assert!(line.len() <= 78, "{line}");
            }
            let field = read(value.as_bytes(), &Limits::default()).unwrap();
            let written = &field.signatures.first.first;
            assert_eq!(written.signature, signature);
            assert_eq!(
                algorithm(value.as_bytes(), written),
                Some(Algorithm::MlDsa44)
            );
            let Custody::Envelope { recipients, .. } = field.custody else {
                panic!("no envelope in {value}");
            };
            assert_eq!(recipients.len(), 4);
            for (recipient, path) in recipients.iter().zip(&paths) {
                assert_eq!(recipient.octets, *path);
            }
        }
    }
}
