//! DKIM signing: the names of `h=` for each DKIM-Signature field to write (DKS-003, DKS-006,
//! [ADR 0105](https://github.com/photom/assaytrum/blob/main/docs/adr/0105-dkim-signing-oversigns-the-names-the-signing-caller-lists-and-signs-only-a-message-with-one-from-field.md)).

use std::collections::BTreeSet;

use super::header_hash::fields_by_name;
use crate::header::section::HeaderLine;

/// What the header section gives `h=` of one DKIM-Signature field to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HeaderNames {
    /// The names of `h=`, in order, each in ASCII lowercase.
    Named(Vec<String>),
    /// The header section holds this many From fields, not one, so signing stops
    /// (RFC 5322 §3.6).
    FromCount(usize),
}

/// The names of `h=` for the names to sign `listed` and the names to oversign `oversign`, over
/// the header section `input` split into `lines`. Each name of `listed` counts once, at its
/// first listing, and comes in as often as the header section has its field, plus once when
/// `oversign` holds it. VAL-229 keeps DKIM-Signature off `oversign`, so no name reaches the new
/// field (DKS-006). Names compare without regard to ASCII case (RFC 6376 §3.5). `None` only
/// when a field name lies outside `input`, which one split of it doesn't give.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "DKIM signing builds h= with it next")
)]
pub(crate) fn header_names(
    listed: &[String],
    oversign: &[String],
    (input, lines): (&[u8], &[HeaderLine]),
) -> Option<HeaderNames> {
    let fields = fields_by_name(input, lines)?;
    let from_count = match fields.get(b"from".as_slice()) {
        Some(found) => found.len(),
        None => 0,
    };
    if from_count != 1 {
        return Some(HeaderNames::FromCount(from_count));
    }
    let mut oversigned = BTreeSet::new();
    for name in oversign {
        oversigned.insert(name.to_ascii_lowercase());
    }
    let mut counted = BTreeSet::new();
    let mut names = Vec::new();
    for name in listed {
        let lowercase = name.to_ascii_lowercase();
        if counted.contains(&lowercase) {
            continue;
        }
        let present = match fields.get(lowercase.as_bytes()) {
            Some(found) => found.len(),
            None => 0,
        };
        let extra = usize::from(oversigned.contains(&lowercase));
        for _ in 0..present + extra {
            names.push(lowercase.clone());
        }
        counted.insert(lowercase);
    }
    Some(HeaderNames::Named(names))
}

#[cfg(test)]
mod tests {
    use super::{HeaderNames, header_names};
    use crate::header::section::split;

    /// The names of `h=` for `listed` and `oversign` over the header section `header`.
    fn names(listed: &[&str], oversign: &[&str], header: &str) -> HeaderNames {
        let section = split(header.as_bytes());
        let listed = owned(listed);
        let oversign = owned(oversign);
        header_names(&listed, &oversign, (header.as_bytes(), section.lines())).unwrap()
    }

    /// The names of `list`, as owned strings.
    fn owned(list: &[&str]) -> Vec<String> {
        let mut names = Vec::with_capacity(list.len());
        for name in list {
            names.push((*name).to_owned());
        }
        names
    }

    /// `HeaderNames::Named` with `list`.
    fn named(list: &[&str]) -> HeaderNames {
        HeaderNames::Named(owned(list))
    }

    /// SIGN-013, DKS-006 and RFC 6376 §5.4: `h=` names each DKIM-Signature field once, and
    /// VAL-229 keeps DKIM-Signature off the names to oversign.
    #[test]
    fn sign_013_dkim_signature_fields_are_named_once() {
        let header = "DKIM-Signature: v=1\r\nFrom: a@void.test\r\n";
        let listed = ["From", "DKIM-Signature"];
        let expected = named(&["from", "from", "dkim-signature"]);
        assert_eq!(names(&listed, &["From"], header), expected);
    }

    /// SIGN-014 and RFC 6376 §3.7: with no DKIM-Signature field, `h=` doesn't name one.
    #[test]
    fn sign_014_no_dkim_signature_field_no_name() {
        let header = "From: a@void.test\r\n";
        let listed = ["From", "DKIM-Signature"];
        assert_eq!(names(&listed, &["From"], header), named(&["from", "from"]));
    }

    /// SIGN-043, RFC 5322 §3.6 and ADR 0105: signing stops unless the header section holds
    /// exactly one From field, whatever the names to oversign.
    #[test]
    fn sign_043_one_from_field_or_none_signed() {
        let two = "From: a@void.test\r\nfrom: b@void.test\r\n";
        for (header, count) in [("Subject: Hi\r\n", 0), (two, 2)] {
            for oversign in [&["From"][..], &[]] {
                let listed = ["From", "Subject"];
                let got = names(&listed, oversign, header);
                assert_eq!(got, HeaderNames::FromCount(count));
            }
        }
    }

    /// SIGN-044, RFC 6376 §5.4.2 and ADR 0105: a name listed twice counts once, at the place
    /// of its first listing, and comes in as often as the message has its field.
    #[test]
    fn sign_044_a_name_listed_twice_counts_once() {
        let header = "Subject: a\r\nFrom: a@void.test\r\nSubject: b\r\n";
        let listed = ["From", "Subject", "from"];
        let expected = named(&["from", "subject", "subject"]);
        assert_eq!(names(&listed, &[], header), expected);
    }

    /// SIGN-045, RFC 6376 §3.5 and ADR 0105: each name is in ASCII lowercase.
    #[test]
    fn sign_045_names_in_lowercase() {
        let header = "From: a@void.test\r\nX-Mixed: 1\r\n";
        let got = names(&["FROM", "X-Mixed"], &[], header);
        assert_eq!(got, named(&["from", "x-mixed"]));
    }

    /// SIGN-046, RFC 6376 §5.4 and ADR 0105: an oversigned name that the message lacks still
    /// comes in once, and a name that is neither in the message nor oversigned stays out.
    #[test]
    fn sign_046_an_oversigned_name_the_message_lacks() {
        let header = "From: a@void.test\r\n";
        let listed = ["From", "Reply-To", "Subject"];
        let got = names(&listed, &["From", "reply-to"], header);
        assert_eq!(got, named(&["from", "from", "reply-to"]));
    }
}
