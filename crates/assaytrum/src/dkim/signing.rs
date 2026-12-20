//! DKIM signing: the body hash and the names of `h=` for each DKIM-Signature field to write
//! (DKS-003, DKS-006,
//! [ADR 0105](https://github.com/photom/assaytrum/blob/main/docs/adr/0105-dkim-signing-oversigns-the-names-the-signing-caller-lists-and-signs-only-a-message-with-one-from-field.md)),
//! and in [`field`] the value of the field.

pub(crate) mod field;

use std::collections::BTreeSet;

use super::evaluation::hash;
use super::header_hash::fields_by_name;
use crate::canonical::body::BodyMode;
use crate::canonical::pipeline::{BodyPipeline, Form, FormId, Forms};
use crate::crypto::{Digest, HashAlgorithm, HashState};
use crate::header::section::{HeaderLine, HeaderSection};
use crate::tags::canon::Algorithm;
use crate::{DkimSigning, HeaderLimit};
use field::EntryTags;

/// The DKIM signing of a message from its first state (ADR 0101). It hashes the body once for
/// each distinct body canonicalization of the fields to write (STR-010).
#[derive(Debug)]
pub(crate) struct Signing {
    /// The tag values of each field to write, in the order of the entries of the options.
    tags: Vec<EntryTags>,
    /// The body form of each field to write, in the same order.
    forms: Vec<FormId>,
    /// The body.
    body: Body,
    /// What the end of the header section gave.
    header: Header,
}

/// Why DKIM signing writes no field (SGN-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The header section reached this header limit (SAF-002).
    HeaderLimit(HeaderLimit),
    /// The header section holds this many From fields, not one (RFC 5322 §3.6, ADR 0105).
    FromCount(usize),
}

/// What the end of the header section gave DKIM signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Header {
    /// The header section hasn't ended.
    Open,
    /// The names of `h=` of each field to write, in the order of the entries of the options.
    Named(Vec<Vec<String>>),
    /// DKIM signing writes no field.
    Stopped(Stop),
}

/// The body of a DKIM signing, which hashes as it arrives.
#[derive(Debug)]
enum Body {
    /// Chunks pass through the pipeline, and each form's output goes to its hash. The
    /// pipeline holds its room for output, so it lives on the heap.
    Reading {
        pipeline: Box<BodyPipeline>,
        /// One SHA-256 state for each form, by its place.
        hashes: Vec<HashState>,
    },
    /// The body ended, with the digest of each form, by its place.
    Ended(Vec<Digest>),
    /// Only while the body moves from reading to ended.
    Moving,
}

impl Signing {
    /// DKIM signing of fields with the tag values `tags`, in order. A field has no `l=`
    /// (DKS-004), so each body form covers the whole body, and both algorithms of DKIM signing
    /// hash with SHA-256 (RFC 6376 §3.3, RFC 8463 §3).
    pub(crate) fn new(tags: Vec<EntryTags>) -> Signing {
        let mut forms = Forms::new();
        let mut ids = Vec::with_capacity(tags.len());
        for entry in &tags {
            let mode = match entry.canonicalization.1 {
                Algorithm::Simple => BodyMode::Simple,
                Algorithm::Relaxed => BodyMode::Relaxed,
            };
            ids.push(forms.add(Form { mode, length: None }));
        }
        let mut hashes = Vec::with_capacity(forms.len());
        for _ in 0..forms.len() {
            hashes.push(HashState::new(HashAlgorithm::Sha256));
        }
        let pipeline = Box::new(BodyPipeline::new(&forms));
        Signing {
            tags,
            forms: ids,
            body: Body::Reading { pipeline, hashes },
            header: Header::Open,
        }
    }

    /// Ends the header section `input`, split into `section`, which reached the header limit
    /// `limit` if one is given, for the fields of `entries`, in order. Each field gets the names
    /// of `h=` (DKS-003, ADR 0105), unless DKIM signing stops at the limit (SAF-002) or at a
    /// From count other than one (RFC 5322 §3.6).
    pub(crate) fn end_header(
        &mut self,
        (input, section): (&[u8], &HeaderSection),
        limit: Option<HeaderLimit>,
        entries: &[DkimSigning],
    ) {
        self.header = match names_of((input, section), limit, entries) {
            Ok(names) => Header::Named(names),
            Err(stop) => Header::Stopped(stop),
        };
    }

    /// The tag values of each field to write, in the order of the entries.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "DKIM signing builds its fields with it next")
    )]
    pub(crate) fn tags(&self) -> &[EntryTags] {
        &self.tags
    }

    /// What the end of the header section gave.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "DKIM signing asks for its signatures with it next"
        )
    )]
    pub(crate) fn header(&self) -> &Header {
        &self.header
    }

    /// Takes the next chunk of the body. The signing passes no chunk after the end of the body,
    /// because the order of its input doesn't allow one.
    pub(crate) fn body(&mut self, chunk: &[u8]) {
        let Body::Reading { pipeline, hashes } = &mut self.body else {
            return;
        };
        let mut pass = pipeline.pass(chunk);
        while let Some(output) = pass.output() {
            hash(hashes, &output);
        }
    }

    /// Ends the body: each form's hash takes what the pipeline held back, and finishes.
    pub(crate) fn end_body(&mut self) {
        self.body = match core::mem::replace(&mut self.body, Body::Moving) {
            Body::Reading {
                pipeline,
                mut hashes,
            } => {
                let mut end = pipeline.finish();
                while let Some(output) = end.drain() {
                    hash(&mut hashes, &output);
                }
                let mut digests = Vec::with_capacity(hashes.len());
                for state in hashes {
                    digests.push(state.finish());
                }
                Body::Ended(digests)
            }
            other => other,
        };
    }

    /// The body hash of the field to write at `entry`, from 0, once the body has ended
    /// (RFC 6376 §3.7).
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the field writer reads it next")
    )]
    pub(crate) fn body_hash(&self, entry: usize) -> Option<&[u8]> {
        let Body::Ended(digests) = &self.body else {
            return None;
        };
        let form = self.forms.get(entry)?;
        Some(digests.get(form.place())?.as_bytes())
    }
}

/// The names of `h=` of each field of `entries`, in order, over the header section `input`
/// split into `section`, or why DKIM signing stops: the header limit `limit`, or a From count
/// other than one.
fn names_of(
    (input, section): (&[u8], &HeaderSection),
    limit: Option<HeaderLimit>,
    entries: &[DkimSigning],
) -> Result<Vec<Vec<String>>, Stop> {
    if let Some(limit) = limit {
        return Err(Stop::HeaderLimit(limit));
    }
    let mut all = Vec::with_capacity(entries.len());
    for entry in entries {
        match header_names(&entry.headers, &entry.oversign, (input, section.lines())) {
            Some(HeaderNames::Named(names)) => all.push(names),
            Some(HeaderNames::FromCount(count)) => return Err(Stop::FromCount(count)),
            // No input gets here: the lines come from one split of the section. DKIM signing
            // stops as at the limit of the section, so the signing still finishes (ADR 0004).
            None => return Err(Stop::HeaderLimit(HeaderLimit::HeaderSectionSize)),
        }
    }
    Ok(all)
}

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
    use super::field::{EntryTags, KeyNames};
    use super::{Header, HeaderNames, Signing, Stop, header_names};
    use crate::base64;
    use crate::dkim::field::SigningAlgorithm;
    use crate::header::section::split;
    use crate::tags::canon::Algorithm as Canon;
    use crate::{Algorithm, DkimSigning, HeaderLimit, SignerStatement};

    /// The tag values of fields for `void.test` and `sel` with `ed25519-sha256` and `relaxed`
    /// headers, with the body canonicalizations `bodies`, in order.
    fn entry_tags(bodies: &[Canon]) -> Vec<EntryTags> {
        let mut all = Vec::with_capacity(bodies.len());
        for body in bodies {
            let names = ("void.test".to_owned(), "sel".to_owned());
            all.push(EntryTags {
                algorithm: SigningAlgorithm::Ed25519Sha256,
                canonicalization: (Canon::Relaxed, *body),
                names: KeyNames {
                    given: names.clone(),
                    lookup: names,
                },
                expiration: None,
            });
        }
        all
    }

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

    /// SIGN-048, STR-010, RFC 6376 §3.4.3 and RFC 6376 §3.4.4: an empty body hashes as one
    /// CRLF in `simple` and as nothing in `relaxed`, and fields with one body canonicalization
    /// share a form.
    #[test]
    fn sign_048_an_empty_body_in_each_form() {
        let bodies = [Canon::Simple, Canon::Relaxed, Canon::Relaxed];
        let mut signing = Signing::new(entry_tags(&bodies));
        assert_eq!(signing.body_hash(0), None);
        signing.end_body();
        let simple = base64::decode(b"frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=").unwrap();
        let relaxed = base64::decode(b"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=").unwrap();
        assert_eq!(signing.body_hash(0), Some(simple.as_slice()));
        assert_eq!(signing.body_hash(1), Some(relaxed.as_slice()));
        assert_eq!(signing.body_hash(2), Some(relaxed.as_slice()));
        assert_eq!(signing.body_hash(3), None);
        assert_eq!(signing.forms[1], signing.forms[2]);
        assert_ne!(signing.forms[0], signing.forms[1]);
    }

    /// SIGN-058, SAF-002 and ADR 0004: a header section whose lines reach past its octets,
    /// which no split gives, stops DKIM signing as at `header_section_size`, so the signing
    /// still finishes.
    #[test]
    fn sign_058_a_line_outside_the_header_section_stops_dkim_signing() {
        let header = b"From: a@void.test\r\nSubject: Hi\r\n";
        let section = split(header);
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let entry = DkimSigning::new("void.test".to_owned(), b"sel".to_vec(), statement);
        let mut signing = Signing::new(entry_tags(&[Canon::Relaxed]));
        signing.end_header((&header[..10], &section), None, &[entry]);
        let stop = Stop::HeaderLimit(HeaderLimit::HeaderSectionSize);
        assert_eq!(signing.header(), &Header::Stopped(stop));
    }
}
