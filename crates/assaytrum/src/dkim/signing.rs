//! DKIM signing: the body hash, the names of `h=` and the signature to ask for of each
//! DKIM-Signature field to write (SGN-002, DKS-003, DKS-006,
//! [ADR 0105](https://github.com/photom/assaytrum/blob/main/docs/adr/0105-dkim-signing-oversigns-the-names-the-signing-caller-lists-and-signs-only-a-message-with-one-from-field.md)),
//! in [`field`] the value of the field, and in [`options`] what the signing caller chooses.

pub(crate) mod field;
pub(crate) mod options;

use std::collections::BTreeSet;

use super::evaluation::hash;
use super::field::SigningAlgorithm;
use super::header_hash::fields_by_name;
use super::sign_steps::record_hashes;
use crate::canonical::body::BodyMode;
use crate::canonical::pipeline::{BodyPipeline, Form, FormId, Forms, PipelineEnd};
use crate::canonical::places::BodyFacts;
use crate::crypto::rsa::{self, KeyData};
use crate::crypto::{Digest, HashAlgorithm, HashState, ed25519, sha256};
use crate::header::section::{HeaderLine, HeaderSection, first_line_folded};
use crate::tags::canon::Algorithm;
use crate::trace::recorder::Recorder;
use crate::{
    DkimSigning, FieldForm, HeaderFieldOut, HeaderLimit, Signature, SignatureError, SignerFailure,
    SigningRequest,
};
use field::{EntryTags, FieldTags, NameForm, header_hash_input, name_form, write_value};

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
    /// The first line of the header section would become part of the new field (SGN-007, ADR 0129).
    FirstLineFolded,
    /// The header section holds this many From fields, not one (RFC 5322 §3.6, ADR 0105).
    FromCount(usize),
}

/// What the end of the header section gave DKIM signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Header {
    /// The header section hasn't ended.
    Open,
    /// The names of `h=` of each field to write, in the order of the entries of the options,
    /// and the form that the header section gives `d=` and `s=` (ADR 0104).
    Named(Vec<Vec<String>>, NameForm),
    /// DKIM signing writes no field.
    Stopped(Stop),
}

/// The signature that DKIM signing asks for, for one field to write (SGN-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ask {
    /// `d=`, in lookup form.
    pub(crate) domain: String,
    /// `s=`, in lookup form: with `domain`, it names the key record (DNS-008).
    pub(crate) selector: String,
    /// The SHA-256 hash of the header hash input, which both algorithms of DKIM signing sign
    /// (RFC 6376 §3.7, RFC 8463 §3).
    pub(crate) data: [u8; 32],
}

/// The request of a field to write, with the signer's answer.
pub(crate) type Answered<'a> = (&'a SigningRequest, &'a Result<Signature, SignerFailure>);

/// What one entry of the options gave DKIM signing.
#[derive(Debug, Clone)]
pub(crate) struct Entry<'a> {
    /// The entry's request with the signer's answer, unless the header section stopped DKIM
    /// signing before it asked.
    pub(crate) answered: Option<Answered<'a>>,
    /// The field, or the error that stopped the entry.
    pub(crate) result: Result<HeaderFieldOut, SignatureError>,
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
    /// The body ended, with the digest of each form, by its place, and the end of the pipeline,
    /// which holds the canonical length of each form and what canonicalization did to it.
    Ended(Vec<Digest>, Box<PipelineEnd>),
    /// Only while the body moves from reading to ended.
    Moving,
}

impl Signing {
    /// DKIM signing of fields with the tag values `tags`, in order. A field has no `l=`
    /// (DKS-004), so each body form covers the whole body, and both algorithms of DKIM signing
    /// hash with SHA-256 (RFC 6376 §3.3, RFC 8463 §3). The body keeps the first `place_count`
    /// places of each kind of change for the trace when it is given (TRC-010).
    pub(crate) fn new(tags: Vec<EntryTags>, place_count: Option<usize>) -> Signing {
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
        let pipeline = match place_count {
            Some(count) => BodyPipeline::with_place_count(&forms, count),
            None => BodyPipeline::new(&forms),
        };
        let pipeline = Box::new(pipeline);
        Signing {
            tags,
            forms: ids,
            body: Body::Reading { pipeline, hashes },
            header: Header::Open,
        }
    }

    /// Ends the header section `input`, split into `section`, which reached the header limit
    /// `limit` if one is given, for the fields of `entries`, in order. Each field gets the names
    /// of `h=` (DKS-003, ADR 0105), unless DKIM signing stops at the limit (SAF-002), at a folded
    /// first line (SGN-007) or at a From count other than one (RFC 5322 §3.6).
    pub(crate) fn end_header(
        &mut self,
        (input, section): (&[u8], &HeaderSection),
        limit: Option<HeaderLimit>,
        entries: &[DkimSigning],
    ) {
        self.header = match names_of((input, section), limit, entries) {
            Ok(names) => Header::Named(names, name_form(input)),
            Err(stop) => Header::Stopped(stop),
        };
    }

    /// The tag values of each field to write, in the order of the entries.
    pub(crate) fn tags(&self) -> &[EntryTags] {
        &self.tags
    }

    /// What the end of the header section gave.
    #[cfg(test)]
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
                Body::Ended(digests, Box::new(end))
            }
            other => other,
        };
    }

    /// The body hash of the field to write at `entry`, from 0, once the body has ended
    /// (RFC 6376 §3.7).
    pub(crate) fn body_hash(&self, entry: usize) -> Option<&[u8]> {
        let Body::Ended(digests, _) = &self.body else {
            return None;
        };
        let form = self.forms.get(entry)?;
        Some(digests.get(form.place())?.as_bytes())
    }

    /// The canonical octets of the body form of the field to write at `entry`, from 0, and
    /// what canonicalization did to it when the body kept places, once the body has ended.
    fn body_read(&self, entry: usize) -> Option<(u64, Option<&BodyFacts>)> {
        let Body::Ended(_, end) = &self.body else {
            return None;
        };
        let form = *self.forms.get(entry)?;
        Some((end.canonical_len(form)?, end.facts(form)))
    }

    /// Ends the message, whose header section `input` is split into `section`: asks for the
    /// signature of each field to write, in order (SGN-002), unless DKIM signing has stopped.
    /// A step that no input fails, such as a body hash missing, stops DKIM signing as at the
    /// limit of the section, so the signing still finishes (ADR 0004).
    pub(crate) fn end_message(
        &mut self,
        (input, section): (&[u8], &HeaderSection),
        recorder: &mut Recorder,
    ) -> Vec<Ask> {
        let asks = match &self.header {
            Header::Named(..) => self.asks((input, section.lines()), recorder),
            Header::Stopped(_) => return Vec::new(),
            Header::Open => None,
        };
        match asks {
            Some(asks) => asks,
            None => {
                let stop = Stop::HeaderLimit(HeaderLimit::HeaderSectionSize);
                self.header = Header::Stopped(stop);
                Vec::new()
            }
        }
    }

    /// What each field to write asks for over the header section `input` split into `lines`,
    /// once every field has its header hash input, with the steps of each in `recorder`.
    /// `None`, and no step, when a step fails that no input fails.
    fn asks(
        &self,
        (input, lines): (&[u8], &[HeaderLine]),
        recorder: &mut Recorder,
    ) -> Option<Vec<Ask>> {
        let mut built = Vec::with_capacity(self.tags.len());
        for entry in 0..self.tags.len() {
            let field = self.field_tags(entry)?;
            let (hashed, picks) = header_hash_input(&field, (input, lines))?;
            let body = self.body_read(entry)?;
            built.push((field, hashed, picks, body));
        }
        let mut asks = Vec::with_capacity(self.tags.len());
        let mut place = 0;
        for (tags, (field, hashed, picks, body)) in self.tags.iter().zip(&built) {
            place += 1;
            let data = sha256(hashed);
            let header = (input, lines);
            let hashes = (hashed.as_slice(), picks.as_slice(), &data);
            record_hashes(recorder, place, (field, header), hashes, *body);
            let (domain, selector) = &tags.names.lookup;
            asks.push(Ask {
                domain: domain.clone(),
                selector: selector.clone(),
                data,
            });
        }
        Some(asks)
    }

    /// What each entry gives, in order: its DKIM-Signature field, with its signature in
    /// `answers`, which pairs each request with its answer, in the form `form` (SGN-004,
    /// STR-009), and with the tag values that its request hashed, or the error that stopped
    /// it: a signer failure, a signature of the wrong size, or, with `verify` on, one that
    /// doesn't verify with the stated key (VAL-143), which names the signer in lookup form, as
    /// its request does. A header section that stopped DKIM signing stops every entry with its
    /// error. A count of answers other than the count of fields, or a step that no input fails,
    /// gives the error of the limit of the section (ADR 0004).
    pub(crate) fn entries<'a>(&self, answers: &[Answered<'a>], form: FieldForm) -> Vec<Entry<'a>> {
        let section_size = SignatureError::HeaderLimit(HeaderLimit::HeaderSectionSize);
        let stop = match self.header {
            Header::Named(..) if answers.len() == self.tags.len() => None,
            Header::Named(..) | Header::Open => Some(section_size),
            Header::Stopped(Stop::HeaderLimit(limit)) => Some(SignatureError::HeaderLimit(limit)),
            Header::Stopped(Stop::FirstLineFolded) => Some(SignatureError::FirstLineFolded),
            Header::Stopped(Stop::FromCount(count)) => Some(SignatureError::FromCount { count }),
        };
        if let Some(error) = stop {
            let stopped = Entry {
                answered: None,
                result: Err(error),
            };
            return vec![stopped; self.tags.len()];
        }
        let mut entries = Vec::with_capacity(self.tags.len());
        for (entry, (tags, answer)) in self.tags.iter().zip(answers).enumerate() {
            entries.push(Entry {
                answered: Some(*answer),
                result: self.entry((entry, tags), *answer, form),
            });
        }
        entries
    }

    /// The DKIM-Signature field of the entry at `entry`, from 0, with the tag values `tags`,
    /// in `form`, with the signature in `answer`, or the error that stopped it.
    fn entry(
        &self,
        (entry, tags): (usize, &EntryTags),
        answer: Answered<'_>,
        form: FieldForm,
    ) -> Result<HeaderFieldOut, SignatureError> {
        let signature = signature_of(tags, answer)?;
        let Some(field) = self.field_tags(entry) else {
            return Err(SignatureError::HeaderLimit(HeaderLimit::HeaderSectionSize));
        };
        let value = write_value(&field, &signature.bytes, form);
        Ok(HeaderFieldOut::new("DKIM-Signature".to_owned(), value))
    }

    /// The fields that [`Signing::entries`] gives, or the error of the lowest entry that
    /// stopped.
    #[cfg(test)]
    pub(crate) fn outcome(
        &self,
        answers: &[Answered<'_>],
        form: FieldForm,
    ) -> Result<Vec<HeaderFieldOut>, SignatureError> {
        first_error(self.entries(answers, form))
    }

    /// The tag values of the field to write at `entry`, from 0, with `d=` and `s=` in the form
    /// that the header section gives them (ADR 0104), once the body and the header section
    /// have ended. `None` when a step fails that no input fails.
    fn field_tags(&self, entry: usize) -> Option<FieldTags<'_>> {
        let Header::Named(names, form) = &self.header else {
            return None;
        };
        let tags = self.tags.get(entry)?;
        let body_hash = <&[u8; 32]>::try_from(self.body_hash(entry)?).ok()?;
        let (domain, selector) = tags.names.in_form(*form);
        Some(FieldTags {
            algorithm: tags.algorithm,
            canonicalization: tags.canonicalization,
            domain,
            selector,
            timestamp: tags.timestamp,
            expiration: tags.expiration,
            names: names.get(entry)?,
            body_hash,
        })
    }
}

/// The fields of `entries`, in order, when every entry gave one, or the error of the lowest
/// entry that stopped (SGN-004).
pub(crate) fn first_error(entries: Vec<Entry<'_>>) -> Result<Vec<HeaderFieldOut>, SignatureError> {
    let mut fields = Vec::with_capacity(entries.len());
    for entry in entries {
        fields.push(entry.result?);
    }
    Ok(fields)
}

/// The signature in `answer` to `request` for the field with the tag values `tags`, or the
/// error that stops DKIM signing: the signer's failure, a signature of another size than the
/// stated key gives (SGN-004, RFC 8017 §8.2.1, RFC 8032 §5.1.6), or, with `verify` on, one
/// that doesn't verify (VAL-143). The error names the signer by `d=` and `s=` in lookup form.
fn signature_of<'a>(
    tags: &EntryTags,
    (request, answer): (&SigningRequest, &'a Result<Signature, SignerFailure>),
) -> Result<&'a Signature, SignatureError> {
    let (domain, selector) = &tags.names.lookup;
    match answer {
        Ok(signature) if signature.bytes.len() != tags.signature_size => {
            Err(SignatureError::WrongSize {
                domain: domain.clone(),
                selector: selector.as_bytes().to_vec(),
                expected: tags.signature_size,
                actual: signature.bytes.len(),
            })
        }
        Ok(signature) if tags.verify && !verifies(tags.algorithm, request, &signature.bytes) => {
            Err(SignatureError::NotVerified {
                domain: domain.clone(),
                selector: selector.as_bytes().to_vec(),
            })
        }
        Ok(signature) => Ok(signature),
        Err(failure) => Err(SignatureError::SignerFailed {
            domain: domain.clone(),
            selector: selector.as_bytes().to_vec(),
            description: failure.description.clone(),
        }),
    }
}

/// Whether `signature` verifies with the public key that `request` states for `algorithm`,
/// over the request's data, the SHA-256 hash of the header hash input: RSASSA-PKCS1-v1_5 for
/// `rsa-sha256` (RFC 6376 §3.3.1, RFC 8017 §8.2.2), and Ed25519 with the hash as the message
/// for `ed25519-sha256` (RFC 8463 §3). `Signing::new` decoded the key and checked the size of
/// an RSA modulus (VAL-223 to VAL-225), so a key that doesn't decode here, which no input
/// gives, verifies nothing.
fn verifies(algorithm: SigningAlgorithm, request: &SigningRequest, signature: &[u8]) -> bool {
    let public_key = request.statement.public_key.as_slice();
    match algorithm {
        SigningAlgorithm::RsaSha256 => {
            let Ok(digest) = <&[u8; 32]>::try_from(request.data.as_slice()) else {
                return false;
            };
            let Ok(data) = KeyData::decode(public_key) else {
                return false;
            };
            match rsa::PublicKey::new(&data) {
                Some(key) => key.verify_sha256(digest, signature),
                None => false,
            }
        }
        SigningAlgorithm::Ed25519Sha256 => match ed25519::PublicKey::from_bytes(public_key) {
            Ok(key) => key.verify(&request.data, signature),
            Err(_) => false,
        },
    }
}

/// The names of `h=` of each field of `entries`, in order, over the header section `input`
/// split into `section`, or why DKIM signing stops: the header limit `limit`, a folded first line,
/// or a From count other than one.
fn names_of(
    (input, section): (&[u8], &HeaderSection),
    limit: Option<HeaderLimit>,
    entries: &[DkimSigning],
) -> Result<Vec<Vec<String>>, Stop> {
    if let Some(limit) = limit {
        return Err(Stop::HeaderLimit(limit));
    }
    if first_line_folded(input) {
        return Err(Stop::FirstLineFolded);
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
pub(crate) mod tests {
    use super::field::{EntryTags, FieldTags, KeyNames, write_value};
    use super::{Ask, Header, HeaderNames, Signing, Stop, header_names};
    use crate::base64;
    use crate::crypto::sha256;
    use crate::dkim::field::SigningAlgorithm;
    use crate::dkim::header_hash::tests::run;
    use crate::header::section::split;
    use crate::tags::canon::Algorithm as Canon;
    use crate::trace::recorder::Recorder;
    use crate::{
        Algorithm, DkimSigning, FieldForm, HeaderFieldOut, HeaderLimit, LeadingSpace, Level,
        LineBreak, RequestId, Signature, SignatureError, SignerFailure, SignerStatement,
        SigningKind, SigningRequest,
    };

    /// The signing time of SIGN-061 to SIGN-063, in seconds.
    const TIME: u64 = 1_700_000_000;

    /// A recorder that records nothing.
    fn off() -> Recorder {
        Recorder::new(Level::Off, None, 0)
    }

    /// The SHA-256 hash of the header hash input that verification builds for the field with
    /// `tags`, written with a signature and put on top of `header` (RFC 6376 §3.7).
    pub(crate) fn verified_hash(tags: &FieldTags<'_>, header: &[u8]) -> [u8; 32] {
        let written = write_value(tags, &[7; 64], FieldForm::default());
        let message = [b"DKIM-Signature:".as_slice(), &written, b"\r\n", header].concat();
        let mut input = Vec::new();
        run(&message, 0, message.len(), &mut input).unwrap();
        sha256(&input)
    }

    /// The tag values of SIGN-061: `ed25519-sha256` for `ü.void.test` and `ü`, then
    /// `rsa-sha256` for `void.test` and `sel` with `simple/simple` and `x=`.
    fn sign_061_tags() -> Vec<EntryTags> {
        let given = ("ü.void.test".to_owned(), "ü".to_owned());
        let lookup = ("xn--tda.void.test".to_owned(), "xn--tda".to_owned());
        let plain = ("void.test".to_owned(), "sel".to_owned());
        let first = EntryTags {
            algorithm: SigningAlgorithm::Ed25519Sha256,
            canonicalization: (Canon::Relaxed, Canon::Relaxed),
            names: KeyNames { given, lookup },
            timestamp: TIME,
            expiration: None,
            signature_size: 64,
            verify: false,
        };
        let second = EntryTags {
            algorithm: SigningAlgorithm::RsaSha256,
            canonicalization: (Canon::Simple, Canon::Simple),
            names: KeyNames {
                given: plain.clone(),
                lookup: plain,
            },
            timestamp: TIME,
            expiration: Some(1_700_003_600),
            signature_size: 256,
            verify: false,
        };
        vec![first, second]
    }

    /// The entries of SIGN-061: the default names, then From alone.
    fn sign_061_entries() -> [DkimSigning; 2] {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let selector = "ü".as_bytes().to_vec();
        let domain = "ü.void.test".to_owned();
        let first = DkimSigning::new(domain, selector, statement.clone());
        let mut second = DkimSigning::new("void.test".to_owned(), b"sel".to_vec(), statement);
        second.headers = owned(&["From"]);
        second.oversign = Vec::new();
        [first, second]
    }

    /// DKIM signing of SIGN-061 over `header` and the body `Hi \r\n`, which the two body
    /// canonicalizations hash apart, to the end of the message.
    fn to_the_end(header: &[u8]) -> (Signing, Vec<Ask>) {
        let section = split(header);
        let mut signing = Signing::new(sign_061_tags(), None);
        signing.end_header((header, &section), None, &sign_061_entries());
        signing.body(b"Hi \r\n");
        signing.end_body();
        let asks = signing.end_message((header, &section), &mut off());
        (signing, asks)
    }

    /// What SIGN-061 and SIGN-062 ask for, when the first field holds `d=` and `s=` as
    /// `first`: the hash that verification checks for each field, with the names in lookup
    /// form.
    fn expected_asks(signing: &Signing, header: &[u8], first: (&str, &str)) -> Vec<Ask> {
        let Header::Named(names, _) = signing.header() else {
            panic!("the header section gave no names");
        };
        let written = [first, ("void.test", "sel")];
        let lookup = [("xn--tda.void.test", "xn--tda"), ("void.test", "sel")];
        let mut asks = Vec::new();
        for (entry, tags) in sign_061_tags().iter().enumerate() {
            let body_hash: [u8; 32] = signing.body_hash(entry).unwrap().try_into().unwrap();
            let (domain, selector) = written[entry];
            let field = FieldTags {
                algorithm: tags.algorithm,
                canonicalization: tags.canonicalization,
                domain,
                selector,
                timestamp: TIME,
                expiration: tags.expiration,
                names: &names[entry],
                body_hash: &body_hash,
            };
            let (domain, selector) = lookup[entry];
            asks.push(Ask {
                domain: domain.to_owned(),
                selector: selector.to_owned(),
                data: verified_hash(&field, header),
            });
        }
        asks
    }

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
                timestamp: TIME,
                expiration: None,
                signature_size: 64,
                verify: false,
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
        let mut signing = Signing::new(entry_tags(&bodies), None);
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
        let mut signing = Signing::new(entry_tags(&[Canon::Relaxed]), None);
        signing.end_header((&header[..10], &section), None, &[entry]);
        let stop = Stop::HeaderLimit(HeaderLimit::HeaderSectionSize);
        assert_eq!(signing.header(), &Header::Stopped(stop));
    }

    /// SIGN-061, SGN-002, HCN-003, RFC 6376 §3.7, RFC 8463 §3 and ADR 0104: at the end of the
    /// message, DKIM signing asks, for each field in order, for the SHA-256 hash of what
    /// verification hashes for the field written with its tags, in A-labels over an ASCII
    /// header section, and gives the names in lookup form.
    #[test]
    fn sign_061_dkim_signing_asks_for_what_verification_hashes() {
        let header = b"From: a@void.test\r\nSubject: Hi\r\n";
        let (signing, asks) = to_the_end(header);
        assert_ne!(signing.body_hash(0), signing.body_hash(1));
        let first = ("xn--tda.void.test", "xn--tda");
        assert_eq!(asks, expected_asks(&signing, header, first));
    }

    /// SIGN-062, ADS-008, ADR 0104 and RFC 8616 §5: over a header section that holds UTF-8,
    /// the first field hashes `d=` and `s=` as given, and DKIM signing still gives them in
    /// lookup form.
    #[test]
    fn sign_062_a_utf8_header_section_hashes_the_given_names() {
        let header = "From: a@void.test\r\nSubject: ü\r\n".as_bytes();
        let (signing, asks) = to_the_end(header);
        assert_eq!(asks, expected_asks(&signing, header, ("ü.void.test", "ü")));
    }

    /// SIGN-063, SAF-002, SGN-004 and ADR 0004: a step at the end of the message that no
    /// input fails asks for nothing and stops DKIM signing as at `header_section_size`: a
    /// header section whose lines reach past its octets, a body that hasn't ended, and a
    /// header section that hasn't ended.
    #[test]
    fn sign_063_a_step_that_no_input_fails_stops_dkim_signing() {
        let header = b"From: a@void.test\r\nSubject: Hi\r\n";
        let section = split(header);
        let stop = Header::Stopped(Stop::HeaderLimit(HeaderLimit::HeaderSectionSize));
        let mut cut = Signing::new(sign_061_tags(), None);
        cut.end_header((header, &section), None, &sign_061_entries());
        cut.end_body();
        assert_eq!(cut.end_message((&header[..10], &section), &mut off()), []);
        assert_eq!(cut.header(), &stop);
        let mut open_body = Signing::new(sign_061_tags(), None);
        open_body.end_header((header, &section), None, &sign_061_entries());
        assert_eq!(open_body.end_message((header, &section), &mut off()), []);
        assert_eq!(open_body.header(), &stop);
        let limit = Err(SignatureError::HeaderLimit(HeaderLimit::HeaderSectionSize));
        let form = FieldForm::default();
        let mut open_header = Signing::new(sign_061_tags(), None);
        open_header.end_body();
        assert_eq!(open_header.outcome(&[], form), limit);
        assert_eq!(open_header.end_message((header, &section), &mut off()), []);
        assert_eq!(open_header.header(), &stop);
        assert_eq!(cut.outcome(&[], form), limit);
        let (named, _) = to_the_end(header);
        let [first, second] = signatures();
        let request = request();
        assert_eq!(named.outcome(&paired(&request, &[&first]), form), limit);
        let more = paired(&request, &[&first, &second, &second]);
        assert_eq!(named.outcome(&more, form), limit);
    }

    /// SIGN-043 and ADR 0105: DKIM signing that stopped at the end of the header section asks
    /// for nothing at the end of the message, and stays stopped.
    #[test]
    fn sign_043_stopped_dkim_signing_asks_for_nothing() {
        let header = b"Subject: Hi\r\n";
        let section = split(header);
        let mut signing = Signing::new(sign_061_tags(), None);
        signing.end_header((header, &section), None, &sign_061_entries());
        signing.end_body();
        assert_eq!(signing.end_message((header, &section), &mut off()), []);
        assert_eq!(signing.header(), &Header::Stopped(Stop::FromCount(0)));
        let outcome = signing.outcome(&[], FieldForm::default());
        assert_eq!(outcome, Err(SignatureError::FromCount { count: 0 }));
    }

    /// SIGN-027 and SAF-002: DKIM signing that stopped at a header limit gives
    /// `signature.header_limit` with that limit.
    #[test]
    fn sign_027_a_header_limit_gives_its_error() {
        let header = b"From: a@void.test\r\nSubject: Hi\r\n";
        let section = split(header);
        let mut signing = Signing::new(sign_061_tags(), None);
        let limit = Some(HeaderLimit::HeaderFieldCount);
        signing.end_header((header, &section), limit, &sign_061_entries());
        let outcome = signing.outcome(&[], FieldForm::default());
        let error = SignatureError::HeaderLimit(HeaderLimit::HeaderFieldCount);
        assert_eq!(outcome, Err(error));
    }

    /// A request for the entries with `verify` off, which read only the answer.
    fn request() -> SigningRequest {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        SigningRequest {
            id: RequestId::of(0),
            kind: SigningKind::Dkim,
            statement,
            domain: String::new(),
            selector: Vec::new(),
            data: Vec::new(),
        }
    }

    /// Each of `answers`, in order, paired with `request`.
    fn paired<'a>(
        request: &'a SigningRequest,
        answers: &[&'a Result<Signature, SignerFailure>],
    ) -> Vec<(&'a SigningRequest, &'a Result<Signature, SignerFailure>)> {
        let mut pairs = Vec::with_capacity(answers.len());
        for answer in answers {
            pairs.push((request, *answer));
        }
        pairs
    }

    /// The signatures of SIGN-064: 64 octets for the `ed25519-sha256` entry
    /// and 256 for the `rsa-sha256` entry.
    fn signatures() -> [Result<Signature, SignerFailure>; 2] {
        [
            Ok(Signature::new(vec![7; 64])),
            Ok(Signature::new(vec![9; 256])),
        ]
    }

    /// The fields that DKIM signing writes over `header` with the signatures of SIGN-064, once
    /// they are checked: each holds its signature in `b=` and hashes, at verification, to what
    /// its request asked the signer to sign, in the form asked for.
    fn written_fields(header: &[u8]) -> Vec<HeaderFieldOut> {
        let (signing, asks) = to_the_end(header);
        let [first, second] = signatures();
        let answers = [&first, &second];
        let request = request();
        let pairs = paired(&request, &answers);
        let default = FieldForm::default();
        let fields = signing.outcome(&pairs, default).unwrap();
        let lf = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let lf_fields = signing.outcome(&pairs, lf).unwrap();
        assert_eq!((fields.len(), lf_fields.len()), (2, 2));
        for (entry, field) in fields.iter().enumerate() {
            assert_eq!(field.name(), "DKIM-Signature");
            let written = field.value();
            let message = [b"DKIM-Signature:".as_slice(), written, b"\r\n", header].concat();
            let mut input = Vec::new();
            run(&message, 0, message.len(), &mut input).unwrap();
            assert_eq!(sha256(&input), asks[entry].data);
            let Ok(signature) = answers[entry] else {
                panic!("a signature");
            };
            let mut b_tag = b"b=".to_vec();
            base64::encode(&signature.bytes, &mut b_tag);
            let value = String::from_utf8(written.to_vec()).unwrap();
            let unfolded = value.replace("\r\n\t", "");
            assert!(
                unfolded.ends_with(&String::from_utf8(b_tag).unwrap()),
                "{unfolded}"
            );
            let lf_value = value.strip_prefix(' ').unwrap().replace("\r\n", "\n");
            assert_eq!(lf_fields[entry].value(), lf_value.as_bytes());
        }
        fields
    }

    /// SIGN-064, SGN-004, STR-009, DKS-005, ADR 0104 and RFC 6376 §3.7: each field holds its
    /// signature and hashes to what its request asked for, with `d=` and `s=` in the form
    /// that its request hashed.
    #[test]
    fn sign_064_each_field_holds_its_signature() {
        let ascii = written_fields(b"From: a@void.test\r\nSubject: Hi\r\n");
        let utf8 = written_fields("From: a@void.test\r\nSubject: ü\r\n".as_bytes());
        for (fields, domain) in [(ascii, "d=xn--tda.void.test;"), (utf8, "d=ü.void.test;")] {
            let value = String::from_utf8(fields[0].value().to_vec()).unwrap();
            assert!(value.contains(domain), "{value}");
        }
    }

    /// `signature.wrong_size` for the signer of the domain and the selector `names`, with the
    /// expected and the actual size of `sizes`.
    fn wrong_size(names: (&str, &str), sizes: (usize, usize)) -> SignatureError {
        let ((domain, selector), (expected, actual)) = (names, sizes);
        SignatureError::WrongSize {
            domain: domain.to_owned(),
            selector: selector.as_bytes().to_vec(),
            expected,
            actual,
        }
    }

    /// SIGN-065, SGN-004, CHK-003 and RFC 8032 §5.1.6: a signature of the
    /// wrong size or a signer failure stops DKIM signing with the error of the
    /// lowest entry that stopped, which names the signer in lookup form.
    #[test]
    fn sign_065_the_lowest_entry_that_stopped_gives_the_error() {
        let header = b"From: a@void.test\r\nSubject: Hi\r\n";
        let (signing, _) = to_the_end(header);
        let short = Ok(Signature::new(vec![7; 63]));
        let failed = Err(SignerFailure::new("HSM offline".to_owned()));
        let short_rsa = Ok(Signature::new(vec![9; 255]));
        let [right, rsa_right] = signatures();
        let form = FieldForm::default();
        let request = request();
        let wrong = wrong_size(("xn--tda.void.test", "xn--tda"), (64, 63));
        let both = signing.outcome(&paired(&request, &[&short, &failed]), form);
        assert_eq!(both, Err(wrong));
        let failure = SignatureError::SignerFailed {
            domain: "void.test".to_owned(),
            selector: b"sel".to_vec(),
            description: "HSM offline".to_owned(),
        };
        let second = signing.outcome(&paired(&request, &[&right, &failed]), form);
        assert_eq!(second, Err(failure));
        let rsa = wrong_size(("void.test", "sel"), (256, 255));
        let short_second = signing.outcome(&paired(&request, &[&right, &short_rsa]), form);
        assert_eq!(short_second, Err(rsa));
        let long = Ok(Signature::new(vec![7; 65]));
        let longer = wrong_size(("xn--tda.void.test", "xn--tda"), (64, 65));
        let long_first = signing.outcome(&paired(&request, &[&long, &rsa_right]), form);
        assert_eq!(long_first, Err(longer));
    }
}
