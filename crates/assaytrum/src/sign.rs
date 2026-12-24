//! The `Signing` aggregate: its input, its signing requests, its options and
//! its results.

#[cfg(doc)]
use crate::Check;
use crate::{ExpectedInput, RequestId, Signature, SignerFailure, SigningRequest, TraceRead};

#[cfg(feature = "unstable-dkim2")]
mod comparison;
#[cfg(feature = "unstable-dkim2")]
pub(crate) mod dkim2_signing;
mod dkim_signing;
mod inputs;
mod options;
mod requests;
mod results;
mod signings;
mod validation;

use crate::header::input::{HeaderInput, body_inside, bounded, empty_line};
use crate::header::section::split_within;
use crate::header::steps::{self, Given, Reader};
use crate::limits::as_size;
use crate::trace::recorder::Recorder;
use inputs::SigningInputs;
use requests::Requests;
use signings::Signings;
use validation::validate;

#[cfg(feature = "unstable-dkim2")]
pub use comparison::{EarlierBody, RevisionError};
pub use dkim_signing::{CanonAlgorithm, DkimCanonicalization, DkimSigning};
#[cfg(feature = "unstable-dkim2")]
pub use dkim2_signing::{
    BodyRevision, Dkim2Flags, Dkim2Signer, Dkim2Signing, EarlierLines, FieldRevision, Revision,
};
pub use options::{SignaturePlace, SigningOptions, SigningOptionsError};
pub use results::{SignatureError, SigningOutcome, SigningResults};

/// One run of DKIM signing, DKIM2 signing or both on one message: the type
/// that a signing caller creates and feeds
/// ([ADR 0062](https://github.com/photom/assaytrum/blob/main/docs/adr/0062-verification-and-signing-have-separate-entry-types.md)).
///
/// The signing caller creates a signing with [`Signing::new`], passes it the
/// header fields, the body and the end of the message, and answers the
/// signing requests that [`Signing::take_requests`] hands out. A signing takes
/// no envelope and asks no DNS question. When the input is complete and every
/// request has its answer, the signing is Finished, and
/// [`Signing::take_results`] gives the header fields to add.
/// [Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#signing)
/// draws the states: Created, Headers, Body, Ended and Finished.
///
/// Every method that changes a signing takes it by `&mut self`, so a signing
/// takes one call at a time. No method keeps a reference into a byte slice it
/// takes after it returns (STR-007, INV-004).
///
/// # How a call is checked
///
/// A method first checks that the current state accepts it, and gives
/// [`signing.out_of_order`](SigningError::OutOfOrder) if it doesn't. It then
/// checks its rules in the order its validation table lists them, and gives
/// the code of the first one broken. When every rule holds, the signing takes
/// the input, and the requests it now has wait for [`Signing::take_requests`].
///
/// | Rule | Requirements |
/// |---|---|
/// | A method that returns an error changes nothing in the signing, and the signing caller can go on | CHK-004, INV-003 |
/// | An error of the signing caller never becomes a signing outcome, and an outcome never comes back as an error | INV-010 |
/// | A rule whose error code reads "Not an error" never stops the call. The signing takes the input and applies the rule named | CHK-004 |
pub struct Signing {
    /// The options, unchanged (INV-015).
    options: SigningOptions,
    /// Where the signing stands in the order of its input.
    state: State,
    /// The header section, once complete (INV-017).
    inputs: SigningInputs,
    /// The kinds of signing it runs, fixed when it is created (INV-016).
    signings: Signings,
    /// The signing requests, in the order they appeared (SGN-002).
    requests: Requests,
    /// The trace (TRC-001).
    recorder: Recorder,
    /// The results, once the signing is Finished (VAL-179).
    results: Results,
}

/// The results of a signing, which it gives once.
#[derive(Debug)]
enum Results {
    /// The signing isn't Finished.
    Pending,
    /// The signing is Finished, and the signing caller hasn't taken them.
    Ready(SigningResults),
    /// The signing caller has taken them.
    Taken,
}

impl core::fmt::Debug for Signing {
    /// The options, the state, the inputs, the kinds of signing and the
    /// request table. The trace stays out, as its steps go to the trace
    /// (TRC-001).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signing")
            .field("options", &self.options)
            .field("state", &self.state)
            .field("inputs", &self.inputs)
            .field("signings", &self.signings)
            .field("requests", &self.requests)
            .field("results", &self.results)
            .finish_non_exhaustive()
    }
}

/// Where a signing stands in the order of its input
/// ([Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#signing)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The signing waits for the header section.
    Created,
    /// Header fields arrive one at a time (STR-008).
    Headers,
    /// The header section is complete, and the body arrives.
    Body,
    /// The input is complete, and signing requests wait for their answers.
    Ended,
    /// The input is complete, and every signing request has its answer.
    Finished,
}

impl Signing {
    /// Creates a signing in Created.
    ///
    /// `Signing::new` checks every rule of the options at once, in the order
    /// of the table below, and gives the code of the first one broken. A rule
    /// about [`SigningOptions::dkim`] reads every entry, from the first, before
    /// the next rule, and its error carries the [`SignaturePlace`] of the entry
    /// that broke it. A rule about the signers of the DKIM2 signature reads
    /// them the same way, group by group. Rules that depend on the message,
    /// such as an `exploded` flag on the first DKIM2-Signature (draft-12
    /// §12.5) or a revision that misses a body change (SIGN-022), stop that
    /// kind of signing with a [`SignatureError`] in the results.
    ///
    /// # Parameters
    ///
    /// - `options`: the options, which the signing keeps unchanged (INV-015).
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-249 | `limits` | Each limit within its range, and `header_field_size` at most `header_section_size`, as [`Limits::validate`](crate::Limits::validate) checks them | [`signing_options.limits_invalid`](SigningOptionsError::LimitsInvalid), which carries the [`LimitsError`](crate::LimitsError) | PAR-004 | API-249 |
    /// | VAL-250 | `dkim`, `dkim2` | `dkim` holds at least one entry, or `dkim2` is `Some` | [`signing_options.no_signature`](SigningOptionsError::NoSignature) | CHK-006 | API-250 |
    /// | VAL-251 | `message_id` | 1 to 256 octets, when given | [`signing_options.message_id_invalid`](SigningOptionsError::MessageIdInvalid) | TRC-014, RFC 7493 §2.1 | API-251 |
    /// | VAL-220 | `DkimSigning.domain` | A `domain-name` of RFC 6376 §3.5, which has two or more labels, A-labels or U-labels as RFC 8616 §5 allows, with a lookup form | [`signing_options.signing_domain_invalid`](SigningOptionsError::SigningDomainInvalid), with the place of the first entry that breaks it | ADS-002, RFC 6376 §3.5, ADR 0104 | API-220 |
    /// | VAL-221 | `DkimSigning.selector` | Matches `selector` of RFC 6376 §3.1, with A-labels or U-labels as RFC 8616 §5 allows, and the key name `<selector>._domainkey.<domain>` fits ADS-004 | [`signing_options.selector_invalid`](SigningOptionsError::SelectorInvalid), with the place of the first entry that breaks it | DNS-008, RFC 6376 §3.1, ADR 0104 | API-221 |
    /// | VAL-222 | `DkimSigning.statement` | The algorithm is `RsaSha256` or `Ed25519Sha256` | `signing_options.algorithm_not_allowed`, with `unstable-dkim2`, which carries the place of the first entry that breaks it | DKS-001 | API-222 |
    /// | VAL-223 | `DkimSigning.statement` | The public key decodes for its algorithm: an RSAPublicKey or a SubjectPublicKeyInfo that holds one, or 32 octets of Ed25519 | [`signing_options.public_key_invalid`](SigningOptionsError::PublicKeyInvalid), with the place of the first entry that breaks it | SGN-003, RFC 8463 §4.2 | API-223 |
    /// | VAL-224 | `DkimSigning.statement` | An RSA modulus has at least 1,024 bits | [`signing_options.rsa_key_too_small`](SigningOptionsError::RsaKeyTooSmall), with the place of the first entry that breaks it and the bits of its modulus | SGN-003, RFC 8301 §3.2 | SIGN-004 |
    /// | VAL-225 | `DkimSigning.statement` | An RSA modulus has at most `rsa_key_bits` bits | [`signing_options.rsa_key_too_large`](SigningOptionsError::RsaKeyTooLarge), with the place of the first entry that breaks it and the bits of its modulus | SAF-002 | API-225 |
    /// | VAL-226 | `DkimSigning.headers` | Each name matches `field-name` of RFC 5322 §3.6.8, holds no `;`, which RFC 6376 §3.2 keeps out of a tag value such as `h=`, and has at most 994 octets, so that no line of `h=` passes 998 octets ([ADR 0106](https://github.com/photom/assaytrum/blob/main/docs/adr/0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md)) | [`signing_options.header_name_invalid`](SigningOptionsError::HeaderNameInvalid), with the place of the first entry that breaks it and its first name that breaks it | DKS-003, RFC 6376 §3.2, RFC 5322 §2.1.1 | API-226 |
    /// | VAL-227 | `DkimSigning.headers` | Holds From, in any case | [`signing_options.from_not_signed`](SigningOptionsError::FromNotSigned), with the place of the first entry that breaks it | DKS-003, RFC 6376 §5.4 | API-227 |
    /// | VAL-228 | `DkimSigning.expiration` | At least 1, and `time` plus it at most 999,999,999,999 | [`signing_options.expiration_invalid`](SigningOptionsError::ExpirationInvalid), with the place of the first entry that breaks it | DKS-004, RFC 6376 §3.5 | API-228 |
    /// | VAL-229 | `DkimSigning.oversign` | Each name is a name of `headers`, in any case, and isn't DKIM-Signature | [`signing_options.oversign_invalid`](SigningOptionsError::OversignInvalid), with the place of the first entry that breaks it and its first name that breaks it | DKS-003, DKS-006, ADR 0105 | API-229 |
    /// | VAL-230 | `Dkim2Signing.domain` | An RFC 5321 Domain, which may have one label, in A-labels or U-labels, with a lookup form | [`signing_options.signing_domain_invalid`](SigningOptionsError::SigningDomainInvalid) | ADS-002, ADS-008, draft-12 §2.13, §10.8 | API-230 |
    /// | VAL-231 | `Dkim2Signing.groups` | At least one group, and at least one signer in each | `signing_options.no_signer`, with `unstable-dkim2`, which carries the place of the first empty group | draft-12 §10.9 | API-231 |
    /// | VAL-232 | `Dkim2Signing.groups` | Each selector matches `selector` of dns-04 §3, in A-labels or U-labels, and the key name `<selector>._domainkey.<domain>` fits ADS-004 | [`signing_options.selector_invalid`](SigningOptionsError::SelectorInvalid), with the place of the first signer that breaks it | DNS-008, dns-04 §3 | API-232 |
    /// | VAL-233 | `Dkim2Signing.groups` | No selector appears twice, in one group or in two. Selectors compare in lookup form, without regard to ASCII case | `signing_options.selector_repeated`, with `unstable-dkim2`, which carries the place of the first signer whose selector an earlier signer has | ADS-002, ADS-003, draft-12 §10.9 | API-233 |
    /// | VAL-234 | `Dkim2Signing.groups` | Each public key decodes for its algorithm: RSA as in VAL-223, 32 octets of Ed25519, the 97 octets of the uncompressed form of a point of P-384, or 1,312 octets of ML-DSA-44 | [`signing_options.public_key_invalid`](SigningOptionsError::PublicKeyInvalid), with the place of the first signer that breaks it | DK2-011, dns-04 §4 | API-234 |
    /// | VAL-235 | `Dkim2Signing.groups` | An RSA modulus has from 1,024 to `rsa_key_bits` bits | [`signing_options.rsa_key_too_small`](SigningOptionsError::RsaKeyTooSmall) or [`signing_options.rsa_key_too_large`](SigningOptionsError::RsaKeyTooLarge), with the place of the first signer that breaks it and the bits of its modulus | SGN-003, SAF-002, draft-12 §3.2 | API-235 |
    /// | VAL-236 | `Dkim2Signing.groups` | An RSA public exponent is 65537 | `signing_options.rsa_exponent_not_65537`, with `unstable-dkim2`, which carries the place of the first signer that breaks it | SGN-003, draft-12 §3.2 | SIGN-005 |
    /// | VAL-237 | `Dkim2Signing` | Either `next_domain` with no `mail_from` and no `rcpt_to`, or `mail_from` and at least one `rcpt_to` with no `next_domain` | `signing_options.dkim2_envelope_invalid`, with `unstable-dkim2` | draft-12 §10.7 | API-237 |
    /// | VAL-239 | `Dkim2Signing.rcpt_to` | At most `rcpt_to_count` paths, and at most `rt_entry_count` | `signing_options.rcpt_to_limit`, with `unstable-dkim2` | SAF-004, DK2-016 | API-239 |
    /// | VAL-238 | `Dkim2Signing.mail_from`, `rcpt_to` | `mail_from` is a Reverse-path and each `rcpt_to` a Forward-path, with angle brackets and without parameters. The domain of its mailbox has a lookup form, and the path has at most `address_size` octets, as given and as the field records it: with that domain in lookup form, and without a source route | `signing_options.path_invalid`, with `unstable-dkim2`, which carries the place of the first path that breaks it | ADS-002, ADS-007, ADS-020, ADS-021, draft-12 §10.5, §10.6, §18 | API-238 |
    /// | VAL-246 | `Dkim2Signing.mail_from` | Its domain is `domain` or a subdomain of it, compared in lookup form without regard to ASCII case, unless the path is `<>`. An address literal is neither | `signing_options.mail_from_mismatch`, with `unstable-dkim2` | ADS-002, ADS-003, draft-12 §7.2, §10.8 | API-247 |
    /// | VAL-240 | `Dkim2Signing.next_domain` | As VAL-230, when given | [`signing_options.signing_domain_invalid`](SigningOptionsError::SigningDomainInvalid), with the place of the next domain | ADS-002, ADS-008, draft-12 §2.13, §10.7 | API-240 |
    /// | VAL-241 | `Dkim2Signing.nonce` | At most 64 characters of printable ASCII other than `;`, when given | `signing_options.nonce_invalid`, with `unstable-dkim2` | draft-12 §10.3 | API-241 |
    /// | VAL-242 | `Dkim2Signing.revision` | The `Unchanged` ranges have `first` at most `last`, start at line 1 or later, and go in ascending order without overlap | `signing_options.revision_invalid`, with `unstable-dkim2`, which carries the place of the first range that breaks it | DK2-014, draft-12 §5.2 | API-242 |
    /// | VAL-243 | `Dkim2Signing.revision` | Each `Replaced` has one line or more, and no line holds a CR or an LF | `signing_options.revision_invalid`, with `unstable-dkim2`, which carries the place of the first run of lines that breaks it | DK2-014, draft-12 §5, §5.2 | API-243 |
    /// | VAL-244 | `Dkim2Signing.revision` | Each name in `header_fields` matches `field-name` of RFC 5322 §3.6.8, names a field that DKIM2 signs, and appears once, in any case | `signing_options.revision_invalid`, with `unstable-dkim2`, which carries the place of the first entry that breaks it | DK2-014, HCN-005, draft-12 §4, §5.1 | API-244 |
    /// | VAL-245 | `Dkim2Signing.revision` | Each value in `earlier_values` holds a CR or an LF only in a fold, the line break of `SigningOptions.field_form` before white space | `signing_options.revision_invalid`, with `unstable-dkim2`, which carries the place of the first entry that breaks it | DK2-014, STR-008, draft-12 §5.1, RFC 5322 §2.2.3 | API-245, API-246 |
    ///
    /// Requirements: CHK-006, PAR-004.
    pub fn new(options: SigningOptions) -> Result<Signing, SigningOptionsError> {
        let checked = validate(&options)?;
        let recorder = Recorder::new(
            options.trace_level,
            options.message_id.as_deref(),
            options.limits.trace_size,
        );
        // The body steps need the places only when the trace records (TRC-010).
        let place_count = match recorder.records() {
            true => Some(as_size(options.limits.trace_place_count)),
            false => None,
        };
        let signings = Signings::new(checked, place_count);
        Ok(Signing {
            options,
            state: State::Created,
            inputs: SigningInputs::new(),
            signings,
            requests: Requests::new(),
            recorder,
            results: Results::Pending,
        })
    }

    /// Takes one header field as a milter receives it: a name and a value.
    ///
    /// Accepted in Created and Headers. The signing rebuilds the raw bytes
    /// from `name`, a colon, `value` and [`SigningOptions::field_form`], as
    /// [`Check::header_field`] does (HDR-005, FLD-060).
    ///
    /// # Parameters
    ///
    /// - `name`: one field name as a milter receives it: the octets before the
    ///   colon, without the colon.
    /// - `value`: that field's value in the form that
    ///   [`SigningOptions::field_form`] states, without the line ending that
    ///   ends the field.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-170 | The call | The signing is in Created or Headers | [`signing.out_of_order`](SigningError::OutOfOrder) | CHK-004 | API-170 |
    ///
    /// Requirements: STR-008, HDR-005.
    pub fn header_field(&mut self, name: &[u8], value: &[u8]) -> Result<(), SigningError> {
        if !matches!(self.state, State::Created | State::Headers) {
            return Err(SigningError::OutOfOrder);
        }
        let form = self.options.field_form;
        let section_size = as_size(self.options.limits.header_section_size);
        self.inputs.add_field(name, value, form, section_size);
        self.state = State::Headers;
        Ok(())
    }

    /// Ends the header fields that [`Signing::header_field`] passed.
    ///
    /// Accepted in Created and Headers. The signing moves to Body.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-171 | The call | The signing is in Created or Headers | [`signing.out_of_order`](SigningError::OutOfOrder) | CHK-004 | API-171 |
    ///
    /// Requirements: CHK-006.
    pub fn end_of_header_fields(&mut self) -> Result<(), SigningError> {
        if !matches!(self.state, State::Created | State::Headers) {
            return Err(SigningError::OutOfOrder);
        }
        let (raw, assumed) = self.inputs.take_fields();
        let form = self.options.field_form;
        self.finish_header(raw, Given::HeaderField { form, assumed })
    }

    /// Takes the raw header section in one piece.
    ///
    /// Accepted in Created. The signing moves to Body.
    ///
    /// # Parameters
    ///
    /// - `raw`: the raw header section with CRLF line endings: every header
    ///   field, then the empty line that ends the section, which may be left
    ///   out.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-172 | The call | The signing is in Created | [`signing.out_of_order`](SigningError::OutOfOrder) | CHK-004 | API-172 |
    /// | VAL-173 | `raw` | No empty line before its last line. The empty line that ends the header section may be its last line, or may be left out | [`signing.body_in_header_section`](SigningError::BodyInHeaderSection) | HDR-001 | API-173 |
    ///
    /// Requirements: HDR-001.
    pub fn header_section(&mut self, raw: &[u8]) -> Result<(), SigningError> {
        if self.state != State::Created {
            return Err(SigningError::OutOfOrder);
        }
        if body_inside(raw) {
            return Err(SigningError::BodyInHeaderSection);
        }
        let kept = bounded(raw, &self.options.limits).to_vec();
        self.finish_header(kept, Given::HeaderSection)
    }

    /// Takes the complete header section `raw`, which `given` gave: splits it
    /// within the header limits, keeps it, records its steps, ends it for each
    /// kind of signing, and moves the signing to Body (HDR-001, SAF-002).
    fn finish_header(&mut self, raw: Vec<u8>, given: Given) -> Result<(), SigningError> {
        let (section, limit) = split_within(&raw, &self.options.limits);
        self.inputs
            .set_header(HeaderInput::new(raw, section, limit))?;
        if let Some(header) = self.inputs.header() {
            let place_count = as_size(self.options.limits.trace_place_count);
            let split = (header.raw(), header.section());
            let read = (given, Reader::Signing);
            steps::record(&mut self.recorder, split, read, header.limit(), place_count);
            let recorder = &mut self.recorder;
            self.signings.header(header, &self.options, recorder);
        }
        self.state = State::Body;
        Ok(())
    }

    /// Takes the whole message in one piece: the header section, the empty
    /// line and the body, then the end of the message.
    ///
    /// Accepted in Created. The signing splits `message` at the first empty
    /// line (HDR-001). It moves to Ended, or to Finished when it makes no
    /// signing request.
    ///
    /// # Parameters
    ///
    /// - `message`: the whole message with CRLF line endings.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-174 | The call | The signing is in Created | [`signing.out_of_order`](SigningError::OutOfOrder) | CHK-004 | API-174 |
    ///
    /// Requirements: GEN-003.
    pub fn whole_message(&mut self, message: &[u8]) -> Result<(), SigningError> {
        if self.state != State::Created {
            return Err(SigningError::OutOfOrder);
        }
        let split = match empty_line(message) {
            Some(start) => message.split_at_checked(start + 2),
            None => None,
        };
        // RFC 5322 §2.1: an empty line ends the header section, and a message
        // without one has no body.
        let (header, body) = match split {
            Some(parts) => parts,
            None => (message, &[][..]),
        };
        let kept = bounded(header, &self.options.limits).to_vec();
        self.finish_header(kept, Given::WholeMessage)?;
        self.signings.body(body);
        self.end_message();
        Ok(())
    }

    /// Takes the next body bytes.
    ///
    /// Accepted in Body. The body may come in no chunks at all, as for a
    /// message with an empty or missing body.
    ///
    /// # Parameters
    ///
    /// - `chunk`: the next body bytes, any number from 0, cut anywhere. The
    ///   body has CRLF line endings, and a CRLF may span two chunks (STR-011).
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-175 | The call | The signing is in Body | [`signing.out_of_order`](SigningError::OutOfOrder) | CHK-004 | API-175 |
    ///
    /// Requirements: STR-001, STR-007.
    pub fn body_chunk(&mut self, chunk: &[u8]) -> Result<(), SigningError> {
        if self.state != State::Body {
            return Err(SigningError::OutOfOrder);
        }
        self.signings.body(chunk);
        Ok(())
    }

    /// Ends the message. Only this call tells the signing that the body is
    /// complete.
    ///
    /// Accepted in Body. The signing moves to Ended, or to Finished when it
    /// makes no signing request.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-176 | The call | The signing is in Body | [`signing.out_of_order`](SigningError::OutOfOrder) | CHK-004 | API-176 |
    ///
    /// Requirements: CHK-006.
    pub fn end_of_message(&mut self) -> Result<(), SigningError> {
        if self.state != State::Body {
            return Err(SigningError::OutOfOrder);
        }
        self.end_message();
        Ok(())
    }

    /// Ends the body and the message for each kind of signing, keeps the
    /// signing requests they make, and moves the signing to Ended, or on to
    /// Finished.
    fn end_message(&mut self) {
        self.signings.end_body();
        if let Some(header) = self.inputs.header() {
            let requests = (&mut self.requests, &mut self.recorder);
            self.signings.end_message(header, &self.options, requests);
        }
        self.state = State::Ended;
        self.settle();
    }

    /// Moves the signing from Ended to Finished once every signing request has
    /// its answer, keeps the results with their steps in the trace, and ends
    /// the trace.
    fn settle(&mut self) {
        if self.state == State::Ended && self.requests.all_answered() {
            self.state = State::Finished;
            let form = self.options.field_form;
            let recorder = &mut self.recorder;
            self.results = Results::Ready(SigningResults {
                dkim: self.signings.dkim_outcome(&self.requests, form, recorder),
                #[cfg(feature = "unstable-dkim2")]
                dkim2: self.signings.dkim2_outcome(&self.requests, form, recorder),
            });
            self.recorder.finish();
        }
    }

    /// Gives the signing requests that appeared since the last call, in the
    /// order they appeared.
    ///
    /// Accepted in every state. Each request it gives moves from Waiting to
    /// Taken
    /// ([Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#requests)).
    /// A call with no new request gives an empty list. The method takes no
    /// input, so it has no rule to check (SIGN-001).
    ///
    /// Requirements: SGN-002, CHK-006.
    pub fn take_requests(&mut self) -> Vec<SigningRequest> {
        self.requests.take()
    }

    /// Gives every signing request without an answer, waiting or taken, for a driver that starts on
    /// the signing. The waiting ones move to Taken.
    pub(crate) fn take_open_requests(&mut self) -> Vec<SigningRequest> {
        self.requests.take_open()
    }

    /// Takes the signer's answer to a signing request.
    ///
    /// Accepted in every state. An `Err` stops that kind of signing with
    /// [`SignatureError::SignerFailed`] in the results (SGN-004, SIGN-008).
    /// The signing keeps the failure's description for that error and writes
    /// none of it into the trace.
    ///
    /// # Parameters
    ///
    /// - `id`: the ID of a signing request from [`Signing::take_requests`].
    /// - `answer`: `Ok` with the signature the signer made, or `Err` with the
    ///   signer's failure.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-140 | `id` | Names a signing request that [`Signing::take_requests`] gave | [`signing.unknown_request`](SigningError::UnknownRequest) | CHK-004 | API-140 |
    /// | VAL-141 | `id` | The request has no answer yet | [`signing.already_answered`](SigningError::AlreadyAnswered) | CHK-004 | API-141 |
    /// | VAL-142 | `answer` | An `Ok` signature has the size that its algorithm and the stated key give | Not an error: signing stops with [`signature.wrong_size`](SignatureError::WrongSize) in the results | SGN-004 | SIGN-007 |
    /// | VAL-143 | `answer` | An `Ok` signature verifies with the stated public key, when `verify` is on in its [`DkimSigning`] or `Dkim2Signing` | Not an error: signing stops with [`signature.not_verified`](SignatureError::NotVerified) in the results | SGN-006 | SIGN-016 |
    ///
    /// Requirements: SGN-004.
    pub fn answer(
        &mut self,
        id: RequestId,
        answer: Result<Signature, SignerFailure>,
    ) -> Result<(), SigningError> {
        self.requests.answer(id, answer)?;
        self.settle();
        Ok(())
    }

    /// Writes the next trace bytes into `buffer`.
    ///
    /// Accepted in every state. It gives how many bytes it wrote and whether
    /// the trace is complete. The trace stays readable after the results are
    /// taken.
    ///
    /// # Parameters
    ///
    /// - `buffer`: where the signing writes the next trace bytes, from the
    ///   start of the buffer.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-177 | `buffer` | Holds at least 1 byte | [`signing.buffer_empty`](SigningError::BufferEmpty) | STR-002 | API-177 |
    ///
    /// Requirements: TRC-004, STR-002.
    pub fn read_trace(&mut self, buffer: &mut [u8]) -> Result<TraceRead, SigningError> {
        if buffer.is_empty() {
            return Err(SigningError::BufferEmpty);
        }
        let written = self.recorder.read(buffer);
        let complete = self.state == State::Finished && self.recorder.complete();
        Ok(TraceRead { written, complete })
    }

    /// Gives the input the signing still expects and the IDs of its open
    /// signing requests.
    ///
    /// Accepted in every state. The method takes no input, so it has no rule
    /// to check (API-178).
    ///
    /// Requirements: CHK-002.
    pub fn waiting(&self) -> SigningWaiting {
        let input = match self.state {
            State::Created => Some(ExpectedInput::Header),
            State::Headers => Some(ExpectedInput::MoreHeaderFields),
            State::Body => Some(ExpectedInput::Body),
            State::Ended | State::Finished => None,
        };
        SigningWaiting {
            input,
            requests: self.requests.open(),
        }
    }

    /// Gives the results.
    ///
    /// Accepted in every state, and gives the results only in Finished.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-178 | The call | The signing is Finished | [`signing.not_finished`](SigningError::NotFinished), which carries [`SigningWaiting`] | CHK-002 | API-178 |
    /// | VAL-179 | The call | The results haven't been taken | [`signing.results_taken`](SigningError::ResultsTaken) | CHK-002 | API-179 |
    ///
    /// Requirements: CHK-002.
    pub fn take_results(&mut self) -> Result<SigningResults, SigningError> {
        match core::mem::replace(&mut self.results, Results::Taken) {
            Results::Ready(results) => Ok(results),
            Results::Taken => Err(SigningError::ResultsTaken),
            Results::Pending => {
                self.results = Results::Pending;
                Err(SigningError::NotFinished(self.waiting()))
            }
        }
    }

    /// Gives the options the signing was created with.
    ///
    /// Accepted in every state. The method takes no input, so it has no rule
    /// to check (SIGN-018).
    ///
    /// Requirements: INV-015.
    pub fn options(&self) -> &SigningOptions {
        &self.options
    }
}

/// What a signing still waits for (CHK-002).
///
/// [`Signing::waiting`] gives it, and [`SigningError::NotFinished`] carries
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SigningWaiting {
    /// The message input the signing still expects, or `None` in Ended and
    /// Finished. It is never [`ExpectedInput::Envelope`].
    pub input: Option<ExpectedInput>,
    /// The signing requests without an answer, waiting or taken, in the order
    /// they appeared.
    pub requests: Vec<RequestId>,
}

/// The error of every method of [`Signing`] except [`Signing::new`]
/// (CHK-004).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `signing.out_of_order` | [`OutOfOrder`](Self::OutOfOrder) | [`Signing::header_field`], [`Signing::end_of_header_fields`], [`Signing::header_section`], [`Signing::whole_message`], [`Signing::body_chunk`], [`Signing::end_of_message`] | VAL-170 to VAL-172, VAL-174 to VAL-176 | CHK-004 |
/// | `signing.body_in_header_section` | [`BodyInHeaderSection`](Self::BodyInHeaderSection) | [`Signing::header_section`] | VAL-173 | HDR-001 |
/// | `signing.unknown_request` | [`UnknownRequest`](Self::UnknownRequest) | [`Signing::answer`] | VAL-140 | CHK-004 |
/// | `signing.already_answered` | [`AlreadyAnswered`](Self::AlreadyAnswered) | [`Signing::answer`] | VAL-141 | CHK-004 |
/// | `signing.buffer_empty` | [`BufferEmpty`](Self::BufferEmpty) | [`Signing::read_trace`] | VAL-177 | STR-002 |
/// | `signing.not_finished` | [`NotFinished`](Self::NotFinished) | [`Signing::take_results`] | VAL-178 | CHK-002 |
/// | `signing.results_taken` | [`ResultsTaken`](Self::ResultsTaken) | [`Signing::take_results`] | VAL-179 | CHK-002 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigningError {
    /// `signing.out_of_order`: message input in a state that doesn't accept
    /// it.
    OutOfOrder,
    /// `signing.body_in_header_section`: an empty line inside the raw header
    /// section.
    BodyInHeaderSection,
    /// `signing.unknown_request`: no signing request with that ID was handed
    /// out.
    UnknownRequest,
    /// `signing.already_answered`: the request has its answer.
    AlreadyAnswered,
    /// `signing.buffer_empty`: a buffer of 0 bytes.
    BufferEmpty,
    /// `signing.not_finished`: the signing isn't Finished. Carries what it
    /// waits for.
    NotFinished(SigningWaiting),
    /// `signing.results_taken`: the results were taken before.
    ResultsTaken,
}

impl SigningError {
    /// The error's code, such as `signing.out_of_order` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            SigningError::OutOfOrder => "signing.out_of_order",
            SigningError::BodyInHeaderSection => "signing.body_in_header_section",
            SigningError::UnknownRequest => "signing.unknown_request",
            SigningError::AlreadyAnswered => "signing.already_answered",
            SigningError::BufferEmpty => "signing.buffer_empty",
            SigningError::NotFinished(_) => "signing.not_finished",
            SigningError::ResultsTaken => "signing.results_taken",
        }
    }
}

impl core::fmt::Display for SigningError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let code = self.code();
        match self {
            SigningError::OutOfOrder => {
                write!(f, "{code}: message input in a state that doesn't accept it")
            }
            SigningError::BodyInHeaderSection => {
                write!(f, "{code}: an empty line inside the raw header section")
            }
            SigningError::UnknownRequest => {
                write!(f, "{code}: no signing request with that ID was handed out")
            }
            SigningError::AlreadyAnswered => write!(f, "{code}: the request has its answer"),
            SigningError::BufferEmpty => write!(f, "{code}: a buffer of 0 bytes"),
            SigningError::NotFinished(_) => write!(f, "{code}: the signing isn't Finished"),
            SigningError::ResultsTaken => write!(f, "{code}: the results were taken before"),
        }
    }
}

/// No variant carries another error, so [`Error::source`](std::error::Error::source)
/// gives `None` (ADR 0065).
impl std::error::Error for SigningError {}

#[cfg(test)]
mod tests {
    use super::{
        CanonAlgorithm, DkimCanonicalization, DkimSigning, SignatureError, SignaturePlace, Signing,
        SigningError, SigningOptions, SigningOptionsError, SigningOutcome, SigningResults,
        SigningWaiting, State,
    };
    use crate::base64;
    use crate::crypto::rsa::secret::SecretKey as RsaKey;
    use crate::crypto::rsa::secret::tests::{Counter, signer as rsa_signer};
    use crate::crypto::rsa::tests::key;
    use crate::crypto::{ed25519, sha256};
    use crate::dkim::field::SigningAlgorithm;
    use crate::dkim::header_hash::tests::{RFC_8463, RFC_8463_BODY};
    use crate::dkim::signing::field::{EntryTags, FieldTags, KeyNames, NameForm};
    use crate::dkim::signing::tests::verified_hash;
    use crate::dkim::signing::{Header, Stop};
    use crate::tags::canon::Algorithm as Canon;
    use crate::trace::{event_position, split_records};
    use crate::{
        Algorithm, ExpectedInput, FieldForm, HeaderFieldError, HeaderFieldOut, HeaderLimit,
        LeadingSpace, Level, Limit, Limits, LimitsError, LineBreak, RequestId, Signature,
        SignerFailure, SignerStatement, SigningKind, SigningRequest, VerificationTime,
    };
    use std::error::Error;

    /// The statement of an RSA key whose modulus is `octets` octets 0xff, so
    /// of `8 * octets` bits, with `exponent`.
    fn rsa(octets: usize, exponent: &[u8]) -> SignerStatement {
        let public_key = key(&vec![0xff; octets], exponent);
        SignerStatement::new(Algorithm::RsaSha256, public_key)
    }

    /// The statement of a 2,048-bit RSA key with the exponent 65537.
    fn rsa_2048() -> SignerStatement {
        rsa(256, &[1, 0, 1])
    }

    /// DKIM signing for `void.test` with the selector `sel` and `statement`.
    fn signing(statement: SignerStatement) -> DkimSigning {
        DkimSigning::new("void.test".to_owned(), b"sel".to_vec(), statement)
    }

    /// Options with the time 0 and `signing` alone.
    fn with(signing: DkimSigning) -> SigningOptions {
        let mut options = options(&[]);
        options.dkim.push(signing);
        options
    }

    /// The place of the first DKIM signing.
    const DKIM_0: SignaturePlace = SignaturePlace::Dkim { index: 0 };

    /// The public key of RFC 8032 §7.1, Test 1.
    const TEST_1: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];

    /// Options with the time 0 and, for each domain and selector, one DKIM
    /// signing with the statement of `rsa_2048`.
    fn options(signatures: &[(&str, &[u8])]) -> SigningOptions {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = SigningOptions::new(time);
        for (domain, selector) in signatures {
            let domain = (*domain).to_owned();
            let signing = DkimSigning::new(domain, selector.to_vec(), rsa_2048());
            options.dkim.push(signing);
        }
        options
    }

    /// The error that `Signing::new` gives for `options`.
    fn refused(options: SigningOptions) -> SigningOptionsError {
        Signing::new(options).unwrap_err()
    }

    /// A signing in Created with one DKIM signing for `void.test`.
    fn created() -> Signing {
        Signing::new(options(&[("void.test", b"sel")])).unwrap()
    }

    /// API-170, VAL-170 and CHK-004: a header field in Body is out of order.
    #[test]
    fn api_170_a_header_field_in_body_is_out_of_order() {
        let mut signing = created();
        signing.header_section(b"From: a@void.test\r\n").unwrap();
        let error = signing.header_field(b"Subject", b" Hi").unwrap_err();
        assert_eq!(error, SigningError::OutOfOrder);
        assert_eq!(error.code(), "signing.out_of_order");
        let message = "signing.out_of_order: message input in a state that doesn't accept it";
        assert_eq!(error.to_string(), message);
        assert!(error.source().is_none());
    }

    /// A signing that has handed out the one request of a whole message, and
    /// the request's ID.
    fn asked() -> (Signing, RequestId) {
        let mut signing = created();
        signing.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
        let requests = signing.take_requests();
        let [request] = requests.as_slice() else {
            panic!("one request");
        };
        (signing, request.id)
    }

    /// API-140, VAL-140 and CHK-004: an ID that the signing never handed out,
    /// whether no request has it or its request still waits for
    /// `take_requests`, is unknown, and the request stays open.
    #[test]
    fn api_140_an_unknown_request_is_refused() {
        let signature = Signature::new(vec![1; 256]);
        let mut waiting = created();
        waiting.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
        let error = waiting.answer(RequestId::of(0), Ok(signature.clone()));
        assert_eq!(error, Err(SigningError::UnknownRequest));
        let (mut signing, id) = asked();
        let error = signing
            .answer(RequestId::of(1), Ok(signature.clone()))
            .unwrap_err();
        assert_eq!(error, SigningError::UnknownRequest);
        assert_eq!(error.code(), "signing.unknown_request");
        let message = "signing.unknown_request: no signing request with that ID was handed out";
        assert_eq!(error.to_string(), message);
        assert_eq!(signing.requests.answered(id), None);
        assert_eq!(signing.answer(id, Ok(signature)), Ok(()));
    }

    /// API-141, VAL-141 and CHK-004: a second answer to a request is refused,
    /// and the signing keeps the first.
    #[test]
    fn api_141_a_second_answer_is_refused() {
        let (mut signing, id) = asked();
        let first = Signature::new(vec![1; 256]);
        signing.answer(id, Ok(first.clone())).unwrap();
        let failure = SignerFailure::new("later".to_owned());
        let error = signing.answer(id, Err(failure)).unwrap_err();
        assert_eq!(error, SigningError::AlreadyAnswered);
        assert_eq!(error.code(), "signing.already_answered");
        let message = "signing.already_answered: the request has its answer";
        assert_eq!(error.to_string(), message);
        assert_eq!(signing.requests.answered(id), Some(&Ok(first)));
    }

    /// What `signing` waits for: the message input `input` and the requests
    /// `requests`.
    fn waits(signing: &Signing, input: Option<ExpectedInput>, requests: Vec<RequestId>) {
        let waiting = SigningWaiting { input, requests };
        assert_eq!(signing.waiting(), waiting);
    }

    /// API-178, VAL-178 and CHK-002: the signing names what it waits for in
    /// each state, and gives no results before it is Finished.
    #[test]
    fn api_178_results_wait_for_every_answer() {
        let mut signing = created();
        waits(&signing, Some(ExpectedInput::Header), Vec::new());
        signing.header_field(b"From", b" a@void.test").unwrap();
        waits(&signing, Some(ExpectedInput::MoreHeaderFields), Vec::new());
        signing.end_of_header_fields().unwrap();
        waits(&signing, Some(ExpectedInput::Body), Vec::new());
        let (mut signing, id) = asked();
        let error = signing.take_results().unwrap_err();
        let waiting = SigningWaiting {
            input: None,
            requests: vec![id],
        };
        assert_eq!(error, SigningError::NotFinished(waiting.clone()));
        assert_eq!(signing.waiting(), waiting);
        assert_eq!(error.code(), "signing.not_finished");
        assert_eq!(
            error.to_string(),
            "signing.not_finished: the signing isn't Finished"
        );
    }

    /// API-179, VAL-179 and CHK-002: the results come out once, and the trace
    /// stays readable and is complete once the signing is Finished.
    #[test]
    fn api_179_results_come_out_once() {
        let (mut signing, id) = asked();
        let (_, complete) = read_all(&mut signing);
        assert!(!complete);
        signing
            .answer(id, Ok(Signature::new(vec![1; 256])))
            .unwrap();
        waits(&signing, None, Vec::new());
        signing.take_results().unwrap();
        let error = signing.take_results().unwrap_err();
        assert_eq!(error, SigningError::ResultsTaken);
        assert_eq!(error.code(), "signing.results_taken");
        let message = "signing.results_taken: the results were taken before";
        assert_eq!(error.to_string(), message);
        let (trace, complete) = read_all(&mut signing);
        assert!(complete);
        assert!(trace.contains(r#""code":"trace""#), "{trace}");
    }

    /// Every trace byte that `signing` has for the signing caller, read with
    /// `read_trace` in chunks of 64 bytes, and whether the last read gave the
    /// trace as complete.
    fn read_all(signing: &mut Signing) -> (String, bool) {
        let mut trace = Vec::new();
        let mut buffer = [0_u8; 64];
        loop {
            let read = signing.read_trace(&mut buffer).unwrap();
            trace.extend_from_slice(&buffer[..read.written]);
            if read.written == 0 {
                return (String::from_utf8(trace).unwrap(), read.complete);
            }
        }
    }

    /// The events of `trace`, each with its position.
    fn events(trace: &str) -> Vec<(Vec<u64>, String)> {
        let mut found = Vec::new();
        for (offset, event) in split_records(trace.as_bytes()).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            found.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        found
    }

    /// The event of `trace` at `position`.
    fn event_at(trace: &str, position: &[u64]) -> String {
        for (found, text) in events(trace) {
            if found == position {
                return text;
            }
        }
        panic!("no event at {position:?} in {trace}");
    }

    /// A signing at the full level with one DKIM signing for `void.test` and
    /// `sel`.
    fn full() -> Signing {
        let mut options = options(&[("void.test", b"sel")]);
        options.trace_level = Level::Full;
        Signing::new(options).unwrap()
    }

    /// The trace of a signing with `options` at `level`, read to its end,
    /// once the request at each place has the answer of `answers` at that
    /// place, for the whole message `message`.
    fn traced(
        (mut options, level): (SigningOptions, Level),
        message: &[u8],
        answers: Vec<Result<Signature, SignerFailure>>,
    ) -> String {
        options.trace_level = level;
        let mut signing = Signing::new(options).unwrap();
        signing.whole_message(message).unwrap();
        let requests = signing.take_requests();
        assert_eq!(requests.len(), answers.len());
        for (request, answer) in requests.iter().zip(answers) {
            signing.answer(request.id, answer).unwrap();
        }
        let (trace, complete) = read_all(&mut signing);
        assert!(complete);
        trace
    }

    /// Whether `trace` has an event at `position`.
    fn has_event(trace: &str, position: &[u64]) -> bool {
        for (found, _) in events(trace) {
            if found == position {
                return true;
            }
        }
        false
    }

    /// Whether `trace` has an event below `position`.
    fn has_child(trace: &str, position: &[u64]) -> bool {
        for (found, _) in events(trace) {
            if found.len() > position.len() && found.starts_with(position) {
                return true;
            }
        }
        false
    }

    /// STEP-126, DKS-002, RFC 8463 §6 and ADR 0104: each `DkimSigning` gives
    /// its `dkim.sign.signature`, in the order of the options, under
    /// `dkim.sign`, with the names as given.
    #[test]
    fn step_126_each_signature_in_the_order_of_the_options() {
        let mut options = options(&[("void.test", b"rsa")]);
        let (_, ed25519) = ed25519_key(1);
        let selector = "ü".as_bytes().to_vec();
        let entry = DkimSigning::new("ü.void.test".to_owned(), selector, ed25519);
        options.dkim.push(entry);
        let answers = vec![
            Ok(Signature::new(vec![1; 256])),
            Ok(Signature::new(vec![2; 64])),
        ];
        let message = b"From: a@void.test\r\n\r\n";
        let summary = (options.clone(), Level::Summary);
        let trace = traced(summary, message, answers.clone());
        assert!(has_event(&trace, &[6, 1]), "{trace}");
        assert!(has_event(&trace, &[6, 2]), "{trace}");
        let trace = traced((options, Level::Full), message, answers);
        let sign = event_at(&trace, &[6]);
        let written = r#""outcome":"written","params":{"signatures":2}"#;
        assert!(sign.contains(written), "{sign}");
        let first = event_at(&trace, &[6, 1]);
        let rsa = concat!(
            r#""outcome":"written","params":{"domain":{"text":"void.test","from":["caller"]},"#,
            r#""selector":{"text":"rsa","from":["caller"]},"algorithm":"rsa-sha256"}"#,
        );
        assert!(first.contains(rsa), "{first}");
        let second = event_at(&trace, &[6, 2]);
        let ed = concat!(
            r#""params":{"domain":{"text":"ü.void.test","from":["caller"]},"#,
            r#""selector":{"text":"ü","from":["caller"]},"algorithm":"ed25519-sha256"}"#,
        );
        assert!(second.contains(ed), "{second}");
    }

    /// STEP-129, SGN-004, CHK-003 and DKS-003: each stopped signature keeps
    /// the code of its own error, `dkim.sign` the error of the lowest entry,
    /// and a header section that stops signing stops every signature.
    #[test]
    fn step_129_each_stopped_signature_keeps_its_own_error() {
        let (_, ed25519) = ed25519_key(1);
        let mut options = with(DkimSigning::new(
            "void.test".to_owned(),
            b"ed".to_vec(),
            ed25519,
        ));
        let rsa_entry = DkimSigning::new("void.test".to_owned(), b"rsa".to_vec(), rsa_2048());
        options.dkim.push(rsa_entry);
        let failure = Err(SignerFailure::new("HSM offline".to_owned()));
        let answers = vec![Ok(Signature::new(vec![7; 63])), failure];
        let message = b"From: a@void.test\r\n\r\n";
        let summary = (options.clone(), Level::Summary);
        let trace = traced(summary, message, answers.clone());
        assert!(has_event(&trace, &[6, 1]), "{trace}");
        assert!(!has_event(&trace, &[6, 2]), "{trace}");
        let trace = traced((options.clone(), Level::Full), message, answers);
        let sign = event_at(&trace, &[6]);
        let lowest =
            r#""outcome":"stopped","params":{"signatures":2,"error":"signature.wrong_size"}"#;
        assert!(sign.contains(lowest), "{sign}");
        let first = event_at(&trace, &[6, 1]);
        assert!(first.contains(r#""outcome":"stopped","#), "{first}");
        assert!(
            first.contains(r#""error":"signature.wrong_size"}"#),
            "{first}"
        );
        let second = event_at(&trace, &[6, 2]);
        assert!(
            second.contains(r#""error":"signature.signer_failed"}"#),
            "{second}"
        );
        assert!(!trace.contains("HSM offline"), "{trace}");
        let two_from = b"From: a@void.test\r\nFrom: b@void.test\r\n\r\n";
        let trace = traced((options, Level::Full), two_from, Vec::new());
        for position in [&[6][..], &[6, 1], &[6, 2]] {
            let event = event_at(&trace, position);
            assert!(
                event.contains(r#""error":"signature.from_count""#),
                "{event}"
            );
        }
        assert!(!has_child(&trace, &[6, 1]) && !has_child(&trace, &[6, 2]));
    }

    /// The trace at `level` of a signing for `void.test` and `sel` with an
    /// Ed25519 key, whose signer gives `answer`.
    fn ed25519_traced(answer: Result<Signature, SignerFailure>, level: Level) -> String {
        let (_, ed25519) = ed25519_key(1);
        let options = (with(signing(ed25519)), level);
        traced(options, b"From: a@void.test\r\n\r\n", vec![answer])
    }

    /// The data of the request of the signing of `ed25519_traced`, which
    /// depends only on the options and the message.
    fn ed25519_request_data() -> Vec<u8> {
        let (_, ed25519) = ed25519_key(1);
        let mut signing = Signing::new(with(signing(ed25519))).unwrap();
        signing.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
        signing.take_requests().remove(0).data
    }

    /// Whether the summary trace of the signing of `ed25519_traced` with
    /// `answer` has an event at each of `kept` and none at each of `left`.
    fn summary_keeps(answer: Result<Signature, SignerFailure>, kept: &[u64], left: &[&[u64]]) {
        let trace = ed25519_traced(answer, Level::Summary);
        assert!(has_event(&trace, kept), "{trace}");
        for position in left {
            assert!(!has_event(&trace, position), "{trace}");
        }
    }

    /// STEP-123 (its steps of the answer; 8c adds children 1 to 3), DKS-005
    /// and TRC-013: an answered signature gives its request, its check and
    /// its field, each marked with its source.
    #[test]
    fn step_123_the_steps_of_a_written_signature() {
        let answer = Ok(Signature::new(vec![5; 64]));
        let left: [&[u64]; 5] = [&[6, 1, 1], &[6, 1, 2], &[6, 1, 3], &[6, 1, 4], &[6, 1, 5]];
        summary_keeps(answer.clone(), &[6, 1, 6], &left);
        let trace = ed25519_traced(answer, Level::Full);
        let h_tag = event_at(&trace, &[6, 1, 1]);
        let names = r#""code":"dkim.sign.h","params":{"names":[{"text":"from","from":["caller"]},"#;
        assert!(h_tag.contains(names), "{h_tag}");
        let header_hash = event_at(&trace, &[6, 1, 3]);
        let mut hash = Vec::new();
        crate::base64::encode(&ed25519_request_data(), &mut hash);
        let hash = String::from_utf8(hash).unwrap();
        let hashed = format!(
            r#""code":"dkim.header_hash","params":{{"canonicalization":"relaxed","hash":"{hash}"}}"#
        );
        assert!(header_hash.contains(&hashed), "{header_hash}");
        let body_hash = event_at(&trace, &[6, 1, 2]);
        // RFC 6376 §3.4.4: the SHA-256 hash of an empty body in relaxed form.
        let empty = r#""code":"dkim.sign.body_hash","params":{"canonicalization":"relaxed","hash":"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=","octets":0}"#;
        assert!(body_hash.contains(empty), "{body_hash}");
        let from = event_at(&trace, &[6, 1, 3, 1]);
        let selected = r#""outcome":"selected","params":{"name":{"text":"from","from":["caller"]},"instance":1,"field":{"text":"from:a@void.test\r\n","from":["sender"]}}"#;
        assert!(from.contains(selected), "{from}");
        let sign = event_at(&trace, &[6]);
        let written = r#""outcome":"written","params":{"signatures":1}"#;
        assert!(sign.contains(written), "{sign}");
        let signature = event_at(&trace, &[6, 1]);
        let names = concat!(
            r#""outcome":"written","params":{"domain":{"text":"void.test","from":["caller"]},"#,
            r#""selector":{"text":"sel","from":["caller"]},"algorithm":"ed25519-sha256"}"#,
        );
        assert!(signature.contains(names), "{signature}");
        let request = event_at(&trace, &[6, 1, 4]);
        let answered = r#""code":"dkim.sign.request","outcome":"answered","params":{"algorithm":"ed25519-sha256","hash":""#;
        assert!(request.contains(answered), "{request}");
        let mut hash = Vec::new();
        crate::base64::encode(&ed25519_request_data(), &mut hash);
        let hash = format!(r#""hash":"{}"}}"#, String::from_utf8(hash).unwrap());
        assert!(request.contains(&hash), "{request}");
        let cites = r#""cite":["RFC 6376 §3.3","RFC 8463 §3"]"#;
        assert!(request.contains(cites), "{request}");
        let check = event_at(&trace, &[6, 1, 5]);
        let passed =
            r#""code":"dkim.sign.check","outcome":"passed","params":{"size":64,"expected":64}"#;
        assert!(check.contains(passed), "{check}");
        let field = event_at(&trace, &[6, 1, 6]);
        let text = r#""code":"dkim.sign.field","params":{"field":{"text":"DKIM-Signature: v=1;"#;
        assert!(field.contains(text), "{field}");
        assert!(field.contains(r#""from":["caller"]}}"#), "{field}");
    }

    /// STEP-066, STR-011, CAN-066 and RFC 6376 §5.3: a bare CR in the body is
    /// an octet of the body hash, and the signing's body hash step holds the
    /// caution for it, citing RFC 6376 §5.3 too.
    #[test]
    fn step_066_a_bare_cr_in_the_body_of_a_signing() {
        let answers = vec![Ok(Signature::new(vec![5; 64]))];
        let (_, ed25519) = ed25519_key(1);
        let mut entry = signing(ed25519);
        entry.canonicalization.body = CanonAlgorithm::Simple;
        let options = (with(entry), Level::Full);
        let trace = traced(options, b"From: a@void.test\r\n\r\nA\rB\r\n", answers);
        let body_hash = event_at(&trace, &[6, 1, 2]);
        // RFC 6376 §3.4.3: the simple body keeps the bare CR, so 5 octets.
        let digest = sha256(b"A\rB\r\n");
        let mut hash = Vec::new();
        base64::encode(&digest, &mut hash);
        let hash = String::from_utf8(hash).unwrap();
        let hashed = format!(r#""canonicalization":"simple","hash":"{hash}","octets":5}}"#);
        assert!(body_hash.contains(&hashed), "{body_hash}");
        let bare = event_at(&trace, &[6, 1, 2, 6]);
        let caution = r#""kind":"caution","code":"body.bare_cr_lf","params":{"cr":1,"lf":0,"places":[{"offset":1,"line":1}],"#;
        assert!(bare.contains(caution), "{bare}");
        let cites = r#""cite":["RFC 5322 §2.3","RFC 5321 §2.3.8","RFC 6376 §5.3"]"#;
        assert!(bare.contains(cites), "{bare}");
    }

    /// STEP-127, DKS-003, DKS-006 and RFC 6376 §5.4: `dkim.sign.h` lists the
    /// names of `h=`, with an oversigned From counted once.
    #[test]
    fn step_127_the_names_of_h_with_an_oversigned_from() {
        let (_, ed25519) = ed25519_key(1);
        let mut entry = signing(ed25519);
        entry.headers = vec!["From".to_owned(), "DKIM-Signature".to_owned()];
        entry.oversign = vec!["From".to_owned()];
        let message = b"DKIM-Signature: v=1; d=void.test\r\nFrom: a@void.test\r\n\r\n";
        let answers = vec![Ok(Signature::new(vec![5; 64]))];
        let trace = traced((with(entry), Level::Full), message, answers);
        let h_tag = event_at(&trace, &[6, 1, 1]);
        let from = r#"{"text":"from","from":["caller"]}"#;
        let dkim = r#"{"text":"dkim-signature","from":["caller"]}"#;
        let listed = format!(r#""params":{{"names":[{from},{from},{dkim}],"oversigned":1}}"#);
        assert!(h_tag.contains(&listed), "{h_tag}");
    }

    /// STEP-124, SGN-004 and SEC-002: a signer failure ends the signature at
    /// its request, and its description stays out of the trace.
    #[test]
    fn step_124_a_signer_failure_in_the_trace() {
        let failure = SignerFailure::new("HSM offline".to_owned());
        summary_keeps(Err(failure.clone()), &[6, 1, 4], &[]);
        let trace = ed25519_traced(Err(failure), Level::Full);
        let sign = event_at(&trace, &[6]);
        assert!(
            sign.contains(r#""error":"signature.signer_failed""#),
            "{sign}"
        );
        let request = event_at(&trace, &[6, 1, 4]);
        assert!(request.contains(r#""outcome":"failed""#), "{request}");
        assert!(!has_event(&trace, &[6, 1, 5]) && !has_event(&trace, &[6, 1, 6]));
        assert!(!trace.contains("HSM offline"), "{trace}");
    }

    /// STEP-125 and SGN-004: a signature of the wrong size ends at its check,
    /// with no field.
    #[test]
    fn step_125_a_signature_of_the_wrong_size_in_the_trace() {
        let answer = Ok(Signature::new(vec![5; 63]));
        summary_keeps(answer.clone(), &[6, 1, 5], &[&[6, 1, 4]]);
        let trace = ed25519_traced(answer, Level::Full);
        let check = event_at(&trace, &[6, 1, 5]);
        let wrong = r#""outcome":"wrong_size","params":{"size":63,"expected":64}"#;
        assert!(check.contains(wrong), "{check}");
        let sign = event_at(&trace, &[6]);
        assert!(sign.contains(r#""error":"signature.wrong_size""#), "{sign}");
        assert!(!has_event(&trace, &[6, 1, 6]), "{trace}");
    }

    /// How the test signer answers.
    #[derive(Clone, Copy)]
    enum Answering<'a> {
        /// With the signature of this key.
        Key(&'a TestKey),
        /// With this many octets.
        Octets(usize),
    }

    /// The `[6,1,5]` event of the trace at `level` of a signing for
    /// `void.test` and `sel` with the Ed25519 key of seed 1 and `verify`,
    /// whose signer answers as `answering` says, or `None` when the trace has
    /// no such event.
    fn check_event(verify: bool, answering: Answering<'_>, level: Level) -> Option<String> {
        let (_, statement) = ed25519_key(1);
        let mut options = verifying(statement, verify);
        options.trace_level = level;
        let mut signing = Signing::new(options).unwrap();
        signing.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
        let requests = signing.take_requests();
        let signature = match answering {
            Answering::Key(key) => key.sign(&requests[0].data),
            Answering::Octets(size) => Signature::new(vec![5; size]),
        };
        signing.answer(requests[0].id, Ok(signature)).unwrap();
        let (trace, _) = read_all(&mut signing);
        match has_event(&trace, &[6, 1, 5]) {
            true => Some(event_at(&trace, &[6, 1, 5])),
            false => None,
        }
    }

    /// STEP-257, SGN-006 and RFC 8463 §3: with `verify` on, the check says
    /// whether the signature verified, unless its size stopped it first.
    #[test]
    fn step_257_verified_in_the_check() {
        let (own, _) = ed25519_key(1);
        let (other, _) = ed25519_key(2);
        let passed = check_event(true, Answering::Key(&own), Level::Full).unwrap();
        let verified = r#""outcome":"passed","params":{"size":64,"expected":64,"verified":true}"#;
        assert!(passed.contains(verified), "{passed}");
        let failed = check_event(true, Answering::Key(&other), Level::Full).unwrap();
        let not_verified =
            r#""outcome":"not_verified","params":{"size":64,"expected":64,"verified":false}"#;
        assert!(failed.contains(not_verified), "{failed}");
        let summary = check_event(true, Answering::Key(&other), Level::Summary);
        assert!(summary.is_some());
        let wrong = check_event(true, Answering::Octets(63), Level::Full).unwrap();
        let no_verified = r#""outcome":"wrong_size","params":{"size":63,"expected":64}"#;
        assert!(wrong.contains(no_verified), "{wrong}");
        let off = check_event(false, Answering::Key(&own), Level::Full).unwrap();
        let unchecked = r#""outcome":"passed","params":{"size":64,"expected":64}"#;
        assert!(off.contains(unchecked), "{off}");
    }

    /// API-177, VAL-177 and STR-002: a buffer of 0 bytes is refused, and a
    /// buffer of 1,024 bytes gets the first trace bytes.
    #[test]
    fn api_177_a_trace_buffer_holds_at_least_one_byte() {
        let mut signing = full();
        signing.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
        let [request] = signing.take_requests().try_into().unwrap();
        signing
            .answer(request.id, Ok(Signature::new(vec![1; 256])))
            .unwrap();
        let error = signing.read_trace(&mut []).unwrap_err();
        assert_eq!(error, SigningError::BufferEmpty);
        assert_eq!(error.code(), "signing.buffer_empty");
        assert_eq!(
            error.to_string(),
            "signing.buffer_empty: a buffer of 0 bytes"
        );
        let mut buffer = [0_u8; 1024];
        let read = signing.read_trace(&mut buffer).unwrap();
        assert!(read.written > 0);
        assert_eq!(buffer[0], 0x1E);
    }

    /// SIGN-028, HDR-012, ADR 0051 and RFC 6376 §5.3: a bare CR in a signed
    /// field is an octet that the signature covers, and the trace cautions
    /// about it with the cites of a signing.
    #[test]
    fn sign_028_a_bare_cr_in_a_signed_field_gets_a_caution() {
        let mut bare = full();
        bare.whole_message(b"From: a@void.test\r\nSubject: a\rb\r\n\r\n")
            .unwrap();
        let mut plain = full();
        plain
            .whole_message(b"From: a@void.test\r\nSubject: ab\r\n\r\n")
            .unwrap();
        let [bare_request] = bare.take_requests().try_into().unwrap();
        let [plain_request] = plain.take_requests().try_into().unwrap();
        assert_ne!(bare_request.data, plain_request.data);
        let (trace, _) = read_all(&mut bare);
        let caution = event_at(&trace, &[8, 1]);
        assert!(caution.contains(r#""kind":"caution""#), "{caution}");
        let cites = r#""cite":["RFC 5322 §2.2","RFC 5321 §2.3.8","RFC 6376 §5.3"]"#;
        assert!(caution.contains(cites), "{caution}");
    }

    /// STEP-128, HDR-005 and STR-008: fields that come one at a time give the
    /// signing the header steps that a check records for them, and each
    /// input names the call that gave the header section.
    #[test]
    fn step_128_fields_one_at_a_time_in_the_signing_trace() {
        let mut options = options(&[("void.test", b"sel")]);
        options.trace_level = Level::Full;
        options.field_form.leading_space = LeadingSpace::Removed;
        let mut signing = Signing::new(options).unwrap();
        signing.header_field(b"From", b"a@void.test").unwrap();
        signing.header_field(b"Subject", b"Hi").unwrap();
        signing.end_of_header_fields().unwrap();
        let (trace, complete) = read_all(&mut signing);
        assert!(!complete);
        let section = event_at(&trace, &[8]);
        let split =
            r#""outcome":"split","params":{"input":"header_field","fields":2,"malformed":0}"#;
        assert!(section.contains(split), "{section}");
        let rebuilt = event_at(&trace, &[8, 3]);
        let params = r#""params":{"folds":"crlf","leading_space":"removed","assumed":2}"#;
        assert!(rebuilt.contains(params), "{rebuilt}");
        let raw = b"From: a@void.test\r\nSubject: Hi\r\n";
        let mut section = full();
        section.header_section(raw).unwrap();
        let mut whole = full();
        whole
            .whole_message(&[raw.as_slice(), b"\r\n"].concat())
            .unwrap();
        for (mut signing, input) in [(section, "header_section"), (whole, "whole_message")] {
            let (trace, _) = read_all(&mut signing);
            let given = format!(r#""params":{{"input":"{input}","fields":2,"malformed":0}}"#);
            let event = event_at(&trace, &[8]);
            assert!(event.contains(&given), "{event}");
        }
    }

    /// The DKIM outcome of `signing` once its one request gets `answer`.
    fn answered(mut signing: Signing, answer: Result<Signature, SignerFailure>) -> SigningOutcome {
        signing.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
        let [request] = signing.take_requests().try_into().unwrap();
        signing.answer(request.id, answer).unwrap();
        signing.take_results().unwrap().dkim.unwrap()
    }

    /// SIGN-007, SGN-004 and RFC 8032 §5.1.6: 63 octets for `ed25519-sha256`
    /// stop DKIM signing with the signer and the sizes.
    #[test]
    fn sign_007_a_signature_of_the_wrong_size_stops_signing() {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, TEST_1.to_vec());
        let signing = Signing::new(with(signing(statement))).unwrap();
        let outcome = answered(signing, Ok(Signature::new(vec![7; 63])));
        let error = SignatureError::WrongSize {
            domain: "void.test".to_owned(),
            selector: b"sel".to_vec(),
            expected: 64,
            actual: 63,
        };
        assert_eq!(outcome, SigningOutcome::Stopped(error));
    }

    /// SIGN-008 and SGN-004: a signer failure stops DKIM signing with the
    /// signer and the failure's description.
    #[test]
    fn sign_008_a_signer_failure_stops_signing() {
        let failure = SignerFailure::new("HSM offline".to_owned());
        let outcome = answered(created(), Err(failure));
        let error = SignatureError::SignerFailed {
            domain: "void.test".to_owned(),
            selector: b"sel".to_vec(),
            description: "HSM offline".to_owned(),
        };
        assert_eq!(outcome, SigningOutcome::Stopped(error));
    }

    /// SIGN-009, SGN-001 and CHK-003: a signer that answers after other calls
    /// gives the same field as one that answers at once.
    #[test]
    fn sign_009_a_late_answer_gives_the_same_field() {
        let signature = Signature::new(vec![1; 256]);
        let at_once = answered(created(), Ok(signature.clone()));
        let SigningOutcome::Written(fields) = &at_once else {
            panic!("a field");
        };
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].name(), "DKIM-Signature");
        let (mut late, id) = asked();
        assert!(late.take_results().is_err());
        assert_eq!(late.take_requests(), []);
        assert!(
            late.answer(RequestId::of(1), Ok(signature.clone()))
                .is_err()
        );
        late.answer(id, Ok(signature)).unwrap();
        let results = late.take_results().unwrap();
        assert_eq!(
            results,
            SigningResults {
                dkim: Some(at_once),
                #[cfg(feature = "unstable-dkim2")]
                dkim2: None,
            }
        );
    }

    /// A key that the test signer signs with.
    enum TestKey {
        Ed25519(ed25519::SecretKey),
        Rsa(Box<RsaKey>),
    }

    impl TestKey {
        /// The signature of the request `data`: Ed25519 with the data as the
        /// message (RFC 8463 §3), or RSASSA-PKCS1-v1_5 with the data as the
        /// SHA-256 digest (RFC 6376 §3.3.1).
        fn sign(&self, data: &[u8]) -> Signature {
            match self {
                TestKey::Ed25519(key) => Signature::new(key.sign(data).to_vec()),
                TestKey::Rsa(key) => {
                    let mut random = Counter::new(0);
                    let signed = key.sign_sha256(data.try_into().unwrap(), &mut random);
                    Signature::new(signed.unwrap())
                }
            }
        }
    }

    /// The Ed25519 key whose 32 octets are `seed`, and the statement of its
    /// public key.
    fn ed25519_key(seed: u8) -> (TestKey, SignerStatement) {
        let key = ed25519::SecretKey::from_bytes(&[seed; 32]);
        let public_key = key.public_key().to_bytes().to_vec();
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, public_key);
        (TestKey::Ed25519(key), statement)
    }

    /// A 1,024-bit RSA key from a counter that starts at `seed`, and the
    /// statement of its public key.
    fn rsa_key(seed: u64) -> (TestKey, SignerStatement) {
        let (key, public_key) = rsa_signer(1024, seed);
        let statement = SignerStatement::new(Algorithm::RsaSha256, public_key);
        (TestKey::Rsa(Box::new(key)), statement)
    }

    /// The DKIM outcome of a whole message signed with `options`, once the
    /// test signer answers each request with the key of `keys` at its place.
    fn signed(options: SigningOptions, keys: &[&TestKey]) -> SigningOutcome {
        let mut signing = Signing::new(options).unwrap();
        signing.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
        let requests = signing.take_requests();
        assert_eq!(requests.len(), keys.len());
        for (request, key) in requests.iter().zip(keys) {
            let answer = Ok(key.sign(&request.data));
            signing.answer(request.id, answer).unwrap();
        }
        signing.take_results().unwrap().dkim.unwrap()
    }

    /// DKIM signing for `void.test` and `sel` with `statement`, and `verify`
    /// set to `verify`.
    fn verifying(statement: SignerStatement, verify: bool) -> SigningOptions {
        let mut entry = signing(statement);
        entry.verify = verify;
        with(entry)
    }

    /// The error of a signature that doesn't verify for `domain` and
    /// `selector`.
    fn not_verified(domain: &str, selector: &[u8]) -> SigningOutcome {
        SigningOutcome::Stopped(SignatureError::NotVerified {
            domain: domain.to_owned(),
            selector: selector.to_vec(),
        })
    }

    /// SIGN-016, SGN-006, VAL-143 and ADR 0071: with `verify` on, a
    /// signature from another key than the stated one stops DKIM signing,
    /// and one of the wrong size fails the size check first (VAL-142).
    #[test]
    fn sign_016_a_signature_from_another_key_stops_signing() {
        let (_, statement) = ed25519_key(1);
        let (other, _) = ed25519_key(2);
        let outcome = signed(verifying(statement.clone(), true), &[&other]);
        assert_eq!(outcome, not_verified("void.test", b"sel"));
        let signing = Signing::new(verifying(statement, true)).unwrap();
        let short = answered(signing, Ok(Signature::new(vec![7; 63])));
        let SigningOutcome::Stopped(SignatureError::WrongSize { actual, .. }) = short else {
            panic!("the wrong size: {short:?}");
        };
        assert_eq!(actual, 63);
    }

    /// SIGN-017, SGN-006 and SGN-004: by default the signing checks only
    /// the size of the signature.
    #[test]
    fn sign_017_by_default_only_the_size_is_checked() {
        let (_, statement) = ed25519_key(1);
        let (other, _) = ed25519_key(2);
        let entry = signing(statement);
        assert!(!entry.verify);
        let SigningOutcome::Written(fields) = signed(with(entry), &[&other]) else {
            panic!("a field");
        };
        assert_eq!(fields.len(), 1);
    }

    /// SIGN-018, SGN-006 and ADR 0071: `verify` holds for the signing whose
    /// options turn it on, and for no other.
    #[test]
    fn sign_018_verify_holds_for_its_own_signing() {
        let (_, statement) = ed25519_key(1);
        let (other, _) = ed25519_key(2);
        let off = signed(verifying(statement.clone(), false), &[&other]);
        assert!(matches!(off, SigningOutcome::Written(_)), "{off:?}");
        let on = signed(verifying(statement, true), &[&other]);
        assert_eq!(on, not_verified("void.test", b"sel"));
    }

    /// SIGN-068, SGN-006, RFC 8017 §8.2.2 and RFC 8463 §3: with `verify` on,
    /// signatures from the stated keys give their fields, and an RSA
    /// signature from another key of the same size stops DKIM signing with
    /// the signer in lookup form.
    #[test]
    fn sign_068_signatures_from_the_stated_keys_verify() {
        let (ed25519, ed25519_statement) = ed25519_key(3);
        let (rsa, rsa_statement) = rsa_key(7);
        let (other_rsa, _) = rsa_key(8);
        let mut options = verifying(ed25519_statement, true);
        let mut second = DkimSigning::new("ü.void.test".to_owned(), b"rsa".to_vec(), rsa_statement);
        second.verify = true;
        options.dkim.push(second);
        let both = signed(options.clone(), &[&ed25519, &rsa]);
        let SigningOutcome::Written(fields) = both else {
            panic!("two fields: {both:?}");
        };
        assert_eq!(fields.len(), 2);
        let outcome = signed(options, &[&ed25519, &other_rsa]);
        assert_eq!(outcome, not_verified("xn--tda.void.test", b"rsa"));
    }

    /// The DKIM-Signature field that the signing of `created` writes with a
    /// signature of 256 octets.
    fn written_field() -> HeaderFieldOut {
        let outcome = answered(created(), Ok(Signature::new(vec![1; 256])));
        let SigningOutcome::Written(fields) = outcome else {
            panic!("a field: {outcome:?}");
        };
        let [field] = fields.try_into().unwrap();
        field
    }

    /// API-301, VAL-301 and STR-002: a buffer of 0 bytes is refused, even at
    /// an offset past the end of the value.
    #[test]
    fn api_301_read_value_refuses_an_empty_buffer() {
        let field = written_field();
        let past = field.value().len() + 1;
        for offset in [0, past] {
            let error = field.read_value(offset, &mut []).unwrap_err();
            assert_eq!(error, HeaderFieldError::BufferEmpty);
            assert_eq!(error.code(), "header_field.buffer_empty");
            let message = "header_field.buffer_empty: a buffer of 0 bytes";
            assert_eq!(error.to_string(), message);
            assert!(error.source().is_none());
        }
    }

    /// API-302, VAL-302 and STR-002: chunks of 1 byte join to the value, the
    /// end of the value gives 0 bytes, and an offset past it is refused.
    #[test]
    fn api_302_read_value_gives_the_value_in_chunks() {
        let field = written_field();
        let length = field.value().len();
        let mut joined = Vec::new();
        let mut byte = [0];
        for offset in 0..length {
            assert_eq!(field.read_value(offset, &mut byte), Ok(1));
            joined.push(byte[0]);
        }
        assert_eq!(joined, field.value());
        let mut buffer = vec![0; length + 8];
        assert_eq!(field.read_value(0, &mut buffer), Ok(length));
        assert_eq!(&buffer[..length], field.value());
        assert_eq!(field.read_value(length, &mut byte), Ok(0));
        let error = field.read_value(length + 1, &mut byte).unwrap_err();
        assert_eq!(error, HeaderFieldError::OffsetOutOfRange);
        assert_eq!(error.code(), "header_field.offset_out_of_range");
        let message = "header_field.offset_out_of_range: an offset past the end of the value";
        assert_eq!(error.to_string(), message);
    }

    /// API-171, VAL-171 and CHK-004: a second end of the header fields is out
    /// of order.
    #[test]
    fn api_171_a_second_end_of_header_fields_is_out_of_order() {
        let mut signing = created();
        signing.header_field(b"From", b" a@void.test").unwrap();
        signing.header_field(b"Subject", b" Hi").unwrap();
        signing.end_of_header_fields().unwrap();
        let error = signing.end_of_header_fields();
        assert_eq!(error, Err(SigningError::OutOfOrder));
        let header = signing.inputs.header().unwrap();
        assert_eq!(header.raw(), b"From: a@void.test\r\nSubject: Hi\r\n");
    }

    /// FLD-065, SAF-002 and HDR-001: a raw header section over
    /// `header_section_size` stays in the signing only up to two octets past
    /// the limit, alone or in a whole message.
    #[test]
    fn fld_065_the_signing_keeps_no_more_of_the_header_than_the_limit_allows() {
        let mut header = String::new();
        while header.len() < 10_000 {
            header.push_str("X-Filler: abcdefghij\r\n");
        }
        let message = format!("{header}\r\nHello\r\n");
        for whole in [false, true] {
            let mut options = options(&[("void.test", b"sel")]);
            options.limits.header_section_size = 128;
            options.limits.header_field_size = 128;
            let mut signing = Signing::new(options).unwrap();
            match whole {
                false => signing.header_section(header.as_bytes()).unwrap(),
                true => signing.whole_message(message.as_bytes()).unwrap(),
            }
            assert!(signing.inputs.header().unwrap().raw().len() <= 130);
        }
    }

    /// API-172, VAL-172 and CHK-004: a raw header section after one header
    /// field is out of order, and the signing keeps its field.
    #[test]
    fn api_172_a_header_section_after_a_field_is_out_of_order() {
        let mut signing = created();
        signing.header_field(b"From", b" a@void.test").unwrap();
        let error = signing.header_section(b"Subject: Hi\r\n").unwrap_err();
        assert_eq!(error, SigningError::OutOfOrder);
        signing.end_of_header_fields().unwrap();
        let header = signing.inputs.header().unwrap();
        assert_eq!(header.raw(), b"From: a@void.test\r\n");
    }

    /// API-173, VAL-173 and HDR-001: a raw header section holds no empty line
    /// before its last line, which may be the empty line that ends it.
    #[test]
    fn api_173_no_body_in_a_raw_header_section() {
        let mut signing = created();
        let raw = b"From: a@void.test\r\n\r\nHello\r\n";
        let error = signing.header_section(raw).unwrap_err();
        assert_eq!(error, SigningError::BodyInHeaderSection);
        assert_eq!(error.code(), "signing.body_in_header_section");
        let message = "signing.body_in_header_section: an empty line inside the raw header section";
        assert_eq!(error.to_string(), message);
        signing
            .header_section(b"From: a@void.test\r\n\r\n")
            .unwrap();
        let header = signing.inputs.header().unwrap();
        assert_eq!(header.raw(), b"From: a@void.test\r\n\r\n");
        assert_eq!(signing.state, State::Body);
    }

    /// API-174, VAL-174 and CHK-004: a whole message in Body is out of order,
    /// and one in Created gives the header section up to the empty line and
    /// ends the message.
    #[test]
    fn api_174_a_whole_message_in_body_is_out_of_order() {
        let message = b"From: a@void.test\r\n\r\nHello\r\n";
        let mut signing = created();
        signing.end_of_header_fields().unwrap();
        let error = signing.whole_message(message);
        assert_eq!(error, Err(SigningError::OutOfOrder));
        let mut signing = created();
        signing.whole_message(message).unwrap();
        let header = signing.inputs.header().unwrap();
        assert_eq!(header.raw(), b"From: a@void.test\r\n\r\n");
        assert_eq!(signing.state, State::Ended);
        let error = signing.end_of_message();
        assert_eq!(error, Err(SigningError::OutOfOrder));
    }

    /// API-175, VAL-175 and CHK-004: a body chunk in Created is out of order.
    #[test]
    fn api_175_a_body_chunk_in_created_is_out_of_order() {
        let mut signing = created();
        let error = signing.body_chunk(b"Hello\r\n");
        assert_eq!(error, Err(SigningError::OutOfOrder));
    }

    /// API-176, VAL-176 and CHK-004: the end of the message in Headers is out
    /// of order, and a body chunk after the end of the message is too.
    #[test]
    fn api_176_the_end_of_the_message_in_headers_is_out_of_order() {
        let mut signing = created();
        signing.header_field(b"From", b" a@void.test").unwrap();
        let error = signing.end_of_message();
        assert_eq!(error, Err(SigningError::OutOfOrder));
        signing.end_of_header_fields().unwrap();
        signing.body_chunk(b"Hello\r\n").unwrap();
        signing.end_of_message().unwrap();
        assert_eq!(signing.state, State::Ended);
        let error = signing.body_chunk(b"Hello\r\n");
        assert_eq!(error, Err(SigningError::OutOfOrder));
    }

    /// API-249, VAL-249 and PAR-004: limits that break their rules stop the
    /// options before any rule reads the stated key, which is over the
    /// `rsa_key_bits` given.
    #[test]
    fn api_249_the_limits_come_before_the_stated_key() {
        let mut options = options(&[("void.test", b"sel")]);
        options.limits.rsa_key_bits = 512;
        let error = refused(options);
        let limit = Limit::RsaKeyBits;
        let limits = LimitsError::OutOfRange { limit };
        assert_eq!(error, SigningOptionsError::LimitsInvalid(limits.clone()));
        assert_eq!(error.code(), "signing_options.limits_invalid");
        let message = "signing_options.limits_invalid: limits.out_of_range: rsa_key_bits";
        assert!(error.to_string().starts_with(message));
        assert_eq!(error.source().unwrap().to_string(), limits.to_string());
    }

    /// API-250, VAL-250 and CHK-006: a signing adds at least one signature,
    /// and keeps the options it was created with.
    #[test]
    fn api_250_a_signing_adds_a_signature() {
        let error = refused(options(&[]));
        assert_eq!(error, SigningOptionsError::NoSignature);
        assert_eq!(error.code(), "signing_options.no_signature");
        assert!(
            error
                .to_string()
                .starts_with("signing_options.no_signature: ")
        );
        assert!(error.source().is_none());
        let options = options(&[("void.test", b"sel")]);
        let signing = Signing::new(options.clone()).unwrap();
        assert_eq!(signing.options(), &options);
    }

    /// API-251, VAL-251 and TRC-014: a message ID holds 1 to 256 octets.
    #[test]
    fn api_251_a_message_id_holds_1_to_256_octets() {
        for message_id in [String::new(), "a".repeat(257)] {
            let mut options = options(&[("void.test", b"sel")]);
            options.message_id = Some(message_id);
            let error = refused(options);
            assert_eq!(error, SigningOptionsError::MessageIdInvalid);
            assert_eq!(error.code(), "signing_options.message_id_invalid");
            let message = "signing_options.message_id_invalid: ";
            assert!(error.to_string().starts_with(message));
        }
        for message_id in ["a".repeat(256), "4XyZ12".to_owned()] {
            let mut options = options(&[("void.test", b"sel")]);
            options.message_id = Some(message_id);
            assert!(Signing::new(options).is_ok());
        }
    }

    /// API-220, VAL-220 and RFC 6376 §3.5: `d=` is a `domain-name` of two or
    /// more labels with a lookup form, and the error names the entry. VAL-220
    /// reads every entry before VAL-221 reads the selector of the first.
    #[test]
    fn api_220_a_domain_is_a_domain_name_with_a_lookup_form() {
        let long = format!("{}.void.test", "a".repeat(64));
        for domain in ["[192.0.2.1]", long.as_str()] {
            let error = refused(options(&[(domain, b"sel")]));
            let place = SignaturePlace::Dkim { index: 0 };
            assert_eq!(error, SigningOptionsError::SigningDomainInvalid { place });
            assert_eq!(error.code(), "signing_options.signing_domain_invalid");
            let message = "signing_options.signing_domain_invalid: dkim[0] ";
            assert!(error.to_string().starts_with(message));
        }
        let error = refused(options(&[("void.test", b"a..b"), ("test", b"sel")]));
        let place = SignaturePlace::Dkim { index: 1 };
        assert_eq!(error, SigningOptionsError::SigningDomainInvalid { place });
        let message = "signing_options.signing_domain_invalid: dkim[1] ";
        assert!(error.to_string().starts_with(message));
    }

    /// API-221, VAL-221, RFC 6376 §3.1, RFC 8616 §5 and ADS-004: a selector
    /// matches `selector`, in A-labels or U-labels, and its key name has a
    /// lookup form.
    #[test]
    fn api_221_a_selector_makes_a_key_name() {
        let long = "a".repeat(64);
        for selector in [b"a..b".as_slice(), long.as_bytes(), b"a_b"] {
            let error = refused(options(&[("void.test", selector)]));
            let place = SignaturePlace::Dkim { index: 0 };
            assert_eq!(error, SigningOptionsError::SelectorInvalid { place });
            assert_eq!(error.code(), "signing_options.selector_invalid");
            let message = "signing_options.selector_invalid: dkim[0] ";
            assert!(error.to_string().starts_with(message));
        }
        let options = options(&[("ü.void.test", "ü".as_bytes())]);
        assert!(Signing::new(options).is_ok());
    }

    /// API-222, VAL-222 and DKS-001: DKIM refuses a statement for an algorithm of DKIM2 alone.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_222_dkim_refuses_the_algorithms_of_dkim2() {
        let p384 = crate::crypto::nistp384::tests::public_key();
        for (algorithm, public_key) in [
            (Algorithm::Mldsa44, vec![0; 1312]),
            (Algorithm::Nistp384Sha384, p384),
        ] {
            let statement = SignerStatement::new(algorithm, public_key);
            let error = refused(with(signing(statement.clone())));
            assert_eq!(error, SigningOptionsError::AlgorithmNotAllowed { index: 0 });
            assert_eq!(error.code(), "signing_options.algorithm_not_allowed");
            let message = "signing_options.algorithm_not_allowed: \
                           dkim[0] states an algorithm that assaytrum uses for DKIM2 alone";
            assert_eq!(error.to_string(), message);
            let not_der = SignerStatement::new(Algorithm::RsaSha256, vec![1, 2]);
            let mut options = with(signing(not_der));
            options.dkim.push(signing(statement));
            let error = refused(options);
            assert_eq!(error, SigningOptionsError::AlgorithmNotAllowed { index: 1 });
        }
    }

    /// API-223, VAL-223, RFC 8463 §4.2 and RFC 8017 Appendix A.1.1: a stated
    /// key decodes for its algorithm.
    #[test]
    fn api_223_a_stated_key_decodes_for_its_algorithm() {
        let ed25519 = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 31]);
        let not_der = SignerStatement::new(Algorithm::RsaSha256, vec![1, 2]);
        for statement in [ed25519, not_der] {
            let error = refused(with(signing(statement)));
            let place = DKIM_0;
            assert_eq!(error, SigningOptionsError::PublicKeyInvalid { place });
            assert_eq!(error.code(), "signing_options.public_key_invalid");
            let message = "signing_options.public_key_invalid: dkim[0] ";
            assert!(error.to_string().starts_with(message));
        }
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, TEST_1.to_vec());
        assert!(Signing::new(with(signing(statement))).is_ok());
        let mut options = with(signing(rsa(64, &[1, 0, 1])));
        let ed25519 = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 31]);
        options.dkim.push(signing(ed25519));
        let place = SignaturePlace::Dkim { index: 1 };
        let error = refused(options);
        assert_eq!(error, SigningOptionsError::PublicKeyInvalid { place });
    }

    /// SIGN-004, VAL-224 and RFC 8301 §3.2: a stated RSA key has at least
    /// 1,024 bits.
    #[test]
    fn sign_004_an_rsa_key_has_at_least_1024_bits() {
        let error = refused(with(signing(rsa(64, &[1, 0, 1]))));
        let place = DKIM_0;
        assert_eq!(
            error,
            SigningOptionsError::RsaKeyTooSmall { place, bits: 512 }
        );
        assert_eq!(error.code(), "signing_options.rsa_key_too_small");
        let message = "signing_options.rsa_key_too_small: dkim[0] states an RSA key of 512 bits";
        assert!(error.to_string().starts_with(message));
        assert!(Signing::new(with(signing(rsa(128, &[1, 0, 1])))).is_ok());
    }

    /// SIGN-006 and RFC 6376 §3.3.2: DKIM takes an RSA exponent other than
    /// 65537.
    #[test]
    fn sign_006_dkim_takes_the_exponent_3() {
        assert!(Signing::new(with(signing(rsa(256, &[3])))).is_ok());
    }

    /// API-225, VAL-225 and SAF-002: a stated RSA key has at most
    /// `rsa_key_bits` bits.
    #[test]
    fn api_225_an_rsa_key_has_at_most_rsa_key_bits() {
        let mut options = with(signing(rsa_2048()));
        options.limits.rsa_key_bits = 2048;
        assert!(Signing::new(options.clone()).is_ok());
        let mut both = options.clone();
        both.dkim.push(signing(rsa(384, &[1, 0, 1])));
        let error = refused(both);
        let place = SignaturePlace::Dkim { index: 1 };
        let too_large = SigningOptionsError::RsaKeyTooLarge { place, bits: 3072 };
        assert_eq!(error, too_large);
        assert_eq!(error.code(), "signing_options.rsa_key_too_large");
        let message = "signing_options.rsa_key_too_large: dkim[1] states an RSA key of 3072 bits";
        assert!(error.to_string().starts_with(message));
        options.dkim = vec![signing(rsa(384, &[1, 0, 1])), signing(rsa(64, &[1, 0, 1]))];
        let too_small = SigningOptionsError::RsaKeyTooSmall { place, bits: 512 };
        assert_eq!(refused(options), too_small);
    }

    /// API-226, VAL-226, RFC 5322 §3.6.8 and RFC 6376 §3.2: each name to
    /// sign is a field name with no `;`, and the error names the first that
    /// isn't.
    #[test]
    fn api_226_each_name_to_sign_is_a_field_name() {
        let mut signing_with_names = signing(rsa_2048());
        signing_with_names.headers = vec!["From".to_owned(), "Sub ject".to_owned()];
        let error = refused(with(signing_with_names.clone()));
        let name = "Sub ject".to_owned();
        let index = 0;
        assert_eq!(
            error,
            SigningOptionsError::HeaderNameInvalid { index, name }
        );
        assert_eq!(error.code(), "signing_options.header_name_invalid");
        let message = "signing_options.header_name_invalid: dkim[0] names \"Sub ject\" ";
        assert!(error.to_string().starts_with(message));
        let mut no_from = signing(rsa_2048());
        no_from.headers = vec!["Subject".to_owned()];
        let mut options = with(no_from);
        options.dkim.push(signing_with_names);
        let name = "Sub ject".to_owned();
        let index = 1;
        let header_name_invalid = SigningOptionsError::HeaderNameInvalid { index, name };
        assert_eq!(refused(options), header_name_invalid);
        // RFC 6376 §3.2: no `;` in a tag value, though `ftext` allows it.
        let mut semicolon = signing(rsa_2048());
        semicolon.headers = vec!["From".to_owned(), "X;Y".to_owned()];
        let name = "X;Y".to_owned();
        let index = 0;
        let header_name_invalid = SigningOptionsError::HeaderNameInvalid { index, name };
        assert_eq!(refused(with(semicolon)), header_name_invalid);
        // ADR 0106: a line of the fold's tab, `h=`, the name and `:` has at
        // most 998 octets (RFC 5322 §2.1.1).
        let mut long = signing(rsa_2048());
        long.headers = vec!["From".to_owned(), format!("X{}", "a".repeat(994))];
        long.oversign = Vec::new();
        let name = long.headers[1].clone();
        let header_name_invalid = SigningOptionsError::HeaderNameInvalid { index, name };
        assert_eq!(refused(with(long.clone())), header_name_invalid);
        long.headers[1].pop();
        assert!(Signing::new(with(long)).is_ok());
    }

    /// API-227, VAL-227 and RFC 6376 §5.4: the names to sign hold From, in
    /// any case.
    #[test]
    fn api_227_the_names_to_sign_hold_from() {
        let mut signing = signing(rsa_2048());
        signing.headers = vec!["Subject".to_owned(), "Date".to_owned()];
        signing.oversign = Vec::new();
        let error = refused(with(signing.clone()));
        assert_eq!(error, SigningOptionsError::FromNotSigned { index: 0 });
        assert_eq!(error.code(), "signing_options.from_not_signed");
        let message = "signing_options.from_not_signed: dkim[0] ";
        assert!(error.to_string().starts_with(message));
        let mut options = with(signing.clone());
        options.dkim[0].headers.push("from".to_owned());
        assert!(Signing::new(options.clone()).is_ok());
        options.dkim[0].expiration = Some(0);
        options.dkim.push(signing);
        let error = refused(options);
        assert_eq!(error, SigningOptionsError::FromNotSigned { index: 1 });
    }

    /// API-228, VAL-228 and RFC 6376 §3.5: an expiration is at least 1, and
    /// `x=` keeps to twelve digits.
    #[test]
    fn api_228_an_expiration_keeps_x_to_twelve_digits() {
        let time = VerificationTime::from_unix_seconds(999_999_999_000).unwrap();
        for expiration in [1_000, 0, u64::MAX] {
            let mut signing = signing(rsa_2048());
            signing.expiration = Some(expiration);
            let mut options = with(signing);
            options.time = time;
            let error = refused(options);
            assert_eq!(error, SigningOptionsError::ExpirationInvalid { index: 0 });
            assert_eq!(error.code(), "signing_options.expiration_invalid");
            let message = "signing_options.expiration_invalid: dkim[0] ";
            assert!(error.to_string().starts_with(message));
        }
        let mut in_range = signing(rsa_2048());
        in_range.expiration = Some(999);
        let mut options = with(in_range);
        options.time = time;
        assert!(Signing::new(options).is_ok());
        let mut options = with(signing(rsa_2048()));
        let mut expiring = signing(rsa_2048());
        expiring.expiration = Some(0);
        options.dkim.push(expiring);
        let error = refused(options);
        assert_eq!(error, SigningOptionsError::ExpirationInvalid { index: 1 });
    }

    /// API-229, VAL-229, DKS-006 and ADR 0105: each name to oversign is a
    /// name to sign, in any case, and isn't DKIM-Signature.
    #[test]
    fn api_229_each_name_to_oversign_is_a_name_to_sign() {
        let mut listed = signing(rsa_2048());
        listed.headers = names(&["From", "Subject"]);
        for extra in ["X-Extra", "DKIM-Signature"] {
            let mut oversigning = listed.clone();
            if extra == "DKIM-Signature" {
                oversigning.headers.push(extra.to_owned());
            }
            oversigning.oversign = names(&["From", extra]);
            let error = refused(with(oversigning));
            let (index, name) = (0, extra.to_owned());
            assert_eq!(error, SigningOptionsError::OversignInvalid { index, name });
            assert_eq!(error.code(), "signing_options.oversign_invalid");
            let message = format!("signing_options.oversign_invalid: dkim[0] oversigns {extra:?}");
            assert!(error.to_string().starts_with(&message));
        }
        for oversign in [names(&["from", "SUBJECT"]), Vec::new()] {
            let mut in_any_case = listed.clone();
            in_any_case.oversign = oversign;
            assert!(Signing::new(with(in_any_case)).is_ok());
        }
        let mut unlisted = listed;
        unlisted.oversign = names(&["X-Extra"]);
        let mut expiring = signing(rsa_2048());
        expiring.expiration = Some(0);
        let mut options = with(unlisted);
        options.dkim.push(expiring);
        let error = refused(options);
        assert_eq!(error, SigningOptionsError::ExpirationInvalid { index: 1 });
        let mut from_only = signing(rsa_2048());
        from_only.headers = names(&["From"]);
        from_only.oversign = names(&["Cc"]);
        let mut options = with(signing(rsa_2048()));
        options.dkim.push(from_only);
        let (index, name) = (1, "Cc".to_owned());
        assert_eq!(
            refused(options),
            SigningOptionsError::OversignInvalid { index, name }
        );
    }

    /// The names of `list`, as owned strings.
    fn names(list: &[&str]) -> Vec<String> {
        let mut names = Vec::with_capacity(list.len());
        for name in list {
            names.push((*name).to_owned());
        }
        names
    }

    /// `d=` and `s=` as given, then in lookup form.
    fn key_names(given: (&str, &str), lookup: (&str, &str)) -> KeyNames {
        KeyNames {
            given: (given.0.to_owned(), given.1.to_owned()),
            lookup: (lookup.0.to_owned(), lookup.1.to_owned()),
        }
    }

    /// SIGN-060, VAL-220, VAL-221, VAL-228, ADR 0104 and RFC 6376 §3.5:
    /// `Signing::new` keeps the tag values it checked for each entry, in
    /// order: `a=`, `c=`, `d=` and `s=` as given and in lookup form, `t=`,
    /// `x=`, and the size of a signature from the stated key (RFC 8017 §8.2.1,
    /// RFC 8032 §5.1.6).
    #[test]
    fn sign_060_signing_keeps_the_checked_tag_values() {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, TEST_1.to_vec());
        let selector = "ü".as_bytes().to_vec();
        let mut first = DkimSigning::new("ü.void.test".to_owned(), selector, statement);
        first.expiration = Some(3_600);
        let mut second = signing(rsa_2048());
        second.canonicalization.header = CanonAlgorithm::Simple;
        let third = DkimSigning::new(
            "void.test".to_owned(),
            b"old".to_vec(),
            rsa(128, &[1, 0, 1]),
        );
        let mut options = with(first);
        options.dkim.push(second);
        options.dkim.push(third);
        options.time = VerificationTime::from_unix_seconds(1_700_000_000).unwrap();
        let signing = Signing::new(options).unwrap();
        let first = EntryTags {
            algorithm: SigningAlgorithm::Ed25519Sha256,
            canonicalization: (Canon::Relaxed, Canon::Relaxed),
            names: key_names(("ü.void.test", "ü"), ("xn--tda.void.test", "xn--tda")),
            timestamp: 1_700_000_000,
            expiration: Some(1_700_003_600),
            signature_size: 64,
            verify: false,
        };
        let second = EntryTags {
            algorithm: SigningAlgorithm::RsaSha256,
            canonicalization: (Canon::Simple, Canon::Relaxed),
            names: key_names(("void.test", "sel"), ("void.test", "sel")),
            timestamp: 1_700_000_000,
            expiration: None,
            signature_size: 256,
            verify: false,
        };
        let third = EntryTags {
            algorithm: SigningAlgorithm::RsaSha256,
            canonicalization: (Canon::Relaxed, Canon::Relaxed),
            names: key_names(("void.test", "old"), ("void.test", "old")),
            timestamp: 1_700_000_000,
            expiration: None,
            signature_size: 128,
            verify: false,
        };
        let dkim = signing.signings.dkim().unwrap();
        assert_eq!(dkim.tags(), [first, second, third]);
    }

    /// What the end of the header section gave DKIM signing in `signing`.
    fn dkim_header(signing: &Signing) -> &Header {
        signing.signings.dkim().unwrap().header()
    }

    /// SIGN-027 and SAF-002: a header section over `header_field_count` stops
    /// DKIM signing at its end, with that limit.
    #[test]
    fn sign_027_a_header_limit_stops_dkim_signing() {
        let mut options = options(&[("void.test", b"sel")]);
        options.limits.header_field_count = 2;
        options.trace_level = Level::Full;
        let mut signing = Signing::new(options).unwrap();
        let header = b"From: a@void.test\r\nSubject: Hi\r\nTo: b@void.test\r\n";
        signing.header_section(header).unwrap();
        let stop = Stop::HeaderLimit(HeaderLimit::HeaderFieldCount);
        assert_eq!(dkim_header(&signing), &Header::Stopped(stop));
        signing.end_of_message().unwrap();
        assert_eq!(signing.take_requests(), []);
        let dkim = signing.take_results().unwrap().dkim;
        let error = SignatureError::HeaderLimit(HeaderLimit::HeaderFieldCount);
        assert_eq!(dkim, Some(SigningOutcome::Stopped(error)));
        let (trace, _) = read_all(&mut signing);
        let sign = event_at(&trace, &[6]);
        let stopped = r#""outcome":"stopped","params":{"signatures":1,"error":"signature.header_limit","limit":"header_field_count"}"#;
        assert!(sign.contains(stopped), "{sign}");
    }

    /// SIGN-043, RFC 5322 §3.6 and ADR 0105: a whole message with no From
    /// field, or with two, stops DKIM signing at the end of its header
    /// section with the count.
    #[test]
    fn sign_043_a_message_without_one_from_stops_dkim_signing() {
        let two = "From: a@void.test\r\nFrom: b@void.test\r\n\r\nHello\r\n";
        for (message, count) in [("Subject: Hi\r\n\r\nHello\r\n", 0), (two, 2)] {
            let mut signing = created();
            signing.whole_message(message.as_bytes()).unwrap();
            let stop = Stop::FromCount(count);
            assert_eq!(dkim_header(&signing), &Header::Stopped(stop));
            assert_eq!(signing.take_requests(), []);
            let dkim = signing.take_results().unwrap().dkim;
            let error = SignatureError::FromCount { count };
            assert_eq!(dkim, Some(SigningOutcome::Stopped(error)));
        }
    }

    /// The header section of SIGN-001 and SIGN-002.
    const HEADER: &[u8] = b"From: a@void.test\r\nSubject: Hi\r\n";

    /// SIGN-001 and SIGN-002: `signing`, at the end of a message with [`HEADER`] and an empty
    /// body, for `void.test` and `sel` with the defaults and `statement`, hands out one
    /// request with the SHA-256 hash that verification checks for its field, then none.
    fn one_request(mut signing: Signing, statement: &SignerStatement, algorithm: SigningAlgorithm) {
        let requests = signing.take_requests();
        let names = names(&["from", "from", "reply-to", "subject", "subject", "to", "cc"]);
        let empty = b"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        let body_hash: [u8; 32] = base64::decode(empty).unwrap().try_into().unwrap();
        let tags = FieldTags {
            algorithm,
            canonicalization: (Canon::Relaxed, Canon::Relaxed),
            domain: "void.test",
            selector: "sel",
            timestamp: 0,
            expiration: None,
            names: &names,
            body_hash: &body_hash,
        };
        let expected = SigningRequest {
            id: RequestId::of(0),
            kind: SigningKind::Dkim,
            statement: statement.clone(),
            domain: "void.test".to_owned(),
            selector: b"sel".to_vec(),
            data: verified_hash(&tags, HEADER).to_vec(),
        };
        assert_eq!(requests, [expected]);
        assert_eq!(signing.take_requests(), []);
    }

    /// SIGN-001, SGN-002 and RFC 6376 §3.3.2: DKIM signing with `rsa-sha256`,
    /// through the header fields one at a time, hands out nothing before the
    /// end of the message, then one request for the hash of its field.
    #[test]
    fn sign_001_rsa_sha256_asks_for_one_hash() {
        let mut signing = created();
        assert_eq!(signing.take_requests(), []);
        signing.header_field(b"From", b" a@void.test").unwrap();
        signing.header_field(b"Subject", b" Hi").unwrap();
        signing.end_of_header_fields().unwrap();
        assert_eq!(signing.take_requests(), []);
        signing.end_of_message().unwrap();
        one_request(signing, &rsa_2048(), SigningAlgorithm::RsaSha256);
    }

    /// SIGN-002, SGN-002 and RFC 8463 §3: DKIM signing with `ed25519-sha256`,
    /// from a whole message, hands out one request for the 32-octet hash, which
    /// the signer signs as its Ed25519 message.
    #[test]
    fn sign_002_ed25519_sha256_asks_for_one_hash() {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, TEST_1.to_vec());
        let mut ed25519 = Signing::new(with(signing(statement.clone()))).unwrap();
        ed25519.whole_message(&[HEADER, b"\r\n"].concat()).unwrap();
        one_request(ed25519, &statement, SigningAlgorithm::Ed25519Sha256);
    }

    /// SIGN-061, SGN-002 and CHK-004: each field gets its request, in the
    /// order of the entries and numbered from 0, with the statement of its
    /// entry and the names in lookup form.
    #[test]
    fn sign_061_each_field_gets_its_request_in_order() {
        let ed25519 = SignerStatement::new(Algorithm::Ed25519Sha256, TEST_1.to_vec());
        let selector = "ü".as_bytes().to_vec();
        let first = DkimSigning::new("ü.void.test".to_owned(), selector, ed25519.clone());
        let mut options = with(first);
        options.dkim.push(signing(rsa_2048()));
        let mut two = Signing::new(options).unwrap();
        two.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
        let mut got = Vec::new();
        for request in two.take_requests() {
            let names = (request.domain, request.selector);
            got.push((request.id, request.kind, request.statement, names));
        }
        let first = ("xn--tda.void.test".to_owned(), b"xn--tda".to_vec());
        let second = ("void.test".to_owned(), b"sel".to_vec());
        let expected = [
            (RequestId::of(0), SigningKind::Dkim, ed25519, first),
            (RequestId::of(1), SigningKind::Dkim, rsa_2048(), second),
        ];
        assert_eq!(got, expected);
    }

    /// SIGN-067, SGN-004, DKS-005, STR-009 and CHK-003: answers in any order
    /// give the fields in the order of the entries, each with its own
    /// signature, in the form of the options.
    #[test]
    fn sign_067_the_fields_follow_the_entries() {
        let ed25519 = SignerStatement::new(Algorithm::Ed25519Sha256, TEST_1.to_vec());
        let mut options = with(signing(ed25519));
        options.dkim.push(signing(rsa_2048()));
        options.field_form = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let mut two = Signing::new(options).unwrap();
        two.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
        let [first, second] = two.take_requests().try_into().unwrap();
        two.answer(second.id, Ok(Signature::new(vec![9; 256])))
            .unwrap();
        two.answer(first.id, Ok(Signature::new(vec![7; 64])))
            .unwrap();
        let Some(SigningOutcome::Written(fields)) = two.take_results().unwrap().dkim else {
            panic!("two fields");
        };
        assert_eq!(fields.len(), 2);
        for (field, signature) in fields.iter().zip([vec![7; 64], vec![9; 256]]) {
            let value = String::from_utf8(field.value().to_vec()).unwrap();
            assert!(!value.starts_with(' ') && !value.contains('\r'), "{value}");
            let mut b_tag = b"b=".to_vec();
            base64::encode(&signature, &mut b_tag);
            let unfolded = value.replace("\n\t", "");
            assert!(
                unfolded.ends_with(&String::from_utf8(b_tag).unwrap()),
                "{unfolded}"
            );
        }
    }

    /// SIGN-059, DKS-002, DKS-003 and ADR 0105: at the end of the header
    /// fields, each field to write gets the names of `h=` of its own entry.
    #[test]
    fn sign_059_each_field_gets_the_names_of_its_entry() {
        let mut narrowed = signing(rsa_2048());
        narrowed.headers = names(&["From", "Subject"]);
        narrowed.oversign = Vec::new();
        let mut options = with(signing(rsa_2048()));
        options.dkim.push(narrowed);
        let mut two = Signing::new(options).unwrap();
        two.header_field(b"From", b" a@void.test").unwrap();
        two.header_field(b"Subject", b" Hi").unwrap();
        two.end_of_header_fields().unwrap();
        let first = ["from", "from", "reply-to", "subject", "subject", "to", "cc"];
        let all = vec![names(&first), names(&["from", "subject"])];
        let named = Header::Named(all, NameForm::ALabels);
        assert_eq!(dkim_header(&two), &named);
    }

    /// SIGN-047, STR-001, RFC 6376 §3.7 and RFC 8463 Appendix A.3: the body
    /// hash of the field to write, from a whole message and from chunks of
    /// one octet, is the `bh=` of RFC 8463.
    #[test]
    fn sign_047_the_body_hash_of_rfc_8463() {
        let bh = base64::decode(b"2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=").unwrap();
        let header = format!("{RFC_8463}\r\n");
        let message = format!("{header}{RFC_8463_BODY}");
        let mut whole = created();
        whole.whole_message(message.as_bytes()).unwrap();
        let mut chunked = created();
        chunked.header_section(header.as_bytes()).unwrap();
        for octet in RFC_8463_BODY.as_bytes() {
            chunked.body_chunk(core::slice::from_ref(octet)).unwrap();
        }
        chunked.end_of_message().unwrap();
        for signing in [whole, chunked] {
            let dkim = signing.signings.dkim().unwrap();
            assert_eq!(dkim.body_hash(0), Some(bh.as_slice()));
        }
    }

    /// SIGN-048, RFC 6376 §3.4.3 and RFC 6376 §3.4.4: each DKIM signing of
    /// the options hashes an empty body in its own body canonicalization.
    #[test]
    fn sign_048_each_dkim_signing_hashes_in_its_own_form() {
        let mut options = options(&[]);
        for body in [
            CanonAlgorithm::Simple,
            CanonAlgorithm::Relaxed,
            CanonAlgorithm::Relaxed,
        ] {
            let mut entry = signing(rsa_2048());
            entry.canonicalization.body = body;
            options.dkim.push(entry);
        }
        let mut signing = Signing::new(options).unwrap();
        signing.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
        let simple = base64::decode(b"frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=").unwrap();
        let relaxed = base64::decode(b"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=").unwrap();
        let dkim = signing.signings.dkim().unwrap();
        assert_eq!(dkim.body_hash(0), Some(simple.as_slice()));
        assert_eq!(dkim.body_hash(1), Some(relaxed.as_slice()));
        assert_eq!(dkim.body_hash(2), Some(relaxed.as_slice()));
    }

    /// SIGN-042, DKS-002 to DKS-004, SGN-006, RFC 6376 §5.4.1 and ADR 0105:
    /// the defaults of the options and of DKIM signing.
    #[test]
    fn sign_042_options_and_dkim_signing_start_at_their_defaults() {
        let options = options(&[]);
        assert_eq!(
            options.time,
            VerificationTime::from_unix_seconds(0).unwrap()
        );
        assert_eq!(options.trace_level, Level::Summary);
        assert_eq!(options.message_id, None);
        assert_eq!(options.limits, Limits::default());
        assert_eq!(options.field_form, FieldForm::default());
        assert!(options.dkim.is_empty());
        let signing = DkimSigning::new("void.test".to_owned(), b"sel".to_vec(), rsa_2048());
        assert_eq!(signing.domain, "void.test");
        assert_eq!(signing.selector, b"sel");
        assert_eq!(signing.statement, rsa_2048());
        let headers = "From Reply-To Subject Date To Cc Resent-Date Resent-From Resent-To \
            Resent-Cc In-Reply-To References List-Id List-Help List-Unsubscribe List-Subscribe \
            List-Post List-Owner List-Archive";
        assert_eq!(signing.headers.join(" "), headers);
        assert_eq!(signing.oversign.join(" "), "From Reply-To Subject To Cc");
        let relaxed = DkimCanonicalization {
            header: CanonAlgorithm::Relaxed,
            body: CanonAlgorithm::Relaxed,
        };
        assert_eq!(signing.canonicalization, relaxed);
        assert_eq!(signing.expiration, None);
        assert!(!signing.verify);
    }
}
