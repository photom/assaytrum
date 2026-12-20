//! The `Check` aggregate: its input, its requests, its options and its
//! results.

use crate::dns::codes::Lookup;
use crate::header::section::split_within;
use crate::header::steps::{self, Given};
use crate::idna::lookup::lookup_form;
use crate::limits::as_size;
use crate::trace::recorder::Recorder;
use crate::{
    Answer, Limit, Question, QuestionId, QuestionType, SpfIdentity, SuffixAnswer, SuffixQuestion,
};
#[cfg(feature = "unstable-dkim2")]
use crate::{Domain, Parties};
use evaluations::Evaluations;
use inputs::{HeaderInput, Inputs};
use requests::Requests;
use std::net::IpAddr;
// The doc comments link to items of other modules, and the items that come later use them.
#[cfg(doc)]
use crate::{Signing, SigningWaiting};

mod evaluations;
mod identifiers;
mod inputs;
mod options;
mod requests;
mod results;

pub use options::{
    CheckOptions, CheckOptionsError, DkimSource, DmarcMode, DmarcSource, Kind, SpfSource,
};
pub use results::CheckResults;

/// Whether the raw header section `raw` holds an empty line before its last line (VAL-110).
fn body_inside(raw: &[u8]) -> bool {
    match empty_line(raw) {
        Some(start) => start + 2 < raw.len(),
        None => false,
    }
}

/// Where the first empty line of `message` starts: the empty line that ends
/// its header section (HDR-001).
fn empty_line(message: &[u8]) -> Option<usize> {
    if message.starts_with(b"\r\n") {
        return Some(0);
    }
    for (index, window) in message.windows(4).enumerate() {
        if window == b"\r\n\r\n" {
            return Some(index + 2);
        }
    }
    None
}

/// The most octets of [`CheckOptions::message_id`] (VAL-214).
const MESSAGE_ID_SIZE: usize = 256;

/// The parties of a domain that the check options name (TRC-013).
#[cfg(feature = "unstable-dkim2")]
const FROM_CALLER: Parties = Parties {
    caller: true,
    dns: false,
    sender: false,
};

/// The domains of [`CheckOptions::dkim2_next_domains`], `names`, each with
/// its lookup form, or the error with the place of the first that has none
/// (VAL-216).
#[cfg(feature = "unstable-dkim2")]
fn next_domains(names: &[String]) -> Result<Vec<Domain>, CheckOptionsError> {
    let mut domains = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let Ok(domain) = Domain::new(name.as_bytes(), name, FROM_CALLER) else {
            return Err(CheckOptionsError::Dkim2NextDomainInvalid { index });
        };
        domains.push(domain);
    }
    Ok(domains)
}

/// One run of any set of checks on one message: the type that a verifying
/// caller creates and feeds
/// ([ADR 0062](https://github.com/photom/assaytrum/blob/main/docs/adr/0062-verification-and-signing-have-separate-entry-types.md)).
/// Signing has a type of its own, [`Signing`].
///
/// The verifying caller creates a check with [`Check::new`], passes it the
/// envelope, the header fields, the body and the end of the message, and
/// answers the requests that [`Check::take_requests`] hands out. When the
/// input is complete, every request has its answer and every evaluation has
/// its result, the check is Finished, and [`Check::take_results`] gives the
/// results.
/// [Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#check)
/// draws the states: Created, Envelope, Headers, Body, Ended and Finished.
///
/// Every method that changes a check takes it by `&mut self`, so a check takes
/// one call at a time
/// ([Concurrency](https://github.com/photom/assaytrum/blob/main/docs/reference/design/concurrency.md#inside-one-check)).
/// No method keeps a reference into a byte slice it takes after it returns
/// (STR-007, INV-004).
///
/// # How a call is checked
///
/// A method first checks that the current state accepts it, and gives
/// [`check.out_of_order`](CheckError::OutOfOrder) if it doesn't. It then
/// checks its rules in the order its validation table lists them, and gives
/// the code of the first one broken. When every rule holds, the check takes
/// the input, and the requests it now has wait for [`Check::take_requests`].
///
/// | Rule | Requirements |
/// |---|---|
/// | A method that returns an error changes nothing in the check, and the verifying caller can go on | CHK-004, INV-003 |
/// | An error of the verifying caller never becomes a protocol result, and a protocol result never comes back as an error | INV-010 |
/// | A rule whose error code reads "Not an error" never stops the call. The check takes the input and applies the rule named | CHK-004 |
/// | Syntax inside the message, the envelope and DNS records is no error of the verifying caller. The parsers read it, and the check applies the rule of the requirement that covers it | PAR-001, ADS-020 to ADS-023 |
pub struct Check {
    options: CheckOptions,
    state: State,
    inputs: Inputs,
    evaluations: Evaluations,
    requests: Requests,
    recorder: Recorder,
    /// Whether the verifying caller has taken the results (VAL-161).
    taken: bool,
}

impl core::fmt::Debug for Check {
    /// The options, the state, the inputs and the request table. The
    /// evaluations and the trace stay out, as their steps go to the trace
    /// (TRC-001).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Check")
            .field("options", &self.options)
            .field("state", &self.state)
            .field("inputs", &self.inputs)
            .field("requests", &self.requests)
            .finish_non_exhaustive()
    }
}

/// Where a check stands in the order of its input
/// ([Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#check)).
/// The states of the message input come with their methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The check waits for the envelope.
    Created,
    /// The check has the envelope and waits for the header section.
    Envelope,
    /// Header fields arrive one at a time (STR-008).
    Headers,
    /// The header section is complete, and the body arrives.
    Body,
    /// The input is complete, and requests wait for their answers.
    Ended,
    /// The input is complete, every request has its answer, and every
    /// evaluation has its result.
    Finished,
}

impl Check {
    /// Creates a check in Created.
    ///
    /// `Check::new` checks every rule of the options at once, in the order of
    /// the table below, and gives the code of the first one broken. Rules for
    /// a DMARC source apply only when the kinds hold DMARC.
    ///
    /// # Parameters
    ///
    /// - `options`: the options, which the check keeps unchanged (INV-015).
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-209 | `limits` | Each limit within its range, and `header_field_size` at most `header_section_size`, as [`Limits::validate`](crate::Limits::validate) checks them | [`check_options.limits_invalid`](CheckOptionsError::LimitsInvalid), which carries the [`LimitsError`](crate::LimitsError) | PAR-004 | API-209 |
    /// | VAL-210 | `kinds` | Holds at least one kind | [`check_options.no_kind`](CheckOptionsError::NoKind) | GEN-001 | API-210 |
    /// | VAL-211 | `dmarc_spf` | When the kinds hold DMARC, `SameCheck` only when they hold SPF MAIL FROM | [`check_options.source_kind_missing`](CheckOptionsError::SourceKindMissing), which names [`DmarcSource::Spf`] | DMC-005 | API-211 |
    /// | VAL-212 | `dmarc_dkim` | When the kinds hold DMARC, `SameCheck` only when they hold DKIM | [`check_options.source_kind_missing`](CheckOptionsError::SourceKindMissing), which names [`DmarcSource::Dkim`] | DMC-005 | API-212 |
    /// | VAL-213 | `dmarc_spf` | When the kinds hold DMARC, an `Earlier` result is for the MAIL FROM identity | [`check_options.earlier_result_invalid`](CheckOptionsError::EarlierResultInvalid) | DMC-005 | API-213 |
    /// | VAL-214 | `message_id` | 1 to 256 octets, when given | [`check_options.message_id_invalid`](CheckOptionsError::MessageIdInvalid) | TRC-014, RFC 7493 §2.1 | API-214 |
    /// | VAL-215 | `receiving_host` | A domain name with a lookup form | [`check_options.receiving_host_invalid`](CheckOptionsError::ReceivingHostInvalid) | REC-014, ADS-002 | API-215 |
    /// | VAL-216 | `dkim2_next_domains`, with `unstable-dkim2` | Each a domain name with a lookup form | `check_options.dkim2_next_domain_invalid`, with the place of the first that breaks it | ADS-002, ADR 0086 | API-218 |
    ///
    /// Requirements: GEN-001, PAR-004.
    pub fn new(options: CheckOptions) -> Result<Check, CheckOptionsError> {
        if let Err(error) = options.limits.validate() {
            return Err(CheckOptionsError::LimitsInvalid(error));
        }
        if options.kinds.is_empty() {
            return Err(CheckOptionsError::NoKind);
        }
        if options.kinds.contains(&Kind::Dmarc) {
            if options.dmarc_spf == SpfSource::SameCheck
                && !options.kinds.contains(&Kind::SpfMailFrom)
            {
                let source = DmarcSource::Spf;
                return Err(CheckOptionsError::SourceKindMissing { source });
            }
            if options.dmarc_dkim == DkimSource::SameCheck && !options.kinds.contains(&Kind::Dkim) {
                let source = DmarcSource::Dkim;
                return Err(CheckOptionsError::SourceKindMissing { source });
            }
            if let SpfSource::Earlier(result) = &options.dmarc_spf
                && result.identity != SpfIdentity::MailFrom
            {
                return Err(CheckOptionsError::EarlierResultInvalid);
            }
        }
        if let Some(message_id) = &options.message_id
            && !(1..=MESSAGE_ID_SIZE).contains(&message_id.len())
        {
            return Err(CheckOptionsError::MessageIdInvalid);
        }
        let mut receiver = None;
        if let Some(host) = &options.receiving_host {
            let Ok(lookup) = lookup_form(host) else {
                return Err(CheckOptionsError::ReceivingHostInvalid);
            };
            receiver = Some(lookup.into_bytes());
        }
        #[cfg(feature = "unstable-dkim2")]
        let signs_as = next_domains(&options.dkim2_next_domains)?;
        let evaluations = Evaluations::new(
            &options.kinds,
            receiver,
            #[cfg(feature = "unstable-dkim2")]
            signs_as,
        );
        let recorder = Recorder::new(
            options.trace_level,
            options.message_id.as_deref(),
            options.limits.trace_size,
        );
        Ok(Check {
            options,
            state: State::Created,
            inputs: Inputs::new(),
            evaluations,
            requests: Requests::new(),
            recorder,
            taken: false,
        })
    }

    /// Takes the SMTP envelope.
    ///
    /// Accepted in Created. A check whose kinds need no part of the envelope,
    /// such as DKIM alone, takes `Envelope::default()`. A check whose kinds
    /// are all SPF is in Ended once it takes the envelope, so it refuses
    /// message input with [`check.out_of_order`](CheckError::OutOfOrder).
    ///
    /// # Parameters
    ///
    /// - `envelope`: the SMTP envelope.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-101 | The call | The check is in Created | [`check.out_of_order`](CheckError::OutOfOrder) | CHK-004 | API-101 |
    /// | VAL-102 | `client_ip` | `Some` when the kinds hold `SpfHelo` or `SpfMailFrom` | [`check.envelope_incomplete`](CheckError::EnvelopeIncomplete) | GEN-002, RFC 7208 §4.1 | API-102 |
    /// | VAL-103 | `helo` | `Some` when the kinds hold `SpfHelo` or `SpfMailFrom`, which takes it when `mail_from` is `<>` and for `%{h}` | [`check.envelope_incomplete`](CheckError::EnvelopeIncomplete) | ADS-023, RFC 7208 §2.4, RFC 7208 §7.3 | API-103 |
    /// | VAL-104 | `mail_from` | `Some` when the kinds hold `SpfMailFrom` or `Dkim2` | [`check.envelope_incomplete`](CheckError::EnvelopeIncomplete) | GEN-002, RFC 7208 §2.4, draft-09 §14.4 | API-104 |
    /// | VAL-105 | `rcpt_to` | At least one path when the kinds hold `Dkim2` | [`check.envelope_incomplete`](CheckError::EnvelopeIncomplete) | GEN-002, draft-09 §14.4 | API-105 |
    /// | VAL-106 | `rcpt_to` | At most `rcpt_to_count` paths ([Limits](https://github.com/photom/assaytrum/blob/main/docs/reference/design/limits.md#limits-of-a-check-or-a-signing)) | [`check.rcpt_to_limit`](CheckError::RcptToLimit) | SAF-004 | API-106 |
    ///
    /// The syntax of `helo`, `mail_from` and each `rcpt_to` path isn't checked
    /// here. A malformed one gets the rule of ADS-020 to ADS-023, and the
    /// trace records the parse error.
    ///
    /// Requirements: CHK-001, GEN-002.
    pub fn envelope(&mut self, envelope: Envelope) -> Result<(), CheckError> {
        if self.state != State::Created {
            return Err(CheckError::OutOfOrder);
        }
        let kinds = &self.options.kinds;
        let helo = kinds.contains(&Kind::SpfHelo);
        let mail_from = kinds.contains(&Kind::SpfMailFrom);
        if (helo || mail_from) && envelope.client_ip.is_none() {
            let field = EnvelopeField::ClientIp;
            return Err(CheckError::EnvelopeIncomplete { field });
        }
        if envelope.helo.is_none() && (helo || mail_from) {
            let field = EnvelopeField::Helo;
            return Err(CheckError::EnvelopeIncomplete { field });
        }
        let dkim2 = runs_dkim2(kinds);
        if (mail_from || dkim2) && envelope.mail_from.is_none() {
            let field = EnvelopeField::MailFrom;
            return Err(CheckError::EnvelopeIncomplete { field });
        }
        if dkim2 && envelope.rcpt_to.is_empty() {
            let field = EnvelopeField::RcptTo;
            return Err(CheckError::EnvelopeIncomplete { field });
        }
        let limit = self.options.limits.rcpt_to_count;
        if let Ok(limit) = usize::try_from(limit)
            && envelope.rcpt_to.len() > limit
        {
            return Err(CheckError::RcptToLimit);
        }
        self.inputs.set_envelope(envelope)?;
        if let Some(kept) = self.inputs.envelope() {
            let evaluations = &mut self.evaluations;
            evaluations.envelope(kept, &self.options, &mut self.recorder);
        }
        self.ask();
        self.state = State::Envelope;
        let mut spf_only = true;
        for kind in &self.options.kinds {
            spf_only &= matches!(kind, Kind::SpfHelo | Kind::SpfMailFrom);
        }
        // SPF reads only the envelope (CHK-001, DNS-005).
        if spf_only {
            self.state = State::Ended;
        }
        self.settle();
        Ok(())
    }

    /// Takes one header field as a milter receives it: a name and a value.
    ///
    /// Accepted in Envelope and Headers. The check rebuilds the raw bytes from
    /// `name`, a colon, `value` and [`CheckOptions::field_form`], and reads
    /// them with the parser of a raw header section (HDR-005, FLD-060). A
    /// `name` that isn't a field name gives a malformed line, as it would in a
    /// raw header section (HDR-004). A bare CR or LF in `value`, outside the
    /// folds that the field form states, stays an octet of the field
    /// (HDR-012). A field over `header_field_size` reaches that limit.
    ///
    /// # Parameters
    ///
    /// - `name`: one field name as a milter receives it: the octets before the
    ///   colon, without the colon.
    /// - `value`: that field's value in the form that
    ///   [`CheckOptions::field_form`] states, without the line ending that ends
    ///   the field.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-107 | The call | The check is in Envelope or Headers | [`check.out_of_order`](CheckError::OutOfOrder) | CHK-004 | API-107 |
    ///
    /// Requirements: STR-008, HDR-005.
    pub fn header_field(&mut self, name: &[u8], value: &[u8]) -> Result<(), CheckError> {
        if !matches!(self.state, State::Envelope | State::Headers) {
            return Err(CheckError::OutOfOrder);
        }
        let form = self.options.field_form;
        let section_size = as_size(self.options.limits.header_section_size);
        self.inputs.add_field(name, value, form, section_size);
        self.state = State::Headers;
        Ok(())
    }

    /// Ends the header fields that [`Check::header_field`] passed.
    ///
    /// Accepted in Envelope and Headers. The check moves to Body.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-108 | The call | The check is in Envelope or Headers | [`check.out_of_order`](CheckError::OutOfOrder) | CHK-004 | API-108 |
    ///
    /// Requirements: CHK-001.
    pub fn end_of_header_fields(&mut self) -> Result<(), CheckError> {
        if !matches!(self.state, State::Envelope | State::Headers) {
            return Err(CheckError::OutOfOrder);
        }
        let (raw, assumed) = self.inputs.take_fields();
        let form = self.options.field_form;
        self.finish_header(raw, Given::HeaderField { form, assumed })
    }

    /// Takes the raw header section in one piece.
    ///
    /// Accepted in Envelope. The check moves to Body.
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
    /// | VAL-109 | The call | The check is in Envelope | [`check.out_of_order`](CheckError::OutOfOrder) | CHK-004 | API-109 |
    /// | VAL-110 | `raw` | No empty line before its last line. The empty line that ends the header section may be its last line, or may be left out | [`check.body_in_header_section`](CheckError::BodyInHeaderSection) | HDR-001 | API-110 |
    ///
    /// Requirements: HDR-001.
    pub fn header_section(&mut self, raw: &[u8]) -> Result<(), CheckError> {
        if self.state != State::Envelope {
            return Err(CheckError::OutOfOrder);
        }
        if body_inside(raw) {
            return Err(CheckError::BodyInHeaderSection);
        }
        let kept = self.bounded(raw).to_vec();
        self.finish_header(kept, Given::HeaderSection)
    }

    /// The part of the raw header section `raw` that the check keeps: two
    /// octets past the limit, so the splitter reaches it, and the empty line
    /// that ends a section within it fits (SAF-002).
    fn bounded<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        let keep = as_size(self.options.limits.header_section_size).saturating_add(2);
        match raw.get(..keep) {
            Some(kept) => kept,
            None => raw,
        }
    }

    /// Takes the complete header section `raw`, which `given` gave: splits it
    /// within the header limits, keeps it, records its steps when a kind reads
    /// it, and starts the evaluations that read it (HDR-001, SAF-002).
    fn finish_header(&mut self, raw: Vec<u8>, given: Given) -> Result<(), CheckError> {
        let (section, limit) = split_within(&raw, &self.options.limits);
        self.inputs
            .set_header(HeaderInput::new(raw, section, limit))?;
        if let Some(header) = self.inputs.header() {
            let kinds = &self.options.kinds;
            let dkim = kinds.contains(&Kind::Dkim);
            if dkim || kinds.contains(&Kind::Dmarc) || runs_dkim2(kinds) {
                let place_count = as_size(self.options.limits.trace_place_count);
                let split = (header.raw(), header.section());
                steps::record(
                    &mut self.recorder,
                    split,
                    given,
                    header.limit(),
                    place_count,
                );
            }
            let evaluations = &mut self.evaluations;
            evaluations.header(header, &self.options, &mut self.recorder);
        }
        self.ask();
        self.state = State::Body;
        Ok(())
    }

    /// Takes the whole message in one piece: the header section, the empty
    /// line and the body, then the end of the message.
    ///
    /// Accepted in Envelope. The check splits `message` at the first empty
    /// line (HDR-001). Input with no empty line is a header section with no
    /// body, which still has a body hash (CHK-001).
    ///
    /// # Parameters
    ///
    /// - `message`: the whole message with CRLF line endings.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-111 | The call | The check is in Envelope | [`check.out_of_order`](CheckError::OutOfOrder) | CHK-004 | API-111 |
    ///
    /// Requirements: GEN-003.
    pub fn whole_message(&mut self, message: &[u8]) -> Result<(), CheckError> {
        if self.state != State::Envelope {
            return Err(CheckError::OutOfOrder);
        }
        let mut header = message;
        let mut body: &[u8] = b"";
        if let Some(start) = empty_line(message)
            && let Some((before, after)) = message.split_at_checked(start + 2)
        {
            (header, body) = (before, after);
        }
        let kept = self.bounded(header).to_vec();
        self.finish_header(kept, Given::WholeMessage)?;
        self.evaluations.body(body);
        self.end_message();
        Ok(())
    }

    /// Takes the next body bytes.
    ///
    /// Accepted in Body. The body may come in no chunks at all, as for a
    /// message with an empty or missing body (CHK-001).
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
    /// | VAL-112 | The call | The check is in Body | [`check.out_of_order`](CheckError::OutOfOrder) | CHK-004 | RUN-005 |
    ///
    /// Requirements: STR-001, STR-007.
    pub fn body_chunk(&mut self, chunk: &[u8]) -> Result<(), CheckError> {
        if self.state != State::Body {
            return Err(CheckError::OutOfOrder);
        }
        self.evaluations.body(chunk);
        Ok(())
    }

    /// Ends the message. Only this call tells the check that the body is
    /// complete.
    ///
    /// Accepted in Body. The check moves to Ended.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-113 | The call | The check is in Body | [`check.out_of_order`](CheckError::OutOfOrder) | CHK-004 | API-113 |
    ///
    /// Requirements: CHK-001.
    pub fn end_of_message(&mut self) -> Result<(), CheckError> {
        if self.state != State::Body {
            return Err(CheckError::OutOfOrder);
        }
        self.end_message();
        Ok(())
    }

    /// Ends the body for the evaluations, passes them the answers the table
    /// already holds, and moves the check to Ended (CHK-001).
    fn end_message(&mut self) {
        let header = self.inputs.header();
        self.evaluations.end_body(header, &mut self.recorder);
        self.ask();
        self.state = State::Ended;
        self.settle();
    }

    /// Gives the requests that appeared since the last call, in the order they
    /// appeared.
    ///
    /// Accepted in every state. Each request it gives moves from Waiting to
    /// Taken
    /// ([Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#requests)).
    /// A call with no new request gives an empty list. The method takes no
    /// input, so it has no rule to check (RUN-001).
    ///
    /// Requirements: CHK-001.
    pub fn take_requests(&mut self) -> Vec<Request> {
        self.requests.take()
    }

    /// Takes the answer to a DNS question.
    ///
    /// Accepted in every state.
    ///
    /// # Parameters
    ///
    /// - `id`: the ID of a DNS question from [`Check::take_requests`].
    /// - `answer`: its answer.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-120 | `id` | Names a DNS question that [`Check::take_requests`] gave | [`check.unknown_question`](CheckError::UnknownQuestion) | CHK-004 | RUN-006 |
    /// | VAL-121 | `id` | The question has no answer yet | [`check.already_answered`](CheckError::AlreadyAnswered) | CHK-004 | RUN-007 |
    /// | VAL-122 | `answer` | Every record has the question's type | [`check.answer_type_mismatch`](CheckError::AnswerTypeMismatch) | DNS-006 | API-122 |
    /// | VAL-123 | `answer` | [`Answer::Records`] holds at least one record | [`check.answer_malformed`](CheckError::AnswerMalformed) | DNS-002 | API-123 |
    /// | VAL-124 | `answer` | Each TXT string holds at most 255 octets | [`check.answer_malformed`](CheckError::AnswerMalformed) | DNS-006, RFC 1035 §3.3 | API-124 |
    /// | VAL-125 | `answer` | The record data and the description hold at most `answer_size` octets in total | Not an error: the check takes the answer as a temporary failure that names the limit | SAF-004, GEN-005 | API-125 |
    ///
    /// Requirements: DNS-002, DNS-007.
    pub fn answer(&mut self, id: QuestionId, answer: Answer) -> Result<(), CheckError> {
        let answer_size = self.options.limits.answer_size;
        self.requests.answer(id, answer, answer_size)?;
        if let Some((record_type, name)) = self.requests.asked(id)
            && let Some(lookup) = self.requests.answered(record_type, name)
        {
            let evaluations = &mut self.evaluations;
            let lent = (self.inputs.header(), &self.options.limits);
            evaluations.answer((record_type, name), &lookup, lent, &mut self.recorder);
        }
        self.ask();
        self.settle();
        Ok(())
    }

    /// Moves an Ended check to Finished once every request has its answer and
    /// every evaluation has its result, and ends the trace (CHK-002, TRC-004).
    /// An evaluation without a result still needs an answer, whether or not
    /// it is a request.
    fn settle(&mut self) {
        if self.state == State::Ended
            && self.requests.open().is_empty()
            && self.evaluations.finished()
        {
            self.state = State::Finished;
            self.recorder.finish();
        }
    }

    /// Turns what the evaluations wait for into requests. A question that the
    /// table already answered, such as one that SPF for HELO and SPF for MAIL
    /// FROM both ask, goes to the evaluations at once (DNS-007), one answer at
    /// a time, since each can change what they wait for. Once no question they
    /// wait for has an answer, each becomes a request: the DNS questions, then
    /// the public suffix questions. An evaluation moves on for every question
    /// it lists, so the loop ends. SPF takes again the address answers that its
    /// trace steps show, once its `mx` or `ptr` term decides or `%{p}` has every
    /// answer, and can then ask more, so the loop goes on after that. DKIM2
    /// takes its answers together, once none of its names is open, and DMARC
    /// takes again the answers that its trace steps show, once it has its
    /// result.
    fn ask(&mut self) {
        loop {
            let sources = (&self.options.dmarc_spf, &self.options.dmarc_dkim);
            self.evaluations.identify(sources, &mut self.recorder);
            let questions = self.evaluations.questions();
            if self.pass_answered(&questions) {
                continue;
            }
            let domains = self.evaluations.suffix_questions();
            if self.pass_suffix_answered(&domains) {
                continue;
            }
            if self.need_all(&questions) {
                continue;
            }
            if self.hand_over_spf() {
                continue;
            }
            self.hand_over_dkim2();
            self.hand_over_dmarc();
            for domain in &domains {
                self.requests.need_suffix(domain);
            }
            return;
        }
    }

    /// Hands an SPF evaluation the address answers that its trace steps show, through
    /// [`Evaluations::hand_over_spf`], and says whether it did.
    fn hand_over_spf(&mut self) -> bool {
        self.evaluations
            .hand_over_spf(&self.requests, &mut self.recorder)
    }

    /// Hands the DKIM2 evaluation the answers to every name that it asked, once each has its
    /// answer in the table or the table refused it. A name that the table doesn't answer is
    /// one that it refused, past `dns_question_count`, since the evaluation lists each name
    /// until the table answers or refuses it (SAF-002). The check lends the header section with
    /// them (ADR 0101).
    #[cfg(feature = "unstable-dkim2")]
    fn hand_over_dkim2(&mut self) {
        // DKIM2 waits for a hand-over only once it runs, after the header section, which the
        // check keeps from then on.
        let (Some(names), Some(header)) =
            (self.evaluations.dkim2_hand_over(), self.inputs.header())
        else {
            return;
        };
        let mut lookups = Vec::new();
        for name in names {
            match self.requests.answered(QuestionType::Txt, name) {
                Some(lookup) => lookups.push(lookup),
                None => lookups.push(Lookup::Limited(Limit::DnsQuestionCount)),
            }
        }
        let limits = &self.options.limits;
        let evaluations = &mut self.evaluations;
        evaluations.dkim2_answers((header, &lookups), limits, &mut self.recorder);
    }

    /// Without DKIM2, no evaluation takes its answers together.
    #[cfg(not(feature = "unstable-dkim2"))]
    fn hand_over_dkim2(&mut self) {}

    /// Hands the DMARC evaluation the answers that its trace steps show, once it has its
    /// result and waits for them (DNS-007, ADR 0101). DMARC has its result only after those
    /// answers came, so the table holds each of them. A name that it doesn't answer goes over
    /// as a lookup that reached `dns_question_count`, which shows no step (SAF-002).
    fn hand_over_dmarc(&mut self) {
        let Some(questions) = self.evaluations.dmarc_hand_over() else {
            return;
        };
        let lookups = handed_over(&self.requests, questions);
        self.evaluations.dmarc_answers(&lookups, &mut self.recorder);
    }

    /// Passes the answer of the first question in `questions` that the table
    /// answered to the evaluations, and says whether there was one.
    fn pass_answered(&mut self, questions: &[(QuestionType, String)]) -> bool {
        for (record_type, name) in questions {
            if let Some(lookup) = self.requests.answered(*record_type, name) {
                let evaluations = &mut self.evaluations;
                let lent = (self.inputs.header(), &self.options.limits);
                evaluations.answer((*record_type, name), &lookup, lent, &mut self.recorder);
                return true;
            }
        }
        false
    }

    /// Adds `questions` to the table, and passes the first one it refuses,
    /// past `dns_question_count`, to the evaluations as a lookup that reached
    /// that limit. Says whether it refused one (SAF-002).
    fn need_all(&mut self, questions: &[(QuestionType, String)]) -> bool {
        let count = self.options.limits.dns_question_count;
        for (record_type, name) in questions {
            if !self.requests.need(*record_type, name, count) {
                let refused = Lookup::Limited(Limit::DnsQuestionCount);
                let evaluations = &mut self.evaluations;
                let lent = (self.inputs.header(), &self.options.limits);
                evaluations.answer((*record_type, name), &refused, lent, &mut self.recorder);
                return true;
            }
        }
        false
    }

    /// Passes the public suffix answer for the first domain in `domains` that
    /// the table answered to the evaluations, and says whether there was one.
    fn pass_suffix_answered(&mut self, domains: &[String]) -> bool {
        for domain in domains {
            if let Some(lookup) = self.requests.suffix_answered(domain) {
                let evaluations = &mut self.evaluations;
                evaluations.answer_suffix(domain, &lookup, &mut self.recorder);
                return true;
            }
        }
        false
    }

    /// Takes the answer to a public suffix question.
    ///
    /// Accepted in every state.
    ///
    /// # Parameters
    ///
    /// - `id`: the ID of a public suffix question from
    ///   [`Check::take_requests`].
    /// - `answer`: its answer.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-130 | `id` | Names a public suffix question that [`Check::take_requests`] gave | [`check.unknown_question`](CheckError::UnknownQuestion) | CHK-004 | API-130 |
    /// | VAL-131 | `id` | The question has no answer yet | [`check.already_answered`](CheckError::AlreadyAnswered) | CHK-004 | API-131 |
    /// | VAL-132 | `answer` | `labels` is from 1 to the number of labels in the question's domain | [`check.suffix_out_of_range`](CheckError::SuffixOutOfRange) | DMC-011 | DMR-067 |
    /// | VAL-133 | `answer` | `list`, when given, holds 1 to 256 octets | [`check.list_name_invalid`](CheckError::ListNameInvalid) | DMC-010, RFC 7493 §2.1 | API-133 |
    /// | VAL-134 | `answer` | The description of [`SuffixAnswer::Unavailable`] holds at most `answer_size` octets | Not an error: the check takes the answer as unavailable without the description, and the trace names the limit | SAF-004, DMC-010 | API-134 |
    ///
    /// Requirements: DMC-010.
    pub fn answer_suffix(
        &mut self,
        id: QuestionId,
        answer: SuffixAnswer,
    ) -> Result<(), CheckError> {
        let answer_size = self.options.limits.answer_size;
        self.requests.answer_suffix(id, answer, answer_size)?;
        if let Some(domain) = self.requests.suffix_asked(id)
            && let Some(lookup) = self.requests.suffix_answered(domain)
        {
            let evaluations = &mut self.evaluations;
            evaluations.answer_suffix(domain, &lookup, &mut self.recorder);
        }
        self.ask();
        self.settle();
        Ok(())
    }

    /// Writes the next trace bytes into `buffer`.
    ///
    /// Accepted in every state. It gives how many bytes it wrote and whether
    /// the trace is complete. The trace stays readable after the results are
    /// taken.
    /// [Trace format](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-format.md)
    /// defines the bytes.
    ///
    /// # Parameters
    ///
    /// - `buffer`: where the check writes the next trace bytes, from the start
    ///   of the buffer.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-150 | `buffer` | Holds at least 1 byte | [`check.buffer_empty`](CheckError::BufferEmpty) | STR-002 | API-150 |
    ///
    /// Requirements: TRC-004, STR-002.
    pub fn read_trace(&mut self, buffer: &mut [u8]) -> Result<TraceRead, CheckError> {
        if buffer.is_empty() {
            return Err(CheckError::BufferEmpty);
        }
        let written = self.recorder.read(buffer);
        let complete = self.state == State::Finished && self.recorder.complete();
        Ok(TraceRead { written, complete })
    }

    /// Gives the input the check still expects and the IDs of its open
    /// requests.
    ///
    /// Accepted in every state. The method takes no input, so it has no rule
    /// to check (RUN-003).
    ///
    /// Requirements: CHK-002.
    pub fn waiting(&self) -> Waiting {
        let input = match self.state {
            State::Created => Some(ExpectedInput::Envelope),
            State::Envelope => Some(ExpectedInput::Header),
            State::Headers => Some(ExpectedInput::MoreHeaderFields),
            State::Body => Some(ExpectedInput::Body),
            State::Ended | State::Finished => None,
        };
        Waiting {
            input,
            questions: self.requests.open(),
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
    /// | VAL-160 | The call | The check is Finished | [`check.not_finished`](CheckError::NotFinished), which carries [`Waiting`] | CHK-002 | RUN-003 |
    /// | VAL-161 | The call | The results haven't been taken | [`check.results_taken`](CheckError::ResultsTaken) | CHK-002 | API-161 |
    ///
    /// Requirements: CHK-002.
    pub fn take_results(&mut self) -> Result<CheckResults, CheckError> {
        if self.state != State::Finished {
            return Err(CheckError::NotFinished(self.waiting()));
        }
        if self.taken {
            return Err(CheckError::ResultsTaken);
        }
        self.taken = true;
        let evaluations = &self.evaluations;
        Ok(CheckResults {
            spf_helo: evaluations.spf_result(SpfIdentity::Helo).cloned(),
            spf_mail_from: evaluations.spf_result(SpfIdentity::MailFrom).cloned(),
            dkim: evaluations.dkim_results(),
            #[cfg(feature = "unstable-dkim2")]
            dkim2: evaluations.dkim2_result().cloned(),
            dmarc: evaluations.dmarc_result().cloned(),
            time_checks: self.options.time_checks,
        })
    }

    /// Gives the options the check was created with.
    ///
    /// Accepted in every state. The method takes no input, so it has no rule
    /// to check (RUN-017).
    ///
    /// Requirements: INV-015.
    pub fn options(&self) -> &CheckOptions {
        &self.options
    }
}

/// The SMTP envelope of a message (GEN-002).
///
/// The verifying caller starts from `Envelope::default()`, in which every
/// field is empty, and sets the fields its kinds need. [`Check::envelope`]
/// checks it (VAL-101 to VAL-106).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Envelope {
    /// The SMTP client's address (GEN-002, RFC 7208 §4.1).
    pub client_ip: Option<IpAddr>,
    /// The HELO or EHLO name as the client sent it (ADS-022).
    pub helo: Option<Vec<u8>>,
    /// The reverse-path with its angle brackets and without Mail-parameters,
    /// `<>` included (ADS-020).
    pub mail_from: Option<Vec<u8>>,
    /// Each forward-path with its angle brackets and without Rcpt-parameters
    /// (ADS-021).
    pub rcpt_to: Vec<Vec<u8>>,
}

/// One thing a check needs from the verifying caller.
///
/// [`Check::take_requests`] gives them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Request {
    /// A DNS question, for [`Check::answer`] (DNS-001).
    Question(Question),
    /// A public suffix question, for [`Check::answer_suffix`] (DMC-010).
    Suffix(SuffixQuestion),
}

/// What one call of [`Check::read_trace`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TraceRead {
    /// The bytes written into `buffer`, from its start. 0 when the check has
    /// no new byte yet (STR-002).
    pub written: usize,
    /// The check is Finished and every trace byte has been read. At the off
    /// level, true as soon as the check is Finished (TRC-004).
    pub complete: bool,
}

/// What a check still waits for (CHK-002).
///
/// [`Check::waiting`] gives it, and [`CheckError::NotFinished`] carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Waiting {
    /// The message input the check still expects, or `None` in Ended and
    /// Finished.
    pub input: Option<ExpectedInput>,
    /// The DNS and public suffix questions without an answer, waiting or
    /// taken, in the order they appeared.
    pub questions: Vec<QuestionId>,
}

/// The message input that a check or a signing expects next, by state.
///
/// [`Waiting`] and [`SigningWaiting`] hold it. The methods named are those of
/// [`Check`] and of [`Signing`] alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExpectedInput {
    /// A check in Created: `envelope`. A signing never expects it.
    Envelope,
    /// A check in Envelope, or a signing in Created: `header_field`,
    /// `end_of_header_fields`, `header_section` or `whole_message`.
    Header,
    /// Headers: `header_field` or `end_of_header_fields`.
    MoreHeaderFields,
    /// Body: `body_chunk` or `end_of_message`.
    Body,
}

/// The error of every method of [`Check`] except [`Check::new`] (CHK-004).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `check.out_of_order` | [`OutOfOrder`](Self::OutOfOrder) | [`Check::envelope`], [`Check::header_field`], [`Check::end_of_header_fields`], [`Check::header_section`], [`Check::whole_message`], [`Check::body_chunk`], [`Check::end_of_message`] | VAL-101, VAL-107 to VAL-109, VAL-111 to VAL-113 | CHK-004 |
/// | `check.envelope_incomplete` | [`EnvelopeIncomplete`](Self::EnvelopeIncomplete) | [`Check::envelope`] | VAL-102 to VAL-105 | GEN-002 |
/// | `check.rcpt_to_limit` | [`RcptToLimit`](Self::RcptToLimit) | [`Check::envelope`] | VAL-106 | SAF-004 |
/// | `check.body_in_header_section` | [`BodyInHeaderSection`](Self::BodyInHeaderSection) | [`Check::header_section`] | VAL-110 | HDR-001 |
/// | `check.unknown_question` | [`UnknownQuestion`](Self::UnknownQuestion) | [`Check::answer`], [`Check::answer_suffix`] | VAL-120, VAL-130 | CHK-004 |
/// | `check.already_answered` | [`AlreadyAnswered`](Self::AlreadyAnswered) | [`Check::answer`], [`Check::answer_suffix`] | VAL-121, VAL-131 | CHK-004 |
/// | `check.answer_type_mismatch` | [`AnswerTypeMismatch`](Self::AnswerTypeMismatch) | [`Check::answer`] | VAL-122 | DNS-006 |
/// | `check.answer_malformed` | [`AnswerMalformed`](Self::AnswerMalformed) | [`Check::answer`] | VAL-123, VAL-124 | DNS-002, DNS-006 |
/// | `check.suffix_out_of_range` | [`SuffixOutOfRange`](Self::SuffixOutOfRange) | [`Check::answer_suffix`] | VAL-132 | DMC-011 |
/// | `check.list_name_invalid` | [`ListNameInvalid`](Self::ListNameInvalid) | [`Check::answer_suffix`] | VAL-133 | DMC-010 |
/// | `check.buffer_empty` | [`BufferEmpty`](Self::BufferEmpty) | [`Check::read_trace`] | VAL-150 | STR-002 |
/// | `check.not_finished` | [`NotFinished`](Self::NotFinished) | [`Check::take_results`] | VAL-160 | CHK-002 |
/// | `check.results_taken` | [`ResultsTaken`](Self::ResultsTaken) | [`Check::take_results`] | VAL-161 | CHK-002 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckError {
    /// `check.out_of_order`: message input in a state that doesn't accept it.
    OutOfOrder,
    /// `check.envelope_incomplete`: the envelope lacks a part that a kind
    /// needs.
    EnvelopeIncomplete {
        /// The part the envelope lacks.
        field: EnvelopeField,
    },
    /// `check.rcpt_to_limit`: more RCPT TO paths than `rcpt_to_count`.
    RcptToLimit,
    /// `check.body_in_header_section`: an empty line inside the raw header
    /// section.
    BodyInHeaderSection,
    /// `check.unknown_question`: no question with that ID was handed out.
    UnknownQuestion,
    /// `check.already_answered`: the request has its answer.
    AlreadyAnswered,
    /// `check.answer_type_mismatch`: a record of another type than the
    /// question's.
    AnswerTypeMismatch,
    /// `check.answer_malformed`: an empty list of records, or a TXT string
    /// over 255 octets.
    AnswerMalformed,
    /// `check.suffix_out_of_range`: a suffix of 0 labels, or of more labels
    /// than the domain.
    SuffixOutOfRange,
    /// `check.list_name_invalid`: a list name of 0 octets or over 256.
    ListNameInvalid,
    /// `check.buffer_empty`: a buffer of 0 bytes.
    BufferEmpty,
    /// `check.not_finished`: the check isn't Finished. Carries what it waits
    /// for.
    NotFinished(Waiting),
    /// `check.results_taken`: the results were taken before.
    ResultsTaken,
}

impl CheckError {
    /// The error's code, such as `check.out_of_order` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            CheckError::OutOfOrder => "check.out_of_order",
            CheckError::EnvelopeIncomplete { .. } => "check.envelope_incomplete",
            CheckError::RcptToLimit => "check.rcpt_to_limit",
            CheckError::BodyInHeaderSection => "check.body_in_header_section",
            CheckError::UnknownQuestion => "check.unknown_question",
            CheckError::AlreadyAnswered => "check.already_answered",
            CheckError::AnswerTypeMismatch => "check.answer_type_mismatch",
            CheckError::AnswerMalformed => "check.answer_malformed",
            CheckError::SuffixOutOfRange => "check.suffix_out_of_range",
            CheckError::ListNameInvalid => "check.list_name_invalid",
            CheckError::BufferEmpty => "check.buffer_empty",
            CheckError::NotFinished(_) => "check.not_finished",
            CheckError::ResultsTaken => "check.results_taken",
        }
    }
}

impl core::fmt::Display for CheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let code = self.code();
        match self {
            CheckError::OutOfOrder => {
                write!(f, "{code}: message input in a state that doesn't accept it")
            }
            CheckError::EnvelopeIncomplete { field } => {
                let name = match field {
                    EnvelopeField::ClientIp => "client_ip",
                    EnvelopeField::Helo => "helo",
                    EnvelopeField::MailFrom => "mail_from",
                    EnvelopeField::RcptTo => "rcpt_to",
                };
                write!(f, "{code}: the envelope lacks {name}")
            }
            CheckError::RcptToLimit => write!(f, "{code}: more RCPT TO paths than rcpt_to_count"),
            CheckError::BodyInHeaderSection => {
                write!(f, "{code}: an empty line inside the raw header section")
            }
            CheckError::UnknownQuestion => {
                write!(f, "{code}: no question with that ID was handed out")
            }
            CheckError::AlreadyAnswered => write!(f, "{code}: the request has its answer"),
            CheckError::AnswerTypeMismatch => {
                write!(f, "{code}: a record of another type than the question's")
            }
            CheckError::AnswerMalformed => write!(
                f,
                "{code}: an empty list of records, or a TXT string over 255 octets"
            ),
            CheckError::SuffixOutOfRange => write!(
                f,
                "{code}: a suffix of 0 labels, or of more labels than the domain"
            ),
            CheckError::ListNameInvalid => write!(f, "{code}: a list name of 0 octets or over 256"),
            CheckError::BufferEmpty => write!(f, "{code}: a buffer of 0 bytes"),
            CheckError::NotFinished(_) => write!(f, "{code}: the check isn't Finished"),
            CheckError::ResultsTaken => write!(f, "{code}: the results were taken before"),
        }
    }
}

impl std::error::Error for CheckError {}

/// The answer that `requests` took for each of `questions`, in that order. A question that
/// it has no answer for is one that it refused, past `dns_question_count`, and goes over as a
/// lookup that reached that limit (SAF-002).
fn handed_over<'a>(
    requests: &'a Requests,
    questions: Vec<(QuestionType, &str)>,
) -> Vec<Lookup<'a>> {
    let mut lookups = Vec::new();
    for (record_type, name) in questions {
        match requests.answered(record_type, name) {
            Some(lookup) => lookups.push(lookup),
            None => lookups.push(Lookup::Limited(Limit::DnsQuestionCount)),
        }
    }
    lookups
}

/// Whether `kinds` hold DKIM2, whose chain of custody reads MAIL FROM and
/// RCPT TO (draft-09 §14.4).
#[cfg(feature = "unstable-dkim2")]
fn runs_dkim2(kinds: &[Kind]) -> bool {
    kinds.contains(&Kind::Dkim2)
}

/// Whether `kinds` hold DKIM2, which needs the `unstable-dkim2` feature.
#[cfg(not(feature = "unstable-dkim2"))]
fn runs_dkim2(_kinds: &[Kind]) -> bool {
    false
}

/// The part of the envelope that [`CheckError::EnvelopeIncomplete`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EnvelopeField {
    /// [`Envelope::client_ip`].
    ClientIp,
    /// [`Envelope::helo`].
    Helo,
    /// [`Envelope::mail_from`].
    MailFrom,
    /// [`Envelope::rcpt_to`].
    RcptTo,
}

#[cfg(test)]
mod tests {
    use super::{
        Check, CheckError, CheckOptions, CheckOptionsError, DkimSource, DmarcSource, Envelope,
        EnvelopeField, Kind, Request, SpfSource, State,
    };
    use crate::dns::codes::Lookup;
    use crate::{
        Answer, Data, Domain, Limit, LimitsError, Parties, Position, QuestionId, QuestionType,
        Record, SpfIdentity, SpfOutcome, SpfReason, SpfResult, VerificationTime,
    };

    /// Options with `kinds` and the time 0.
    fn options(kinds: Vec<Kind>) -> CheckOptions {
        CheckOptions::new(kinds, VerificationTime::from_unix_seconds(0).unwrap())
    }

    /// An SPF result for `identity` with the domain `void.test`.
    fn spf_result(identity: SpfIdentity) -> SpfResult {
        let from = Parties {
            caller: true,
            dns: false,
            sender: true,
        };
        let domain = Domain::new(b"void.test", "void.test", from).unwrap();
        SpfResult {
            identity,
            domain,
            outcome: SpfOutcome::Pass,
            reason: SpfReason::NoRecord,
            explanation: None::<Data>,
            position: Position { path: vec![2] },
        }
    }

    /// The error of `Check::new` for `options`.
    fn refused(options: CheckOptions) -> CheckOptionsError {
        Check::new(options).unwrap_err()
    }

    /// PAR-004: `Check::new` checks the limits first, as `Limits::validate`
    /// does (VAL-209).
    #[test]
    fn api_209_check_new_validates_the_limits() {
        let mut spf = options(vec![Kind::SpfMailFrom]);
        spf.limits.header_field_size = 2_000_000;
        let error = refused(spf);
        assert_eq!(
            error,
            CheckOptionsError::LimitsInvalid(LimitsError::Conflict)
        );
        assert_eq!(error.code(), "check_options.limits_invalid");
        assert!(error.to_string().contains("limits.conflict"));
    }

    /// GEN-001: a check runs at least one kind (VAL-210).
    #[test]
    fn api_210_a_check_runs_at_least_one_kind() {
        let error = refused(options(Vec::new()));
        assert_eq!(error, CheckOptionsError::NoKind);
        assert_eq!(error.code(), "check_options.no_kind");
    }

    /// DMC-005: DMARC takes its SPF identifier from the same check only when the
    /// check runs SPF MAIL FROM (VAL-211).
    #[test]
    fn api_211_dmarc_takes_spf_from_the_same_check_only_with_spf_mail_from() {
        let mut dmarc = options(vec![Kind::Dmarc, Kind::Dkim]);
        let error = refused(dmarc.clone());
        let source = DmarcSource::Spf;
        assert_eq!(error, CheckOptionsError::SourceKindMissing { source });
        assert_eq!(error.code(), "check_options.source_kind_missing");
        assert!(error.to_string().contains("dmarc_spf"));
        dmarc.dmarc_spf = SpfSource::Absent;
        assert!(Check::new(dmarc).is_ok());
    }

    /// DMC-005: DMARC takes its DKIM identifiers from the same check only when
    /// the check runs DKIM (VAL-212).
    #[test]
    fn api_212_dmarc_takes_dkim_from_the_same_check_only_with_dkim() {
        let error = refused(options(vec![Kind::Dmarc, Kind::SpfMailFrom]));
        let source = DmarcSource::Dkim;
        assert_eq!(error, CheckOptionsError::SourceKindMissing { source });
        assert!(error.to_string().contains("dmarc_dkim"));
        // Without DMARC, the sources have no rule.
        assert!(Check::new(options(vec![Kind::Dkim])).is_ok());
    }

    /// DMC-005: an earlier SPF result is for the MAIL FROM identity (VAL-213).
    #[test]
    fn api_213_an_earlier_spf_result_is_for_mail_from() {
        let mut dmarc = options(vec![Kind::Dmarc]);
        dmarc.dmarc_dkim = DkimSource::Absent;
        dmarc.dmarc_spf = SpfSource::Earlier(spf_result(SpfIdentity::Helo));
        let error = refused(dmarc.clone());
        assert_eq!(error, CheckOptionsError::EarlierResultInvalid);
        assert_eq!(error.code(), "check_options.earlier_result_invalid");
        dmarc.dmarc_spf = SpfSource::Earlier(spf_result(SpfIdentity::MailFrom));
        assert!(Check::new(dmarc).is_ok());
    }

    /// TRC-014, RFC 7493 §2.1: a message ID holds 1 to 256 octets (VAL-214).
    #[test]
    fn api_214_a_message_id_holds_1_to_256_octets() {
        let mut dkim = options(vec![Kind::Dkim]);
        for message_id in [String::new(), "a".repeat(257)] {
            dkim.message_id = Some(message_id);
            let error = refused(dkim.clone());
            assert_eq!(error, CheckOptionsError::MessageIdInvalid);
            assert_eq!(error.code(), "check_options.message_id_invalid");
        }
        for message_id in ["a".repeat(256), "4XyZ12".to_owned()] {
            dkim.message_id = Some(message_id);
            assert!(Check::new(dkim.clone()).is_ok());
        }
    }

    /// REC-014, ADS-002: the receiving host has a lookup form (VAL-215).
    #[test]
    fn api_215_the_receiving_host_has_a_lookup_form() {
        let mut spf = options(vec![Kind::SpfHelo]);
        spf.receiving_host = Some("mx..void.test".to_owned());
        let error = refused(spf.clone());
        assert_eq!(error, CheckOptionsError::ReceivingHostInvalid);
        assert_eq!(error.code(), "check_options.receiving_host_invalid");
        spf.receiving_host = Some("mx.void.test".to_owned());
        let check = Check::new(spf.clone()).unwrap();
        assert_eq!(check.options(), &spf);
    }

    /// ADS-002, ADR 0086: each DKIM2 next domain has a lookup form, and the
    /// error gives the place of the first that has none (VAL-216).
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_218_each_dkim2_next_domain_has_a_lookup_form() {
        let mut dkim2 = options(vec![Kind::Dkim2]);
        let names = vec!["next.void.test".to_owned(), "next..void.test".to_owned()];
        dkim2.dkim2_next_domains = names;
        let error = refused(dkim2.clone());
        let second = CheckOptionsError::Dkim2NextDomainInvalid { index: 1 };
        assert_eq!(error, second);
        assert_eq!(error.code(), "check_options.dkim2_next_domain_invalid");
        dkim2.dkim2_next_domains = vec!["next.void.test".to_owned()];
        let check = Check::new(dkim2.clone()).unwrap();
        assert_eq!(check.options(), &dkim2);
    }

    /// A check of `kind` that has handed out one question, `record_type` at
    /// `name`, and its ID. The test adds the question to the table, since no
    /// evaluation asks one yet.
    fn asking(kind: Kind, record_type: QuestionType, name: &str) -> (Check, QuestionId) {
        let mut check = Check::new(options(vec![kind])).unwrap();
        check.requests.need(record_type, name, 512);
        let requests = check.take_requests();
        let [Request::Question(question)] = requests.as_slice() else {
            panic!("one question: {requests:?}");
        };
        assert_eq!(question.name, name.as_bytes());
        (check, question.id)
    }

    /// One TXT record with `strings`.
    fn txt(strings: &[&[u8]]) -> Answer {
        let mut record = Vec::new();
        for string in strings {
            record.push(string.to_vec());
        }
        Answer::Records(vec![Record::Txt(record)])
    }

    /// CHK-004, DNS-007: an answer to an ID the check never handed out is an
    /// error, and the question stays open.
    #[test]
    fn run_006_an_unknown_id_leaves_the_question_open() {
        let (mut check, id) = asking(Kind::SpfMailFrom, QuestionType::Txt, "void.test");
        let unknown = QuestionId::of(id.number() + 1);
        let error = check.answer(unknown, Answer::NoRecords).unwrap_err();
        assert_eq!(error, CheckError::UnknownQuestion);
        assert_eq!(error.code(), "check.unknown_question");
        assert!(check.requests.lookup(id).is_none());
        // A question that waits to be taken has an ID the caller can't know yet.
        check.requests.need(QuestionType::Txt, "a.void.test", 512);
        let error = check.answer(unknown, Answer::NoRecords).unwrap_err();
        assert_eq!(error, CheckError::UnknownQuestion);
        assert_eq!(check.answer(id, Answer::NoRecords), Ok(()));
        assert_eq!(check.take_requests().len(), 1);
        assert!(check.take_requests().is_empty());
    }

    /// CHK-004, INV-003: a second answer is an error, and the first stays.
    #[test]
    fn run_007_a_second_answer_keeps_the_first() {
        let (mut check, id) = asking(Kind::SpfMailFrom, QuestionType::Txt, "void.test");
        assert_eq!(check.answer(id, txt(&[b"v=spf1 -all"])), Ok(()));
        let error = check.answer(id, Answer::NoRecords).unwrap_err();
        assert_eq!(error, CheckError::AlreadyAnswered);
        assert_eq!(error.code(), "check.already_answered");
        let kept = check.requests.lookup(id);
        assert!(matches!(kept, Some(Lookup::Answer(Answer::Records(_)))));
    }

    /// DNS-007, ADS-003, RFC 4343: names that differ only in ASCII case share
    /// one question.
    #[test]
    fn run_009_names_that_differ_in_case_share_a_question() {
        let mut check = Check::new(options(vec![Kind::Dkim])).unwrap();
        let requests = &mut check.requests;
        requests.need(QuestionType::Txt, "sel._domainkey.void.test", 512);
        requests.need(QuestionType::Txt, "SEL._domainkey.void.test", 512);
        requests.need(QuestionType::A, "sel._domainkey.void.test", 512);
        let requests = check.take_requests();
        let [Request::Question(text), Request::Question(address)] = requests.as_slice() else {
            panic!("two questions: {requests:?}");
        };
        assert_eq!(text.name, b"sel._domainkey.void.test");
        let types = (text.record_type, address.record_type);
        assert_eq!(types, (QuestionType::Txt, QuestionType::A));
        assert_ne!(text.id, address.id);
    }

    /// DNS-006: every record of an answer has the question's type (VAL-122).
    #[test]
    fn api_122_records_have_the_type_of_the_question() {
        let (mut check, id) = asking(Kind::SpfMailFrom, QuestionType::Txt, "void.test");
        let address = Answer::Records(vec![Record::A("192.0.2.1".parse().unwrap())]);
        let error = check.answer(id, address).unwrap_err();
        assert_eq!(error, CheckError::AnswerTypeMismatch);
        assert_eq!(error.code(), "check.answer_type_mismatch");
        assert!(check.requests.lookup(id).is_none());
        assert_eq!(check.answer(id, txt(&[b"v=spf1 -all"])), Ok(()));
        // The type comes before the length of a TXT string (VAL-122, VAL-124).
        let (mut a_check, a_id) = asking(Kind::SpfMailFrom, QuestionType::A, "void.test");
        let error = a_check.answer(a_id, txt(&[&[b'a'; 256]])).unwrap_err();
        assert_eq!(error, CheckError::AnswerTypeMismatch);
    }

    /// DNS-002: an answer of records holds at least one (VAL-123).
    #[test]
    fn api_123_records_hold_at_least_one_record() {
        let (mut check, id) = asking(Kind::SpfMailFrom, QuestionType::Txt, "void.test");
        let error = check.answer(id, Answer::Records(Vec::new())).unwrap_err();
        assert_eq!(error, CheckError::AnswerMalformed);
        assert_eq!(error.code(), "check.answer_malformed");
        assert!(check.requests.lookup(id).is_none());
    }

    /// DNS-006, RFC 1035 §3.3: a TXT character-string holds at most 255
    /// octets (VAL-124).
    #[test]
    fn api_124_a_txt_string_holds_at_most_255_octets() {
        let (mut check, id) = asking(Kind::SpfMailFrom, QuestionType::Txt, "void.test");
        let long = [b'a'; 256];
        let error = check.answer(id, txt(&[&long])).unwrap_err();
        assert_eq!(error, CheckError::AnswerMalformed);
        assert!(check.requests.lookup(id).is_none());
        let longest = [b'a'; 255];
        assert_eq!(check.answer(id, txt(&[&longest])), Ok(()));
    }

    /// SAF-004, GEN-005: the part of API-125 that the question table holds: the call succeeds,
    /// and the answer stays as the temporary failure that names `answer_size`.
    /// The signature's `tempfail` and its trace step come with the DKIM
    /// evaluation.
    #[test]
    fn api_125_an_answer_over_answer_size_is_a_temporary_failure() {
        let mut dkim = options(vec![Kind::Dkim]);
        dkim.limits.answer_size = 512;
        let mut check = Check::new(dkim).unwrap();
        let keys = [
            "sel._domainkey.void.test",
            "failed._domainkey.void.test",
            "within._domainkey.void.test",
        ];
        for name in keys {
            check.requests.need(QuestionType::Txt, name, 512);
        }
        let requests = check.take_requests();
        let [
            Request::Question(over),
            Request::Question(failed),
            Request::Question(within),
        ] = requests.as_slice()
        else {
            panic!("three questions: {requests:?}");
        };
        let part = [b'a'; 200];
        assert_eq!(check.answer(over.id, txt(&[&part, &part, &part])), Ok(()));
        let limited = check.requests.lookup(over.id);
        assert!(matches!(limited, Some(Lookup::Limited(Limit::AnswerSize))));
        let description = Answer::TemporaryFailure(Some(vec![b'a'; 513]));
        assert_eq!(check.answer(failed.id, description), Ok(()));
        let limited = check.requests.lookup(failed.id);
        assert!(matches!(limited, Some(Lookup::Limited(Limit::AnswerSize))));
        let full = [b'a'; 255];
        let rest = [b'a'; 2];
        assert_eq!(check.answer(within.id, txt(&[&full, &full, &rest])), Ok(()));
        let kept = check.requests.lookup(within.id);
        assert!(matches!(kept, Some(Lookup::Answer(_))));
    }

    /// An envelope from the client 192.0.2.1 with `mail_from`, the HELO name
    /// `mail.void.test` and no RCPT TO path.
    fn envelope(mail_from: &str) -> Envelope {
        Envelope {
            client_ip: Some("192.0.2.1".parse().unwrap()),
            helo: Some(b"mail.void.test".to_vec()),
            mail_from: Some(mail_from.as_bytes().to_vec()),
            rcpt_to: Vec::new(),
        }
    }

    /// CHK-004: a second envelope is out of order, and the first stays
    /// (VAL-101).
    #[test]
    fn api_101_a_second_envelope_is_out_of_order() {
        let mut check = Check::new(options(vec![Kind::Dkim])).unwrap();
        assert_eq!(check.envelope(envelope("<a@void.test>")), Ok(()));
        let error = check.envelope(envelope("<b@void.test>")).unwrap_err();
        assert_eq!(error, CheckError::OutOfOrder);
        assert_eq!(error.code(), "check.out_of_order");
        assert_eq!(check.state, State::Envelope);
        let kept = check.inputs.envelope().unwrap();
        assert_eq!(kept.mail_from.as_deref(), Some(&b"<a@void.test>"[..]));
    }

    /// GEN-002, RFC 7208 §4.1: SPF needs the client address (VAL-102).
    #[test]
    fn api_102_spf_needs_the_client_address() {
        let mut check = Check::new(options(vec![Kind::SpfMailFrom])).unwrap();
        let mut missing = envelope("<a@void.test>");
        missing.client_ip = None;
        let error = check.envelope(missing).unwrap_err();
        let field = EnvelopeField::ClientIp;
        assert_eq!(error, CheckError::EnvelopeIncomplete { field });
        assert_eq!(error.code(), "check.envelope_incomplete");
        assert!(error.to_string().contains("client_ip"));
        assert_eq!(check.state, State::Created);
        assert!(check.inputs.envelope().is_none());
        // A check whose kinds are all SPF needs no more input (CHK-001).
        assert_eq!(check.envelope(envelope("<a@void.test>")), Ok(()));
        assert_eq!(check.state, State::Ended);
    }

    /// ADS-023, RFC 7208 §2.4 and §7.3: SPF needs the HELO name (VAL-103).
    #[test]
    fn api_103_spf_needs_the_helo_name() {
        let mut check = Check::new(options(vec![Kind::SpfMailFrom])).unwrap();
        let mut missing = envelope("<>");
        missing.helo = None;
        let error = check.envelope(missing).unwrap_err();
        let field = EnvelopeField::Helo;
        assert_eq!(error, CheckError::EnvelopeIncomplete { field });
        // SPF MAIL FROM takes the HELO name for `%{h}` too.
        let mut mailbox = envelope("<a@void.test>");
        mailbox.helo = None;
        assert_eq!(check.envelope(mailbox).unwrap_err(), error);
        // The HELO identity needs the name whatever MAIL FROM holds.
        let mut helo = Check::new(options(vec![Kind::SpfHelo])).unwrap();
        let mut no_name = envelope("<a@void.test>");
        no_name.helo = None;
        assert_eq!(helo.envelope(no_name).unwrap_err(), error);
    }

    /// GEN-002, RFC 7208 §2.4: the SPF part of API-104.
    #[test]
    fn api_104_spf_mail_from_needs_mail_from() {
        let mut check = Check::new(options(vec![Kind::SpfMailFrom])).unwrap();
        let mut missing = envelope("<a@void.test>");
        missing.mail_from = None;
        missing.rcpt_to = vec![b"<b@void.test>".to_vec()];
        let error = check.envelope(missing).unwrap_err();
        let field = EnvelopeField::MailFrom;
        assert_eq!(error, CheckError::EnvelopeIncomplete { field });
    }

    /// GEN-002, draft-09 §14.4: the DKIM2 part of API-104. The chain of
    /// custody compares MAIL FROM.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_104_dkim2_needs_mail_from() {
        let mut check = Check::new(options(vec![Kind::Dkim2])).unwrap();
        let mut missing = envelope("<a@void.test>");
        missing.mail_from = None;
        missing.rcpt_to = vec![b"<b@void.test>".to_vec()];
        let error = check.envelope(missing).unwrap_err();
        let field = EnvelopeField::MailFrom;
        assert_eq!(error, CheckError::EnvelopeIncomplete { field });
        assert_eq!(check.state, State::Created);
    }

    /// GEN-002, draft-09 §14.4: DKIM2 needs one RCPT TO path at least, which
    /// the chain of custody compares (VAL-105).
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_105_dkim2_needs_rcpt_to() {
        let mut check = Check::new(options(vec![Kind::Dkim2])).unwrap();
        let error = check.envelope(envelope("<a@void.test>")).unwrap_err();
        let field = EnvelopeField::RcptTo;
        assert_eq!(error, CheckError::EnvelopeIncomplete { field });
        assert!(error.to_string().contains("rcpt_to"));
        assert!(check.inputs.envelope().is_none());
        let mut one = envelope("<a@void.test>");
        one.rcpt_to = vec![b"<b@void.test>".to_vec()];
        assert_eq!(check.envelope(one), Ok(()));
    }

    /// SAF-004: RCPT TO holds at most `rcpt_to_count` paths (VAL-106).
    #[test]
    fn api_106_rcpt_to_holds_at_most_rcpt_to_count_paths() {
        let mut dkim = options(vec![Kind::Dkim]);
        dkim.limits.rcpt_to_count = 2;
        let mut check = Check::new(dkim).unwrap();
        let path = b"<b@void.test>".to_vec();
        let mut three = envelope("<a@void.test>");
        three.rcpt_to = vec![path.clone(), path.clone(), path.clone()];
        let error = check.envelope(three).unwrap_err();
        assert_eq!(error, CheckError::RcptToLimit);
        assert_eq!(error.code(), "check.rcpt_to_limit");
        let mut two = envelope("<a@void.test>");
        two.rcpt_to = vec![path.clone(), path];
        assert_eq!(check.envelope(two), Ok(()));
        // A check whose kinds need no part of the envelope takes the default.
        let mut empty = Check::new(options(vec![Kind::Dkim])).unwrap();
        assert_eq!(empty.envelope(Envelope::default()), Ok(()));
    }

    /// A DKIM check that has taken the default envelope.
    fn dkim_check() -> Check {
        let mut check = Check::new(options(vec![Kind::Dkim])).unwrap();
        check.envelope(Envelope::default()).unwrap();
        check
    }

    /// CHK-004: a header field after the header section is out of order
    /// (VAL-107).
    #[test]
    fn api_107_a_header_field_in_body_is_out_of_order() {
        let mut check = dkim_check();
        check.header_section(b"From: a@void.test\r\n").unwrap();
        let error = check.header_field(b"Subject", b" Hi").unwrap_err();
        assert_eq!(error, CheckError::OutOfOrder);
    }

    /// CHK-004: the end of header fields before the envelope is out of order
    /// (VAL-108).
    #[test]
    fn api_108_the_end_of_header_fields_in_created_is_out_of_order() {
        let mut check = Check::new(options(vec![Kind::Dkim])).unwrap();
        assert_eq!(check.end_of_header_fields(), Err(CheckError::OutOfOrder));
    }

    /// CHK-004: a raw header section after one header field is out of order,
    /// and the check keeps its field (VAL-109).
    #[test]
    fn api_109_a_header_section_after_a_field_is_out_of_order() {
        let mut check = dkim_check();
        check.header_field(b"From", b" a@void.test").unwrap();
        let error = check.header_section(b"Subject: Hi\r\n").unwrap_err();
        assert_eq!(error, CheckError::OutOfOrder);
        check.end_of_header_fields().unwrap();
        let header = check.inputs.header().unwrap();
        assert_eq!(header.raw(), b"From: a@void.test\r\n");
    }

    /// HDR-001: a raw header section holds no empty line before its last line,
    /// which may be the empty line that ends it (VAL-110).
    #[test]
    fn api_110_no_body_in_a_raw_header_section() {
        let mut check = dkim_check();
        let error = check
            .header_section(b"From: a@void.test\r\n\r\nHello\r\n")
            .unwrap_err();
        assert_eq!(error, CheckError::BodyInHeaderSection);
        assert_eq!(error.code(), "check.body_in_header_section");
        assert_eq!(check.header_section(b"From: a@void.test\r\n\r\n"), Ok(()));
        assert_eq!(check.state, State::Body);
    }

    /// CHK-004: a body chunk before the header section ends is out of order,
    /// and the check gives no result for it (VAL-112).
    #[test]
    fn run_005_a_body_chunk_before_the_header_section_ends() {
        let mut check = dkim_check();
        assert_eq!(check.body_chunk(b"Hello\r\n"), Err(CheckError::OutOfOrder));
        check.header_field(b"From", b" a@void.test").unwrap();
        assert_eq!(check.body_chunk(b"Hello\r\n"), Err(CheckError::OutOfOrder));
        assert_eq!(check.state, State::Headers);
        // Once the message has ended, no body input comes in.
        let mut ended = dkim_check();
        ended
            .whole_message(b"From: a@void.test\r\n\r\nHello\r\n")
            .unwrap();
        assert_eq!(ended.body_chunk(b"Hello\r\n"), Err(CheckError::OutOfOrder));
        let message = b"From: a@void.test\r\n\r\n";
        assert_eq!(ended.whole_message(message), Err(CheckError::OutOfOrder));
    }

    /// CHK-004: a whole message after the header section is out of order
    /// (VAL-111).
    #[test]
    fn api_111_a_whole_message_in_body_is_out_of_order() {
        let mut check = dkim_check();
        check.header_section(b"From: a@void.test\r\n").unwrap();
        let message = b"From: a@void.test\r\n\r\nHello\r\n";
        assert_eq!(check.whole_message(message), Err(CheckError::OutOfOrder));
    }

    /// CHK-004: the end of the message before the end of the header fields is
    /// out of order (VAL-113).
    #[test]
    fn api_113_the_end_of_the_message_in_headers_is_out_of_order() {
        let mut check = dkim_check();
        check.header_field(b"From", b" a@void.test").unwrap();
        assert_eq!(check.end_of_message(), Err(CheckError::OutOfOrder));
        check.end_of_header_fields().unwrap();
        assert_eq!(check.end_of_message(), Ok(()));
        assert_eq!(check.end_of_message(), Err(CheckError::OutOfOrder));
    }
}
