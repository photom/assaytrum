//! One check of a message, driven with pasted DNS records.

use core::net::IpAddr;

use crate::page::{CheckFailure, CheckInput, CheckReport, Step};
use assaytrum::{
    Check, CheckError, CheckOptions, CheckOptionsError, CheckResults, DocumentError,
    DocumentLimits, Envelope, Event, Kind, Level, PastedRecords, Request, SnapshotResolver,
    SpfSource, TimeError, TraceError, VerificationTime, sort_trace,
};

#[cfg(test)]
mod tests;

impl CheckFailure {
    pub(crate) fn new(code: &str, text: String) -> CheckFailure {
        CheckFailure {
            code: String::from(code),
            text,
            line: None,
        }
    }
}

impl From<CheckError> for CheckFailure {
    fn from(error: CheckError) -> CheckFailure {
        CheckFailure::new(error.code(), error.to_string())
    }
}

impl From<CheckOptionsError> for CheckFailure {
    fn from(error: CheckOptionsError) -> CheckFailure {
        CheckFailure::new(error.code(), error.to_string())
    }
}

impl From<TimeError> for CheckFailure {
    fn from(error: TimeError) -> CheckFailure {
        CheckFailure::new(error.code(), error.to_string())
    }
}

impl From<TraceError> for CheckFailure {
    fn from(error: TraceError) -> CheckFailure {
        CheckFailure::new(error.code(), error.to_string())
    }
}

impl From<DocumentError> for CheckFailure {
    fn from(error: DocumentError) -> CheckFailure {
        let mut failure = CheckFailure::new(error.code(), error.to_string());
        if let DocumentError::LineInvalid { line, .. } = error {
            failure.line = u32::try_from(line).ok();
        }
        failure
    }
}

/// Checks `message` as [`page::check_message`](crate::check_message) describes.
pub(crate) fn check_message(
    message: &[u8],
    input: &CheckInput,
) -> Result<CheckReport, CheckFailure> {
    let time = VerificationTime::from_unix_seconds(input.time)?;
    let envelope = envelope(input)?;
    let limits = DocumentLimits::default();
    let resolver = SnapshotResolver::new(PastedRecords::parse(&input.records, &limits)?);
    let mut options = CheckOptions::new(kinds(&envelope), time);
    options.time_checks = input.time_checks;
    if !options.kinds.contains(&Kind::SpfMailFrom) {
        options.dmarc_spf = SpfSource::Absent;
    }
    let (results, deciding_steps) = run(message, &envelope, &options, &resolver, &limits)?;
    options.trace_level = Level::Full;
    let (_, all_steps) = run(message, &envelope, &options, &resolver, &limits)?;
    Ok(CheckReport::new(&results, deciding_steps, all_steps))
}

/// The envelope of `input`.
fn envelope(input: &CheckInput) -> Result<Envelope, CheckFailure> {
    let mut envelope = Envelope::default();
    if let Some(client_ip) = &input.client_ip {
        let Ok(address) = client_ip.parse::<IpAddr>() else {
            return Err(CheckFailure::new(
                "demo.client_ip",
                format!("demo.client_ip: {client_ip:?} is no IPv4 or IPv6 address"),
            ));
        };
        envelope.client_ip = Some(address);
    }
    if let Some(helo) = &input.helo {
        envelope.helo = Some(helo.clone().into_bytes());
    }
    if let Some(mail_from) = &input.mail_from {
        envelope.mail_from = Some(path(mail_from));
    }
    for rcpt_to in &input.rcpt_to {
        envelope.rcpt_to.push(path(rcpt_to));
    }
    Ok(envelope)
}

/// `text` as a path, which RFC 5321 §4.1.2 writes between angle brackets.
fn path(text: &str) -> Vec<u8> {
    match text.starts_with('<') {
        true => text.as_bytes().to_vec(),
        false => format!("<{text}>").into_bytes(),
    }
}

/// The kinds of check whose parts `envelope` has.
fn kinds(envelope: &Envelope) -> Vec<Kind> {
    let mut kinds = vec![Kind::Dkim, Kind::Dmarc];
    if envelope.mail_from.is_some() {
        if envelope.client_ip.is_some() && envelope.helo.is_some() {
            kinds.push(Kind::SpfMailFrom);
        }
        if !envelope.rcpt_to.is_empty() {
            kinds.push(Kind::Dkim2);
        }
    }
    kinds
}

/// Runs one check with the answers of `resolver`, and gives its results and its steps in the order
/// of their positions.
fn run(
    message: &[u8],
    envelope: &Envelope,
    options: &CheckOptions,
    resolver: &SnapshotResolver,
    limits: &DocumentLimits,
) -> Result<(CheckResults, Vec<Step>), CheckFailure> {
    let mut check = Check::new(options.clone())?;
    check.envelope(envelope.clone())?;
    check.whole_message(message)?;
    loop {
        let requests = check.take_requests();
        if requests.is_empty() {
            break;
        }
        for request in requests {
            match request {
                Request::Question(question) => {
                    check.answer(question.id, resolver.answer(&question))?;
                }
                Request::Suffix(question) => {
                    check.answer_suffix(question.id, resolver.answer_suffix(&question))?;
                }
                _ => {}
            }
        }
    }
    let results = check.take_results()?;
    let steps = steps(&mut check, limits)?;
    Ok((results, steps))
}

/// The steps in the trace of `check`, which has finished.
fn steps(check: &mut Check, limits: &DocumentLimits) -> Result<Vec<Step>, CheckFailure> {
    let mut trace = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let read = check.read_trace(&mut buffer)?;
        if let Some(bytes) = buffer.get(..read.written) {
            trace.extend_from_slice(bytes);
        }
        if read.complete {
            break;
        }
    }
    let sorted = sort_trace(&trace, limits)?;
    let mut steps = Vec::new();
    // Each record is RS, one JSON text in UTF-8 without an RS or LF, and LF (Trace format).
    for record in String::from_utf8_lossy(&sorted).lines() {
        let event = Event::parse(record.as_bytes(), limits)?;
        steps.push(Step {
            event: String::from(record.trim_start_matches('\u{1e}')),
            text: event.render_english(),
        });
    }
    Ok(steps)
}
